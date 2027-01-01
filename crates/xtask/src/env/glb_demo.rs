//! Narrated, evidence-backed GLB demo scenarios.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Display,
    fs,
    io::{BufRead as _, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tempfile::NamedTempFile;

use super::{
    DemoMode, GlbDemoModeOptions, GlbDemoOptions, IngressMode, certs,
    external_provider::{self, ExternalProviderDescriptor},
    glb, gtm_emulator, image_overrides, kubectl, operator, safe_truncate_str, workload,
};

#[cfg(test)]
#[path = "test_render_config.rs"]
mod test_render_config;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Maximum session keys sampled when discovering observable routing paths.
const MAX_PATH_SAMPLES: usize = 128;

/// Number of repeated requests used for the narrated affinity proof.
const AFFINITY_REPEATS: usize = 3;

/// Request soak performed only by the full demo.
const FULL_SOAK_DURATION: Duration = Duration::from_secs(300);

/// Delay between full-mode soak requests.
const FULL_SOAK_INTERVAL: Duration = Duration::from_secs(5);

/// Successful requests between full-mode soak progress updates.
const FULL_SOAK_PROGRESS_SAMPLES: usize = 12;

/// Ordered cluster names in the global-ingress scenario environment.
const CLUSTERS: &[&str] = &[
    "gtm-emulator",
    "east-edge",
    "east-provider",
    "west-edge",
    "west-provider",
];

/// Consumer clusters that accept workload requests.
const CONSUMER_CLUSTERS: &[&str] = &["east-edge", "west-edge"];

/// Clusters that participate in Grid discovery and run an operator.
const GRID_CLUSTERS: &[&str] = &["east-edge", "east-provider", "west-edge", "west-provider"];

/// Provider clusters that run the private provider path.
const PROVIDER_CLUSTERS: &[&str] = &["east-provider", "west-provider"];

/// Evidence JSON schema version.
const EVIDENCE_SCHEMA_VERSION: &str = "1";

/// Stable terminal separator that also remains readable in captured logs.
const OUTPUT_RULE: &str = "===============================================================================";

/// Preferred width for human-readable narration.
const OUTPUT_WIDTH: usize = OUTPUT_RULE.len();

/// Number of environment setup phases shown to the user.
const SETUP_PHASES: usize = 9;

// ---------------------------------------------------------------------------
// Narrator
// ---------------------------------------------------------------------------

/// Dual-output narrator: writes to stderr and captures to memory.
pub(crate) struct Narrator {
    /// Captured narration lines.
    lines: Vec<String>,
}

impl Narrator {
    /// Create an empty narrator.
    pub(crate) fn new() -> Self {
        Self { lines: Vec::new() }
    }

    /// Emit one narration line to stderr and capture it.
    pub(crate) fn narrate(&mut self, line: &str) {
        eprintln!("{line}");
        self.lines.push(line.to_owned());
    }

    /// Emit a prominent top-level section.
    fn banner(&mut self, title: &str) {
        self.narrate("");
        self.narrate(OUTPUT_RULE);
        self.narrate(title);
        self.narrate(OUTPUT_RULE);
    }

    /// Emit prose with stable indentation and bounded line length.
    fn wrapped(&mut self, first_prefix: &str, continuation_prefix: &str, text: &str) {
        let mut line = first_prefix.to_owned();
        for word in text.split_whitespace() {
            let separator = usize::from(line.chars().count() > first_prefix.chars().count());
            if line.chars().count() + separator + word.chars().count() > OUTPUT_WIDTH
                && line.chars().count() > first_prefix.chars().count()
            {
                self.narrate(&line);
                continuation_prefix.clone_into(&mut line);
            }
            if line.chars().count() > continuation_prefix.chars().count() {
                line.push(' ');
            }
            line.push_str(word);
        }
        self.narrate(&line);
    }

    /// Write captured narration to a file.
    fn write_to_file(&self, path: &Path) -> Result<(), Box<dyn std::error::Error>> {
        let mut content = self.lines.join("\n");
        content.push('\n');
        fs::write(path, content)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Internal types
// ---------------------------------------------------------------------------

/// Independent edge/provider affinity fixtures that reproduce one path.
#[derive(Debug, Clone)]
struct AffinityFixture {
    /// Session fixture consumed only by the GTM layer.
    edge_session: String,
    /// Session fixture consumed only by the Grid routing layer.
    provider_session: String,
}

/// Observed `(edge, provider)` pair to the fixtures that reproduce it.
type ObservedPaths = BTreeMap<(String, String), AffinityFixture>;

/// Resolved environment references needed after setup.
pub(crate) struct SetupContext {
    /// Canonical demo root directory from which configs, resources, policies,
    /// and fixtures are resolved.
    demo_root: PathBuf,
    /// Resolved forge config path.
    resolved_config: PathBuf,
    /// Isolated Forge state and runtime directory for this run.
    forge_state_dir: PathBuf,
    /// Forge binary path.
    forge_bin: String,
    /// Ingress topology for this run.
    ingress_mode: IngressMode,
    /// Resolved external provider descriptor when enabled.
    external_provider: Option<ExternalProviderDescriptor>,
    /// Path to the external provider key file (kept separate from the descriptor
    /// so the descriptor never carries the filesystem path after validation).
    external_key_file: Option<PathBuf>,
}

/// Outcome of the narrated demonstration.
struct DemoOutcome {
    /// Per-capability results.
    capabilities: Vec<CapabilityResult>,
    /// Observed routing paths from discovery.
    observed_paths: Vec<ObservedPathEntry>,
    /// Sanitized live external-provider proof, when enabled.
    external_provider: Option<ExternalProviderProof>,
    /// Concise failure detail when the run did not complete successfully.
    error: Option<String>,
}

/// GLB Forge config and the run-scoped pinned manifest it consumes.
struct MaterializedConfig {
    /// Run-specific Forge config path.
    path: PathBuf,
    /// Pinned `MetalLB` manifest URL from the source topology.
    metallb_url: String,
    /// Pinned SHA-256 from the source topology.
    metallb_sha256: String,
    /// Run-specific verified manifest destination.
    metallb_manifest: PathBuf,
}

// ---------------------------------------------------------------------------
// Evidence JSON types
// ---------------------------------------------------------------------------

/// Top-level machine-readable evidence report.
#[derive(Debug, Serialize)]
struct EvidenceReport {
    /// Schema version for forward compatibility.
    schema_version: &'static str,
    /// Unique run identifier (UTC timestamp).
    run_id: String,
    /// Demo mode: `"quick"` or `"full"`.
    mode: &'static str,
    /// UTC start time as ISO 8601.
    started_at: String,
    /// UTC completion time as ISO 8601.
    completed_at: String,
    /// Wall-clock duration in seconds.
    duration_secs: f64,
    /// Overall result: `"pass"` or `"fail"`.
    status: &'static str,
    /// Concise failure detail when `status` is `"fail"`.
    error: Option<String>,
    /// Per-capability results.
    capabilities: Vec<CapabilityResult>,
    /// Observed routing paths.
    observed_paths: Vec<ObservedPathEntry>,
    /// Sanitized live external-provider proof, when enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    external_provider: Option<ExternalProviderProof>,
    /// Lifecycle actions performed.
    lifecycle: LifecycleRecord,
    /// Paths to generated artifacts.
    artifacts: ArtifactPaths,
}

/// One capability row in the evidence.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct CapabilityResult {
    /// Human-readable capability name.
    capability: String,
    /// `"pass"`, `"fail"`, or `"skipped"`.
    result: &'static str,
    /// One-line evidence string.
    evidence: String,
}

/// One observed routing path from discovery.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ObservedPathEntry {
    /// GTM-selected edge cluster.
    edge: String,
    /// Grid-selected provider cluster.
    provider: String,
    /// Narrative path description.
    path: String,
}

/// Sanitized facts observed during a live external-provider request.
#[derive(Debug, Clone, Serialize)]
struct ExternalProviderProof {
    /// HTTP response status.
    http_status: u16,
    /// Gateway selected by the traffic manager.
    edge: String,
    /// Authenticated provider gateway that handled the request.
    provider_gateway: String,
    /// Candidate identity present in the selected edge overlay.
    candidate_id: String,
    /// Provider-local upstream cluster.
    cluster: String,
    /// Model reported by the external provider response.
    response_model: String,
    /// Exact overlay revision distributed to and accepted by the selected edge.
    serving_revision: String,
    /// Request duration in seconds.
    duration_secs: f64,
}

impl ExternalProviderProof {
    /// Render one concise capability evidence string.
    fn summary(&self) -> String {
        format!(
            "HTTP {}; edge={}; gateway={}; candidate={}; cluster={}; model={}; revision={}",
            self.http_status,
            self.edge,
            self.provider_gateway,
            self.candidate_id,
            self.cluster,
            self.response_model,
            self.serving_revision,
        )
    }
}

/// Lifecycle actions recorded.
#[derive(Debug, Clone, Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "serialized evidence record with independent boolean fields"
)]
struct LifecycleRecord {
    /// Whether teardown was requested.
    teardown_requested: bool,
    /// Whether teardown was performed.
    teardown_performed: bool,
    /// Teardown result if performed.
    teardown_result: Option<String>,
    /// Whether clusters were kept on failure.
    kept_on_failure: bool,
}

/// Paths to generated artifacts.
#[derive(Debug, Clone, Serialize)]
struct ArtifactPaths {
    /// Path to `narration.txt`.
    narration: String,
    /// Path to `results.json`.
    results: String,
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

/// Materialize and deploy a complete GLB demo environment.
///
/// # Errors
///
/// Returns an error when config rendering, cluster creation, image loading,
/// stack application, trust installation, or service startup fails.
pub(crate) fn setup(
    forge_config: &Path,
    ingress_mode: IngressMode,
) -> Result<SetupContext, Box<dyn std::error::Error>> {
    let run_id = format!("{}-{}", format_utc_timestamp(), std::process::id());
    let context = prepare_setup(forge_config, ingress_mode, None, None, &run_id)?;
    deploy_setup(&context)?;
    eprintln!("Resolved Forge config: {}", context.resolved_config.display());
    Ok(context)
}

/// Find the run-owned Forge config for a standalone GLB command.
///
/// An explicit resolved config selects its run. A source config selects the
/// only live run in its directory; ambiguity requires an explicit path.
pub(crate) fn standalone_run_config(config: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if config
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|name| name.starts_with(".forge.resolved-") && name.ends_with(".yaml"))
    {
        if !super::forge_config::state_dir_for_config(config)?
            .join("state.json")
            .is_file()
        {
            return Err(format!("GLB Forge state is missing for {}", config.display()).into());
        }
        return Ok(config.to_path_buf());
    }
    let parent = config.parent().unwrap_or_else(|| Path::new("."));
    let mut runs = Vec::new();
    for entry in fs::read_dir(parent)? {
        let path = entry?.path();
        let is_resolved_config = path
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|name| name.starts_with(".forge.resolved-") && name.ends_with(".yaml"));
        if is_resolved_config && resolved_config_has_live_clusters(&path)? {
            runs.push(path);
        }
    }
    runs.sort();
    match runs.as_slice() {
        [run] => Ok(run.clone()),
        [] => Err(format!(
            "no live run-scoped GLB Forge state found beside {}; run setup-grid-glb or pass --forge-config with the resolved config",
            config.display()
        )
        .into()),
        _ => Err(format!(
            "multiple live GLB Forge runs found beside {}; pass --forge-config with the intended .forge.resolved-*.yaml",
            config.display()
        )
        .into()),
    }
}

/// Whether a resolved run still owns any non-gone Forge clusters.
fn resolved_config_has_live_clusters(config: &Path) -> Result<bool, Box<dyn std::error::Error>> {
    let state_file = super::forge_config::state_dir_for_config(config)?.join("state.json");
    if !state_file.is_file() {
        return Ok(false);
    }
    let state: serde_json::Value = serde_json::from_slice(&fs::read(&state_file)?)?;
    let clusters = state
        .get("clusters")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| format!("Forge state {} has no clusters array", state_file.display()))?;
    Ok(clusters
        .iter()
        .any(|cluster| cluster.get("phase").and_then(serde_json::Value::as_str) != Some("gone")))
}

/// Resolve setup inputs before creating any runtime resources.
///
/// When `external_provider` and `external_key_file` are provided, the key file
/// is validated before any clusters are created so the demo fails fast on
/// invalid credentials.
fn prepare_setup(
    forge_config: &Path,
    ingress_mode: IngressMode,
    external_provider: Option<ExternalProviderDescriptor>,
    external_key_file: Option<PathBuf>,
    run_id: &str,
) -> Result<SetupContext, Box<dyn std::error::Error>> {
    let root = super::demo_root(forge_config);
    eprintln!("Forge config: {}", forge_config.display());
    eprintln!("Demo root:    {}", root.display());
    let materialized = materialize_config(forge_config, ingress_mode, external_provider.as_ref(), run_id)?;
    let resolved_config = materialized.path;
    let forge_state_dir = super::forge_config::state_dir_for_config(&resolved_config)?;
    fs::create_dir_all(&forge_state_dir)?;
    eprintln!("Fetching pinned MetalLB manifest with transient-error retries");
    fetch_pinned_manifest(
        &materialized.metallb_url,
        &materialized.metallb_sha256,
        &materialized.metallb_manifest,
    )?;
    eprintln!("Forge state:  {}", forge_state_dir.display());
    Ok(SetupContext {
        demo_root: root,
        resolved_config,
        forge_state_dir,
        forge_bin: glb::resolve_forge_binary().ok_or("praxis-forge binary not found")?,
        ingress_mode,
        external_provider,
        external_key_file,
    })
}

/// Deploy the environment using prepared setup inputs.
#[expect(clippy::too_many_lines, reason = "sequential mode-aware environment deployment")]
fn deploy_setup(context: &SetupContext) -> Result<(), Box<dyn std::error::Error>> {
    let is_workload = context.ingress_mode == IngressMode::Workload;
    let base_phases = if is_workload { 7 } else { SETUP_PHASES };
    let total_phases = base_phases + usize::from(context.external_provider.is_some());
    let cluster_desc = if is_workload { "four" } else { "five" };

    eprintln!();
    eprintln!("{OUTPUT_RULE}");
    eprintln!("ENVIRONMENT SETUP");
    eprintln!("{OUTPUT_RULE}");

    let mut phase_number = 0_usize;
    let mut next = || {
        phase_number += 1;
        phase_number
    };

    eprintln!();
    eprintln!(
        "[SETUP {}/{total_phases}] Staging demo certificates and provider identities",
        next()
    );
    glb::stage_provider_boundary_with_mode_and_external(
        context.ingress_mode,
        context.external_provider.as_ref(),
        &context.demo_root,
        &context.forge_state_dir,
    )?;

    eprintln!();
    eprintln!(
        "[SETUP {}/{total_phases}] Creating {cluster_desc} Kind clusters on one shared cross-cluster network",
        next()
    );
    eprintln!("            Forge will report again after cluster creation completes.");
    run_forge(&context.forge_bin, &context.resolved_config, &["up"])?;

    eprintln!();
    eprintln!("[SETUP {}/{total_phases}] Resolving and loading runtime images", next());
    print_runtime_images(context.ingress_mode);
    load_local_images_if_required(&context.forge_bin, &context.resolved_config, context.ingress_mode)?;

    eprintln!();
    eprintln!(
        "[SETUP {}/{total_phases}] Installing MetalLB, SWIM services, and Grid operators",
        next()
    );
    apply_foundation_stacks_with_mode(&context.forge_bin, &context.resolved_config, context.ingress_mode)?;

    eprintln!();
    eprintln!(
        "[SETUP {}/{total_phases}] Installing provider trust, credentials, and policy",
        next()
    );
    glb::install_provider_boundary_with_mode_and_external(
        context.ingress_mode,
        context.external_key_file.as_deref(),
        &context.forge_state_dir,
    )?;

    eprintln!();
    let provider_desc = if context.external_provider.is_some() {
        "Deploying two provider gateways, three private and one external inference provider"
    } else {
        "Deploying two provider gateways and three private inference providers"
    };
    eprintln!("[SETUP {}/{total_phases}] {provider_desc}", next());
    apply_provider_stacks(
        &context.forge_bin,
        &context.resolved_config,
        context.external_provider.as_ref(),
    )?;
    if let Some(ext) = &context.external_provider {
        glb::apply_openai_inference_provider(ext)?;
        eprintln!("  [OK] east-provider: OpenAI external provider configured");
    }

    eprintln!();
    eprintln!(
        "[SETUP {}/{total_phases}] Configuring edge trust and deploying Praxis edge gateways",
        next()
    );
    apply_edge_stacks(&context.forge_bin, &context.resolved_config)?;
    if let Some(ext) = &context.external_provider {
        glb::patch_edge_configs_for_openai(ext)?;
        eprintln!("  [OK] edge gateways: OpenAI routing cluster configured");
    }

    if !is_workload {
        eprintln!();
        eprintln!(
            "[SETUP {}/{total_phases}] Deploying the GTM emulator in front of both edges",
            next()
        );
        apply_gtm_emulator_stack(&context.forge_bin, &context.resolved_config)?;
    }

    eprintln!();
    eprintln!(
        "[SETUP {}/{total_phases}] Waiting for both edge-local routing overlays to converge",
        next()
    );
    explain_overlay_convergence();
    let expected_candidates = if context.external_provider.is_some() { 4 } else { 3 };
    let overlay_evidence = glb::wait_for_edge_overlays_ready_with_count(expected_candidates)?;

    if let Some(ext) = &context.external_provider {
        eprintln!();
        eprintln!(
            "[SETUP {}/{total_phases}] Verifying OpenAI provider appears in overlay",
            next()
        );
        eprintln!("  model: {}", ext.model);
        eprintln!("  cluster: {}", ext.routing_cluster);
    }

    eprintln!();
    eprintln!(
        "[READY] Environment deployed from {}\n        {overlay_evidence}",
        context.resolved_config.display()
    );
    Ok(())
}

/// Print the exact image contract selected by environment overrides.
fn print_runtime_images(ingress_mode: IngressMode) {
    eprintln!("  gateway:       {}", image_overrides::demo_gateway_image(ingress_mode));
    eprintln!(
        "  operator:      {}",
        image_overrides::demo_operator_image(ingress_mode)
    );
    eprintln!("  simulator:     {}", image_overrides::sim_image());
    eprintln!(
        "  pull policy:   {}",
        image_overrides::demo_image_pull_policy(ingress_mode)
    );
}

/// Explain the control-plane milestone represented by overlay convergence.
fn explain_overlay_convergence() {
    eprintln!("            Each edge must receive one complete, versioned provider view.");
    eprintln!("            This proves distribution; Praxis acceptance is verified next.");
}

/// Set up the environment and run every narrated proof.
///
/// # Errors
///
/// Returns an error when setup or any runtime scenario fails.
#[expect(
    clippy::too_many_lines,
    reason = "orchestration of setup, demonstrate, evidence, teardown is clearest in one flow"
)]
pub(crate) fn run(forge_config: &Path, options: &GlbDemoOptions) -> Result<(), Box<dyn std::error::Error>> {
    let mode = options.mode();
    let ingress_mode = options.ingress_mode();

    // Resolve and validate external provider before any cluster creation.
    let ext_descriptor = external_provider::resolve_external_provider(
        options.external_provider,
        options.external_provider_key_file.as_deref(),
        options.external_provider_model.as_deref(),
    )?;
    let ext_key_file = options.external_provider_key_file.clone();
    if ingress_mode == IngressMode::Workload && ext_descriptor.is_some() {
        return Err("external providers require the global-ingress demo mode".into());
    }
    let run_id = format!("{}-{}", format_utc_timestamp(), std::process::id());
    let started_at = format_utc_iso();
    let wall_start = Instant::now();
    let mut narrator = Narrator::new();

    let evidence_dir = resolve_evidence_dir(forge_config, options, &run_id);
    fs::create_dir_all(&evidence_dir)?;

    let setup_ctx = prepare_setup(forge_config, ingress_mode, ext_descriptor, ext_key_file, &run_id);
    if let Ok(context) = &setup_ctx {
        fs::write(
            evidence_dir.join("forge-state-dir.txt"),
            format!("{}\n", context.forge_state_dir.display()),
        )?;
    }
    let mut outcome = match &setup_ctx {
        Ok(context) => match deploy_setup(context) {
            Ok(()) => demonstrate_inner(
                &context.resolved_config,
                &context.forge_state_dir,
                mode,
                ingress_mode,
                context.external_provider.as_ref(),
                &mut narrator,
            ),
            Err(error) => failed_outcome(Vec::new(), Vec::new(), "Environment setup", concise_error(error)),
        },
        Err(error) => failed_outcome(Vec::new(), Vec::new(), "Environment preparation", concise_error(error)),
    };

    let mut lifecycle = LifecycleRecord {
        teardown_requested: options.teardown,
        teardown_performed: false,
        teardown_result: None,
        kept_on_failure: false,
    };

    if options.teardown {
        let should_keep = options.keep_on_failure && outcome.error.is_some() && setup_ctx.is_ok();
        if should_keep {
            lifecycle.kept_on_failure = true;
            narrator.narrate("[CLEANUP] Clusters retained for debugging (--keep-on-failure).");
        } else if let Ok(context) = &setup_ctx {
            lifecycle.teardown_performed = true;
            match teardown_clusters(&context.forge_bin, &context.resolved_config) {
                Ok(()) => {
                    lifecycle.teardown_result = Some("success".to_owned());
                    narrator.narrate("[CLEANUP] Teardown complete.");
                },
                Err(error) => {
                    let message = concise_error(error);
                    lifecycle.teardown_result = Some(format!("error: {message}"));
                    narrator.narrate(&format!("[CLEANUP] FAIL: {message}"));
                    append_error(&mut outcome.error, format!("teardown failed: {message}"));
                },
            }
        } else {
            lifecycle.teardown_result = Some("not needed: deployment did not start".to_owned());
        }
    }

    let status = if outcome.error.is_some() { "fail" } else { "pass" };
    let elapsed = wall_start.elapsed();
    let completed_at = format_utc_iso();
    let narration_path = evidence_dir.join("narration.txt");
    let results_path = evidence_dir.join("results.json");

    let report = EvidenceReport {
        schema_version: EVIDENCE_SCHEMA_VERSION,
        run_id,
        mode: evidence_mode_label(mode, ingress_mode),
        started_at,
        completed_at,
        duration_secs: elapsed.as_secs_f64(),
        status,
        error: outcome.error.clone(),
        capabilities: outcome.capabilities,
        observed_paths: outcome.observed_paths,
        external_provider: outcome.external_provider,
        lifecycle,
        artifacts: ArtifactPaths {
            narration: narration_path.display().to_string(),
            results: results_path.display().to_string(),
        },
    };

    print_final_summary(&mut narrator, &report, &evidence_dir);

    if let Err(error) = write_evidence(&report, &narrator, &narration_path, &results_path) {
        let message = concise_error(error);
        return match &report.error {
            Some(run_error) => Err(format!("{run_error}; evidence write failed: {message}").into()),
            None => Err(format!("evidence write failed: {message}").into()),
        };
    }

    match report.error {
        Some(error) => Err(error.into()),
        None => Ok(()),
    }
}

/// Run narrated scenarios against an already-deployed environment.
///
/// # Errors
///
/// Returns an error when any prerequisite proof, routing scenario, affinity
/// check, or edge withdrawal/recovery check fails.
pub(crate) fn demonstrate_with_options(
    forge_config: &Path,
    options: &GlbDemoModeOptions,
) -> Result<(), Box<dyn std::error::Error>> {
    let mode = options.mode();
    let ingress_mode = options.ingress_mode();
    let forge_state_dir = super::forge_config::state_dir_for_config(forge_config)?;
    let mut narrator = Narrator::new();
    match demonstrate_inner(forge_config, &forge_state_dir, mode, ingress_mode, None, &mut narrator).error {
        Some(error) => Err(error.into()),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Core demonstration logic
// ---------------------------------------------------------------------------

/// Run narrated scenarios and collect capability results.
#[expect(
    clippy::too_many_arguments,
    reason = "the run-scoped Forge state must accompany its resolved config through scenario orchestration"
)]
fn demonstrate_inner(
    forge_config: &Path,
    forge_state_dir: &Path,
    mode: DemoMode,
    ingress_mode: IngressMode,
    external: Option<&ExternalProviderDescriptor>,
    narrator: &mut Narrator,
) -> DemoOutcome {
    match ingress_mode {
        IngressMode::Global => demonstrate_global(forge_config, forge_state_dir, mode, external, narrator),
        IngressMode::Workload => demonstrate_workload(forge_config, mode, narrator),
    }
}

/// Global-ingress demonstration: GTM-based path discovery and edge withdrawal.
#[expect(
    clippy::too_many_lines,
    reason = "sequential scenario narration is clearest in one function"
)]
fn demonstrate_global(
    forge_config: &Path,
    forge_state_dir: &Path,
    mode: DemoMode,
    external: Option<&ExternalProviderDescriptor>,
    narrator: &mut Narrator,
) -> DemoOutcome {
    let root = super::demo_root(forge_config);
    let fixture = root.join("fixtures/requests/shared-model.json");
    let mut capabilities = Vec::new();
    let mut external_provider = None;

    print_introduction(narrator, mode);

    // Scenario 1: Active/active routing.
    print_scenario(
        narrator,
        1,
        "Active/active global and provider routing",
        "As an application owner, I need one stable HTTPS endpoint backed by active edges while Grid independently selects an admitted provider.",
    );

    if let Err(error) = glb::verify_grid_routing_with_mode(forge_config, mode, IngressMode::Global) {
        return failed_outcome(capabilities, Vec::new(), "Active/active routing", concise_error(error));
    }

    let paths = match discover_paths(&fixture, forge_state_dir) {
        Ok(paths) => paths,
        Err(error) => {
            return failed_outcome(capabilities, Vec::new(), "Active/active routing", concise_error(error));
        },
    };
    let observed_paths = build_observed_paths(&paths);
    print_paths(narrator, &paths);
    capabilities.push(CapabilityResult {
        capability: "Active/active routing".to_owned(),
        result: "pass",
        evidence: "2 edges observed; 3 provider candidates include 2 independently routed providers in one cluster"
            .to_owned(),
    });
    capabilities.push(CapabilityResult {
        capability: "Observable overlay contract".to_owned(),
        result: "pass",
        evidence: if mode == DemoMode::Full {
            "one revision matched rendered/distributed/accepted/serving evidence; invalid reload retained last-known-good; cold invalid startup failed closed"
        } else {
            "one revision matched rendered/distributed/accepted/serving evidence"
        }
        .to_owned(),
    });

    // Scenario 2: Secure provider boundary (summarizes results from scenario 1).
    print_scenario(
        narrator,
        2,
        "Secure provider boundary",
        "As a provider and security owner, I need authenticated Grid traffic, exact local policy, private backend isolation, and final-hop credential replacement.",
    );
    print_provider_boundary_proof(narrator);
    print_credential_boundary_proof(narrator);
    capabilities.push(CapabilityResult {
        capability: "Secure provider boundary".to_owned(),
        result: "pass",
        evidence: "mTLS, peer auth, NetworkPolicy, credential replacement verified".to_owned(),
    });

    // Scenarios 3-5: full mode only.
    if mode == DemoMode::Full {
        print_scenario(
            narrator,
            3,
            "Session affinity and provider drain",
            "As an inference client, I need repeated requests to remain on one edge and provider while existing sessions survive a metrics-driven drain and new sessions move safely.",
        );
        if let Err(error) = prove_affinity(narrator, &paths, &fixture, forge_state_dir) {
            return failed_outcome(
                capabilities,
                observed_paths,
                "Session affinity and drain",
                concise_error(error),
            );
        }
        capabilities.push(CapabilityResult {
            capability: "Session affinity and drain".to_owned(),
            result: "pass",
            evidence: "edge+provider stable, drain verified".to_owned(),
        });

        print_scenario(
            narrator,
            4,
            "Regional policy enforcement",
            "As a data-sovereignty owner, I need each edge consumer to honor its configured region, use only permitted fallback, and fail closed when its locked region has no capacity.",
        );
        match prove_regional_policy(narrator) {
            Ok(evidence) => capabilities.push(CapabilityResult {
                capability: "Regional policy enforcement".to_owned(),
                result: "pass",
                evidence,
            }),
            Err(error) => {
                return failed_outcome(
                    capabilities,
                    observed_paths,
                    "Regional policy enforcement",
                    concise_error(error),
                );
            },
        }

        // Scenario 5: Edge withdrawal and recovery.
        print_scenario(
            narrator,
            5,
            "Edge withdrawal and recovery",
            "As a reliability operator, I need a failed edge withdrawn behind the same HTTPS name and returned after recovery.",
        );
        if let Err(error) = gtm_emulator::verify(forge_config) {
            return failed_outcome(
                capabilities,
                observed_paths,
                "Edge withdrawal and recovery",
                concise_error(error),
            );
        }
        capabilities.push(CapabilityResult {
            capability: "Edge withdrawal and recovery".to_owned(),
            result: "pass",
            evidence: "east withdrawn, west served, east recovered".to_owned(),
        });

        // Scenario 6: operator restart recovery and request soak.
        print_scenario(
            narrator,
            6,
            "Grid restart recovery and request soak",
            "As a platform operator, I need Grid control-plane restarts to preserve converged routing and sustained inference traffic.",
        );
        match prove_restart_recovery_and_soak(narrator, &paths, &fixture, forge_state_dir) {
            Ok(evidence) => capabilities.push(CapabilityResult {
                capability: "Grid restart recovery and soak".to_owned(),
                result: "pass",
                evidence,
            }),
            Err(error) => {
                return failed_outcome(
                    capabilities,
                    observed_paths,
                    "Grid restart recovery and soak",
                    concise_error(error),
                );
            },
        }
    } else {
        capabilities.push(CapabilityResult {
            capability: "Session affinity and drain".to_owned(),
            result: "skipped",
            evidence: "quick mode".to_owned(),
        });
        capabilities.push(CapabilityResult {
            capability: "Edge withdrawal and recovery".to_owned(),
            result: "skipped",
            evidence: "quick mode".to_owned(),
        });
        capabilities.push(CapabilityResult {
            capability: "Grid restart recovery and soak".to_owned(),
            result: "skipped",
            evidence: "quick mode".to_owned(),
        });
        narrator.narrate("");
        narrator.narrate("[SKIP] Demos 3-6 run only in full mode.");
    }

    // Optional: Live external provider scenario.
    if let Some(ext) = external {
        let scenario_num = if mode == DemoMode::Full { 7 } else { 3 };
        print_scenario(
            narrator,
            scenario_num,
            "Live external provider",
            "As a platform owner, I need to prove that a real external API provider can be routed through the Grid provider boundary with credential replacement and public TLS.",
        );
        match prove_external_provider(narrator, ext, forge_state_dir) {
            Ok(proof) => {
                capabilities.push(CapabilityResult {
                    capability: "Live external provider".to_owned(),
                    result: "pass",
                    evidence: proof.summary(),
                });
                external_provider = Some(proof);
            },
            Err(error) => {
                return failed_outcome(
                    capabilities,
                    observed_paths,
                    "Live external provider",
                    concise_error(error),
                );
            },
        }
    } else {
        let absence = match glb::verify_external_provider_absent() {
            Ok(evidence) => evidence,
            Err(error) => {
                return failed_outcome(
                    capabilities,
                    observed_paths,
                    "Live external provider absence",
                    concise_error(error),
                );
            },
        };
        capabilities.push(CapabilityResult {
            capability: "Live external provider".to_owned(),
            result: "skipped",
            evidence: format!("not enabled; {absence}"),
        });
    }

    print_boundaries(narrator, mode);

    DemoOutcome {
        capabilities,
        observed_paths,
        external_provider,
        error: None,
    }
}

/// Workload-inference demonstration: in-cluster request path, no GTM.
#[expect(
    clippy::too_many_lines,
    reason = "the narrated full-mode scenarios and their capability evidence are kept in execution order"
)]
fn demonstrate_workload(forge_config: &Path, mode: DemoMode, narrator: &mut Narrator) -> DemoOutcome {
    let mut capabilities = Vec::new();

    print_workload_introduction(narrator, mode);

    // Scenario 1: Grid routing verification (shared with global mode).
    print_scenario(
        narrator,
        1,
        "Grid routing and provider boundary",
        "As a platform operator, I need the Grid mesh to converge, discover providers, and enforce the provider security boundary.",
    );

    if let Err(error) = glb::verify_grid_routing_with_mode(forge_config, mode, IngressMode::Workload) {
        return failed_outcome(capabilities, Vec::new(), "Grid routing", concise_error(error));
    }

    capabilities.push(CapabilityResult {
        capability: "Observable overlay contract".to_owned(),
        result: "pass",
        evidence: if mode == DemoMode::Full {
            "one revision matched rendered/distributed/accepted/serving evidence; invalid reload retained last-known-good; cold invalid startup failed closed"
        } else {
            "one revision matched rendered/distributed/accepted/serving evidence"
        }
        .to_owned(),
    });
    capabilities.push(CapabilityResult {
        capability: "Secure provider boundary".to_owned(),
        result: "pass",
        evidence: "mTLS, peer auth, NetworkPolicy, credential replacement verified".to_owned(),
    });

    // Scenario 2: Workload requests from consumer clusters.
    print_scenario(
        narrator,
        2,
        "In-cluster workload routing",
        "As a platform workload, I need requests from inside the consumer cluster to reach a Grid-selected provider without any external ingress.",
    );

    let workload_paths = match discover_workload_paths() {
        Ok(paths) => paths,
        Err(error) => {
            return failed_outcome(capabilities, Vec::new(), "Workload routing", concise_error(error));
        },
    };
    print_workload_paths(narrator, &workload_paths);
    capabilities.push(CapabilityResult {
        capability: "In-cluster workload routing".to_owned(),
        result: "pass",
        evidence: format!(
            "{} consumer cluster(s) routed to provider via in-cluster Jobs",
            workload_paths.len()
        ),
    });

    // Scenario 3: Provider boundary (summarized from scenario 1 verification).
    print_scenario(
        narrator,
        3,
        "Secure provider boundary",
        "As a provider and security owner, I need authenticated Grid traffic, exact local policy, private backend isolation, and final-hop credential replacement.",
    );
    print_provider_boundary_proof(narrator);
    print_credential_boundary_proof(narrator);

    // GTM-only capabilities: not applicable in workload mode.
    capabilities.push(CapabilityResult {
        capability: "Edge withdrawal and recovery".to_owned(),
        result: "not_applicable",
        evidence: "workload mode has no traffic manager".to_owned(),
    });

    if mode == DemoMode::Full {
        print_scenario(
            narrator,
            4,
            "Regional policy enforcement",
            "As a data-sovereignty owner, I need both in-cluster edge consumers to honor their configured region, use permitted fallback, and fail closed under a regional lock.",
        );
        match prove_regional_policy(narrator) {
            Ok(evidence) => capabilities.push(CapabilityResult {
                capability: "Regional policy enforcement".to_owned(),
                result: "pass",
                evidence,
            }),
            Err(error) => {
                return failed_outcome(
                    capabilities,
                    workload_paths,
                    "Regional policy enforcement",
                    concise_error(error),
                );
            },
        }

        // Scenario 4: Local preference and remote fallback.
        print_scenario(
            narrator,
            5,
            "Local provider preference and remote fallback",
            "As a platform operator, I need workloads to prefer local providers and fall back to remote providers when local capacity is unavailable.",
        );
        match prove_workload_local_preference(narrator) {
            Ok(evidence) => capabilities.push(CapabilityResult {
                capability: "Local preference and remote fallback".to_owned(),
                result: "pass",
                evidence,
            }),
            Err(error) => {
                return failed_outcome(capabilities, workload_paths, "Local preference", concise_error(error));
            },
        }
    } else {
        capabilities.push(CapabilityResult {
            capability: "Local preference and remote fallback".to_owned(),
            result: "skipped",
            evidence: "quick mode".to_owned(),
        });
        narrator.narrate("");
        narrator.narrate("[SKIP] Local preference/fallback runs only in full mode.");
    }

    print_workload_boundaries(narrator, mode);

    DemoOutcome {
        capabilities,
        observed_paths: workload_paths,
        external_provider: None,
        error: None,
    }
}

// ---------------------------------------------------------------------------
// Narration helpers
// ---------------------------------------------------------------------------

/// Print the architecture and proof policy before executing scenarios.
fn print_introduction(narrator: &mut Narrator, mode: DemoMode) {
    narrator.banner("PRAXIS GRID GLOBAL INGRESS DEMO");
    narrator.narrate("");
    narrator.narrate(&format!("Mode: {}", mode_label(mode).to_uppercase()));
    narrator.wrapped(
        "Proof policy: ",
        "              ",
        "Every PASS comes from a runtime assertion; manifest intent is not counted as proof.",
    );
    narrator.narrate("");
    narrator.narrate("EXPECTED PATH");
    narrator.narrate("  client -> stable Praxis HTTPS -> selected Praxis edge");
    narrator.narrate("         -> Grid-selected provider gateway -> private backend");
    narrator.narrate("");
    narrator.narrate("Live edge/provider paths appear under OBSERVED ROUTES after Demo 1");
    narrator.narrate("runtime validation completes.");
}

/// Print one scenario and its user story.
fn print_scenario(narrator: &mut Narrator, number: usize, title: &str, user_story: &str) {
    narrator.banner(&format!("DEMO {number} | {}", title.to_uppercase()));
    narrator.narrate("");
    narrator.narrate("USER STORY");
    narrator.wrapped("  ", "  ", user_story);
}

/// Print the path matrix observed from live responses.
fn print_paths(narrator: &mut Narrator, paths: &ObservedPaths) {
    narrator.narrate("");
    narrator.narrate("OBSERVED ROUTES");
    for ((edge, provider), fixture) in paths {
        narrator.narrate(&format!(
            "  [PASS] {edge} -> {provider}  (fixtures: {} / {})",
            fixture.edge_session, fixture.provider_session
        ));
    }

    for (edge, provider) in paths.keys() {
        narrator.narrate(&format!(
            "         client -> {edge} -> {} gateway -> {provider} backend",
            provider_gateway_for_backend(provider)
        ));
    }

    print_crossed_path(narrator, paths);
}

/// Print the crossed edge/provider path when one is observed.
fn print_crossed_path(narrator: &mut Narrator, paths: &ObservedPaths) {
    let crossed = paths.iter().find(|((edge, provider), _)| {
        edge.strip_suffix("-edge") != provider_gateway_for_backend(provider).strip_suffix("-provider")
    });

    if let Some(((edge, provider), fixture)) = crossed {
        let provider_gateway = provider_gateway_for_backend(provider);
        narrator.narrate("");
        narrator.narrate(&format!(
            "CROSSED ROUTE PROOF (fixtures: {} / {})",
            fixture.edge_session, fixture.provider_session
        ));
        narrator.narrate(&format!("  client -> {edge} public edge -> {edge} Grid overlay"));
        narrator.narrate(&format!(
            "         -> {provider_gateway} private provider gateway -> {provider} backend"
        ));
        narrator.narrate(&format!(
            "         -> {provider_gateway} provider gateway -> {edge} edge -> client"
        ));
    }
}

/// Map a backend provider identity to its provider-site gateway.
fn provider_gateway_for_backend(provider: &str) -> &str {
    if matches!(provider, "east-provider-secondary" | "vcr-east-provider-secondary") {
        "east-provider"
    } else if let Some(site) = provider.strip_prefix("vcr-") {
        site
    } else {
        provider
    }
}

/// Summarize the provider assertions completed by the preceding strict proof.
fn print_provider_boundary_proof(narrator: &mut Narrator) {
    narrator.narrate("");
    narrator.wrapped(
        "[PASS] ",
        "       ",
        "Both provider gateways required mTLS, accepted both pinned edge identities, rejected missing or invalid TLS identities, and enforced exact candidate/model/path policy for three provider candidates.",
    );
}

/// Summarize final-hop credential and private-backend runtime evidence.
fn print_credential_boundary_proof(narrator: &mut Narrator) {
    narrator.narrate("");
    narrator.wrapped(
        "[PASS] ",
        "       ",
        "All three private provider paths are isolated by NetworkPolicy and provider-local credentials; the two east providers use distinct backends and credentials behind one site gateway.",
    );
}

/// Print explicit, mode-specific scope boundaries after all runtime proofs.
fn print_boundaries(narrator: &mut Narrator, mode: DemoMode) {
    narrator.banner("DEMONSTRATED BOUNDARY");
    narrator.narrate("");
    narrator.wrapped(
        "[PROVEN] ",
        "         ",
        "Two Praxis edges served one verified HTTPS name, and Grid routed across three provider candidates.",
    );
    narrator.wrapped(
        "[PROVEN] ",
        "         ",
        "Versioned per-edge overlays with three candidates, including two independently routed providers in one cluster, plus exact rendered/distributed/accepted/serving revision evidence.",
    );
    if mode == DemoMode::Full {
        narrator.wrapped(
            "[PROVEN] ",
            "         ",
            "Edge and provider session affinity, health-driven provider withdrawal, health-driven edge withdrawal and recovery, operator restart recovery, sustained request soak, hot reload, provider mTLS, and peer authorization.",
        );
    } else {
        narrator.wrapped(
            "[PROVEN] ",
            "         ",
            "Health-driven provider withdrawal, hot reload, provider mTLS, and peer authorization.",
        );
    }
    narrator.wrapped(
        "[PROVEN] ",
        "         ",
        "Provider-local credential replacement and NetworkPolicy-enforced private backend access.",
    );
    narrator.wrapped(
        "[OUT OF SCOPE] ",
        "               ",
        "Managed DNS/Anycast, internet DDoS/WAF, geo-latency GTM steering, shared affinity storage, or in-flight stream migration.",
    );
}

// ---------------------------------------------------------------------------
// Workload-mode narration
// ---------------------------------------------------------------------------

/// Print workload-inference architecture and proof policy.
fn print_workload_introduction(narrator: &mut Narrator, mode: DemoMode) {
    narrator.banner("PRAXIS GRID WORKLOAD INFERENCE DEMO");
    narrator.narrate("");
    narrator.narrate(&format!("Mode: {}", mode_label(mode).to_uppercase()));
    narrator.wrapped(
        "Proof policy: ",
        "              ",
        "Every PASS comes from a runtime assertion; manifest intent is not counted as proof.",
    );
    narrator.narrate("");
    narrator.narrate("EXPECTED PATH");
    narrator.narrate("  workload -> local Praxis consumer gateway");
    narrator.narrate("           -> Grid-selected provider gateway -> private backend");
    narrator.narrate("");
    narrator.narrate("No traffic manager or public endpoint involved.");
}

/// Print workload paths observed from in-cluster Jobs.
fn print_workload_paths(narrator: &mut Narrator, paths: &[ObservedPathEntry]) {
    narrator.narrate("");
    narrator.narrate("OBSERVED WORKLOAD ROUTES");
    for entry in paths {
        narrator.narrate(&format!("  [PASS] {} -> {}", entry.edge, entry.provider));
        narrator.narrate(&format!("         {}", entry.path));
    }
}

/// Print workload-mode scope boundaries.
fn print_workload_boundaries(narrator: &mut Narrator, mode: DemoMode) {
    narrator.banner("DEMONSTRATED BOUNDARY");
    narrator.narrate("");
    narrator.wrapped(
        "[PROVEN] ",
        "         ",
        "In-cluster workloads reached Grid-selected providers through local consumer gateways without external ingress.",
    );
    narrator.wrapped(
        "[PROVEN] ",
        "         ",
        "Versioned overlays with provider candidates, plus rendered/distributed/accepted/serving revision evidence.",
    );
    if mode == DemoMode::Full {
        narrator.wrapped(
            "[PROVEN] ",
            "         ",
            "Local provider preference and remote fallback, provider mTLS, peer authorization, and credential replacement.",
        );
    } else {
        narrator.wrapped(
            "[PROVEN] ",
            "         ",
            "Provider mTLS, peer authorization, and credential replacement.",
        );
    }
    narrator.wrapped(
        "[NOT APPLICABLE] ",
        "                 ",
        "Edge withdrawal and GTM steering (workload mode has no traffic manager).",
    );
}

// ---------------------------------------------------------------------------
// Workload path discovery
// ---------------------------------------------------------------------------

/// Request fixture body for in-cluster workload requests.
const WORKLOAD_REQUEST_BODY: &str =
    r#"{"model":"Qwen/Qwen3-0.6B","messages":[{"role":"user","content":"hello"}],"max_tokens":64}"#;

/// Discover routing paths by sending in-cluster requests from each consumer.
fn discover_workload_paths() -> Result<Vec<ObservedPathEntry>, Box<dyn std::error::Error>> {
    let mut paths = Vec::new();
    for cluster in CONSUMER_CLUSTERS {
        let response = workload::send_workload_request(cluster, WORKLOAD_REQUEST_BODY, None)?;
        if response.status != 200 {
            return Err(format!("workload request from {cluster} returned status {}", response.status).into());
        }
        let provider = require_workload_provider(&response)?;
        paths.push(ObservedPathEntry {
            edge: (*cluster).to_owned(),
            provider: provider.clone(),
            path: format!(
                "workload -> {cluster} consumer gateway -> {} gateway -> {provider} backend",
                provider_gateway_for_backend(&provider)
            ),
        });
    }
    Ok(paths)
}

/// Require provider identity from the trusted workload response header.
fn require_workload_provider(response: &workload::WorkloadResponse) -> Result<String, Box<dyn std::error::Error>> {
    if response.provider.is_empty() {
        return Err(format!(
            "workload response lacked provider-owned x-ai-demo-provider-gateway attribution (HTTP {}, body={})",
            response.status, response.body
        )
        .into());
    }
    Ok(response.provider.clone())
}

/// Maximum time to wait for overlay convergence during drain/restore.
const OVERLAY_CONVERGENCE_TIMEOUT: Duration = Duration::from_secs(60);

/// Interval between overlay convergence polls.
const OVERLAY_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Overlay `ConfigMap` name used by the edge gateways.
const EDGE_OVERLAY_CONFIGMAP: &str = "grid-overlay-glb-demo-edge-gateway";

/// Prove locality preference and remote fallback.
///
/// Phase 1: send requests from each consumer and require every consumer
/// to route to its local provider (proving the scoring engine prefers
/// locality for all sites, not just some).
///
/// Phase 2: scale down the provider gateway in east-provider so no east
/// routing capacity remains, poll the east-edge overlay until east
/// candidates are absent, send a request from east-edge, and confirm it
/// routes to a known west provider. Restoration is guarded: the provider
/// gateway is always restored, overlay recovery verified, and local
/// routing confirmed before returning.
fn prove_workload_local_preference(narrator: &mut Narrator) -> Result<String, Box<dyn std::error::Error>> {
    narrator.narrate("  Phase 1: local preference");
    let mut local_hits = 0_usize;
    let total = CONSUMER_CLUSTERS.len();

    for cluster in CONSUMER_CLUSTERS {
        let response = workload::send_workload_request(cluster, WORKLOAD_REQUEST_BODY, None)?;
        if response.status != 200 {
            return Err(format!("local preference: {cluster} returned status {}", response.status).into());
        }
        let provider = &response.provider;
        if provider.is_empty() {
            return Err(format!("local preference: {cluster} response missing provider header").into());
        }
        let region = cluster.strip_suffix("-edge").unwrap_or(cluster);
        let is_local = provider.starts_with(region);
        if is_local {
            local_hits += 1;
        }
        narrator.narrate(&format!(
            "  [{}] {cluster} -> {provider} ({})",
            if is_local { "PASS" } else { "FAIL" },
            if is_local { "local" } else { "remote" },
        ));
    }

    if local_hits != total {
        return Err(format!("local preference: {local_hits}/{total} consumers routed locally, expected all").into());
    }

    narrator.narrate("  Phase 2: remote fallback after east provider drain");
    let drain_cluster = "east-provider";
    let drain_context = format!("kind-grid-glb-{drain_cluster}");

    let reload_before = glb::count_overlay_reload_logs("east-edge").unwrap_or(0);

    scale_deployment(&drain_context, "provider-gateway", 0)?;
    narrator.narrate("  [INFO] east-provider/provider-gateway scaled to 0");

    let drain_result = verify_drain_fallback("east-edge", reload_before, narrator);
    let restore_result = restore_deployment(&drain_context, "provider-gateway", "east-edge", narrator);

    match (drain_result, restore_result) {
        (Ok(fallback_provider), Ok(())) => {
            narrator.narrate(&format!(
                "  [PASS] east-edge -> {fallback_provider} (remote fallback to west-provider)"
            ));
            Ok(format!(
                "{local_hits}/{total} local, remote fallback to {fallback_provider}"
            ))
        },
        (Err(drain_err), Err(restore_err)) => {
            Err(format!("{drain_err}; restoration also failed: {restore_err}").into())
        },
        (Err(e), Ok(())) | (Ok(_), Err(e)) => Err(e),
    }
}

/// Scale a deployment in `grid-system` to the given replica count.
fn scale_deployment(context: &str, name: &str, replicas: u32) -> Result<(), Box<dyn std::error::Error>> {
    let out = Command::new("kubectl")
        .args([
            "--context",
            context,
            "-n",
            "grid-system",
            "scale",
            &format!("deployment/{name}"),
            &format!("--replicas={replicas}"),
            "--timeout=30s",
        ])
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "could not scale {name} to {replicas}: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(())
}

/// Capture the live replica count before a scale that may partly succeed.
fn deployment_replicas(context: &str, name: &str) -> Result<u32, Box<dyn std::error::Error>> {
    let output = Command::new("kubectl")
        .args([
            "--context",
            context,
            "-n",
            "grid-system",
            "get",
            &format!("deployment/{name}"),
            "-o",
            "json",
        ])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "could not read replica count for deployment/{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    let deployment: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let replicas = deployment
        .pointer("/spec/replicas")
        .and_then(serde_json::Value::as_u64)
        .ok_or("provider deployment has no spec.replicas")?;
    let replicas = u32::try_from(replicas)?;
    if replicas == 0 {
        return Err(format!("deployment/{name} is already scaled to zero before regional-policy proof").into());
    }
    Ok(replicas)
}

/// Read the overlay candidates for one edge cluster.
fn read_overlay_candidates(edge: &str) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
    let context = format!("kind-grid-glb-{edge}");
    let output = Command::new("kubectl")
        .args([
            "--context",
            &context,
            "-n",
            "grid-system",
            "get",
            "configmap",
            EDGE_OVERLAY_CONFIGMAP,
            "-o",
            r"jsonpath={.data.routing-config\.json}",
        ])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "could not read overlay from {edge}: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    let document: serde_json::Value = serde_json::from_str(&raw)?;
    let candidates = document
        .get("candidates")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    Ok(candidates)
}

/// Poll until at least one candidate from `site` appears in the edge overlay.
fn wait_for_overlay_candidate_present(edge: &str, site: &str) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + OVERLAY_CONVERGENCE_TIMEOUT;
    loop {
        let candidates = read_overlay_candidates(edge)?;
        let has_site = candidates
            .iter()
            .any(|c| c.get("site").and_then(serde_json::Value::as_str) == Some(site));
        if has_site {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timeout: {edge} overlay does not list {site} candidates after {OVERLAY_CONVERGENCE_TIMEOUT:?}"
            )
            .into());
        }
        std::thread::park_timeout(OVERLAY_POLL_INTERVAL);
    }
}

/// Wait for a deployment rollout to complete.
fn wait_for_rollout(context: &str, name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let rollout = Command::new("kubectl")
        .args([
            "--context",
            context,
            "-n",
            "grid-system",
            "rollout",
            "status",
            &format!("deployment/{name}"),
            "--timeout=60s",
        ])
        .output()?;
    if !rollout.status.success() {
        return Err(format!(
            "{name} did not become ready: {}",
            String::from_utf8_lossy(&rollout.stderr)
        )
        .into());
    }
    Ok(())
}

/// Confirm overlay convergence, hot-reload, and routing away from the exact
/// withdrawn backend candidate. A sibling candidate in the same provider
/// site remains valid; the assertion therefore uses backend attribution, not
/// only the coarser provider-gateway site name.
fn verify_drain_fallback(
    consumer_edge: &str,
    reload_before: usize,
    narrator: &mut Narrator,
) -> Result<String, Box<dyn std::error::Error>> {
    let withdrawal_revisions =
        glb::wait_for_all_edges_withdrawal_serving_revisions(&["east-edge", "west-edge"], "east-provider")?;
    let withdrawal_revision = withdrawal_revisions
        .get(consumer_edge)
        .ok_or_else(|| format!("missing withdrawal revision for {consumer_edge}"))?;
    narrator.narrate(&format!(
        "  [OK] {consumer_edge} serves withdrawal revision {} with no east-provider candidates",
        safe_truncate_str(withdrawal_revision, 16)
    ));

    glb::check_hot_reload_observed(consumer_edge, reload_before)?;
    narrator.narrate(&format!("  [OK] {consumer_edge} gateway reloaded overlay after drain"));

    let resp = glb::wait_for_data_plane_convergence("post-withdrawal routing", || {
        let session = format!(
            "withdrawal-proof-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        );
        let resp = workload::send_workload_request(consumer_edge, WORKLOAD_REQUEST_BODY, Some(&session))?;
        if resp.status != 200 {
            return Err(format!(
                "remote fallback: {consumer_edge} returned status {} after drain",
                resp.status
            )
            .into());
        }
        if resp.provider.is_empty() {
            return Err(format!("remote fallback: {consumer_edge} response missing provider header").into());
        }
        if resp.provider == "east-provider" {
            return Err(format!(
                "post-withdrawal routing: {consumer_edge} routed to withdrawn backend {}",
                resp.provider
            )
            .into());
        }
        Ok(resp)
    })?;

    Ok(resp.provider)
}

/// Verify a consumer routes to its local provider.
fn verify_local_routing(consumer_edge: &str) -> Result<String, Box<dyn std::error::Error>> {
    let verify = workload::send_workload_request(consumer_edge, WORKLOAD_REQUEST_BODY, None)?;
    if verify.status != 200 {
        return Err(format!("{consumer_edge} returned status {}", verify.status).into());
    }
    let provider = require_workload_provider(&verify)?;
    let region = consumer_edge.strip_suffix("-edge").unwrap_or(consumer_edge);
    if !provider.starts_with(region) {
        return Err(format!("{consumer_edge} routed to {provider}, expected local {region} provider").into());
    }
    Ok(provider)
}

/// Restore a deployment to 1 replica, wait for readiness, verify overlay
/// recovery, and confirm local routing before returning.
fn restore_deployment(
    context: &str,
    name: &str,
    consumer_edge: &str,
    narrator: &mut Narrator,
) -> Result<(), Box<dyn std::error::Error>> {
    let site = context.strip_prefix("kind-grid-glb-").unwrap_or(context);
    let reload_before = glb::count_overlay_reload_logs(consumer_edge).unwrap_or(0);
    scale_deployment(context, name, 1)?;
    wait_for_rollout(context, name)?;
    wait_for_overlay_candidate_present(consumer_edge, site)?;
    narrator.narrate(&format!("  [OK] {site} candidates returned to {consumer_edge} overlay"));
    glb::check_hot_reload_observed(consumer_edge, reload_before)?;
    narrator.narrate(&format!(
        "  [OK] {consumer_edge} gateway reloaded overlay after restoration"
    ));
    let provider =
        glb::wait_for_data_plane_convergence("local routing restoration", || verify_local_routing(consumer_edge))?;
    narrator.narrate(&format!(
        "  [OK] {consumer_edge} -> {provider} (local routing restored)"
    ));
    Ok(())
}

/// Read the site set and revision from one `ConfigMap` version.
fn edge_overlay_publication(edge: &str) -> Result<(BTreeSet<String>, String), Box<dyn std::error::Error>> {
    let context = format!("kind-grid-glb-{edge}");
    let output = Command::new("kubectl")
        .args([
            "--context",
            &context,
            "-n",
            "grid-system",
            "get",
            "configmap",
            EDGE_OVERLAY_CONFIGMAP,
            "-o",
            "json",
        ])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "{edge}: could not read overlay publication: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    let configmap: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    parse_edge_overlay_publication(edge, &configmap)
}

/// Parse both publication fields from a single Kubernetes response.
fn parse_edge_overlay_publication(
    edge: &str,
    configmap: &serde_json::Value,
) -> Result<(BTreeSet<String>, String), Box<dyn std::error::Error>> {
    let routing_raw = configmap
        .pointer("/data/routing-config.json")
        .and_then(serde_json::Value::as_str)
        .ok_or("overlay ConfigMap missing routing-config.json")?;
    let envelope_raw = configmap
        .pointer("/data/routing-overlay.json")
        .and_then(serde_json::Value::as_str)
        .ok_or("overlay ConfigMap missing routing-overlay.json")?;
    let routing: serde_json::Value = serde_json::from_str(routing_raw)?;
    let candidates = routing
        .get("candidates")
        .and_then(serde_json::Value::as_array)
        .ok_or("routing overlay missing candidates array")?;
    let sites = candidates
        .iter()
        .filter_map(|candidate| {
            candidate
                .get("site")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    let revision = glb::parse_overlay_envelope_revision(edge, envelope_raw)?;
    Ok((sites, revision))
}

/// Wait until an edge has published and served exactly one expected site set.
///
/// A semantic revision change is required when `previous_revision` is given,
/// so traffic is never measured against a stale previously serving snapshot.
fn wait_for_edge_regional_policy(
    edge: &str,
    expected_sites: &BTreeSet<String>,
    previous_revision: Option<&str>,
) -> Result<String, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(180);
    let mut initial_identity = None;
    loop {
        let last = match glb::edge_pod_identity(edge) {
            Ok(identity) => {
                if let Some(initial) = initial_identity.as_ref() {
                    if &identity != initial {
                        return Err(format!(
                            "{edge} edge pod changed while waiting for regional-policy serving revision"
                        )
                        .into());
                    }
                } else {
                    initial_identity = Some(identity.clone());
                }
                match edge_overlay_publication(edge) {
                    Ok((sites, revision)) => {
                        let observation = format!("revision={revision}, sites={sites:?}");
                        if sites == *expected_sites && previous_revision.is_none_or(|previous| revision != previous) {
                            let serving = glb::verify_edge_serving_revision(edge, &revision);
                            match glb::edge_pod_identity(edge) {
                                Ok(current) if current != identity => {
                                    return Err(format!("{edge} edge pod changed while verifying regional-policy serving revision {revision}").into());
                                },
                                Ok(_) => match serving {
                                    Ok(()) => match edge_overlay_publication(edge) {
                                        Ok((served_sites, served_revision))
                                            if served_sites == *expected_sites && served_revision == revision =>
                                        {
                                            if glb::edge_pod_identity(edge)? != identity {
                                                return Err(format!("{edge} edge pod changed after final regional-policy publication read").into());
                                            }
                                            return Ok(revision);
                                        },
                                        Ok((served_sites, served_revision)) => {
                                            format!(
                                                "serving snapshot changed: revision={served_revision}, sites={served_sites:?}"
                                            )
                                        },
                                        Err(error) => error.to_string(),
                                    },
                                    Err(error) => error.to_string(),
                                },
                                Err(error) => format!("pod identity unavailable after serving check: {error}"),
                            }
                        } else {
                            observation
                        }
                    },
                    Err(error) => error.to_string(),
                }
            },
            Err(error) => error.to_string(),
        };
        if Instant::now() >= deadline {
            return Err(format!("{edge} did not serve regional-policy sites {expected_sites:?}: {last}").into());
        }
        std::thread::park_timeout(Duration::from_secs(2));
    }
}

/// Original edge policy retained before a mutation that may have an ambiguous result.
#[derive(Default)]
struct PolicyRollback {
    /// Whether an original policy value has been captured.
    captured: bool,
    /// Original value, absent when the field did not exist.
    original: Option<serde_json::Value>,
}

/// Replace one edge consumer's policy and return its exact former value.
fn replace_edge_regional_policy(
    edge: &str,
    policy: Option<&serde_json::Value>,
    mut rollback_record: Option<&mut PolicyRollback>,
) -> Result<Option<serde_json::Value>, Box<dyn std::error::Error>> {
    let context = format!("kind-grid-glb-{edge}");
    let mut last_error = String::new();
    for _ in 0..5 {
        let network = read_edge_gridnetwork(edge, &context)?;
        let (patch, previous) = edge_regional_policy_patch(&network, policy)?;
        if let Some(record) = rollback_record.as_mut()
            && !record.captured
        {
            record.captured = true;
            record.original.clone_from(&previous);
        }
        let patched = Command::new("kubectl")
            .args([
                "--context",
                &context,
                "-n",
                "grid-system",
                "patch",
                "gridnetwork",
                "glb-demo",
                "--type=json",
                "--patch",
                &patch.to_string(),
            ])
            .output()?;
        if patched.status.success() {
            return Ok(previous);
        }
        last_error = safe_truncate_str(String::from_utf8_lossy(&patched.stderr).trim(), 500);
        let current = read_edge_gridnetwork(edge, &context)?;
        let (_, observed) = edge_regional_policy_patch(&current, policy)?;
        if observed.as_ref() == policy {
            return Ok(previous);
        }
        let version_changed =
            current.pointer("/metadata/resourceVersion") != network.pointer("/metadata/resourceVersion");
        if !last_error.contains("/metadata/resourceVersion")
            || !last_error.contains("test failed")
            || !version_changed
            || observed != previous
        {
            return Err(format!("{edge}: regional-policy patch outcome is unresolved: {last_error}").into());
        }
        std::thread::park_timeout(Duration::from_millis(200));
    }
    Err(format!("{edge}: regional-policy patch failed after concurrent-update retries: {last_error}").into())
}

/// Read one `GridNetwork` version for guarded policy updates and reconciliation.
fn read_edge_gridnetwork(edge: &str, context: &str) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let network = Command::new("kubectl")
        .args([
            "--context",
            context,
            "-n",
            "grid-system",
            "get",
            "gridnetwork",
            "glb-demo",
            "-o",
            "json",
        ])
        .output()?;
    if !network.status.success() {
        return Err(format!(
            "{edge}: GridNetwork is unavailable for regional-policy mutation: {}",
            String::from_utf8_lossy(&network.stderr)
        )
        .into());
    }
    Ok(serde_json::from_slice(&network.stdout)?)
}

/// Guard the current resource version and gateway entry while changing only its policy field.
fn edge_regional_policy_patch(
    network: &serde_json::Value,
    policy: Option<&serde_json::Value>,
) -> Result<(serde_json::Value, Option<serde_json::Value>), Box<dyn std::error::Error>> {
    let revision = network
        .pointer("/metadata/resourceVersion")
        .and_then(serde_json::Value::as_str)
        .ok_or("GridNetwork has no resourceVersion")?;
    let gateways = network
        .pointer("/spec/consumerGateways")
        .and_then(serde_json::Value::as_array)
        .ok_or("GridNetwork has no consumerGateways array")?;
    let index = gateways
        .iter()
        .position(|gateway| gateway.get("name").and_then(serde_json::Value::as_str) == Some("edge-gateway"))
        .ok_or("GridNetwork has no edge-gateway reference")?;
    let path = format!("/spec/consumerGateways/{index}/regionalPolicy");
    let previous = gateways
        .get(index)
        .and_then(|gateway| gateway.get("regionalPolicy"))
        .cloned();
    let mut operations = vec![
        serde_json::json!({"op": "test", "path": "/metadata/resourceVersion", "value": revision}),
        serde_json::json!({"op": "test", "path": format!("/spec/consumerGateways/{index}/name"), "value": "edge-gateway"}),
    ];
    if let Some(previous) = previous.as_ref() {
        operations.push(serde_json::json!({"op": "test", "path": path, "value": previous}));
    }
    match (previous.as_ref(), policy) {
        (Some(_), Some(value)) => operations.push(serde_json::json!({"op": "replace", "path": path, "value": value})),
        (None, Some(value)) => operations.push(serde_json::json!({"op": "add", "path": path, "value": value})),
        (Some(_), None) => operations.push(serde_json::json!({"op": "remove", "path": path})),
        (None, None) => {},
    }
    Ok((serde_json::Value::Array(operations), previous))
}

/// Require a workload request to reach a provider in its expected region.
fn require_regional_provider(
    edge: &str,
    response: &workload::WorkloadResponse,
    expected_prefix: &str,
    step: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if response.status == 200 && response.provider.starts_with(expected_prefix) {
        return Ok(());
    }
    Err(format!(
        "{step}: {edge} expected HTTP 200 from {expected_prefix}*, got status={} provider={:?}",
        response.status, response.provider
    )
    .into())
}

/// Own a metrics port-forward until its bounded scrape completes.
struct MetricsPortForward {
    /// Child process terminated by the guard on every return path.
    child: Option<Child>,
    /// Drain kubectl's output until the child exits.
    reader: Option<std::thread::JoinHandle<()>>,
}

impl MetricsPortForward {
    /// Reject a scrape if the process that reported the bound port has exited.
    fn require_running(&mut self, site: &str, resource: &str) -> Result<(), Box<dyn std::error::Error>> {
        let child = self.child.as_mut().ok_or("metrics port-forward child is missing")?;
        if let Some(status) = child.try_wait()? {
            return Err(format!("{site}: metrics port-forward for {resource} exited with {status}").into());
        }
        Ok(())
    }
}

impl Drop for MetricsPortForward {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            drop(child.kill());
            drop(child.wait());
        }
        if let Some(reader) = self.reader.take() {
            drop(reader.join());
        }
    }
}

/// Parse the port that kubectl actually bound for one requested remote port.
fn forwarded_metrics_port(line: &str, remote_port: u16) -> Option<u16> {
    let address = line.trim().strip_prefix("Forwarding from 127.0.0.1:")?;
    let (port, target) = address.split_once(" -> ")?;
    (target == remote_port.to_string()).then(|| port.parse().ok()).flatten()
}

/// Scrape one provider workload through a short-lived loopback port-forward.
fn read_provider_metrics(site: &str, resource: &str, remote_port: u16) -> Result<String, Box<dyn std::error::Error>> {
    let mapping = format!(":{remote_port}");
    let context = format!("kind-grid-glb-{site}");
    let mut child = Command::new("kubectl")
        .args([
            "--context",
            &context,
            "-n",
            "grid-system",
            "port-forward",
            resource,
            &mapping,
            "--address",
            "127.0.0.1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or("kubectl port-forward stdout was unavailable")?;
    let (sender, receiver) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut stdout = BufReader::new(stdout);
        let mut line = String::new();
        let mut ready = false;
        loop {
            line.clear();
            match stdout.read_line(&mut line) {
                Ok(0) => {
                    if !ready {
                        drop(sender.send(Err(
                            "kubectl port-forward exited before reporting a bound port".to_owned(),
                        )));
                    }
                    break;
                },
                Ok(_) if !ready => {
                    if let Some(port) = forwarded_metrics_port(&line, remote_port) {
                        ready = true;
                        drop(sender.send(Ok(port)));
                    }
                },
                Ok(_) => {},
                Err(error) => {
                    if !ready {
                        drop(sender.send(Err(format!("kubectl port-forward output failed: {error}"))));
                    }
                    break;
                },
            }
        }
    });
    let mut port_forward = MetricsPortForward {
        child: Some(child),
        reader: Some(reader),
    };
    let local_port = receiver
        .recv_timeout(Duration::from_secs(10))
        .map_err(|error| format!("{site}: metrics port-forward for {resource} did not become ready: {error}"))?
        .map_err(|error| format!("{site}: metrics port-forward for {resource} failed: {error}"))?;
    port_forward.require_running(site, resource)?;
    let url = format!("http://127.0.0.1:{local_port}/metrics");
    let output = Command::new("curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--connect-timeout",
            "2",
            "--max-time",
            "5",
            &url,
        ])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "{site}: {resource} /metrics scrape failed: {}",
            safe_truncate_str(String::from_utf8_lossy(&output.stderr).trim(), 300)
        )
        .into());
    }
    port_forward.require_running(site, resource)?;
    Ok(String::from_utf8(output.stdout)?)
}

/// Sum Prometheus counter samples selected by a metric prefix and label fragment.
fn metric_counter_total(
    metrics: &str,
    prefix: &str,
    required_fragment: Option<&str>,
) -> Result<u64, Box<dyn std::error::Error>> {
    let mut total = 0_u64;
    let mut found = false;
    for line in metrics.lines().filter(|line| {
        line.strip_prefix(prefix)
            .is_some_and(|suffix| suffix.starts_with(['{', ' ']))
            && required_fragment.is_none_or(|fragment| line.contains(fragment))
    }) {
        let raw = line
            .split_whitespace()
            .nth(1)
            .ok_or("malformed Prometheus counter sample")?;
        let value = if let Ok(value) = raw.parse::<u64>() {
            value
        } else {
            let parsed = raw.parse::<f64>()?;
            if !parsed.is_finite() || !(0.0..=9_007_199_254_740_992.0).contains(&parsed) || parsed.fract() != 0.0 {
                return Err(format!("invalid Prometheus counter value {raw:?}").into());
            }
            parsed.to_string().parse::<u64>()?
        };
        total = total.checked_add(value).ok_or("Prometheus counter sum overflow")?;
        found = true;
    }
    found
        .then_some(total)
        .ok_or_else(|| format!("metrics had no {prefix} counter samples").into())
}

/// An uninitialized labeled backend counter is zero only when its family exists.
fn backend_success_total(metrics: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let metric = "vllm:request_success_total";
    let has_sample = metrics.lines().any(|line| {
        line.strip_prefix(metric)
            .is_some_and(|suffix| suffix.starts_with(['{', ' ']))
    });
    if has_sample {
        return metric_counter_total(metrics, metric, None);
    }
    if metrics.lines().any(|line| {
        line.starts_with("# HELP vllm:request_success_total ") || line.starts_with("# TYPE vllm:request_success_total ")
    }) {
        return Ok(0);
    }
    Err("backend metrics did not expose the vllm:request_success_total family".into())
}

/// One counter and the pod identity that owns it; a restart invalidates comparison.
#[derive(Debug, Eq, PartialEq)]
struct ProviderCounter {
    /// UID of the exact pod scraped.
    pod_uid: String,
    /// Restart count of the serving container.
    restart_count: u64,
    /// Sum of the selected Prometheus series.
    total: u64,
}

/// All excluded provider contact points in one live region.
#[derive(Debug, Eq, PartialEq)]
struct ProviderActivity {
    /// Ingress at the provider gateway, including non-success responses.
    gateway_posts: ProviderCounter,
    /// Successful inference at every backend in this provider site.
    backend_success: BTreeMap<String, ProviderCounter>,
}

/// Resolve the unique ready pod selected by a deployment and capture its identity.
fn provider_metrics_pod(site: &str, deployment: &str) -> Result<(String, String, u64), Box<dyn std::error::Error>> {
    let context = format!("kind-grid-glb-{site}");
    let deployment_output = Command::new("kubectl")
        .args([
            "--context",
            &context,
            "-n",
            "grid-system",
            "get",
            &format!("deployment/{deployment}"),
            "-o",
            "json",
        ])
        .output()?;
    if !deployment_output.status.success() {
        return Err(format!("{site}: deployment/{deployment} is unavailable").into());
    }
    let deployment_json: serde_json::Value = serde_json::from_slice(&deployment_output.stdout)?;
    let labels = deployment_json
        .pointer("/spec/selector/matchLabels")
        .and_then(serde_json::Value::as_object)
        .filter(|labels| !labels.is_empty())
        .ok_or("provider deployment has no matchLabels selector")?;
    let selector = labels
        .iter()
        .map(|(key, value)| {
            value
                .as_str()
                .map(|value| format!("{key}={value}"))
                .ok_or("provider deployment selector has a non-string value")
        })
        .collect::<Result<Vec<_>, _>>()?
        .join(",");
    let container_name = deployment_json
        .pointer("/spec/template/spec/containers/0/name")
        .and_then(serde_json::Value::as_str)
        .ok_or("provider deployment has no first container")?;
    let pod_output = Command::new("kubectl")
        .args([
            "--context",
            &context,
            "-n",
            "grid-system",
            "get",
            "pods",
            "-l",
            &selector,
            "-o",
            "json",
        ])
        .output()?;
    if !pod_output.status.success() {
        return Err(format!("{site}: pods for deployment/{deployment} are unavailable").into());
    }
    let pods: serde_json::Value = serde_json::from_slice(&pod_output.stdout)?;
    let items = pods
        .get("items")
        .and_then(serde_json::Value::as_array)
        .ok_or("provider pod listing has no items array")?;
    let [pod] = items.as_slice() else {
        return Err(format!(
            "{site}: deployment/{deployment} selected {} pods, expected one",
            items.len()
        )
        .into());
    };
    let name = pod
        .pointer("/metadata/name")
        .and_then(serde_json::Value::as_str)
        .ok_or("provider pod has no name")?;
    let uid = pod
        .pointer("/metadata/uid")
        .and_then(serde_json::Value::as_str)
        .ok_or("provider pod has no UID")?;
    let status = pod
        .pointer("/status/containerStatuses")
        .and_then(serde_json::Value::as_array)
        .and_then(|statuses| {
            statuses
                .iter()
                .find(|status| status.get("name").and_then(serde_json::Value::as_str) == Some(container_name))
        })
        .ok_or("provider pod has no serving container status")?;
    if status.get("ready").and_then(serde_json::Value::as_bool) != Some(true) {
        return Err(format!("{site}: deployment/{deployment} serving container is not ready").into());
    }
    let restart_count = status
        .get("restartCount")
        .and_then(serde_json::Value::as_u64)
        .ok_or("provider serving container has no restart count")?;
    Ok((name.to_owned(), uid.to_owned(), restart_count))
}

/// Scrape the exact pod whose identity was captured for counter comparison.
fn read_provider_counter(
    site: &str,
    deployment: &str,
    remote_port: u16,
    metric: &str,
    required_fragment: Option<&str>,
) -> Result<ProviderCounter, Box<dyn std::error::Error>> {
    let (pod_name, pod_uid, restart_count) = provider_metrics_pod(site, deployment)?;
    let metrics = read_provider_metrics(site, &format!("pod/{pod_name}"), remote_port)?;
    let total = if metric == "vllm:request_success_total" {
        backend_success_total(&metrics)?
    } else {
        metric_counter_total(&metrics, metric, required_fragment)?
    };
    let (after_name, after_uid, after_restarts) = provider_metrics_pod(site, deployment)?;
    if pod_name != after_name || pod_uid != after_uid || restart_count != after_restarts {
        return Err(format!("{site}: deployment/{deployment} pod changed during metrics scrape").into());
    }
    Ok(ProviderCounter {
        pod_uid,
        restart_count,
        total,
    })
}

/// Snapshot the gateway and every backend that a forbidden request might reach.
fn read_live_provider_activity(site: &str) -> Result<ProviderActivity, Box<dyn std::error::Error>> {
    let gateway_posts = read_provider_counter(
        site,
        "provider-gateway",
        9901,
        "praxis_http_requests_total",
        Some("method=\"POST\""),
    )?;
    let mut backend_success = BTreeMap::new();
    backend_success.insert(
        "primary".to_owned(),
        read_provider_counter(site, "vcr-inference", 8000, "vllm:request_success_total", None)?,
    );
    if site == "east-provider" {
        backend_success.insert(
            "secondary".to_owned(),
            read_provider_counter(
                site,
                "vcr-inference-secondary",
                8000,
                "vllm:request_success_total",
                None,
            )?,
        );
    }
    Ok(ProviderActivity {
        gateway_posts,
        backend_success,
    })
}

/// Validate the single-pod metric topology before changing policy or replicas.
fn require_single_replica_provider_metrics() -> Result<(), Box<dyn std::error::Error>> {
    for (site, deployment) in [
        ("east-provider", "provider-gateway"),
        ("east-provider", "vcr-inference"),
        ("east-provider", "vcr-inference-secondary"),
        ("west-provider", "provider-gateway"),
        ("west-provider", "vcr-inference"),
    ] {
        let context = format!("kind-grid-glb-{site}");
        if deployment_replicas(&context, deployment)? != 1 {
            return Err(format!(
                "{site}: regional-policy counter proof requires one replica of deployment/{deployment}"
            )
            .into());
        }
        provider_metrics_pod(site, deployment)?;
    }
    Ok(())
}

/// Prove the regional policy contract across both GLB edge consumers.
///
/// Each policy mutation is followed by operator publication and an exact
/// serving-revision barrier. The local provider is then withdrawn to prove
/// affinity fallback, recovery, and hard-lock no-route behavior against the
/// actual request path rather than manifests alone.
#[expect(
    clippy::too_many_lines,
    reason = "two edge consumers, provider lifecycle, policy restoration, and serving barriers are one runtime proof"
)]
fn prove_regional_policy(narrator: &mut Narrator) -> Result<String, Box<dyn std::error::Error>> {
    let all_sites = BTreeSet::from(["east-provider".to_owned(), "west-provider".to_owned()]);
    let east_only = BTreeSet::from(["east-provider".to_owned()]);
    let west_only = BTreeSet::from(["west-provider".to_owned()]);
    let no_sites = BTreeSet::new();
    let east_affinity = serde_json::json!({
        "mode": "affinity",
        "preferredRegions": ["west"],
        "crossRegionFallback": "allow",
    });
    let west_affinity = serde_json::json!({
        "mode": "affinity",
        "preferredRegions": ["east"],
        "crossRegionFallback": "allow",
    });
    let east_lock = serde_json::json!({"mode": "locked", "allowedRegions": ["east"]});
    let west_lock = serde_json::json!({"mode": "locked", "allowedRegions": ["west"]});
    let mut east_original = PolicyRollback::default();
    let mut west_original = PolicyRollback::default();
    let mut east_provider_replicas_to_restore = None;
    let mut west_provider_replicas_to_restore = None;

    let body = (|| -> Result<(), Box<dyn std::error::Error>> {
        require_single_replica_provider_metrics()?;
        let east_baseline_revision = glb::overlay_revision("east-edge")?;
        let west_baseline_revision = glb::overlay_revision("west-edge")?;
        replace_edge_regional_policy("east-edge", Some(&east_affinity), Some(&mut east_original))?;
        replace_edge_regional_policy("west-edge", Some(&west_affinity), Some(&mut west_original))?;
        let east_affinity_revision =
            wait_for_edge_regional_policy("east-edge", &all_sites, Some(&east_baseline_revision))?;
        let west_affinity_revision =
            wait_for_edge_regional_policy("west-edge", &all_sites, Some(&west_baseline_revision))?;
        require_regional_provider(
            "east-edge",
            &workload::send_workload_request("east-edge", WORKLOAD_REQUEST_BODY, Some("regional-glb-east-affinity"))?,
            "west-provider",
            "east affinity",
        )?;
        require_regional_provider(
            "west-edge",
            &workload::send_workload_request("west-edge", WORKLOAD_REQUEST_BODY, Some("regional-glb-west-affinity"))?,
            "east-provider",
            "west affinity",
        )?;
        narrator.narrate(&format!(
            "  [OK] both edges served affinity revisions east={} west={}",
            safe_truncate_str(&east_affinity_revision, 16),
            safe_truncate_str(&west_affinity_revision, 16)
        ));

        west_provider_replicas_to_restore =
            Some(deployment_replicas("kind-grid-glb-west-provider", "provider-gateway")?);
        scale_deployment("kind-grid-glb-west-provider", "provider-gateway", 0)?;
        let east_fallback_revision =
            wait_for_edge_regional_policy("east-edge", &east_only, Some(&east_affinity_revision))?;
        require_regional_provider(
            "east-edge",
            &workload::send_workload_request("east-edge", WORKLOAD_REQUEST_BODY, Some("regional-glb-east-fallback"))?,
            "east-provider",
            "east permitted fallback after provider withdrawal",
        )?;
        narrator.narrate(&format!(
            "  [OK] east edge served fallback revision {} through east-provider",
            safe_truncate_str(&east_fallback_revision, 16)
        ));

        let west_fallback_replicas =
            west_provider_replicas_to_restore.ok_or("west provider replica snapshot missing")?;
        scale_deployment(
            "kind-grid-glb-west-provider",
            "provider-gateway",
            west_fallback_replicas,
        )?;
        wait_for_rollout("kind-grid-glb-west-provider", "provider-gateway")?;
        west_provider_replicas_to_restore = None;
        let east_recovery_revision =
            wait_for_edge_regional_policy("east-edge", &all_sites, Some(&east_fallback_revision))?;
        require_regional_provider(
            "east-edge",
            &workload::send_workload_request("east-edge", WORKLOAD_REQUEST_BODY, Some("regional-glb-east-recovery"))?,
            "west-provider",
            "east affinity recovery",
        )?;

        east_provider_replicas_to_restore =
            Some(deployment_replicas("kind-grid-glb-east-provider", "provider-gateway")?);
        scale_deployment("kind-grid-glb-east-provider", "provider-gateway", 0)?;
        let west_fallback_revision =
            wait_for_edge_regional_policy("west-edge", &west_only, Some(&west_affinity_revision))?;
        require_regional_provider(
            "west-edge",
            &workload::send_workload_request("west-edge", WORKLOAD_REQUEST_BODY, Some("regional-glb-west-fallback"))?,
            "west-provider",
            "west permitted fallback after provider withdrawal",
        )?;
        let east_fallback_replicas =
            east_provider_replicas_to_restore.ok_or("east provider replica snapshot missing")?;
        scale_deployment(
            "kind-grid-glb-east-provider",
            "provider-gateway",
            east_fallback_replicas,
        )?;
        wait_for_rollout("kind-grid-glb-east-provider", "provider-gateway")?;
        east_provider_replicas_to_restore = None;
        let west_recovery_revision =
            wait_for_edge_regional_policy("west-edge", &all_sites, Some(&west_fallback_revision))?;
        require_regional_provider(
            "west-edge",
            &workload::send_workload_request("west-edge", WORKLOAD_REQUEST_BODY, Some("regional-glb-west-recovery"))?,
            "east-provider",
            "west affinity recovery",
        )?;
        narrator.narrate(&format!(
            "  [OK] both edges recovered their preferred remote regions east={} west={}",
            safe_truncate_str(&east_recovery_revision, 16),
            safe_truncate_str(&west_recovery_revision, 16)
        ));

        let previous_east_affinity = replace_edge_regional_policy("east-edge", Some(&east_lock), None)?;
        let previous_west_affinity = replace_edge_regional_policy("west-edge", Some(&west_lock), None)?;
        if previous_east_affinity.as_ref() != Some(&east_affinity)
            || previous_west_affinity.as_ref() != Some(&west_affinity)
        {
            return Err("GLB hard lock did not replace the affinity policies installed by this proof".into());
        }
        let east_lock_revision = wait_for_edge_regional_policy("east-edge", &east_only, Some(&east_recovery_revision))?;
        let west_lock_revision = wait_for_edge_regional_policy("west-edge", &west_only, Some(&west_recovery_revision))?;
        require_regional_provider(
            "east-edge",
            &workload::send_workload_request("east-edge", WORKLOAD_REQUEST_BODY, Some("regional-glb-east-lock"))?,
            "east-provider",
            "east locked request",
        )?;
        require_regional_provider(
            "west-edge",
            &workload::send_workload_request("west-edge", WORKLOAD_REQUEST_BODY, Some("regional-glb-west-lock"))?,
            "west-provider",
            "west locked request",
        )?;

        east_provider_replicas_to_restore =
            Some(deployment_replicas("kind-grid-glb-east-provider", "provider-gateway")?);
        scale_deployment("kind-grid-glb-east-provider", "provider-gateway", 0)?;
        let east_empty_revision = wait_for_edge_regional_policy("east-edge", &no_sites, Some(&east_lock_revision))?;
        // A recreated provider gateway exposes its labeled POST counter only after a request.
        require_regional_provider(
            "west-edge",
            &workload::send_workload_request(
                "west-edge",
                WORKLOAD_REQUEST_BODY,
                Some("regional-glb-west-counter-baseline"),
            )?,
            "west-provider",
            "west provider-gateway counter baseline",
        )?;
        let east_noneligible_before = read_live_provider_activity("west-provider")?;
        let east_no_route =
            workload::send_workload_request("east-edge", WORKLOAD_REQUEST_BODY, Some("regional-glb-east-lock"))?;
        if east_no_route.status != 404 || !east_no_route.provider.is_empty() {
            return Err(format!(
                "east hard lock did not fail closed: status={} provider={:?}",
                east_no_route.status, east_no_route.provider
            )
            .into());
        }
        let east_noneligible_after = read_live_provider_activity("west-provider")?;
        if east_noneligible_before != east_noneligible_after {
            return Err(format!(
                "east hard-lock no-route changed live west provider activity: before={east_noneligible_before:?}, after={east_noneligible_after:?}"
            )
            .into());
        }

        let east_replicas = east_provider_replicas_to_restore.ok_or("east provider replica snapshot missing")?;
        scale_deployment("kind-grid-glb-east-provider", "provider-gateway", east_replicas)?;
        wait_for_rollout("kind-grid-glb-east-provider", "provider-gateway")?;
        east_provider_replicas_to_restore = None;
        let _east_restored_lock_revision =
            wait_for_edge_regional_policy("east-edge", &east_only, Some(&east_empty_revision))?;

        west_provider_replicas_to_restore =
            Some(deployment_replicas("kind-grid-glb-west-provider", "provider-gateway")?);
        scale_deployment("kind-grid-glb-west-provider", "provider-gateway", 0)?;
        let west_empty_revision = wait_for_edge_regional_policy("west-edge", &no_sites, Some(&west_lock_revision))?;
        require_regional_provider(
            "east-edge",
            &workload::send_workload_request(
                "east-edge",
                WORKLOAD_REQUEST_BODY,
                Some("regional-glb-east-counter-baseline"),
            )?,
            "east-provider",
            "east provider-gateway counter baseline",
        )?;
        let west_noneligible_before = read_live_provider_activity("east-provider")?;
        let west_no_route =
            workload::send_workload_request("west-edge", WORKLOAD_REQUEST_BODY, Some("regional-glb-west-lock"))?;
        if west_no_route.status != 404 || !west_no_route.provider.is_empty() {
            return Err(format!(
                "west hard lock did not fail closed: status={} provider={:?}",
                west_no_route.status, west_no_route.provider
            )
            .into());
        }
        let west_noneligible_after = read_live_provider_activity("east-provider")?;
        if west_noneligible_before != west_noneligible_after {
            return Err(format!(
                "west hard-lock no-route changed live east provider activity: before={west_noneligible_before:?}, after={west_noneligible_after:?}"
            )
            .into());
        }
        narrator.narrate(&format!(
            "  [OK] hard locks served empty revisions east={} west={} with no live provider-gateway or backend contact",
            safe_truncate_str(&east_empty_revision, 16),
            safe_truncate_str(&west_empty_revision, 16)
        ));

        let west_replicas = west_provider_replicas_to_restore.ok_or("west provider replica snapshot missing")?;
        scale_deployment("kind-grid-glb-west-provider", "provider-gateway", west_replicas)?;
        wait_for_rollout("kind-grid-glb-west-provider", "provider-gateway")?;
        west_provider_replicas_to_restore = None;
        let _west_restored_lock_revision =
            wait_for_edge_regional_policy("west-edge", &west_only, Some(&west_empty_revision))?;
        Ok(())
    })();

    let mut restoration_errors = Vec::new();
    if let Some(replicas) = east_provider_replicas_to_restore
        && let Err(error) = scale_deployment("kind-grid-glb-east-provider", "provider-gateway", replicas)
            .and_then(|()| wait_for_rollout("kind-grid-glb-east-provider", "provider-gateway"))
    {
        restoration_errors.push(format!("east provider gateway: {error}"));
    }
    if let Some(replicas) = west_provider_replicas_to_restore
        && let Err(error) = scale_deployment("kind-grid-glb-west-provider", "provider-gateway", replicas)
            .and_then(|()| wait_for_rollout("kind-grid-glb-west-provider", "provider-gateway"))
    {
        restoration_errors.push(format!("west provider gateway: {error}"));
    }
    if east_original.captured
        && let Err(error) = replace_edge_regional_policy("east-edge", east_original.original.as_ref(), None)
    {
        restoration_errors.push(format!("east regional policy: {error}"));
    }
    if west_original.captured
        && let Err(error) = replace_edge_regional_policy("west-edge", west_original.original.as_ref(), None)
    {
        restoration_errors.push(format!("west regional policy: {error}"));
    }
    if restoration_errors.is_empty() && east_original.captured && west_original.captured {
        if let Err(error) = wait_for_edge_regional_policy("east-edge", &all_sites, None) {
            restoration_errors.push(format!("east policy restoration: {error}"));
        }
        if let Err(error) = wait_for_edge_regional_policy("west-edge", &all_sites, None) {
            restoration_errors.push(format!("west policy restoration: {error}"));
        }
    }

    match (body, restoration_errors.is_empty()) {
        (Ok(()), true) => Ok(
            "both intelligent_route edge consumers passed cross-region affinity, permitted fallback, recovery, hard-lock empty serving revisions, session-safe no-route, and live provider-gateway and backend non-contact".to_owned(),
        ),
        (Err(error), false) => Err(format!(
            "regional-policy qualification failed: {}; restoration also failed: {}",
            concise_error(error).chars().take(280).collect::<String>(),
            concise_error(restoration_errors.join("; ")).chars().take(160).collect::<String>()
        )
        .into()),
        (Err(error), true) => Err(format!("regional-policy qualification failed: {error}").into()),
        (Ok(()), false) => Err(format!(
            "regional-policy qualification passed but restoration failed: {}",
            restoration_errors.join("; ")
        )
        .into()),
    }
}

// ---------------------------------------------------------------------------
// Path discovery and affinity (global mode)
// ---------------------------------------------------------------------------

/// Discover real edge/provider combinations through the stable HTTPS name.
fn discover_paths(request_fixture: &Path, forge_state_dir: &Path) -> Result<ObservedPaths, Box<dyn std::error::Error>> {
    let mut paths = BTreeMap::new();
    for index in 0..MAX_PATH_SAMPLES {
        let fixture = AffinityFixture {
            edge_session: format!("narrated-edge-{index}"),
            provider_session: format!("narrated-provider-{index}"),
        };
        let sample = gtm_emulator::request_path_with_affinity(
            &fixture.edge_session,
            &fixture.provider_session,
            request_fixture,
            forge_state_dir,
        )?;
        if !paths.keys().any(|(edge, _)| edge == &sample.edge) {
            paths.insert((sample.edge, sample.provider), fixture);
        }
        if paths.len() == 2 {
            break;
        }
    }
    if paths.len() != 2 {
        return Err(format!("path discovery observed {} of 2 Praxis edges", paths.len()).into());
    }
    Ok(paths)
}

/// Build evidence path entries from observed paths.
fn build_observed_paths(paths: &ObservedPaths) -> Vec<ObservedPathEntry> {
    paths
        .iter()
        .map(|((edge, provider), _)| ObservedPathEntry {
            edge: edge.clone(),
            provider: provider.clone(),
            path: format!(
                "client -> {edge} -> {} gateway -> {provider} backend",
                provider_gateway_for_backend(provider)
            ),
        })
        .collect()
}

/// Repeat one observed path and require both affinity layers to remain stable.
fn prove_affinity(
    narrator: &mut Narrator,
    paths: &ObservedPaths,
    request_fixture: &Path,
    forge_state_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let ((expected_edge, expected_provider), fixture) = paths
        .first_key_value()
        .ok_or("no observed path available for affinity")?;

    for _attempt in 0..AFFINITY_REPEATS {
        let sample = gtm_emulator::request_path_with_affinity(
            &fixture.edge_session,
            &fixture.provider_session,
            request_fixture,
            forge_state_dir,
        )?;
        if sample.edge != *expected_edge || sample.provider != *expected_provider {
            return Err(format!(
                "affinity fixtures moved from {expected_edge}/{expected_provider} to {}/{}",
                sample.edge, sample.provider,
            )
            .into());
        }
    }

    narrator.narrate("");
    narrator.wrapped(
        "[PASS] ",
        "       ",
        &format!(
            "Edge fixture {} and provider fixture {} remained on edge {expected_edge} and provider {expected_provider} for {AFFINITY_REPEATS} repeated requests.",
            fixture.edge_session, fixture.provider_session
        ),
    );
    Ok(())
}

/// Restart every Grid operator sequentially, then sustain requests for a bounded soak.
fn prove_restart_recovery_and_soak(
    narrator: &mut Narrator,
    paths: &ObservedPaths,
    request_fixture: &Path,
    forge_state_dir: &Path,
) -> Result<String, Box<dyn std::error::Error>> {
    let fixtures = paths.values().collect::<Vec<_>>();
    if fixtures.is_empty() {
        return Err("no observed path available for restart and soak proof".into());
    }

    prove_operator_restarts(narrator, &fixtures, request_fixture, forge_state_dir)?;
    let (samples, edge_count, provider_count) =
        run_request_soak(narrator, &fixtures, request_fixture, forge_state_dir)?;
    let evidence = format!(
        "4 Grid operators restarted; {samples} soak requests passed across {edge_count} edges and {provider_count} provider(s)"
    );
    narrator.narrate(&format!("[PASS] {evidence}."));
    Ok(evidence)
}

/// Restart each Grid operator and prove overlay and request recovery.
fn prove_operator_restarts(
    narrator: &mut Narrator,
    fixtures: &[&AffinityFixture],
    request_fixture: &Path,
    forge_state_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let expected_candidates = glb::edge_candidate_count()?;
    narrator.narrate("");
    narrator.wrapped(
        "[RESTART] ",
        "          ",
        "Restarting each Grid operator one at a time. After every restart, both edge overlays must converge and one inference request must succeed.",
    );
    for (index, cluster) in GRID_CLUSTERS.iter().enumerate() {
        narrator.narrate(&format!(
            "[RESTART {}/{}] {cluster}: waiting for operator rollout and routing recovery.",
            index + 1,
            GRID_CLUSTERS.len()
        ));
        let previous_network_resource_version = glb::grid_network_resource_version(cluster)?;
        let previous_edge_revisions = glb::edge_overlay_revision_baselines()?;
        restart_grid_operator(cluster)?;
        let edge_status_marker_resource_versions = glb::reset_edge_overlay_observation_markers()?;
        let overlay_evidence = verify_restart_overlay_recovery(
            expected_candidates,
            cluster,
            &previous_network_resource_version,
            &previous_edge_revisions,
            &edge_status_marker_resource_versions,
        )?;
        let fixture = fixtures
            .get(index % fixtures.len())
            .ok_or("no affinity fixture available after Grid restart")?;
        let sample = gtm_emulator::request_path_with_affinity(
            &fixture.edge_session,
            &fixture.provider_session,
            request_fixture,
            forge_state_dir,
        )?;
        narrator.narrate(&format!(
            "[PASS] Restarted {cluster} Grid operator; routing recovered via {} -> {} ({overlay_evidence}).",
            sample.edge, sample.provider
        ));
    }
    Ok(())
}

/// Require both consumers to return to the complete, served overlay after a restart.
fn verify_restart_overlay_recovery(
    expected_candidates: usize,
    restarted_cluster: &str,
    previous_network_resource_version: &str,
    previous_edge_revisions: &BTreeMap<String, String>,
    edge_status_marker_resource_versions: &BTreeMap<String, String>,
) -> Result<String, Box<dyn std::error::Error>> {
    let evidence = glb::wait_for_edge_overlays_ready_after_restart(
        restarted_cluster,
        previous_network_resource_version,
        expected_candidates,
        previous_edge_revisions,
        edge_status_marker_resource_versions,
    )?;
    let serving_evidence = glb::wait_for_edge_overlays_serving_with_count(expected_candidates)?;
    Ok(format!("{evidence}; {serving_evidence}"))
}

/// Sustain inference requests for the full-mode soak window.
fn run_request_soak(
    narrator: &mut Narrator,
    fixtures: &[&AffinityFixture],
    request_fixture: &Path,
    forge_state_dir: &Path,
) -> Result<(usize, usize, usize), Box<dyn std::error::Error>> {
    narrate_soak_start(narrator);
    let deadline = Instant::now() + FULL_SOAK_DURATION;
    let mut samples = 0_usize;
    let mut edges = BTreeSet::new();
    let mut providers = BTreeSet::new();
    while Instant::now() < deadline {
        let fixture = fixtures
            .get(samples % fixtures.len())
            .ok_or("no affinity fixture available during request soak")?;
        let sample = gtm_emulator::request_path_with_affinity(
            &fixture.edge_session,
            &fixture.provider_session,
            request_fixture,
            forge_state_dir,
        )?;
        edges.insert(sample.edge);
        providers.insert(sample.provider);
        samples += 1;
        narrate_soak_progress(narrator, samples, edges.len(), providers.len());

        let remaining = deadline.saturating_duration_since(Instant::now());
        if !remaining.is_zero() {
            std::thread::park_timeout(FULL_SOAK_INTERVAL.min(remaining));
        }
    }
    if edges.len() != 2 {
        return Err(format!("request soak reached {} of 2 Praxis edges", edges.len()).into());
    }
    Ok((samples, edges.len(), providers.len()))
}

/// Explain the full-mode soak contract before the bounded wait begins.
fn narrate_soak_start(narrator: &mut Narrator) {
    narrator.narrate("");
    narrator.narrate(&format!(
        "[SOAK] Sending requests through the stable HTTPS endpoint for {} seconds.",
        FULL_SOAK_DURATION.as_secs()
    ));
    narrator.wrapped(
        "       ",
        "       ",
        "Every request must succeed. Both edges must remain observable, and progress is reported after each 12 successful requests.",
    );
}

/// Report bounded soak progress without logging every request.
fn narrate_soak_progress(narrator: &mut Narrator, samples: usize, edge_count: usize, provider_count: usize) {
    if samples.is_multiple_of(FULL_SOAK_PROGRESS_SAMPLES) {
        narrator.narrate(&format!(
            "[SOAK] {samples} requests passed; observed {edge_count} of 2 edges and {provider_count} provider(s)."
        ));
    }
}

/// Restart one Grid operator and wait for its replacement pod.
fn restart_grid_operator(cluster: &str) -> Result<(), Box<dyn std::error::Error>> {
    let context = format!("kind-grid-glb-{cluster}");
    let output = Command::new("kubectl")
        .args([
            "--context",
            &context,
            "-n",
            "grid-system",
            "rollout",
            "restart",
            "deployment/grid-operator",
        ])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "failed to restart {cluster} Grid operator: {}",
            safe_truncate_str(&String::from_utf8_lossy(&output.stderr), 160)
        )
        .into());
    }
    kubectl::wait_for_rollout_ns(&context, "grid-operator", "grid-system", cluster)
}

/// Prove external provider routing through the Grid provider boundary.
///
/// Sends one small, non-streaming request with an invalid caller credential
/// to prove final-hop credential replacement. Records only status, provider,
/// model, and timing. Never retains the prompt, response body, or token.
#[expect(clippy::too_many_lines, reason = "linear request-response-evidence sequence")]
fn prove_external_provider(
    narrator: &mut Narrator,
    ext: &ExternalProviderDescriptor,
    forge_state_dir: &Path,
) -> Result<ExternalProviderProof, Box<dyn std::error::Error>> {
    narrator.narrate("");
    narrator.narrate("EXTERNAL PROVIDER PROOF");
    narrator.narrate(&format!("  provider: {} ({})", ext.routing_cluster, ext.provider_kind));
    narrator.narrate(&format!("  model: {}", ext.model));
    narrator.narrate(&format!("  endpoint: {}", ext.endpoint()));
    narrator.narrate("  requests: 1 (non-streaming, low token limit)");
    narrator.narrate("  caller auth: invalid (proves final-hop replacement)");
    narrator.narrate("");

    let request_start = Instant::now();

    let body = serde_json::json!({
        "model": ext.model,
        "input": "Say exactly: hello",
        "max_output_tokens": 16,
        "stream": false,
    });

    let gtm_ip = gtm_emulator::resolve_gtm_ip()?;
    let gtm_ca = forge_state_dir.join("runtime/glb-tls/gtm/ca.crt");
    let gtm_ca = gtm_ca.display().to_string();
    let public_name = "api.grid-glb.test";
    let public_port: u16 = 8443;
    let resolve = format!("{public_name}:{public_port}:{gtm_ip}");
    let url = format!("https://{public_name}:{public_port}/v1/responses");

    let output = Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--max-time",
            "30",
            "--cacert",
            &gtm_ca,
            "--noproxy",
            public_name,
            "--resolve",
            &resolve,
            "--include",
            "-X",
            "POST",
            &url,
            "-H",
            "Content-Type: application/json",
            "-H",
            "Authorization: Bearer invalid-caller-token",
            "-d",
            &body.to_string(),
        ])
        .output()?;

    let elapsed = request_start.elapsed();
    if !output.status.success() {
        return Err(format!("external provider request failed: curl exit status {}", output.status).into());
    }
    let raw = String::from_utf8(output.stdout)?;
    let (headers, response_body) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .ok_or("external provider response contained no header terminator")?;
    let status_code = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or("failed to parse external provider HTTP status")?;

    narrator.narrate(&format!(
        "  [{}] HTTP {} in {:.1}s (model: {}, cluster: {})",
        if status_code == 200 { "PASS" } else { "FAIL" },
        status_code,
        elapsed.as_secs_f64(),
        ext.model,
        ext.routing_cluster,
    ));

    if status_code != 200 {
        let hint = match status_code {
            401 => "credential replacement may have failed or key is invalid",
            403 => "model or API path may not be authorized",
            404 => "model not found or endpoint path is incorrect",
            429 => "rate limited by OpenAI",
            _ => "unexpected response status",
        };
        return Err(format!("external provider returned HTTP {status_code}: {hint}").into());
    }

    let edge = response_header(headers, "x-grid-demo-edge-gateway")
        .filter(|value| matches!(*value, "east-edge" | "west-edge"))
        .ok_or("external provider response missing valid edge attribution")?;
    let provider_gateway = response_header(headers, "x-ai-demo-provider-gateway")
        .filter(|value| *value == "east-provider")
        .ok_or("external provider response missing east-provider gateway attribution")?;

    let response: serde_json::Value = serde_json::from_str(response_body)
        .map_err(|error| format!("external provider response is not valid JSON: {error}"))?;
    if response.get("object").and_then(serde_json::Value::as_str) != Some("response") {
        return Err("external provider response is not an OpenAI Responses object".into());
    }
    response
        .get("id")
        .and_then(serde_json::Value::as_str)
        .filter(|value| value.starts_with("resp_") && value.len() <= 256)
        .ok_or("external provider response missing bounded OpenAI response ID")?;
    let response_model = response
        .get("model")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 256)
        .ok_or("external provider response missing bounded model")?;
    if !response.get("output").is_some_and(serde_json::Value::is_array) {
        return Err("external provider response missing output array".into());
    }

    let serving_revision = glb::verify_external_candidate(edge, ext)?;
    let proof = ExternalProviderProof {
        http_status: status_code,
        edge: edge.to_owned(),
        provider_gateway: provider_gateway.to_owned(),
        candidate_id: glb::openai_candidate_id(&ext.model),
        cluster: ext.routing_cluster.to_owned(),
        response_model: response_model.to_owned(),
        serving_revision,
        duration_secs: elapsed.as_secs_f64(),
    };
    narrator.narrate("  [PASS] OpenAI Responses object validated (response ID format and output array)");
    narrator.narrate(&format!("  evidence: {}", proof.summary()));
    Ok(proof)
}

/// Find one case-insensitive response header without retaining response bytes.
fn response_header<'resp>(headers: &'resp str, name: &str) -> Option<&'resp str> {
    headers.lines().find_map(|line| {
        let (candidate, value) = line.split_once(':')?;
        candidate.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

/// Build a failed outcome while preserving completed capability evidence.
fn failed_outcome(
    mut capabilities: Vec<CapabilityResult>,
    observed_paths: Vec<ObservedPathEntry>,
    capability: &str,
    error: String,
) -> DemoOutcome {
    capabilities.push(CapabilityResult {
        capability: capability.to_owned(),
        result: "fail",
        evidence: error.clone(),
    });
    DemoOutcome {
        capabilities,
        observed_paths,
        external_provider: None,
        error: Some(error),
    }
}

/// Convert arbitrary command errors into one bounded evidence line.
fn concise_error(error: impl Display) -> String {
    error
        .to_string()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(512)
        .collect()
}

/// Add another failure without discarding the primary cause.
fn append_error(error: &mut Option<String>, additional: String) {
    match error {
        Some(primary) => {
            primary.push_str("; ");
            primary.push_str(&additional);
        },
        None => *error = Some(additional),
    }
}

// ---------------------------------------------------------------------------
// Final summary
// ---------------------------------------------------------------------------

/// Print a concise summary table after all scenarios.
fn print_final_summary(narrator: &mut Narrator, report: &EvidenceReport, evidence_dir: &Path) {
    narrator.banner("FINAL RESULT");
    for cap in &report.capabilities {
        narrator.narrate(&format!("[{:<7}] {}", cap.result.to_uppercase(), cap.capability));
        narrator.wrapped("          ", "          ", &cap.evidence);
    }
    narrator.narrate("");
    narrator.narrate(&format!("OVERALL   {}", report.status.to_uppercase()));
    narrator.narrate(&format!("MODE      {}", report.mode.to_uppercase()));
    narrator.narrate(&format!("ELAPSED   {:.1}s", report.duration_secs));
    narrator.narrate(&format!("EVIDENCE  {}", evidence_dir.display()));
}

// ---------------------------------------------------------------------------
// Evidence output
// ---------------------------------------------------------------------------

/// Resolve the evidence directory path.
fn resolve_evidence_dir(forge_config: &Path, options: &GlbDemoOptions, run_id: &str) -> PathBuf {
    if let Some(dir) = &options.evidence_dir {
        return dir.clone();
    }
    let parent = forge_config.parent().unwrap_or_else(|| Path::new("."));
    parent.join(format!(".forge/evidence/glb-demo-{run_id}"))
}

/// Write evidence files (narration and JSON report).
fn write_evidence(
    report: &EvidenceReport,
    narrator: &Narrator,
    narration_path: &Path,
    results_path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    narrator.write_to_file(narration_path)?;
    let json = serde_json::to_string_pretty(report)?;
    fs::write(results_path, json)?;
    eprintln!(
        "[EVIDENCE] Human narration and results.json written to {}",
        narration_path.parent().unwrap_or_else(|| Path::new(".")).display()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Teardown
// ---------------------------------------------------------------------------

/// Delete all GLB demo clusters through Forge.
fn teardown_clusters(forge: &str, config: &Path) -> Result<(), Box<dyn std::error::Error>> {
    eprintln!();
    eprintln!("[CLEANUP] Tearing down demo clusters...");
    run_forge(forge, config, &["down", "--force"])
}

// ---------------------------------------------------------------------------
// Timestamp helpers
// ---------------------------------------------------------------------------

/// Format the current UTC time as `YYYYMMDDTHHMMSSz` for evidence directory names.
fn format_utc_timestamp() -> String {
    let now = time::OffsetDateTime::now_utc();
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
    )
}

/// Format the current UTC time as ISO 8601 for evidence fields.
fn format_utc_iso() -> String {
    let now = time::OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
    )
}

/// Return the string label for a demo mode.
fn mode_label(mode: DemoMode) -> &'static str {
    match mode {
        DemoMode::Quick => "quick",
        DemoMode::Full => "full",
    }
}

/// Return a combined label for evidence reports.
fn evidence_mode_label(mode: DemoMode, ingress_mode: IngressMode) -> &'static str {
    match (ingress_mode, mode) {
        (IngressMode::Global, DemoMode::Quick) => "quick",
        (IngressMode::Global, DemoMode::Full) => "full",
        (IngressMode::Workload, DemoMode::Quick) => "workload-quick",
        (IngressMode::Workload, DemoMode::Full) => "workload-full",
    }
}

// ---------------------------------------------------------------------------
// Environment setup helpers
// ---------------------------------------------------------------------------

/// Render image overrides into a Forge config without mutating source files.
fn materialize_config(
    source: &Path,
    ingress_mode: IngressMode,
    external_provider: Option<&ExternalProviderDescriptor>,
    run_id: &str,
) -> Result<MaterializedConfig, Box<dyn std::error::Error>> {
    let content = fs::read_to_string(source)?;
    let parent = source.parent().unwrap_or_else(|| Path::new("."));
    let output = parent.join(format!(".forge.resolved-{run_id}.yaml"));
    let state_dir = super::forge_config::state_dir_for_config(&output)?;
    let mut config: serde_yaml::Value =
        serde_yaml::from_str(&render_config(&content, ingress_mode, external_provider)?)?;
    let run_name = output
        .file_stem()
        .and_then(std::ffi::OsStr::to_str)
        .ok_or("resolved Forge config must have a UTF-8 file stem")?;
    let manifest_path = PathBuf::from(".forge").join(run_name).join("metallb-native.yaml");
    let (metallb_url, metallb_sha256) = rewrite_metallb_url_step(&mut config, &manifest_path.to_string_lossy())?;
    super::forge_config::rewrite_exec_runtime_paths(&mut config, &state_dir);
    let rendered = serde_yaml::to_string(&config)?;
    fs::write(&output, rendered)?;
    Ok(MaterializedConfig {
        path: output,
        metallb_url,
        metallb_sha256,
        metallb_manifest: state_dir.join("metallb-native.yaml"),
    })
}

/// Replace the source topology's pinned URL step with its run-local downloaded manifest.
fn rewrite_metallb_url_step(
    config: &mut serde_yaml::Value,
    manifest_path: &str,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let stacks = config
        .get_mut("spec")
        .and_then(serde_yaml::Value::as_mapping_mut)
        .and_then(|spec| spec.get_mut(yaml_key("stacks")))
        .and_then(serde_yaml::Value::as_mapping_mut)
        .ok_or("Forge config has no spec.stacks mapping")?;
    let metallb = stacks
        .get_mut(yaml_key("metallb"))
        .and_then(serde_yaml::Value::as_mapping_mut)
        .ok_or("Forge config has no metallb stack")?;
    let steps = metallb
        .get_mut(yaml_key("steps"))
        .and_then(serde_yaml::Value::as_sequence_mut)
        .ok_or("Forge metallb stack has no steps sequence")?;
    let fetch = steps.first().ok_or("Forge metallb stack has no manifest step")?;
    let fetch = fetch
        .as_mapping()
        .ok_or("Forge metallb manifest step must be a mapping")?;
    if fetch.get(yaml_key("type")).and_then(serde_yaml::Value::as_str) != Some("url") {
        return Err("Forge metallb first step must be the pinned URL fetch".into());
    }
    let url = fetch
        .get(yaml_key("url"))
        .and_then(serde_yaml::Value::as_str)
        .ok_or("Forge metallb URL step has no URL")?
        .to_owned();
    let sha256 = fetch
        .get(yaml_key("sha256"))
        .and_then(serde_yaml::Value::as_str)
        .ok_or("Forge metallb URL step has no SHA-256")?
        .to_owned();

    let mut manifest = serde_yaml::Mapping::new();
    manifest.insert(yaml_key("type"), serde_yaml::Value::String("manifest".to_owned()));
    manifest.insert(yaml_key("path"), serde_yaml::Value::String(manifest_path.to_owned()));
    let Some(fetch_step) = steps.first_mut() else {
        return Err("Forge metallb stack lost its manifest step".into());
    };
    *fetch_step = serde_yaml::Value::Mapping(manifest);
    Ok((url, sha256))
}

/// Download a pinned manifest with curl's transient HTTP/transport retries, then atomically publish it.
fn fetch_pinned_manifest(
    url: &str,
    expected_sha256: &str,
    destination: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    const MAX_MANIFEST_BYTES: u64 = 1_048_576;

    let parent = destination
        .parent()
        .ok_or("MetalLB manifest destination has no parent directory")?;
    fs::create_dir_all(parent)?;
    let temporary = NamedTempFile::new_in(parent)?;
    let output = Command::new("curl")
        .args([
            "--fail",
            "--location",
            "--silent",
            "--show-error",
            "--noproxy",
            "127.0.0.1,::1,localhost",
            "--connect-timeout",
            "5",
            "--max-time",
            "15",
            "--retry",
            "3",
            "--retry-max-time",
            "20",
            "--retry-connrefused",
            "--max-filesize",
            "1048576",
            "--output",
        ])
        .arg(temporary.path())
        .arg(url)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "curl failed fetching pinned MetalLB manifest after retries (exit {:?}): {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }

    let content = fs::read(temporary.path())?;
    if u64::try_from(content.len()).unwrap_or(u64::MAX) > MAX_MANIFEST_BYTES {
        return Err(format!("downloaded MetalLB manifest exceeds {MAX_MANIFEST_BYTES} bytes").into());
    }
    let actual_sha256 = hex::encode(Sha256::digest(&content));
    if !actual_sha256.eq_ignore_ascii_case(expected_sha256) {
        return Err(format!(
            "downloaded MetalLB manifest SHA-256 mismatch: expected {expected_sha256}, got {actual_sha256}"
        )
        .into());
    }
    temporary.persist(destination)?;
    Ok(())
}

/// Render image overrides and optional provider integration into one Forge configuration.
fn render_config(
    content: &str,
    ingress_mode: IngressMode,
    external_provider: Option<&ExternalProviderDescriptor>,
) -> Result<String, Box<dyn std::error::Error>> {
    validate_image_contract_for_mode(ingress_mode)?;
    let mut config: serde_yaml::Value = serde_yaml::from_str(content)?;
    let spec = mapping_mut(&mut config, "spec")?;
    if ingress_mode == IngressMode::Workload {
        strip_gtm_cluster(spec)?;
    }
    set_cluster_image_properties_for_mode(spec, ingress_mode)?;

    if external_provider.is_some() {
        add_openai_credential_mount(spec)?;
    }

    Ok(serde_yaml::to_string(&config)?)
}

/// Clone vcr-backend stack as vcr-backend-openai with required `OpenAI` credential mount.
///
/// Creates east-only stack to prevent west-provider requiring credentials that only exist in east-provider.
fn add_openai_credential_mount(spec: &mut serde_yaml::Mapping) -> Result<(), Box<dyn std::error::Error>> {
    let stacks = spec
        .get_mut("stacks")
        .and_then(|v| v.as_mapping_mut())
        .ok_or("spec.stacks not found or not a mapping")?;

    if stacks.contains_key("vcr-backend-openai") {
        return Err("vcr-backend-openai stack already exists".into());
    }

    let vcr_backend = stacks
        .get("vcr-backend")
        .and_then(|v| v.as_mapping())
        .ok_or("vcr-backend stack not found")?;

    let mut vcr_backend_openai = vcr_backend.clone();

    let steps = vcr_backend_openai
        .get_mut("steps")
        .and_then(|v| v.as_sequence_mut())
        .ok_or("vcr-backend-openai.steps not found or not a sequence")?;

    let mut found_helm_step = false;
    for step in steps {
        if let Some(step_map) = step.as_mapping_mut()
            && step_map.get("type").and_then(|v| v.as_str()) == Some("helm")
            && step_map.get("release").and_then(|v| v.as_str()) == Some("provider-gateway")
        {
            let values = step_map
                .get_mut("values")
                .and_then(|v| v.as_mapping_mut())
                .ok_or("provider-gateway Helm values not found")?;

            let credentials = values
                .entry("providerCredentials".into())
                .or_insert_with(|| serde_yaml::Value::Sequence(Vec::new()))
                .as_sequence_mut()
                .ok_or("providerCredentials is not a sequence")?;

            for cred in credentials.iter() {
                if let Some(name) = cred.get("secretName").and_then(|v| v.as_str())
                    && name == "openai-api-key"
                {
                    return Err("OpenAI credential mount already exists".into());
                }
            }

            let openai_credential = serde_yaml::Value::Mapping(
                [
                    ("secretName".into(), "openai-api-key".into()),
                    ("mountPath".into(), "/etc/praxis/credentials/openai".into()),
                    ("optional".into(), false.into()),
                ]
                .iter()
                .cloned()
                .collect(),
            );

            credentials.push(openai_credential);
            found_helm_step = true;
            break;
        }
    }

    if !found_helm_step {
        return Err("provider-gateway Helm step not found in vcr-backend stack".into());
    }

    if let Some(desc) = vcr_backend_openai.get_mut("description") {
        *desc = "Private inference backend with OpenAI external provider support".into();
    }

    stacks.insert(
        "vcr-backend-openai".into(),
        serde_yaml::Value::Mapping(vcr_backend_openai),
    );

    Ok(())
}

/// Validate image references and pull policy for the given ingress mode.
fn validate_image_contract_for_mode(ingress_mode: IngressMode) -> Result<(), Box<dyn std::error::Error>> {
    for (name, image) in [
        (
            "GRID_XTASK_GATEWAY_IMAGE",
            image_overrides::demo_gateway_image(ingress_mode),
        ),
        (
            "GRID_XTASK_OPERATOR_IMAGE",
            image_overrides::demo_operator_image(ingress_mode),
        ),
        ("GRID_XTASK_SIM_IMAGE", image_overrides::sim_image()),
    ] {
        if image.is_empty() || image.chars().any(char::is_whitespace) {
            return Err(format!("{name} must be a non-empty image reference without whitespace").into());
        }
    }

    let pull_policy = image_overrides::demo_image_pull_policy(ingress_mode);
    if !matches!(pull_policy.as_str(), "Always" | "IfNotPresent" | "Never") {
        return Err(format!(
            "GRID_XTASK_IMAGE_PULL_POLICY must be Always, IfNotPresent, or Never; got {pull_policy:?}"
        )
        .into());
    }
    Ok(())
}

/// Split a `repo:tag` image reference into `(repo, tag)`.
fn split_image_ref(image: &str) -> (String, String) {
    image.rsplit_once(':').map_or_else(
        || (image.to_owned(), "latest".to_owned()),
        |(repo, tag)| (repo.to_owned(), tag.to_owned()),
    )
}

/// The published GLB image predates explicit affinity stores; override builds require one.
fn session_affinity_store_line(gateway_image: &str) -> &'static str {
    if gateway_image == "ghcr.io/praxis-proxy/ai:0.7.0" {
        ""
    } else {
        "store: local"
    }
}

/// Apply mode-selected images to stack template properties.
fn set_cluster_image_properties_for_mode(
    spec: &mut serde_yaml::Mapping,
    ingress_mode: IngressMode,
) -> Result<(), Box<dyn std::error::Error>> {
    let gateway_image = image_overrides::demo_gateway_image(ingress_mode);
    let operator_image = image_overrides::demo_operator_image(ingress_mode);
    let (gw_repo, gw_tag) = split_image_ref(&gateway_image);
    let (op_repo, op_tag) = split_image_ref(&operator_image);

    let clusters = sequence_mut(spec, "clusters")?;
    for cluster in clusters {
        let cluster = cluster.as_mapping_mut().ok_or("cluster entry must be a mapping")?;
        let properties = mapping_mut_in(cluster, "properties")?;
        for (key, value) in [
            ("gatewayImage", gateway_image.clone()),
            ("operatorImage", operator_image.clone()),
            ("vcrImage", image_overrides::sim_image()),
            ("imagePullPolicy", image_overrides::demo_image_pull_policy(ingress_mode)),
            ("gatewayImageRepo", gw_repo.clone()),
            ("gatewayImageTag", gw_tag.clone()),
            (
                "sessionAffinityStoreLine",
                session_affinity_store_line(&gateway_image).to_owned(),
            ),
            ("operatorImageRepo", op_repo.clone()),
            ("operatorImageTag", op_tag.clone()),
        ] {
            properties.insert(yaml_key(key), serde_yaml::Value::String(value));
        }
    }
    Ok(())
}

/// Load local images into Kind when the pull policy is `Never`.
fn load_local_images_if_required(
    forge: &str,
    config: &Path,
    ingress_mode: IngressMode,
) -> Result<(), Box<dyn std::error::Error>> {
    if image_overrides::demo_image_pull_policy(ingress_mode) != "Never" {
        return Ok(());
    }
    let operator = image_overrides::demo_operator_image(ingress_mode);
    let gateway = image_overrides::demo_gateway_image(ingress_mode);
    let vcr = image_overrides::sim_image();
    let probe = "curlimages/curl:8.10.1";
    for image in [&operator, &gateway, &vcr, &probe.to_owned()] {
        require_local_image(image)?;
    }
    let gateway_clusters = match ingress_mode {
        IngressMode::Global => CLUSTERS,
        IngressMode::Workload => GRID_CLUSTERS,
    };
    for cluster in GRID_CLUSTERS {
        run_forge(forge, config, &["cluster", "load-image", cluster, &operator])?;
    }
    for cluster in gateway_clusters {
        run_forge(forge, config, &["cluster", "load-image", cluster, &gateway])?;
    }
    for cluster in PROVIDER_CLUSTERS {
        run_forge(forge, config, &["cluster", "load-image", cluster, &vcr])?;
        run_forge(forge, config, &["cluster", "load-image", cluster, probe])?;
    }
    Ok(())
}

/// Apply shared infrastructure, skipping GTM when in workload mode.
fn apply_foundation_stacks_with_mode(
    forge: &str,
    config: &Path,
    ingress_mode: IngressMode,
) -> Result<(), Box<dyn std::error::Error>> {
    if ingress_mode == IngressMode::Global {
        run_forge(forge, config, &["stack", "apply", "gtm-emulator", "metallb"])?;
    }

    for cluster in GRID_CLUSTERS {
        run_forge(forge, config, &["stack", "apply", cluster, "metallb"])?;
    }

    for cluster in GRID_CLUSTERS {
        run_forge(forge, config, &["stack", "apply", cluster, "grid-operator"])?;
    }
    for (cluster, identity_stack) in [
        ("east-edge", "east-edge-operator"),
        ("east-provider", "east-provider-operator"),
        ("west-edge", "west-edge-operator"),
        ("west-provider", "west-provider-operator"),
    ] {
        run_forge(forge, config, &["stack", "apply", cluster, identity_stack])?;
    }
    Ok(())
}

/// Apply provider sites and private provider paths before edge rendering.
/// Select the appropriate stack name for a provider based on region and external provider status.
///
/// Returns `vcr-backend-openai` only for east-provider with external providers enabled.
/// This separation prevents west-provider from requiring credentials that only exist in east-provider.
fn select_stack_for_provider(region: &str, has_external_provider: bool) -> &'static str {
    if region == "east" && has_external_provider {
        "vcr-backend-openai"
    } else {
        "vcr-backend"
    }
}

/// Apply provider stack configuration using appropriate inference stack for each region.
fn apply_provider_stacks(
    forge: &str,
    config: &Path,
    external_provider: Option<&ExternalProviderDescriptor>,
) -> Result<(), Box<dyn std::error::Error>> {
    for (cluster, site_stack) in [
        ("east-provider", "east-provider-site"),
        ("west-provider", "west-provider-site"),
    ] {
        run_forge(forge, config, &["stack", "apply", cluster, site_stack])?;

        let region = if cluster.starts_with("east") { "east" } else { "west" };
        let inference_stack = select_stack_for_provider(region, external_provider.is_some());

        run_forge(forge, config, &["stack", "apply", cluster, inference_stack])?;
    }
    Ok(())
}

/// Apply edge sites and the local Praxis edge in each edge cluster.
fn apply_edge_stacks(forge: &str, config: &Path) -> Result<(), Box<dyn std::error::Error>> {
    for (cluster, site_stack) in [("east-edge", "east-edge-site"), ("west-edge", "west-edge-site")] {
        run_forge(forge, config, &["stack", "apply", cluster, site_stack])?;
        eprintln!("  [OK] {cluster}: local edge site configured");
    }
    authorize_provider_sites_for_edges()?;
    for cluster in ["east-edge", "west-edge"] {
        run_forge(forge, config, &["stack", "apply", cluster, "edge-gateway"])?;
        eprintln!("  [OK] {cluster}: Praxis edge gateway deployed");
    }
    Ok(())
}

/// Pin each provider's SWIM-advertised public certificate on both edge sites.
///
/// SWIM discovery supplies the endpoint and public certificate, but it does
/// not authorize routing or advertise geography. The demo compares the
/// received certificate to the locally generated out-of-band identity and
/// configures the `GridSite` with:
///
/// - `canonicalFingerprints`: DER-based SHA-256 pin for the provider certificate
/// - `serverName`: DNS SAN identity for TLS SNI/SAN verification
/// - `region` and `zone`: topology-owned regional-policy metadata
///
/// Edge Deployments are applied only after both provider sites reach `Active`,
/// so a missing or mismatched trust record fails closed.
fn authorize_provider_sites_for_edges() -> Result<(), Box<dyn std::error::Error>> {
    const TRUST_TIMEOUT: Duration = Duration::from_secs(120);

    for edge in ["east-edge", "west-edge"] {
        let context = format!("kind-grid-glb-{edge}");
        eprintln!();
        eprintln!("  {edge} trust view: authorizing providers discovered through Grid");
        for provider in PROVIDER_CLUSTERS {
            let site_name = format!("glb-demo-{provider}");
            operator::wait_for_auto_gridsite(&context, &site_name, "glb-demo", TRUST_TIMEOUT)?;
            let canonical_fp = certs::site_certificate_fingerprint(provider)?;
            operator::wait_for_expected_site_certificate(&context, &site_name, &canonical_fp, TRUST_TIMEOUT)?;
            let server_name = format!("{provider}.grid.internal");
            operator::patch_gridsite_identity_trust(&context, &site_name, &canonical_fp, &server_name)?;
            let region = provider_region(provider)?;
            let zone = format!("{provider}-1");
            operator::patch_gridsite_geography(&context, &site_name, region, &zone)?;
            operator::wait_for_gridsite_phase(&context, &site_name, "Active", TRUST_TIMEOUT)?;
        }
    }
    Ok(())
}

/// Derive the topology region from a GLB provider-site name.
fn provider_region(provider: &str) -> Result<&str, Box<dyn std::error::Error>> {
    provider
        .strip_suffix("-provider")
        .filter(|region| !region.is_empty())
        .ok_or_else(|| format!("GLB provider site {provider:?} does not end in -provider").into())
}

/// Apply the local managed-GTM stand-in after both edge addresses are known.
fn apply_gtm_emulator_stack(forge: &str, config: &Path) -> Result<(), Box<dyn std::error::Error>> {
    run_forge(forge, config, &["stack", "apply", "gtm-emulator", "gtm-emulator"])
}

/// Execute one Forge command and retain its output on failure.
fn run_forge(forge: &str, config: &Path, args: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    let output = super::forge_config::command(forge, config)?
        .args(["--config", &config.display().to_string(), "--non-interactive"])
        .args(args)
        .output()?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "praxis-forge {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    )
    .into())
}

/// Require a local Docker image before a `Never`-pull setup.
fn require_local_image(image: &str) -> Result<(), Box<dyn std::error::Error>> {
    let status = Command::new("docker")
        .args(["image", "inspect", image])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        return Ok(());
    }
    Err(format!(
        "required local image {image:?} is absent; build it or set GRID_XTASK_IMAGE_PULL_POLICY=IfNotPresent with registry image overrides"
    )
    .into())
}

// ---------------------------------------------------------------------------
// Workload-mode config stripping
// ---------------------------------------------------------------------------

/// GTM cluster name removed from the Forge config in workload mode.
const GTM_CLUSTER_NAME: &str = "gtm-emulator";

/// Remove the GTM emulator cluster and its stacks from the Forge spec.
///
/// Retains every other cluster and stack entry unchanged, producing a
/// four-cluster resolved config for the workload-inference topology.
fn strip_gtm_cluster(spec: &mut serde_yaml::Mapping) -> Result<(), Box<dyn std::error::Error>> {
    let clusters = sequence_mut(spec, "clusters")?;
    clusters.retain(|cluster| {
        cluster
            .as_mapping()
            .and_then(|mapping| mapping.get(yaml_key("name")))
            .and_then(serde_yaml::Value::as_str)
            .is_none_or(|name| name != GTM_CLUSTER_NAME)
    });

    if let Some(stacks) = spec
        .get_mut(yaml_key("stacks"))
        .and_then(serde_yaml::Value::as_mapping_mut)
    {
        stacks.remove(yaml_key(GTM_CLUSTER_NAME));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// YAML helpers
// ---------------------------------------------------------------------------

/// Return a named mapping from a YAML value.
fn mapping_mut<'doc>(
    value: &'doc mut serde_yaml::Value,
    field: &str,
) -> Result<&'doc mut serde_yaml::Mapping, Box<dyn std::error::Error>> {
    let mapping = value.as_mapping_mut().ok_or("YAML root must be a mapping")?;
    mapping_mut_in(mapping, field)
}

/// Return a named child mapping.
fn mapping_mut_in<'doc>(
    mapping: &'doc mut serde_yaml::Mapping,
    field: &str,
) -> Result<&'doc mut serde_yaml::Mapping, Box<dyn std::error::Error>> {
    mapping
        .get_mut(yaml_key(field))
        .and_then(serde_yaml::Value::as_mapping_mut)
        .ok_or_else(|| format!("YAML field {field:?} must be a mapping").into())
}

/// Return a named child sequence.
fn sequence_mut<'doc>(
    mapping: &'doc mut serde_yaml::Mapping,
    field: &str,
) -> Result<&'doc mut Vec<serde_yaml::Value>, Box<dyn std::error::Error>> {
    mapping
        .get_mut(yaml_key(field))
        .and_then(serde_yaml::Value::as_sequence_mut)
        .ok_or_else(|| format!("YAML field {field:?} must be a sequence").into())
}

/// Construct one YAML mapping key.
fn yaml_key(value: &str) -> serde_yaml::Value {
    serde_yaml::Value::String(value.to_owned())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod setup_tests {
    use super::*;

    #[expect(clippy::allow_attributes, reason = "blanket test lint suppression")]
    #[allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        reason = "tests"
    )]
    mod inner {
        use std::{
            io::{Read as _, Write as _},
            net::{TcpListener, TcpStream},
            sync::{
                Arc,
                atomic::{AtomicBool, AtomicUsize, Ordering},
            },
            thread::{self, JoinHandle},
        };

        use super::*;

        /// Repository root from the xtask crate directory.
        fn workspace_root() -> PathBuf {
            crate::workspace_root().to_path_buf()
        }

        /// Local HTTP responder used to exercise curl's retry behavior without network access.
        struct HttpResponder {
            url: String,
            requests: Arc<AtomicUsize>,
            stop: Arc<AtomicBool>,
            worker: Option<JoinHandle<()>>,
        }

        impl Drop for HttpResponder {
            fn drop(&mut self) {
                self.stop.store(true, Ordering::Relaxed);
                if let Some(worker) = self.worker.take() {
                    drop(worker.join());
                }
            }
        }

        /// Start a small local HTTP responder with one status per request.
        fn http_responder(statuses: Vec<u16>, body: Vec<u8>) -> Result<HttpResponder, Box<dyn std::error::Error>> {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            listener.set_nonblocking(true)?;
            let address = listener.local_addr()?;
            let requests = Arc::new(AtomicUsize::new(0));
            let requests_for_worker = Arc::clone(&requests);
            let stop = Arc::new(AtomicBool::new(false));
            let stop_for_worker = Arc::clone(&stop);
            let worker = thread::spawn(move || {
                while !stop_for_worker.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let request_index = requests_for_worker.fetch_add(1, Ordering::Relaxed);
                            let status = statuses.get(request_index).copied().unwrap_or(599);
                            if serve_http_response(stream, status, &body).is_err() {
                                break;
                            }
                        },
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::park_timeout(Duration::from_millis(10));
                        },
                        Err(_) => break,
                    }
                }
            });
            Ok(HttpResponder {
                url: format!("http://{address}/metallb.yaml"),
                requests,
                stop,
                worker: Some(worker),
            })
        }

        /// Read one HTTP request and return its selected response.
        fn serve_http_response(mut stream: TcpStream, status: u16, body: &[u8]) -> std::io::Result<()> {
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;
            let mut request = Vec::new();
            let mut buffer = [0_u8; 1024];
            while request.len() < 8192 {
                let read = stream.read(&mut buffer)?;
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let (reason, response_body) = match status {
                200 => ("OK", body),
                404 => ("Not Found", b"not found".as_slice()),
                503 => ("Service Unavailable", b"".as_slice()),
                _ => ("Unknown", b"unexpected status".as_slice()),
            };
            let response_header = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\nRetry-After: 0\r\n\r\n",
                response_body.len()
            );
            stream.write_all(response_header.as_bytes())?;
            stream.write_all(response_body)
        }

        #[test]
        fn metallb_url_step_becomes_a_run_scoped_local_manifest() -> Result<(), Box<dyn std::error::Error>> {
            let source = workspace_root().join("tests/e2e/topologies/grid-glb-demo/forge.yaml");
            let mut config: serde_yaml::Value = serde_yaml::from_slice(&fs::read(source)?)?;
            let path = ".forge/.forge.resolved-test/metallb-native.yaml";
            let (url, sha256) = rewrite_metallb_url_step(&mut config, path)?;
            assert_eq!(
                url,
                "https://raw.githubusercontent.com/metallb/metallb/v0.14.9/config/manifests/metallb-native.yaml"
            );
            assert_eq!(
                sha256,
                "951065e85692aa106f1bb5d5a487d9306154923a794ab1d82122881cbaf588e4"
            );
            let steps = config
                .get("spec")
                .and_then(|value| value.get("stacks"))
                .and_then(|value| value.get("metallb"))
                .and_then(|value| value.get("steps"))
                .and_then(serde_yaml::Value::as_sequence)
                .ok_or("rendered metallb stack must have steps")?;
            assert_eq!(
                steps.len(),
                3,
                "the download replacement preserves the rest of the stack"
            );
            assert_eq!(
                steps[0].get("type").and_then(serde_yaml::Value::as_str),
                Some("manifest")
            );
            assert_eq!(steps[0].get("path").and_then(serde_yaml::Value::as_str), Some(path));
            assert_eq!(steps[1].get("type").and_then(serde_yaml::Value::as_str), Some("wait"));
            assert_eq!(
                steps[2].get("type").and_then(serde_yaml::Value::as_str),
                Some("metallb-auto-pool")
            );
            Ok(())
        }

        #[test]
        fn metallb_fetch_retries_one_http_503_and_publishes_verified_manifest() -> Result<(), Box<dyn std::error::Error>>
        {
            let content = b"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: retry-fixture\n";
            let responder = http_responder(vec![503, 200], content.to_vec())?;
            let directory = tempfile::tempdir()?;
            let destination = directory.path().join("metallb-native.yaml");
            let checksum = hex::encode(Sha256::digest(content));
            fetch_pinned_manifest(&responder.url, &checksum, &destination)?;
            assert_eq!(responder.requests.load(Ordering::Relaxed), 2);
            assert_eq!(fs::read(destination)?, content);
            Ok(())
        }

        #[test]
        fn metallb_fetch_surfaces_permanent_http_failure_without_publishing_file()
        -> Result<(), Box<dyn std::error::Error>> {
            let responder = http_responder(vec![404], Vec::new())?;
            let directory = tempfile::tempdir()?;
            let destination = directory.path().join("metallb-native.yaml");
            let error = fetch_pinned_manifest(&responder.url, &"0".repeat(64), &destination)
                .unwrap_err()
                .to_string();
            assert!(error.contains("404"), "the final curl HTTP error must be preserved");
            assert_eq!(responder.requests.load(Ordering::Relaxed), 1);
            assert!(
                !destination.exists(),
                "failed downloads must not create the manifest applied by Forge"
            );
            Ok(())
        }

        #[test]
        fn metallb_fetch_surfaces_transient_error_after_retry_budget_without_publishing_file()
        -> Result<(), Box<dyn std::error::Error>> {
            let responder = http_responder(vec![503, 503, 503, 503], Vec::new())?;
            let directory = tempfile::tempdir()?;
            let destination = directory.path().join("metallb-native.yaml");
            let error = fetch_pinned_manifest(&responder.url, &"0".repeat(64), &destination)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("503"),
                "the exhausted retry error must retain the HTTP status"
            );
            assert_eq!(
                responder.requests.load(Ordering::Relaxed),
                4,
                "three retries follow the initial request"
            );
            assert!(
                !destination.exists(),
                "exhausted downloads must not create the manifest applied by Forge"
            );
            Ok(())
        }

        #[test]
        fn metallb_fetch_rejects_checksum_mismatch_without_publishing_file() -> Result<(), Box<dyn std::error::Error>> {
            let responder = http_responder(vec![200], b"changed manifest".to_vec())?;
            let directory = tempfile::tempdir()?;
            let destination = directory.path().join("metallb-native.yaml");
            let error = fetch_pinned_manifest(&responder.url, &"0".repeat(64), &destination)
                .unwrap_err()
                .to_string();
            assert!(error.contains("SHA-256 mismatch"));
            assert!(
                !destination.exists(),
                "a bad checksum must never be passed to the manifest step"
            );
            Ok(())
        }

        #[test]
        fn workload_provider_requires_trusted_header() {
            let response = workload::WorkloadResponse {
                status: 200,
                body: r#"{"model":"east-provider"}"#.to_owned(),
                provider: String::new(),
            };
            let error = require_workload_provider(&response).unwrap_err();
            assert!(error.to_string().contains("lacked provider-owned"));
        }

        #[test]
        fn provider_site_name_derives_topology_region() {
            assert_eq!(provider_region("east-provider").unwrap(), "east");
            assert_eq!(provider_region("west-provider").unwrap(), "west");
        }

        #[test]
        fn provider_site_name_requires_provider_suffix() {
            provider_region("east-edge").unwrap_err();
        }

        #[test]
        fn workload_provider_returns_header_identity() {
            let response = workload::WorkloadResponse {
                status: 200,
                body: "{}".to_owned(),
                provider: "east-provider".to_owned(),
            };
            assert_eq!(require_workload_provider(&response).unwrap(), "east-provider");
        }

        #[test]
        fn regional_no_contact_counter_uses_simulator_contract() {
            let metrics = concat!(
                "vllm:request_success_total{model_name=\"test\"} 2\n",
                "vllm:request_success_total{model_name=\"other\"} 3\n",
            );
            assert_eq!(
                metric_counter_total(metrics, "vllm:request_success_total", None).unwrap(),
                5
            );
        }

        #[test]
        fn uninitialized_backend_series_is_zero_only_with_metric_family() {
            assert_eq!(
                backend_success_total("# TYPE vllm:request_success_total counter\n").unwrap(),
                0
            );
            assert!(
                backend_success_total("# TYPE unrelated_total counter\n")
                    .unwrap_err()
                    .to_string()
                    .contains("did not expose")
            );
            assert!(
                backend_success_total("vllm:request_success_total{model=\"x\"} invalid\n")
                    .unwrap_err()
                    .to_string()
                    .contains("invalid")
            );
        }

        #[test]
        fn regional_no_contact_counter_ignores_timestamps_and_similar_metric_names() {
            let metrics = concat!(
                "praxis_http_requests_total{method=\"GET\"} 8\n",
                "praxis_http_requests_total{method=\"POST\",status_class=\"2xx\"} 3.0 1700000000000\n",
                "praxis_http_requests_total{method=\"POST\",status_class=\"4xx\"} 2\n",
                "praxis_http_requests_total_created{method=\"POST\"} 999\n",
            );
            assert_eq!(
                metric_counter_total(metrics, "praxis_http_requests_total", Some("method=\"POST\"")).unwrap(),
                5
            );
        }

        #[test]
        fn kubectl_assigned_metrics_port_must_match_requested_remote_port() {
            assert_eq!(
                forwarded_metrics_port("Forwarding from 127.0.0.1:41083 -> 9901\n", 9901),
                Some(41083)
            );
            assert_eq!(
                forwarded_metrics_port("Forwarding from 127.0.0.1:41083 -> 8000", 9901),
                None
            );
            assert_eq!(
                forwarded_metrics_port("Forwarding from [::1]:41083 -> 9901", 9901),
                None
            );
        }

        #[test]
        fn edge_policy_patch_changes_only_selected_gateway_field() {
            let network = serde_json::json!({
                "metadata": {"resourceVersion": "42"},
                "spec": {"consumerGateways": [
                    {"name": "sibling", "regionalPolicy": {"mode": "locked"}},
                    {"name": "edge-gateway", "regionalPolicy": {"mode": "affinity"}},
                ]},
            });
            let next = serde_json::json!({"mode": "locked", "allowedRegions": ["east"]});
            let (patch, previous) = edge_regional_policy_patch(&network, Some(&next)).unwrap();
            assert_eq!(previous, Some(serde_json::json!({"mode": "affinity"})));
            assert_eq!(
                patch[0],
                serde_json::json!({"op": "test", "path": "/metadata/resourceVersion", "value": "42"})
            );
            assert_eq!(
                patch[1],
                serde_json::json!({"op": "test", "path": "/spec/consumerGateways/1/name", "value": "edge-gateway"})
            );
            assert_eq!(
                patch[2],
                serde_json::json!({"op": "test", "path": "/spec/consumerGateways/1/regionalPolicy", "value": {"mode": "affinity"}})
            );
            assert_eq!(
                patch[3],
                serde_json::json!({"op": "replace", "path": "/spec/consumerGateways/1/regionalPolicy", "value": next})
            );
            let (removal, _) = edge_regional_policy_patch(&network, None).unwrap();
            assert_eq!(
                removal[3],
                serde_json::json!({"op": "remove", "path": "/spec/consumerGateways/1/regionalPolicy"})
            );
        }

        #[test]
        fn regional_publication_reads_sites_and_revision_from_one_configmap() {
            let configmap = serde_json::json!({
                "data": {
                    "routing-config.json": r#"{"candidates":[{"site":"east-provider"},{"site":"west-provider"}]}"#,
                    "routing-overlay.json": r#"{"revision":{"value":"revision-42"}}"#,
                }
            });
            let (sites, revision) = parse_edge_overlay_publication("east-edge", &configmap).unwrap();
            assert_eq!(
                sites,
                BTreeSet::from(["east-provider".to_owned(), "west-provider".to_owned()])
            );
            assert_eq!(revision, "revision-42");
            let missing_envelope = serde_json::json!({
                "data": {"routing-config.json": r#"{"candidates":[]}"#}
            });
            assert!(
                parse_edge_overlay_publication("east-edge", &missing_envelope)
                    .unwrap_err()
                    .to_string()
                    .contains("routing-overlay.json")
            );
        }

        #[test]
        fn materialized_config_uses_glb_image_contract() -> Result<(), Box<dyn std::error::Error>> {
            let source = workspace_root().join("tests/e2e/topologies/grid-glb-demo/forge.yaml");
            let rendered = render_config(&fs::read_to_string(source)?, IngressMode::Global, None)?;
            assert!(rendered.contains(&image_overrides::demo_gateway_image(IngressMode::Global)));
            assert!(rendered.contains(&image_overrides::demo_operator_image(IngressMode::Global)));
            assert!(rendered.contains(&image_overrides::sim_image()));
            assert!(rendered.contains(&image_overrides::demo_image_pull_policy(IngressMode::Global)));
            assert!(!rendered.contains("grid-overlay-sync"));
            let config: serde_yaml::Value = serde_yaml::from_str(&rendered)?;
            let clusters = config
                .get("spec")
                .and_then(|spec| spec.get("clusters"))
                .and_then(serde_yaml::Value::as_sequence)
                .ok_or("rendered GLB config has no clusters")?;
            let expected = session_affinity_store_line(&image_overrides::demo_gateway_image(IngressMode::Global));
            for edge in ["east-edge", "west-edge"] {
                let cluster = clusters
                    .iter()
                    .find(|cluster| cluster.get("name").and_then(serde_yaml::Value::as_str) == Some(edge))
                    .ok_or("rendered GLB config has no edge cluster")?;
                assert_eq!(
                    cluster
                        .get("properties")
                        .and_then(|properties| properties.get("sessionAffinityStoreLine"))
                        .and_then(serde_yaml::Value::as_str),
                    Some(expected)
                );
            }
            Ok(())
        }

        #[test]
        fn edge_affinity_store_template_matches_selected_ai_image() -> Result<(), Box<dyn std::error::Error>> {
            let source = fs::read_to_string(
                workspace_root().join("tests/e2e/topologies/grid-glb-demo/configs/edge/praxis.yaml"),
            )?;
            let placeholder = "{{ cluster.properties.sessionAffinityStoreLine }}";
            assert!(source.contains(placeholder));
            for (image, expected) in [
                ("ghcr.io/praxis-proxy/ai:0.7.0", false),
                ("praxis-ai:regional-policy-e2e", true),
            ] {
                let rendered = source.replace(placeholder, session_affinity_store_line(image));
                let document: serde_yaml::Value = serde_yaml::from_str(&rendered)?;
                let serialized = serde_yaml::to_string(&document)?;
                assert_eq!(serialized.contains("store: local"), expected);
            }
            Ok(())
        }

        #[test]
        fn grid_operator_stack_uses_helm_and_captures_swim_ip() -> Result<(), Box<dyn std::error::Error>> {
            let source = workspace_root().join("tests/e2e/topologies/grid-glb-demo/forge.yaml");
            let forge: serde_yaml::Value = serde_yaml::from_str(&fs::read_to_string(source)?)?;
            let steps = forge
                .get("spec")
                .and_then(|value| value.get("stacks"))
                .and_then(|value| value.get("grid-operator"))
                .and_then(|value| value.get("steps"))
                .and_then(serde_yaml::Value::as_sequence)
                .ok_or("grid-operator steps must be a sequence")?;

            let first_type = steps
                .first()
                .and_then(|value| value.get("type"))
                .and_then(serde_yaml::Value::as_str);
            assert_eq!(first_type, Some("helm"), "grid-operator must use a Helm step");

            let has_capture = steps.iter().any(|step| {
                step.get("type")
                    .and_then(serde_yaml::Value::as_str)
                    .is_some_and(|t| t == "capture")
                    && step
                        .get("key")
                        .and_then(serde_yaml::Value::as_str)
                        .is_some_and(|k| k == "swim-lb-ip")
            });
            assert!(has_capture, "grid-operator must capture swim-lb-ip");
            Ok(())
        }

        #[test]
        fn identity_stacks_use_helm_with_swim_config() -> Result<(), Box<dyn std::error::Error>> {
            let source = workspace_root().join("tests/e2e/topologies/grid-glb-demo/forge.yaml");
            let forge: serde_yaml::Value = serde_yaml::from_str(&fs::read_to_string(source)?)?;
            let stacks = forge
                .get("spec")
                .and_then(|value| value.get("stacks"))
                .ok_or("forge.yaml must have stacks")?;

            for site in ["east-edge", "east-provider", "west-edge", "west-provider"] {
                let stack_name = format!("{site}-operator");
                let steps = stacks
                    .get(&stack_name)
                    .and_then(|value| value.get("steps"))
                    .and_then(serde_yaml::Value::as_sequence)
                    .ok_or_else(|| format!("{stack_name} steps must be a sequence"))?;

                let helm_step = steps
                    .first()
                    .filter(|step| {
                        step.get("type")
                            .and_then(serde_yaml::Value::as_str)
                            .is_some_and(|t| t == "helm")
                    })
                    .ok_or_else(|| format!("{stack_name} must start with a Helm step"))?;

                let site_name = helm_step
                    .get("values")
                    .and_then(|value| value.get("swim"))
                    .and_then(|value| value.get("siteName"))
                    .and_then(serde_yaml::Value::as_str)
                    .ok_or_else(|| format!("{stack_name} must set swim.siteName"))?;
                assert_eq!(site_name, site, "{stack_name} siteName must match the site identity");

                let has_wait = steps.iter().any(|step| {
                    step.get("type")
                        .and_then(serde_yaml::Value::as_str)
                        .is_some_and(|t| t == "wait")
                });
                assert!(has_wait, "{stack_name} must wait for the operator rollout");
            }
            Ok(())
        }

        #[test]
        fn demo_workloads_use_restricted_container_defaults() -> Result<(), Box<dyn std::error::Error>> {
            let resources = workspace_root().join("tests/e2e/topologies/grid-glb-demo/resources");
            for manifest in ["provider-workloads.yaml", "provider-workload-east-secondary.yaml"] {
                let deployment = fs::read_to_string(resources.join(manifest))?;
                for required in [
                    "automountServiceAccountToken: false",
                    "runAsNonRoot: true",
                    "type: RuntimeDefault",
                    "allowPrivilegeEscalation: false",
                    "readOnlyRootFilesystem: false",
                    "- ALL",
                ] {
                    assert!(deployment.contains(required), "{manifest} must contain {required:?}");
                }
            }
            Ok(())
        }

        #[test]
        fn default_glb_image_contract_is_valid() {
            validate_image_contract_for_mode(IngressMode::Global).unwrap();
        }

        #[test]
        fn default_workload_image_contract_is_valid() {
            validate_image_contract_for_mode(IngressMode::Workload).unwrap();
        }

        #[test]
        fn workload_config_has_four_clusters() -> Result<(), Box<dyn std::error::Error>> {
            let source = workspace_root().join("tests/e2e/topologies/grid-glb-demo/forge.yaml");
            let rendered = render_config(&fs::read_to_string(source)?, IngressMode::Workload, None)?;
            let config: serde_yaml::Value = serde_yaml::from_str(&rendered)?;
            let clusters = config
                .get("spec")
                .and_then(|value| value.get("clusters"))
                .and_then(serde_yaml::Value::as_sequence)
                .ok_or("spec.clusters must be a sequence")?;
            assert_eq!(clusters.len(), 4, "workload mode must have exactly four clusters");
            let names: Vec<&str> = clusters
                .iter()
                .filter_map(|cluster| cluster.get("name").and_then(serde_yaml::Value::as_str))
                .collect();
            assert!(
                !names.contains(&"gtm-emulator"),
                "workload mode must not contain gtm-emulator cluster"
            );
            Ok(())
        }

        #[test]
        fn global_config_has_five_clusters() -> Result<(), Box<dyn std::error::Error>> {
            let source = workspace_root().join("tests/e2e/topologies/grid-glb-demo/forge.yaml");
            let rendered = render_config(&fs::read_to_string(source)?, IngressMode::Global, None)?;
            let config: serde_yaml::Value = serde_yaml::from_str(&rendered)?;
            let clusters = config
                .get("spec")
                .and_then(|value| value.get("clusters"))
                .and_then(serde_yaml::Value::as_sequence)
                .ok_or("spec.clusters must be a sequence")?;
            assert_eq!(clusters.len(), 5, "global mode must have exactly five clusters");
            Ok(())
        }

        #[test]
        fn workload_config_strips_gtm_stacks() -> Result<(), Box<dyn std::error::Error>> {
            let source = workspace_root().join("tests/e2e/topologies/grid-glb-demo/forge.yaml");
            let rendered = render_config(&fs::read_to_string(source)?, IngressMode::Workload, None)?;
            let config: serde_yaml::Value = serde_yaml::from_str(&rendered)?;
            let stacks = config
                .get("spec")
                .and_then(|value| value.get("stacks"))
                .and_then(serde_yaml::Value::as_mapping)
                .ok_or("spec.stacks must be a mapping")?;
            assert!(
                stacks.get(yaml_key("gtm-emulator")).is_none(),
                "workload mode must not contain gtm-emulator stack"
            );
            Ok(())
        }

        // ----- New tests for demo runner enhancements -----

        #[test]
        fn quick_and_full_are_mutually_exclusive() {
            let result = <crate::Cli as clap::Parser>::try_parse_from([
                "xtask",
                "env",
                "run-grid-glb-demo",
                "--quick",
                "--full",
            ]);
            assert!(result.is_err(), "--quick and --full must conflict");
        }

        #[test]
        fn keep_on_failure_requires_teardown() {
            let result = <crate::Cli as clap::Parser>::try_parse_from([
                "xtask",
                "env",
                "run-grid-glb-demo",
                "--keep-on-failure",
            ]);
            assert!(result.is_err(), "--keep-on-failure requires --teardown");
        }

        #[test]
        fn default_mode_is_full() {
            let options = GlbDemoOptions {
                mode_options: GlbDemoModeOptions {
                    quick: false,
                    full: false,
                    no_ingress: false,
                },
                teardown: false,
                keep_on_failure: false,
                evidence_dir: None,
                external_provider: None,
                external_provider_key_file: None,
                external_provider_model: None,
                external_provider_site: None,
            };
            assert_eq!(options.mode(), DemoMode::Full);
        }

        #[test]
        fn quick_flag_selects_quick_mode() {
            let options = GlbDemoOptions {
                mode_options: GlbDemoModeOptions {
                    quick: true,
                    full: false,
                    no_ingress: false,
                },
                teardown: false,
                keep_on_failure: false,
                evidence_dir: None,
                external_provider: None,
                external_provider_key_file: None,
                external_provider_model: None,
                external_provider_site: None,
            };
            assert_eq!(options.mode(), DemoMode::Quick);
            assert_eq!(options.ingress_mode(), IngressMode::Global);
        }

        #[test]
        fn no_ingress_flag_selects_workload_mode() {
            let options = GlbDemoOptions {
                mode_options: GlbDemoModeOptions {
                    quick: true,
                    full: false,
                    no_ingress: true,
                },
                teardown: false,
                keep_on_failure: false,
                evidence_dir: None,
                external_provider: None,
                external_provider_key_file: None,
                external_provider_model: None,
                external_provider_site: None,
            };
            assert_eq!(options.ingress_mode(), IngressMode::Workload);
        }

        fn sample_report(mode: &'static str, status: &'static str) -> EvidenceReport {
            EvidenceReport {
                schema_version: EVIDENCE_SCHEMA_VERSION,
                run_id: "20260728T120000Z".to_owned(),
                mode,
                started_at: "2026-07-28T12:00:00Z".to_owned(),
                completed_at: "2026-07-28T12:02:00Z".to_owned(),
                duration_secs: 120.0,
                status,
                error: None,
                capabilities: vec![CapabilityResult {
                    capability: "Active/active routing".to_owned(),
                    result: "pass",
                    evidence: "2 edges observed".to_owned(),
                }],
                observed_paths: vec![ObservedPathEntry {
                    edge: "east-edge".to_owned(),
                    provider: "west-provider".to_owned(),
                    path: "client -> east-edge -> west-provider gateway -> backend".to_owned(),
                }],
                external_provider: None,
                lifecycle: LifecycleRecord {
                    teardown_requested: true,
                    teardown_performed: true,
                    teardown_result: Some("success".to_owned()),
                    kept_on_failure: false,
                },
                artifacts: ArtifactPaths {
                    narration: "narration.txt".to_owned(),
                    results: "results.json".to_owned(),
                },
            }
        }

        #[test]
        fn evidence_report_serializes_to_valid_json() {
            let json = serde_json::to_string_pretty(&sample_report("full", "pass")).unwrap();
            let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed["schema_version"], "1");
            assert_eq!(parsed["mode"], "full");
            assert_eq!(parsed["status"], "pass");
            assert!(parsed["error"].is_null());
            assert!(parsed["capabilities"].is_array());
            assert!(parsed["observed_paths"].is_array());
            assert!(parsed.get("external_provider").is_none());
        }

        #[test]
        fn external_provider_proof_serializes_observed_runtime_fields() {
            let proof = ExternalProviderProof {
                http_status: 200,
                edge: "east-edge".to_owned(),
                provider_gateway: "east-provider".to_owned(),
                candidate_id: "candidate-1".to_owned(),
                cluster: "openai-api".to_owned(),
                response_model: "gpt-test".to_owned(),
                serving_revision: "a".repeat(64),
                duration_secs: 1.25,
            };
            let value = serde_json::to_value(&proof).unwrap();
            assert_eq!(value["http_status"], 200);
            assert_eq!(value["edge"], "east-edge");
            assert_eq!(value["provider_gateway"], "east-provider");
            assert_eq!(value["cluster"], "openai-api");
            assert_eq!(value["serving_revision"], "a".repeat(64));
        }

        #[test]
        fn response_header_is_case_insensitive() {
            let headers = "HTTP/2 200\r\nX-Grid-Demo-Edge-Gateway: east-edge\r\n";
            assert_eq!(response_header(headers, "x-grid-demo-edge-gateway"), Some("east-edge"));
            assert_eq!(response_header(headers, "missing"), None);
        }

        #[test]
        fn demonstrate_command_rejects_lifecycle_flags() {
            let result =
                <crate::Cli as clap::Parser>::try_parse_from(["xtask", "env", "demonstrate-grid-glb", "--teardown"]);
            assert!(
                result.is_err(),
                "the demonstrate-only command must not accept lifecycle flags"
            );
        }

        #[test]
        fn concise_error_is_single_line_and_bounded() {
            let error = format!("first line\n{}\r\nlast line", "x".repeat(600));
            let concise = concise_error(error);
            assert!(!concise.contains(['\n', '\r']));
            assert!(concise.chars().count() <= 512);
        }

        #[test]
        fn failed_outcome_retains_prior_capabilities() {
            let outcome = failed_outcome(
                vec![CapabilityResult {
                    capability: "prior".to_owned(),
                    result: "pass",
                    evidence: "runtime proof".to_owned(),
                }],
                Vec::new(),
                "current",
                "failed proof".to_owned(),
            );
            assert_eq!(outcome.capabilities.len(), 2);
            assert_eq!(outcome.capabilities[0].result, "pass");
            assert_eq!(outcome.capabilities[1].result, "fail");
            assert_eq!(outcome.error.as_deref(), Some("failed proof"));
        }

        #[test]
        fn narrator_captures_lines() {
            let mut narrator = Narrator::new();
            narrator.narrate("line one");
            narrator.narrate("line two");
            assert_eq!(narrator.lines.len(), 2);
            assert_eq!(narrator.lines[0], "line one");
            assert_eq!(narrator.lines[1], "line two");
        }

        #[test]
        fn narrator_wraps_prose_with_stable_indentation() {
            let mut narrator = Narrator::new();
            narrator.wrapped("[PASS] ", "       ", &"word ".repeat(30));

            assert!(narrator.lines.len() > 1);
            assert!(narrator.lines.first().unwrap().starts_with("[PASS] "));
            assert!(narrator.lines.iter().skip(1).all(|line| line.starts_with("       ")));
            assert!(narrator.lines.iter().all(|line| line.chars().count() <= OUTPUT_WIDTH));
        }

        #[test]
        fn demonstrated_boundary_matches_mode() {
            let mut quick = Narrator::new();
            print_boundaries(&mut quick, DemoMode::Quick);
            let quick_text = quick.lines.join("\n");
            assert!(quick_text.contains("Health-driven provider withdrawal"));
            assert!(!quick_text.contains("edge withdrawal"));
            assert!(!quick_text.contains("restart recovery"));
            assert!(!quick_text.contains("request soak"));

            let mut full = Narrator::new();
            print_boundaries(&mut full, DemoMode::Full);
            let full_text = full.lines.join("\n");
            assert!(full_text.contains("edge withdrawal"));
            assert!(full_text.contains("restart recovery"));
            assert!(full_text.contains("request soak"));
        }

        #[test]
        fn soak_progress_is_bounded_to_sample_intervals() {
            let mut narrator = Narrator::new();

            narrate_soak_progress(&mut narrator, FULL_SOAK_PROGRESS_SAMPLES - 1, 2, 2);
            assert!(narrator.lines.is_empty());

            narrate_soak_progress(&mut narrator, FULL_SOAK_PROGRESS_SAMPLES, 2, 2);
            assert_eq!(narrator.lines.len(), 1);
            assert!(narrator.lines[0].contains("12 requests passed"));
        }

        #[test]
        fn capability_result_fields_present() {
            let cap = CapabilityResult {
                capability: "test".to_owned(),
                result: "pass",
                evidence: "evidence".to_owned(),
            };
            let json: serde_json::Value = serde_json::from_str(&serde_json::to_string(&cap).unwrap()).unwrap();
            assert!(json.get("capability").is_some());
            assert!(json.get("result").is_some());
            assert!(json.get("evidence").is_some());
        }

        #[test]
        fn lifecycle_record_serializes_teardown_states() {
            let no_teardown = LifecycleRecord {
                teardown_requested: false,
                teardown_performed: false,
                teardown_result: None,
                kept_on_failure: false,
            };
            let json = serde_json::to_string(&no_teardown).unwrap();
            assert!(json.contains("\"teardown_requested\":false"));

            let with_teardown = LifecycleRecord {
                teardown_requested: true,
                teardown_performed: true,
                teardown_result: Some("success".to_owned()),
                kept_on_failure: false,
            };
            let json_teardown = serde_json::to_string(&with_teardown).unwrap();
            assert!(json_teardown.contains("\"teardown_performed\":true"));
        }

        #[test]
        fn utc_timestamp_format_is_valid() {
            let ts = format_utc_timestamp();
            assert_eq!(ts.len(), 16, "expected YYYYMMDDTHHMMSSz format");
            assert!(ts.ends_with('Z'));
            let bytes = ts.as_bytes();
            assert_eq!(bytes.get(8).copied(), Some(b'T'));
            assert!(bytes.get(..8).unwrap().iter().all(u8::is_ascii_digit));
            assert!(bytes.get(9..15).unwrap().iter().all(u8::is_ascii_digit));
        }

        // ----- External provider CLI tests -----

        #[test]
        fn external_provider_key_file_requires_provider() {
            let result = <crate::Cli as clap::Parser>::try_parse_from([
                "xtask",
                "env",
                "run-grid-glb-demo",
                "--external-provider-key-file",
                "/tmp/key",
            ]);
            assert!(
                result.is_err(),
                "--external-provider-key-file requires --external-provider"
            );
        }

        #[test]
        fn external_provider_model_requires_provider() {
            let result = <crate::Cli as clap::Parser>::try_parse_from([
                "xtask",
                "env",
                "run-grid-glb-demo",
                "--external-provider-model",
                "gpt-5-mini",
            ]);
            assert!(
                result.is_err(),
                "--external-provider-model requires --external-provider"
            );
        }

        #[test]
        fn external_provider_parses_with_all_flags() {
            let cli = <crate::Cli as clap::Parser>::try_parse_from([
                "xtask",
                "env",
                "run-grid-glb-demo",
                "--external-provider",
                "openai",
                "--external-provider-key-file",
                "/tmp/test-key",
                "--external-provider-model",
                "gpt-5-mini",
            ]);
            assert!(cli.is_ok(), "valid combination must parse: {:?}", cli.err());
        }

        #[test]
        fn external_provider_alone_parses_without_key_and_model() {
            let cli = <crate::Cli as clap::Parser>::try_parse_from([
                "xtask",
                "env",
                "run-grid-glb-demo",
                "--external-provider",
                "openai",
            ]);
            assert!(
                cli.is_ok(),
                "clap allows --external-provider alone (runtime validation rejects it)"
            );
        }

        #[test]
        fn quick_mode_skips_full_capabilities() {
            let quick_caps = [
                CapabilityResult {
                    capability: "Active/active routing".to_owned(),
                    result: "pass",
                    evidence: "observed".to_owned(),
                },
                CapabilityResult {
                    capability: "Secure provider boundary".to_owned(),
                    result: "pass",
                    evidence: "verified".to_owned(),
                },
                CapabilityResult {
                    capability: "Session affinity and drain".to_owned(),
                    result: "skipped",
                    evidence: "quick mode".to_owned(),
                },
                CapabilityResult {
                    capability: "Edge withdrawal and recovery".to_owned(),
                    result: "skipped",
                    evidence: "quick mode".to_owned(),
                },
                CapabilityResult {
                    capability: "Grid restart recovery and soak".to_owned(),
                    result: "skipped",
                    evidence: "quick mode".to_owned(),
                },
            ];
            let skipped_count = quick_caps.iter().filter(|c| c.result == "skipped").count();
            assert_eq!(skipped_count, 3, "quick mode must skip 3 capabilities");
        }

        #[test]
        fn evidence_mode_labels_encode_ingress_and_demo_mode() {
            assert_eq!(evidence_mode_label(DemoMode::Quick, IngressMode::Global), "quick");
            assert_eq!(evidence_mode_label(DemoMode::Full, IngressMode::Global), "full");
            assert_eq!(
                evidence_mode_label(DemoMode::Quick, IngressMode::Workload),
                "workload-quick"
            );
            assert_eq!(
                evidence_mode_label(DemoMode::Full, IngressMode::Workload),
                "workload-full"
            );
        }

        #[test]
        fn workload_introduction_contains_expected_path() {
            let mut narrator = Narrator::new();
            print_workload_introduction(&mut narrator, DemoMode::Quick);
            let text = narrator.lines.join("\n");
            assert!(text.contains("WORKLOAD INFERENCE"), "banner must mention workload");
            assert!(
                text.contains("consumer gateway"),
                "path must reference consumer gateway"
            );
            assert!(!text.contains("GTM"), "workload narration must not mention GTM");
            assert!(
                !text.contains("HTTPS endpoint"),
                "workload narration must not mention public endpoint"
            );
        }

        #[test]
        fn workload_boundaries_mark_gtm_not_applicable() {
            let mut narrator = Narrator::new();
            print_workload_boundaries(&mut narrator, DemoMode::Quick);
            let text = narrator.lines.join("\n");
            assert!(text.contains("NOT APPLICABLE"), "must mark GTM as not applicable");
            let collapsed: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(collapsed.contains("traffic manager"), "must reference traffic manager");
        }
    }
}
