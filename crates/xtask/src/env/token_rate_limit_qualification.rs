//! Evidence-backed qualification for the distributed token-rate-limit topology.
//!
//! This is the first-class replacement for the removed `validate.sh`. It deploys
//! the three-cluster (west/central/east, presented as New York/London/Tokyo)
//! quota topology in explicit dependency order. Forge does not infer
//! cross-cluster capture ordering, so the runner then proves the quota and routing contract
//! with typed evidence. Requests are issued from ephemeral in-cluster curl pods
//! rather than host port-forwards, which keeps cleanup free of host child
//! processes. No secrets, authorization values, Valkey passwords, or kubeconfig
//! contents are ever written to evidence.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Write as _,
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

/// Default Forge topology used when no `--forge-config` is supplied.
const TOPOLOGY: &str = "tests/e2e/topologies/grid-token-rate-limit/forge.yaml";
/// Cluster (site) names in deployment order.
const CLUSTERS: [&str; 3] = ["west", "central", "east"];
/// Certificate identities expected by the provider-boundary stack.
const CERTIFICATE_IDENTITIES: [&str; 3] = ["west", "central", "east"];
/// Kubernetes namespace hosting every workload.
const NAMESPACE: &str = "grid-system";
/// KIND cluster name prefix; the context is `kind-<prefix>-<site>`.
const LOGICAL_NETWORK: &str = "grid-token-rate-limit";
/// Prefix for physical Forge and Kind resources.
const PHYSICAL_PREFIX: &str = "grid-token-rate-limit";
/// Maximum explicit run suffix length.
const MAX_RUN_ID_LEN: usize = 18;
/// Maximum generated suffix attempts before failing safely.
const GENERATED_RUN_ID_ATTEMPTS: usize = 8;
/// West consumer gateway A release name.
const CONSUMER_A: &str = "consumer-gateway-a";
/// West consumer gateway B release name.
const CONSUMER_B: &str = "consumer-gateway-b";
/// West consumer gateway releases that share one Alice quota.
const CONSUMERS: [&str; 2] = [CONSUMER_A, CONSUMER_B];
/// Regional-policy consumer references owned by the west `GridNetwork`.
const REGIONAL_POLICY_CONSUMERS: [&str; 2] = [CONSUMER_A, CONSUMER_B];
/// Data-plane listener port on each consumer gateway.
const CONSUMER_PORT: &str = "8080";
/// Response header the provider gateway sets for regional attribution.
const PROVIDER_SITE_HEADER: &str = "x-grid-provider-site";
/// Valkey key namespace for the shared sliding-window quota.
const QUOTA_KEY_PREFIX: &str = "praxis:grid-token-rate-limit";
/// Valkey deployment name (west only).
const VALKEY_DEPLOY: &str = "valkey";
/// Pinned curl image for in-cluster probes.
const CURL_IMAGE: &str = "curlimages/curl:8.12.1";
/// Rule capacity in tokens for the shared Alice budget.
const CAPACITY_TOKENS: u32 = 60;
/// Reserved tokens per admitted request.
const RESERVED_TOKENS: u32 = 15;
/// Reservation lifetime configured by both qualification consumer filters.
const RESERVATION_TIMEOUT_SECS: u64 = 30;
/// Complete transfer bound for curl requests held by the backend barrier.
const CONCURRENT_PROBE_TIMEOUT_SECS: u64 = 45;
/// Sliding-window length in seconds.
const WINDOW_SECS: u64 = 60;
/// Sliding-window sub-bucket width used by the qualification rule.
const WINDOW_BUCKET_MILLIS: u64 = 1_000;
/// Bounded attempts to observe a shared remote contrast for both consumers.
const REGIONAL_POLICY_BASELINE_ATTEMPTS: usize = 3;
/// Fresh sessions required per consumer after applying a remote affinity policy.
const REGIONAL_POLICY_REMOTE_AFFINITY_SAMPLES: usize = 2;
/// Additional attempts allowed only when a probe receives no HTTP response.
const TRANSPORT_RETRIES: u32 = 3;
/// Maximum time for distributed overlays to settle after a topology or policy transition.
const OVERLAY_CONVERGENCE_TIMEOUT: Duration = Duration::from_secs(300);
/// Automatic release bound for temporarily paused VCR engines.
const BACKEND_BARRIER_WATCHDOG_SECS: u64 = 120;
/// Per-command deadline while curl requests and quota reservations are held.
const BACKEND_BARRIER_COMMAND_SECS: u64 = 3;
/// Latest point to begin the final stopped-process check after launching curl.
const BACKEND_BARRIER_VERIFY_BUDGET: Duration = Duration::from_secs(18);
/// Latest point to release the backends after launching curl.
const BACKEND_BARRIER_RELEASE_BUDGET: Duration = Duration::from_secs(23);
/// Cargo features that must be compiled into the Praxis AI qualification image.
const REQUIRED_GATEWAY_FEATURES: &str = "token-rate-limit-filter,praxis-filter/basic-auth-filter";
/// OCI label used to make the gateway image's feature contract inspectable.
const GATEWAY_FEATURES_LABEL: &str = "org.praxis-proxy.ai.features";
/// Alice principal username.
const ALICE_USER: &str = "alice";
/// Alice principal password used only by this qualification topology.
const ALICE_PASS: &str = "alice-secret";
/// Inference request body; `max_tokens` is small to keep runs fast.
const REQUEST_BODY: &str =
    r#"{"model":"Qwen/Qwen3-0.6B","messages":[{"role":"user","content":"hello"}],"max_tokens":1}"#;
/// Inference route on the consumer data plane.
const INFERENCE_PATH: &str = "/v1/chat/completions";
/// Monotonic suffix source for unique probe pod names.
static PROBE_SEQUENCE: AtomicUsize = AtomicUsize::new(0);

/// CLI options for `cargo xtask env run-grid-token-rate-limit-qualification`.
#[derive(Debug, clap::Args)]
pub(crate) struct Options {
    /// Source Forge configuration to materialize and deploy.
    #[arg(long, default_value = TOPOLOGY)]
    pub(crate) forge_config: PathBuf,
    /// Evidence output directory. Defaults beside the Forge config.
    #[arg(long)]
    pub(crate) evidence_dir: Option<PathBuf>,
    /// Image tag to materialize and load (e.g. `quota-qualification-20260902T023708Z`).
    #[arg(long)]
    pub(crate) image_tag: Option<String>,
    /// DNS-safe physical resource suffix for deterministic CI/reproduction runs.
    #[arg(long)]
    pub(crate) run_id: Option<String>,
    /// Keep Kind resources after completion for debugging.
    #[arg(long)]
    pub(crate) keep: bool,
}

/// A single credential shape exercised by the qualification.
#[derive(Clone, Copy, Debug)]
enum Credential {
    /// Correct Alice basic-auth credential.
    Valid,
    /// Correct user, wrong password.
    WrongPassword,
    /// No `Authorization` header at all.
    Missing,
    /// Syntactically invalid `Authorization` header.
    Malformed,
}

/// Classification of a data-plane response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    /// Request admitted (HTTP 200).
    Admitted,
    /// Quota denied (HTTP 429).
    QuotaDenied,
    /// Backend unavailable / fail-closed (HTTP 503).
    FailClosed,
    /// Authentication rejected (HTTP 401).
    Unauthorized,
    /// Any other status or transport failure.
    Other,
}

/// One recorded HTTP probe result.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct HttpResult {
    /// Human label for the probe.
    pub(crate) label: String,
    /// HTTP status code (`0` when no response was received).
    pub(crate) status: u16,
    /// Regional attribution from the provider-site header, if present.
    pub(crate) provider_site: Option<String>,
}

/// One overlay routing candidate as published by the operator.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct OverlayCandidate {
    /// Provider site of the candidate.
    pub(crate) site: String,
    /// Stable candidate identity.
    pub(crate) stable_id: String,
    /// Zero-based selection group.
    pub(crate) selection_group: u32,
}

/// A parsed, validated routing overlay for one consumer gateway.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct OverlayView {
    /// Content-addressed overlay revision.
    pub(crate) revision: String,
    /// Selection policy mode (`roundRobin` for this topology).
    pub(crate) selection_policy: String,
    /// Routing candidates.
    pub(crate) candidates: Vec<OverlayCandidate>,
}

/// Original provider selector retained while a regional-policy scenario
/// temporarily withdraws the preferred site.
#[derive(Clone, Debug)]
struct ProviderSelectorSnapshot {
    /// Provider site whose `InferenceProvider` is changed.
    site: String,
    /// Complete original `spec.siteSelector` value for exact restoration.
    selector: serde_json::Value,
}

/// Result of one qualification scenario.
#[derive(Debug, Serialize)]
struct ScenarioResult {
    /// Scenario name.
    name: String,
    /// Whether the scenario proved its property.
    passed: bool,
    /// Human-readable detail.
    detail: String,
    /// Structured observed facts.
    facts: BTreeMap<String, serde_json::Value>,
}

/// Machine-readable evidence document.
#[derive(Debug, Serialize)]
struct Evidence {
    /// Evidence schema version.
    schema_version: &'static str,
    /// Topology identifier.
    topology: &'static str,
    /// Run-scoped physical identity.
    run_id: String,
    /// Derived physical resource names and ownership facts.
    run_identity: RunIdentity,
    /// Resources observed and created by this invocation.
    ownership: OwnershipPlan,
    /// Image tag deployed.
    image_tag: String,
    /// Cargo feature contract required of the Praxis AI gateway image.
    required_gateway_features: &'static str,
    /// Resolved Forge config path used.
    resolved_config: String,
    /// Accepted overlays keyed by consumer gateway.
    overlays: BTreeMap<String, OverlayView>,
    /// All recorded HTTP probes.
    http_results: Vec<HttpResult>,
    /// Regional distribution of admitted requests.
    distribution: BTreeMap<String, u32>,
    /// Scenario outcomes.
    scenarios: Vec<ScenarioResult>,
    /// Seconds spent naturally aging authenticated warmup reservations before
    /// scenario execution. This is deliberately time-based and does not
    /// mutate Valkey state.
    warmup_window_reset_seconds: u64,
    /// Whether cluster teardown ran and succeeded.
    cleanup_succeeded: Option<bool>,
}

/// Physical names for one qualification invocation. Logical Grid identities
/// intentionally remain the checked-in topology names.
#[derive(Clone, Debug, Serialize)]
struct RunIdentity {
    /// Validated run suffix.
    run_id: String,
    /// Forge environment metadata name.
    forge_name: String,
    /// Kind cluster prefix.
    cluster_prefix: String,
    /// Docker network name.
    network: String,
    /// Physical Kind names keyed by logical site.
    kind_clusters: BTreeMap<String, String>,
    /// kubectl contexts keyed by logical site.
    kubectl_contexts: BTreeMap<String, String>,
}

impl RunIdentity {
    /// Derive all physical names from one validated run suffix.
    fn new(run_id: &str) -> Self {
        let forge_name = format!("{PHYSICAL_PREFIX}-{run_id}");
        let cluster_prefix = forge_name.clone();
        let network = format!("{forge_name}-net");
        let kind_clusters = CLUSTERS
            .iter()
            .map(|site| ((*site).to_owned(), format!("{cluster_prefix}-{site}")))
            .collect();
        let kubectl_contexts = CLUSTERS
            .iter()
            .map(|site| ((*site).to_owned(), format!("kind-{cluster_prefix}-{site}")))
            .collect();
        Self {
            run_id: run_id.to_owned(),
            forge_name,
            cluster_prefix,
            network,
            kind_clusters,
            kubectl_contexts,
        }
    }

    /// Return the physical Kind cluster name for one logical site.
    fn kind_cluster(&self, site: &str) -> &str {
        self.kind_clusters.get(site).map_or("", String::as_str)
    }

    /// Return the kubectl context for one logical site.
    fn context(&self, site: &str) -> &str {
        self.kubectl_contexts.get(site).map_or("", String::as_str)
    }
}

/// Resources observed before this run and resources successfully created by it.
#[derive(Clone, Debug, Serialize)]
struct OwnershipPlan {
    /// Exact physical clusters found before this run.
    preexisting_clusters: Vec<String>,
    /// Whether the run network existed before this run.
    preexisting_network: bool,
    /// Physical clusters successfully created by this run.
    owned_clusters: Vec<String>,
    /// Whether the run network was successfully created by this run.
    owned_network: bool,
}

/// Accepted overlays keyed by consumer gateway release name.
type Overlays = BTreeMap<String, OverlayView>;

/// Result of exhausting the budget: (admitted provider sites, quota-denial seen).
type ExhaustOutcome = (Vec<String>, bool);

/// Collected qualification artifacts assembled before writing evidence.
#[derive(Default)]
struct Collected {
    /// Accepted overlays per consumer gateway.
    overlays: Overlays,
    /// All recorded HTTP probes.
    results: Vec<HttpResult>,
    /// Regional distribution of admitted requests.
    distribution: BTreeMap<String, u32>,
    /// Scenario outcomes.
    scenarios: Vec<ScenarioResult>,
    /// Seconds spent naturally aging authenticated warmup reservations.
    warmup_window_reset_seconds: u64,
}

/// Results and ledger observations from one synchronized burst.
struct ConcurrentEvidence {
    /// Number of successful inference responses.
    admitted: usize,
    /// Reservations held simultaneously while the backend engines were paused.
    held_reservations: u64,
    /// Quota denials observed while admitted requests remained held.
    held_denials: usize,
    /// Milliseconds from burst launch until all backend engines were released.
    release_elapsed_millis: u128,
    /// Highest simultaneous reservation count observed.
    max_active: u64,
    /// Highest simultaneous reserved-token total observed.
    max_active_tokens: u64,
    /// Every response from the burst.
    results: Vec<HttpResult>,
}

/// Quota observations collected around a consumer restart.
struct RestartEvidence {
    /// Shared quota usage before restarting consumer A.
    before: u64,
    /// Shared quota usage after consumer A becomes ready again.
    after: u64,
    /// Consumer B's quota outcome before consumer A restarts.
    peer_before: Outcome,
    /// Consumer B's quota outcome after consumer A restarts.
    peer_after: Outcome,
    /// HTTP status returned by the restarted consumer A.
    restarted_status: u16,
    /// Classified quota outcome returned by the restarted consumer A.
    restarted_outcome: Outcome,
}

impl RestartEvidence {
    /// Whether both replicas continued to observe the exhausted shared window.
    fn passed(&self) -> bool {
        self.peer_before == Outcome::QuotaDenied
            && self.peer_after == Outcome::QuotaDenied
            && self.restarted_outcome == Outcome::QuotaDenied
    }

    /// Convert the observations into structured scenario facts.
    fn facts(&self) -> BTreeMap<String, serde_json::Value> {
        BTreeMap::from([
            ("quota_usage_tokens_before".to_owned(), serde_json::json!(self.before)),
            ("quota_usage_tokens_after".to_owned(), serde_json::json!(self.after)),
            (
                "peer_before_restart_outcome".to_owned(),
                serde_json::json!(format!("{:?}", self.peer_before)),
            ),
            (
                "peer_after_restart_outcome".to_owned(),
                serde_json::json!(format!("{:?}", self.peer_after)),
            ),
            (
                "restarted_consumer_status".to_owned(),
                serde_json::json!(self.restarted_status),
            ),
            (
                "post_restart_outcome".to_owned(),
                serde_json::json!(format!("{:?}", self.restarted_outcome)),
            ),
        ])
    }
}

/// Trusted regional metadata saved from one local or auto-discovered `GridSite`.
#[derive(Clone, Debug)]
struct TokenRegionalSiteState {
    /// Stable routing site identity.
    site_id: String,
    /// Kubernetes resource name in the west consumer cluster.
    resource: String,
    /// Exact original optional region value.
    region: Option<serde_json::Value>,
}

/// Serving revisions and remote policy retained after the positive-affinity proof.
struct TokenRemoteAffinityPhase {
    /// Unmodified overlay revision observed before applying affinity.
    baseline_revision: String,
    /// Overlay revision served by both consumers after applying affinity.
    affinity_revision: String,
    /// Exact affinity policy used for the remote preference.
    affinity: serde_json::Value,
    /// Remote site preferred over both observed baselines.
    preferred_site: String,
}

/// Shared session context passed to orchestration helpers.
struct Session {
    /// Path to the `praxis-forge` binary.
    forge: PathBuf,
    /// Resolved (materialized) Forge config.
    config: PathBuf,
    /// Run-scoped Forge state directory.
    state_dir: PathBuf,
    /// Evidence output directory.
    evidence: PathBuf,
    /// Image tag deployed.
    image_tag: String,
    /// When false, clusters are torn down on drop/exit.
    keep: bool,
    /// Centralized physical names for this invocation.
    names: RunIdentity,
    /// Ownership ledger used for evidence.
    ownership: std::cell::RefCell<OwnershipPlan>,
}

/// The qualification is a single CLI invocation, so its physical naming
/// context can be installed once for the existing helper graph.
static RUN_IDENTITY: std::sync::OnceLock<RunIdentity> = std::sync::OnceLock::new();

/// Best-effort cleanup on early return. Drop does NOT run on SIGKILL or the
/// default SIGINT handler; teardown on those paths is not guaranteed.
struct CleanupGuard<'guard> {
    /// Borrowed session used to invoke `forge down`.
    session: &'guard Session,
    /// When false, drop tears down clusters.
    disarmed: bool,
}

impl Drop for CleanupGuard<'_> {
    fn drop(&mut self) {
        if !self.disarmed && !self.session.keep {
            drop(teardown(self.session));
        }
    }
}

/// Kubernetes context for a cluster.
fn context_for(cluster: &str) -> String {
    RUN_IDENTITY.get().map_or_else(
        || format!("kind-{PHYSICAL_PREFIX}-{cluster}"),
        |names| names.context(cluster).to_owned(),
    )
}

/// Run a command under a hard `timeout`, capturing output and checking status.
fn run_timed(program: &str, args: &[&str], secs: u64) -> Result<Output, Box<dyn std::error::Error>> {
    let output = spawn_timed(program, args, secs)?;
    if output.status.success() {
        return Ok(output);
    }
    Err(format!(
        "{program} {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    )
    .into())
}

/// Run a command under a hard `timeout` without asserting success.
fn spawn_timed(program: &str, args: &[&str], secs: u64) -> Result<Output, Box<dyn std::error::Error>> {
    let deadline = format!("{}s", secs.max(1));
    let output = Command::new("timeout")
        .args(["--signal=TERM", "--kill-after=10s", &deadline, program])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?;
    Ok(output)
}

/// Run `kubectl` against a cluster's namespace, checking success.
fn kubectl(cluster: &str, args: &[&str], secs: u64) -> Result<Output, Box<dyn std::error::Error>> {
    let context = context_for(cluster);
    let mut full = vec!["--context", &context, "-n", NAMESPACE];
    full.extend_from_slice(args);
    run_timed("kubectl", &full, secs)
}

/// Run a barrier-control command with a short, hard deadline so its cleanup
/// cannot consume the lifetime of the held quota reservations.
fn kubectl_barrier(cluster: &str, args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
    let context = context_for(cluster);
    let deadline = format!("{BACKEND_BARRIER_COMMAND_SECS}s");
    let mut full = vec!["--context", &context, "-n", NAMESPACE];
    full.extend_from_slice(args);
    let output = Command::new("timeout")
        .args(["--signal=TERM", "--kill-after=1s", &deadline, "kubectl"])
        .args(&full)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?;
    if output.status.success() {
        Ok(output)
    } else {
        Err(format!(
            "barrier kubectl {full:?} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into())
    }
}

/// Run `kubectl` while preserving non-zero command output for assertions that
/// distinguish a protocol response from a network timeout.
fn kubectl_unchecked(cluster: &str, args: &[&str], secs: u64) -> Result<Output, Box<dyn std::error::Error>> {
    kubectl_unchecked_in_namespace(cluster, NAMESPACE, args, secs)
}

/// Run `kubectl` in an explicit namespace while preserving non-zero command
/// output for diagnostics.
fn kubectl_unchecked_in_namespace(
    cluster: &str,
    namespace: &str,
    args: &[&str],
    secs: u64,
) -> Result<Output, Box<dyn std::error::Error>> {
    let context = context_for(cluster);
    let mut full = vec!["--context", &context, "-n", namespace];
    full.extend_from_slice(args);
    spawn_timed("kubectl", &full, secs)
}

/// Verify the required external tools exist.
fn require_tools() -> Result<(), Box<dyn std::error::Error>> {
    for tool in ["kubectl", "kind", "timeout", "docker"] {
        let found = Command::new("sh")
            .args(["-c", &format!("command -v {tool}")])
            .status()?;
        if !found.success() {
            return Err(format!("required tool is unavailable: {tool}").into());
        }
    }
    Ok(())
}

/// Verify that the local AI image declares the feature set required by this
/// topology. Gateway startup still validates the actual filter registration;
/// this label provides an actionable failure before clusters are created.
fn verify_gateway_image_features(tag: &str) -> Result<(), Box<dyn std::error::Error>> {
    let image = format!("praxis-ai:{tag}");
    let format = format!("{{{{ index .Config.Labels \"{GATEWAY_FEATURES_LABEL}\" }}}}");
    let output = run_timed("docker", &["image", "inspect", "--format", &format, &image], 30)?;
    let declared = String::from_utf8(output.stdout)?.trim().to_owned();
    if declares_required_gateway_features(&declared) {
        return Ok(());
    }
    Err(format!(
        "{image} must declare OCI label {GATEWAY_FEATURES_LABEL}={REQUIRED_GATEWAY_FEATURES}; found {declared:?}. Build the AI image with the required Cargo features before running qualification"
    )
    .into())
}

/// Whether a comma-separated image label includes every required feature.
fn declares_required_gateway_features(declared: &str) -> bool {
    REQUIRED_GATEWAY_FEATURES
        .split(',')
        .all(|required| declared.split(',').map(str::trim).any(|feature| feature == required))
}

/// Resolve the evidence directory, defaulting beside the Forge config.
fn resolve_evidence_dir(options: &Options) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(path) = &options.evidence_dir {
        return Ok(path.clone());
    }
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let parent = options.forge_config.parent().unwrap_or_else(|| Path::new("."));
    Ok(parent.join(format!("evidence-token-rate-limit-{stamp}")))
}

/// Validate an explicitly supplied physical run suffix.
fn validate_run_id(run_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    if run_id.is_empty() || run_id.len() > MAX_RUN_ID_LEN {
        return Err(format!("--run-id must contain 1..{MAX_RUN_ID_LEN} ASCII characters").into());
    }
    if !run_id
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        || !run_id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        || !run_id.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric)
    {
        return Err(
            "--run-id must be lowercase ASCII DNS-label text, beginning and ending with a letter or digit".into(),
        );
    }
    Ok(())
}

/// Generate a collision-resistant short suffix for local execution.
fn generated_run_id(attempt: usize) -> Result<String, Box<dyn std::error::Error>> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let pid = std::process::id();
    let id = format!("q{nanos:x}{pid:x}{attempt:x}");
    let id = id
        .chars()
        .rev()
        .take(MAX_RUN_ID_LEN)
        .collect::<String>()
        .chars()
        .rev()
        .collect::<String>();
    validate_run_id(&id)?;
    Ok(id)
}

/// Return whether the exact physical resources already exist.
fn physical_resources_exist(names: &RunIdentity) -> Result<bool, Box<dyn std::error::Error>> {
    let clusters = spawn_timed("kind", &["get", "clusters"], 30)?;
    if !clusters.status.success() {
        return Err(format!(
            "kind get clusters failed during collision preflight: {}",
            String::from_utf8_lossy(&clusters.stderr).trim()
        )
        .into());
    }
    let existing = String::from_utf8_lossy(&clusters.stdout);
    if names
        .kind_clusters
        .values()
        .any(|cluster| existing.lines().any(|line| line.trim() == cluster))
    {
        return Ok(true);
    }
    let network = spawn_timed("docker", &["network", "inspect", &names.network], 30)?;
    if network.status.success() {
        return Ok(true);
    }
    if !String::from_utf8_lossy(&network.stderr)
        .to_ascii_lowercase()
        .contains("no such network")
        && !String::from_utf8_lossy(&network.stderr)
            .to_ascii_lowercase()
            .contains("not found")
    {
        return Err(format!(
            "docker network collision preflight failed for {}: {}",
            names.network,
            String::from_utf8_lossy(&network.stderr).trim()
        )
        .into());
    }
    Ok(false)
}

/// Select a validated run identity and reject explicit collisions.
fn select_run_identity(options: &Options) -> Result<RunIdentity, Box<dyn std::error::Error>> {
    if let Some(run_id) = options.run_id.as_deref() {
        validate_run_id(run_id)?;
        let names = RunIdentity::new(run_id);
        if physical_resources_exist(&names)? {
            return Err(format!("explicit --run-id {run_id:?} collides with an existing cluster or network").into());
        }
        return Ok(names);
    }
    for attempt in 0..GENERATED_RUN_ID_ATTEMPTS {
        let names = RunIdentity::new(&generated_run_id(attempt)?);
        if !physical_resources_exist(&names)? {
            return Ok(names);
        }
    }
    Err(format!("could not find a free generated run identity after {GENERATED_RUN_ID_ATTEMPTS} attempts").into())
}

/// Poll `condition` until it yields a value or the timeout elapses.
fn poll_until<F, T>(timeout: Duration, interval: Duration, condition: F) -> Result<T, Box<dyn std::error::Error>>
where
    F: Fn() -> Result<Option<T>, Box<dyn std::error::Error>>,
{
    let start = Instant::now();
    loop {
        if let Some(value) = condition()? {
            return Ok(value);
        }
        if start.elapsed() >= timeout {
            return Err("timeout waiting for condition".into());
        }
        std::thread::park_timeout(interval);
    }
}

/// curl arguments applying the given credential shape (curl encodes basic-auth).
fn credential_args(credential: Credential) -> Vec<String> {
    match credential {
        Credential::Valid => vec!["-u".to_owned(), format!("{ALICE_USER}:{ALICE_PASS}")],
        Credential::WrongPassword => vec!["-u".to_owned(), format!("{ALICE_USER}:wrong")],
        Credential::Missing => Vec::new(),
        Credential::Malformed => vec!["-H".to_owned(), "Authorization: Basic not-valid-base64".to_owned()],
    }
}

/// Classify a status code into a quota/auth outcome.
fn classify(status: u16) -> Outcome {
    match status {
        200 => Outcome::Admitted,
        429 => Outcome::QuotaDenied,
        503 => Outcome::FailClosed,
        401 => Outcome::Unauthorized,
        _ => Outcome::Other,
    }
}

/// Parse curl header-dump (`-D -`) output into status and provider site.
///
/// The status is read from the last `HTTP/<v> <code>` status line. This permits
/// an upstream proxy to emit interim response headers before its final response.
fn parse_probe_output(raw: &str) -> (u16, Option<String>) {
    let status = raw
        .lines()
        .rfind(|line| line.starts_with("HTTP/"))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    let site = raw.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case(PROVIDER_SITE_HEADER)
            .then(|| value.trim().to_owned())
    });
    (status, site)
}

/// Build curl arguments for a data-plane probe with a bounded response time.
fn curl_args_with_timeout(url: &str, credential: Credential, body: &str, timeout_secs: u64) -> Vec<String> {
    let mut args = vec![
        "curl".to_owned(),
        "-sS".to_owned(),
        "--max-time".to_owned(),
        timeout_secs.to_string(),
        "-o".to_owned(),
        "/dev/null".to_owned(),
        "-D".to_owned(),
        "-".to_owned(),
        "-H".to_owned(),
        "Content-Type: application/json".to_owned(),
    ];
    args.extend(credential_args(credential));
    args.extend(["--data".to_owned(), body.to_owned(), url.to_owned()]);
    args
}

/// Use the normal response bound for an individual data-plane probe.
fn curl_args(url: &str, credential: Credential, body: &str) -> Vec<String> {
    curl_args_with_timeout(url, credential, body, 20)
}

/// Pod-security overrides for an ephemeral curl pod in a restricted namespace.
fn curl_pod_overrides(pod: &str, args: &[String]) -> String {
    let tail: Vec<&str> = args.iter().skip(1).map(String::as_str).collect();
    serde_json::json!({
        "spec": {
            "automountServiceAccountToken": false,
            "securityContext": { "runAsNonRoot": true, "seccompProfile": { "type": "RuntimeDefault" } },
            "containers": [{
                "name": pod, "image": CURL_IMAGE, "command": ["curl"], "args": tail,
                "securityContext": {
                    "runAsUser": 1000, "allowPrivilegeEscalation": false,
                    "readOnlyRootFilesystem": true, "capabilities": { "drop": ["ALL"] }
                }
            }]
        }
    })
    .to_string()
}

/// Remove one probe pod without allowing cleanup to mask its HTTP result.
fn delete_probe_pod(cluster: &str, pod: &str) {
    drop(kubectl_unchecked(
        cluster,
        &["delete", "pod", pod, "--ignore-not-found=true", "--wait=false"],
        30,
    ));
}

/// Wait for one curl pod to finish and return its terminal Kubernetes phase.
fn await_curl_pod_completion(cluster: &str, pod: &str) -> Result<String, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let output = kubectl_unchecked(cluster, &["get", "pod", pod, "-o", "jsonpath={.status.phase}"], 15)?;
        if !output.status.success() {
            return Err(format!(
                "could not read curl probe {pod} phase: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )
            .into());
        }
        let phase = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if matches!(phase.as_str(), "Succeeded" | "Failed") {
            return Ok(phase);
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for curl probe {pod} to finish (phase={phase})").into());
        }
        std::thread::park_timeout(Duration::from_millis(250));
    }
}

/// Run one ephemeral curl pod and return its captured HTTP headers.
///
/// `kubectl run --rm -i` attaches after creating the pod. A fast local rejection
/// such as 401 or 429 can finish before that attachment exists, producing no
/// response output even though the gateway responded. Creating the pod first,
/// waiting for it to finish, and then reading its logs removes both that attach
/// race and the empty-log race from reading a still-running curl process.
fn run_curl_pod(cluster: &str, label: &str, args: &[String]) -> Result<Output, Box<dyn std::error::Error>> {
    let sequence = PROBE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let prefix = label.get(..label.len().min(36)).unwrap_or(label);
    let pod = format!("{prefix}-{sequence}");
    let overrides = curl_pod_overrides(&pod, args);
    let context = context_for(cluster);
    let run_args = [
        "run",
        &pod,
        &format!("--image={CURL_IMAGE}"),
        "--context",
        &context,
        "-n",
        NAMESPACE,
        "--restart=Never",
        "--overrides",
        &overrides,
    ];
    if let Err(error) = run_timed("kubectl", &run_args, 30) {
        delete_probe_pod(cluster, &pod);
        return Err(error);
    }
    let result = (|| {
        let phase = await_curl_pod_completion(cluster, &pod)?;
        let output = kubectl_unchecked(cluster, &["logs", &pod], 15)?;
        if output.status.success() {
            return Ok(output);
        }
        Err(format!(
            "could not read finished curl probe {pod} logs (phase={phase}): {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into())
    })();
    delete_probe_pod(cluster, &pod);
    result
}

/// Alternate consumer gateway by index without slice indexing.
fn consumer_for(index: usize) -> &'static str {
    if index.is_multiple_of(2) {
        CONSUMER_A
    } else {
        CONSUMER_B
    }
}

/// Consumer service URL for the inference route.
fn consumer_url(gateway: &str) -> String {
    format!("http://{gateway}.{NAMESPACE}.svc.cluster.local:{CONSUMER_PORT}{INFERENCE_PATH}")
}

/// Issue one inference probe against a consumer gateway and record it.
fn probe(label: &str, gateway: &str, credential: Credential) -> Result<HttpResult, Box<dyn std::error::Error>> {
    let url = consumer_url(gateway);
    let args = curl_args(&url, credential, REQUEST_BODY);
    let output = run_curl_pod("west", label, &args)?;
    let (status, provider_site) = parse_probe_output(&String::from_utf8_lossy(&output.stdout));
    Ok(HttpResult {
        label: label.to_owned(),
        status,
        provider_site,
    })
}

/// Issue one inference probe with a stable routing-session identifier.
fn probe_with_session(
    label: &str,
    gateway: &str,
    credential: Credential,
    session_id: &str,
) -> Result<HttpResult, Box<dyn std::error::Error>> {
    let url = consumer_url(gateway);
    let mut args = curl_args(&url, credential, REQUEST_BODY);
    let request_url = args.pop().ok_or("regional-policy curl arguments have no request URL")?;
    args.extend(["-H".to_owned(), format!("X-Session-Id: {session_id}"), request_url]);
    let output = run_curl_pod("west", label, &args)?;
    let (status, provider_site) = parse_probe_output(&String::from_utf8_lossy(&output.stdout));
    Ok(HttpResult {
        label: label.to_owned(),
        status,
        provider_site,
    })
}

/// Restricted long-lived curl pod used to remove pod scheduling from the
/// concurrency measurement.
///
/// Its writable `emptyDir` is scoped to the pod and holds only response headers
/// until the shell has joined every background curl process.
fn create_concurrency_client() -> Result<String, Box<dyn std::error::Error>> {
    let sequence = PROBE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let pod = format!("quota-concurrent-{sequence}");
    let overrides = serde_json::json!({
        "spec": {
            "automountServiceAccountToken": false,
            "securityContext": {
                "runAsNonRoot": true,
                "runAsUser": 1000,
                "runAsGroup": 1000,
                "fsGroup": 1000,
                "seccompProfile": { "type": "RuntimeDefault" }
            },
            "volumes": [{ "name": "work", "emptyDir": {} }],
            "containers": [{
                "name": pod,
                "image": CURL_IMAGE,
                "command": ["sleep", "300"],
                "volumeMounts": [{ "name": "work", "mountPath": "/tmp" }],
                "securityContext": {
                    "runAsNonRoot": true,
                    "runAsUser": 1000,
                    "allowPrivilegeEscalation": false,
                    "readOnlyRootFilesystem": true,
                    "capabilities": { "drop": ["ALL"] }
                }
            }]
        }
    })
    .to_string();
    kubectl(
        "west",
        &[
            "run",
            &pod,
            &format!("--image={CURL_IMAGE}"),
            "--restart=Never",
            "--overrides",
            &overrides,
            "--command",
            "--",
            "sleep",
            "300",
        ],
        60,
    )?;
    let ready = poll_until(Duration::from_secs(60), Duration::from_secs(1), || {
        let output = kubectl("west", &["get", "pod", &pod, "-o", "json"], 20)?;
        let value: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        let running = value.pointer("/status/phase").and_then(serde_json::Value::as_str) == Some("Running");
        let container_ready = value
            .pointer("/status/containerStatuses/0/ready")
            .and_then(serde_json::Value::as_bool)
            == Some(true);
        Ok((running && container_ready).then_some(()))
    });
    if let Err(error) = ready {
        drop(kubectl(
            "west",
            &["delete", "pod", &pod, "--ignore-not-found=true", "--wait=true"],
            30,
        ));
        return Err(error);
    }
    Ok(pod)
}

/// Quote one argument for the POSIX shell inside the fixed curl client image.
fn shell_quote(argument: &str) -> String {
    format!("'{}'", argument.replace('\'', "'\\\"'\\\"'"))
}

/// Stable delimiter separating one concurrent curl header dump from the next.
fn concurrent_probe_marker(index: usize) -> String {
    format!("__GRID_CONCURRENT_PROBE_{index}__")
}

/// Build a shell program that forks all quota probes before waiting on any one.
///
/// Starting the curl processes from one already-running pod avoids Kubernetes
/// API scheduling and exec-attachment serialization from turning a nominal
/// burst into sequential requests.
fn concurrent_probe_script(count: usize) -> String {
    let mut lines = vec!["set -u".to_owned()];
    for index in 0..count {
        let curl = curl_args_with_timeout(
            &consumer_url(consumer_for(index)),
            Credential::Valid,
            REQUEST_BODY,
            CONCURRENT_PROBE_TIMEOUT_SECS,
        )
        .iter()
        .map(|argument| shell_quote(argument))
        .collect::<Vec<_>>()
        .join(" ");
        lines.push(format!("({curl} > /tmp/quota-{index} 2>&1) &"));
        lines.push(format!("quota_pid_{index}=$!"));
    }
    for index in 0..count {
        lines.push(format!("wait \"$quota_pid_{index}\" || true"));
    }
    for index in 0..count {
        lines.push(format!(
            "printf '%s\\n' '{}'; cat /tmp/quota-{index}",
            concurrent_probe_marker(index)
        ));
    }
    lines.join("\n")
}

/// Parse every header dump emitted by [`concurrent_probe_script`].
fn parse_concurrent_probe_output(raw: &str, count: usize) -> Result<Vec<HttpResult>, Box<dyn std::error::Error>> {
    let mut results = Vec::with_capacity(count);
    for index in 0..count {
        let marker = concurrent_probe_marker(index);
        let (_, remainder) = raw
            .split_once(&marker)
            .ok_or_else(|| format!("concurrent probe {index} produced no result marker"))?;
        let response = if index.saturating_add(1) < count {
            let next_marker = concurrent_probe_marker(index.saturating_add(1));
            remainder
                .split_once(&next_marker)
                .map_or(remainder, |(response, _)| response)
        } else {
            remainder
        };
        let (status, provider_site) = parse_probe_output(response);
        results.push(HttpResult {
            label: format!("concurrent-{index}"),
            status,
            provider_site,
        });
    }
    Ok(results)
}

/// One VCR engine process paused behind its still-running HTTP frontend.
struct PausedEngine {
    /// Site containing the backend pod.
    site: String,
    /// Exact pod whose engine was signaled.
    pod: String,
    /// Process ID inside that pod.
    pid: String,
    /// Conservative host deadline recorded before the in-pod watchdog starts.
    expires_at: Instant,
}

/// Backend barrier that always releases paused engines before it is dropped.
#[derive(Default)]
struct BackendBarrier {
    /// Engines stopped by this qualification invocation.
    engines: Vec<PausedEngine>,
}

impl BackendBarrier {
    /// Stop the VCR engine at each site without stopping its HTTP frontend.
    fn pause() -> Result<Self, Box<dyn std::error::Error>> {
        let mut targets = Vec::new();
        for site in CLUSTERS {
            let output = kubectl(
                site,
                &[
                    "get",
                    "pods",
                    "-l",
                    &format!("app.kubernetes.io/name=vllm-vcr,app.kubernetes.io/instance={site}"),
                    "-o",
                    "json",
                ],
                30,
            )?;
            let list: serde_json::Value = serde_json::from_slice(&output.stdout)?;
            let pods = list
                .pointer("/items")
                .and_then(serde_json::Value::as_array)
                .ok_or("VCR pod list has no items")?;
            let active = pods
                .iter()
                .filter(|pod| pod.pointer("/metadata/deletionTimestamp").is_none())
                .collect::<Vec<_>>();
            let [pod] = active.as_slice() else {
                return Err(format!("{site}: expected one active VCR pod, found {}", active.len()).into());
            };
            let name = pod
                .pointer("/metadata/name")
                .and_then(serde_json::Value::as_str)
                .ok_or("VCR pod has no name")?;
            targets.push((site, name.to_owned()));
        }
        let mut barrier = Self::default();
        for (site, pod) in targets {
            let discover = "for path in /proc/[0-9]*/comm; do read -r name < \"$path\" || continue; [ \"$name\" = vllm-vcr ] || continue; pid=${path#/proc/}; printf '%s\\n' \"${pid%/comm}\"; exit 0; done; exit 1";
            let found = kubectl(site, &["exec", &pod, "--", "sh", "-c", discover], 20)?;
            let pid = String::from_utf8(found.stdout)?.trim().to_owned();
            if pid.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(format!("{site}: VCR engine discovery returned invalid PID").into());
            }
            let expires_at = Instant::now() + Duration::from_secs(BACKEND_BARRIER_WATCHDOG_SECS);
            barrier.engines.push(PausedEngine {
                site: site.to_owned(),
                pod: pod.clone(),
                pid: pid.clone(),
                expires_at,
            });
            let script = format!(
                "[ \"$(cat /proc/{pid}/comm)\" = vllm-vcr ] || exit 1; (sleep {BACKEND_BARRIER_WATCHDOG_SECS}; kill -CONT {pid}) >/dev/null 2>&1 </dev/null & kill -STOP {pid}"
            );
            kubectl(site, &["exec", &pod, "--", "sh", "-c", &script], 20)?;
        }
        Ok(barrier)
    }

    /// Require every engine to remain stopped before accepting overlap evidence.
    fn verify_held(&self) -> Result<(), Box<dyn std::error::Error>> {
        let checks = std::thread::scope(|scope| {
            let handles = self
                .engines
                .iter()
                .map(|engine| {
                    scope.spawn(move || -> Result<(), String> {
                        if Instant::now() >= engine.expires_at {
                            return Err(format!("{}: VCR backend watchdog expired", engine.site));
                        }
                        let script = format!("awk '/^State:/ {{ print $2 }}' /proc/{}/status", engine.pid);
                        let output = kubectl_barrier(&engine.site, &["exec", &engine.pod, "--", "sh", "-c", &script])
                            .map_err(|error| format!("{}: {error}", engine.site))?;
                        if String::from_utf8(output.stdout)
                            .map_err(|error| error.to_string())?
                            .trim()
                            != "T"
                            || Instant::now() >= engine.expires_at
                        {
                            return Err(format!("{}: VCR backend engine was not held", engine.site));
                        }
                        Ok(())
                    })
                })
                .collect::<Vec<_>>();
            handles
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .unwrap_or_else(|_panic| Err("barrier verification thread panicked".to_owned()))
                })
                .collect::<Vec<_>>()
        });
        let errors = checks.into_iter().filter_map(Result::err).collect::<Vec<_>>();
        if !errors.is_empty() {
            return Err(errors.join("; ").into());
        }
        if self.engines.iter().any(|engine| Instant::now() >= engine.expires_at) {
            return Err("VCR backend watchdog expired during overlap verification".into());
        }
        Ok(())
    }

    /// Resume every engine and report all failures, leaving failures armed for Drop.
    fn release(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let outcomes = std::thread::scope(|scope| {
            let handles = self
                .engines
                .iter()
                .map(|engine| {
                    scope.spawn(move || {
                        let script = format!("kill -CONT {}", engine.pid);
                        kubectl_barrier(&engine.site, &["exec", &engine.pod, "--", "sh", "-c", &script])
                            .map(drop)
                            .map_err(|error| error.to_string())
                    })
                })
                .collect::<Vec<_>>();
            handles
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .unwrap_or_else(|_panic| Err("barrier release thread panicked".to_owned()))
                })
                .collect::<Vec<_>>()
        });
        let mut remaining = Vec::new();
        let mut errors = Vec::new();
        for (engine, outcome) in self.engines.drain(..).zip(outcomes) {
            if let Err(error) = outcome {
                errors.push(format!("{}: {error}", engine.site));
                remaining.push(engine);
            }
        }
        self.engines = remaining;
        if errors.is_empty() {
            Ok(())
        } else {
            Err(format!("could not release VCR backend barrier: {}", errors.join("; ")).into())
        }
    }
}

impl Drop for BackendBarrier {
    fn drop(&mut self) {
        drop(self.release());
    }
}

/// Count rejected responses already written by the in-pod burst client.
fn held_quota_denials(pod: &str) -> Result<usize, Box<dyn std::error::Error>> {
    let script = "count=0; for file in /tmp/quota-*; do [ -f \"$file\" ] || continue; if grep -Eq '^HTTP/[0-9.]+ 429 ' \"$file\"; then count=$((count + 1)); fi; done; printf '%s\\n' \"$count\"";
    let output = kubectl_barrier("west", &["exec", pod, "--", "sh", "-c", script])?;
    Ok(String::from_utf8(output.stdout)?.trim().parse::<usize>()?)
}

/// Read the active-reservation count in one bounded Valkey exec while requests
/// remain held. Using the server's TIME keeps expiry checks on its own clock.
fn held_active_reservations() -> Result<u64, Box<dyn std::error::Error>> {
    let script = format!(
        "set -eu; set -- $(valkey-cli -a \"${{VALKEY_PASSWORD}}\" --no-auth-warning time); [ \"$#\" -eq 2 ]; now=$(($1 * 1000 + $2 / 1000)); valkey-cli -a \"${{VALKEY_PASSWORD}}\" --no-auth-warning zcount \"{QUOTA_KEY_PREFIX}:v2:active\" \"($now\" +inf"
    );
    let output = kubectl_barrier(
        "west",
        &["exec", &format!("deploy/{VALKEY_DEPLOY}"), "--", "sh", "-c", &script],
    )?;
    Ok(String::from_utf8(output.stdout)?.trim().parse::<u64>()?)
}

/// Wait for all capacity reservations and all remaining denials before release.
fn await_held_quota_decisions(pod: &str, burst: usize) -> Result<(u64, usize), Box<dyn std::error::Error>> {
    let capacity = u64::from(CAPACITY_TOKENS / RESERVED_TOKENS);
    let expected_denials = burst.saturating_sub(usize::try_from(capacity)?);
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let last = (held_active_reservations()?, held_quota_denials(pod)?);
        if last.0 == capacity && last.1 >= expected_denials {
            return Ok(last);
        }
        if Instant::now() >= deadline {
            return Err(format!("backend barrier did not observe overlapping quota decisions: held={} denied={} expected={capacity}/{expected_denials}", last.0, last.1).into());
        }
        std::thread::park_timeout(Duration::from_millis(200));
    }
}

/// Launch a true concurrent burst from an already-running client pod.
fn exec_concurrent_probes(pod: &str, count: usize) -> Result<Vec<HttpResult>, Box<dyn std::error::Error>> {
    let script = concurrent_probe_script(count);
    let output = kubectl("west", &["exec", pod, "--", "sh", "-c", &script], 60)?;
    let raw = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    parse_concurrent_probe_output(&raw, count)
}

/// Best-effort cleanup for pre-created concurrency clients on every exit path.
struct ConcurrencyClients(Vec<String>);

impl Drop for ConcurrencyClients {
    fn drop(&mut self) {
        for pod in &self.0 {
            drop(kubectl(
                "west",
                &["delete", "pod", pod, "--ignore-not-found=true", "--wait=true"],
                30,
            ));
        }
    }
}

/// Run a `valkey-cli` command inside the Valkey pod; never logs the password.
fn valkey_cli(query: &str, secs: u64) -> Result<String, Box<dyn std::error::Error>> {
    let script = format!("valkey-cli -a \"${{VALKEY_PASSWORD}}\" --no-auth-warning {query}");
    let output = kubectl(
        "west",
        &["exec", &format!("deploy/{VALKEY_DEPLOY}"), "--", "sh", "-c", &script],
        secs,
    )?;
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Return the Valkey server clock in milliseconds, avoiding host-to-container
/// clock skew when deciding which counter buckets are inside the window.
fn valkey_server_time_millis() -> Result<u64, Box<dyn std::error::Error>> {
    let time = valkey_cli("time", 20)?;
    let mut fields = time.lines();
    let seconds = fields
        .next()
        .ok_or("Valkey TIME response has no seconds")?
        .trim()
        .parse::<u64>()?;
    let micros = fields
        .next()
        .ok_or("Valkey TIME response has no microseconds")?
        .trim()
        .parse::<u64>()?;
    Ok(seconds.saturating_mul(1_000).saturating_add(micros / 1_000))
}

/// Whether a counter bucket belongs to the qualification's trailing window.
fn counter_bucket_is_current(index: u64, now: u64) -> bool {
    let first_bucket = now.saturating_sub(WINDOW_SECS.saturating_mul(1_000)) / WINDOW_BUCKET_MILLIS;
    let last_bucket = now / WINDOW_BUCKET_MILLIS;
    (first_bucket..=last_bucket).contains(&index)
}

/// Sum the live sliding-window counters for the qualification's one rule.
///
/// The current Valkey backend stores usage in `:v2:*:u<width>:<index>`
/// counters, rather than the retired `:settled` sorted set. Negative values
/// are conservative refund artifacts and are interpreted as zero by the
/// backend's own admission code, so this observer does the same.
fn quota_usage_tokens() -> Result<u64, Box<dyn std::error::Error>> {
    let now = valkey_server_time_millis()?;
    let keys = valkey_cli(
        &format!("--scan --pattern \"{QUOTA_KEY_PREFIX}:v2:*:u{WINDOW_BUCKET_MILLIS}:*\""),
        30,
    )?;
    let mut total: u64 = 0;
    let mut seen = BTreeSet::new();
    for key in keys.lines().filter(|line| !line.trim().is_empty()) {
        if !seen.insert(key) {
            continue;
        }
        let Some(index) = key.rsplit(':').next().and_then(|index| index.parse::<u64>().ok()) else {
            continue;
        };
        if !counter_bucket_is_current(index, now) {
            continue;
        }
        let value = valkey_cli(&format!("get \"{key}\""), 20)?;
        let tokens = value.trim().parse::<i64>().unwrap_or(0).max(0);
        total = total.saturating_add(u64::try_from(tokens).unwrap_or(0));
    }
    Ok(total)
}

/// Observe the backend's atomic namespace-wide active reservation count.
/// Every rule reservation in this topology uses the same fixed estimate, so
/// the reserved-token total is derived without a slower key scan.
fn active_reservations() -> Result<(u64, u64), Box<dyn std::error::Error>> {
    let now = valkey_server_time_millis()?;
    let value = valkey_cli(&format!("zcount \"{QUOTA_KEY_PREFIX}:v2:active\" \"({now}\" +inf"), 20)?;
    let count = value.trim().parse::<u64>().unwrap_or(0);
    let tokens = count.saturating_mul(u64::from(RESERVED_TOKENS));
    Ok((count, tokens))
}

/// Whether an admitted concurrent burst fits within the configured reservation ceiling.
fn concurrent_admission_within_reservation_capacity(admitted: usize) -> bool {
    u32::try_from(admitted).is_ok_and(|admitted| admitted <= CAPACITY_TOKENS / RESERVED_TOKENS)
}

/// Whether every request in a concurrent burst reached the quota decision boundary.
///
/// A transport error, gateway failure, or malformed response is not evidence of
/// quota enforcement. Every client must instead receive either an admission or
/// a quota denial before the burst can qualify the atomic reservation boundary.
fn concurrent_results_are_quota_decisions(results: &[HttpResult]) -> bool {
    results
        .iter()
        .all(|result| matches!(classify(result.status), Outcome::Admitted | Outcome::QuotaDenied))
}

/// Wait for prior admitted requests to finish their asynchronous quota
/// reconciliation before taking a quota-accounting snapshot.
fn await_reservations_settled() -> Result<(), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if active_reservations()?.0 == 0 {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("timed out waiting for quota reservations to settle".into());
        }
        std::thread::park_timeout(Duration::from_millis(100));
    }
}

/// Deploy `forge up` (cluster creation only; stacks are applied per phase).
fn forge_up(session: &Session) -> Result<(), Box<dyn std::error::Error>> {
    let config = session.config.to_string_lossy().into_owned();
    let state_dir = session.state_dir.to_string_lossy().into_owned();
    let forge = session.forge.to_string_lossy().into_owned();
    run_timed(
        &forge,
        &[
            "--config",
            &config,
            "--state-dir",
            &state_dir,
            "--non-interactive",
            "up",
        ],
        600,
    )?;
    Ok(())
}

/// Load one image into every Kind cluster with an explicit pull-free load.
fn load_image(image: &str) -> Result<(), Box<dyn std::error::Error>> {
    for cluster in CLUSTERS {
        let names = RUN_IDENTITY.get().ok_or("run identity is not initialized")?;
        let name = names.kind_cluster(cluster).to_owned();
        run_timed("kind", &["load", "docker-image", image, "--name", &name], 300)?;
    }
    Ok(())
}

/// Load every immutable image referenced by the topology into all clusters.
fn load_images(session: &Session) -> Result<(), Box<dyn std::error::Error>> {
    let tag = &session.image_tag;
    load_image(&format!("praxis-ai:{tag}"))?;
    load_image(&format!("grid-operator:{tag}"))?;
    load_image(&format!("grid-overlay-sync:{tag}"))?;
    load_image(&crate::env::image_overrides::sim_image())?;
    Ok(())
}

/// Apply a single Forge stack to one cluster.
fn apply_stack(session: &Session, cluster: &str, stack: &str) -> Result<(), Box<dyn std::error::Error>> {
    let config = session.config.to_string_lossy().into_owned();
    let state_dir = session.state_dir.to_string_lossy().into_owned();
    let forge = session.forge.to_string_lossy().into_owned();
    let result = run_timed(
        &forge,
        &[
            "--config",
            &config,
            "--state-dir",
            &state_dir,
            "--non-interactive",
            "stack",
            "apply",
            cluster,
            stack,
        ],
        300,
    );
    if result.is_err() {
        capture_stack_failure(cluster, stack);
    }
    result.map(|_| ())
}

/// Resolve the namespace and deployment whose logs diagnose one failed stack.
fn stack_failure_target(cluster: &str, stack: &str) -> (String, String) {
    match stack {
        "metallb" => ("metallb-system".to_owned(), "controller".to_owned()),
        "vcr-backend" => (NAMESPACE.to_owned(), format!("vcr-inference-{cluster}")),
        "consumer-west-a" => (NAMESPACE.to_owned(), CONSUMER_A.to_owned()),
        "consumer-west-b" => (NAMESPACE.to_owned(), CONSUMER_B.to_owned()),
        "provider-gateway" => (NAMESPACE.to_owned(), "provider-gateway".to_owned()),
        "valkey" => (NAMESPACE.to_owned(), VALKEY_DEPLOY.to_owned()),
        stack if stack.ends_with("-operator-base") => (NAMESPACE.to_owned(), "grid-operator".to_owned()),
        _ => (NAMESPACE.to_owned(), stack.to_owned()),
    }
}

/// Capture bounded Kubernetes state before a failed stack is torn down.
fn capture_stack_failure(cluster: &str, stack: &str) {
    note(&format!("diagnostics: {stack} failed on {cluster}"));
    let (namespace, deployment) = stack_failure_target(cluster, stack);
    let deployment_resource = format!("deployment/{deployment}");
    for args in [
        vec!["get", "pods", "-o", "wide"],
        vec!["get", "deployments", "-o", "wide"],
        vec!["describe", "deployment", &deployment],
        vec!["get", "events", "--sort-by=.lastTimestamp"],
        vec!["logs", &deployment_resource, "--all-containers", "--tail=100"],
    ] {
        match kubectl_unchecked_in_namespace(cluster, &namespace, &args, 15) {
            Ok(output) => {
                let stdout = crate::env::safe_truncate_str(String::from_utf8_lossy(&output.stdout).trim(), 8_000);
                let stderr = crate::env::safe_truncate_str(String::from_utf8_lossy(&output.stderr).trim(), 2_000);
                eprintln!("[token-rate-limit] kubectl {}\n{stdout}\n{stderr}", args.join(" "));
            },
            Err(error) => eprintln!("[token-rate-limit] kubectl {} failed: {error}", args.join(" ")),
        }
    }
}

/// Apply a per-site stack (named `<site>-<suffix>`) across all clusters.
fn apply_per_site(session: &Session, suffix: &str) -> Result<(), Box<dyn std::error::Error>> {
    for cluster in CLUSTERS {
        apply_stack(session, cluster, &format!("{cluster}{suffix}"))?;
    }
    Ok(())
}

/// Apply a shared stack (same name) across all clusters.
fn apply_shared(session: &Session, stack: &str) -> Result<(), Box<dyn std::error::Error>> {
    for cluster in CLUSTERS {
        apply_stack(session, cluster, stack)?;
    }
    Ok(())
}

/// Verify a Service load-balancer IP capture is populated for a cluster.
fn verify_lb_ip(cluster: &str, service: &str) -> Result<(), Box<dyn std::error::Error>> {
    let jsonpath = "jsonpath={.status.loadBalancer.ingress[0].ip}";
    let out = kubectl(cluster, &["get", "svc", service, "-o", jsonpath], 60)?;
    let ip = String::from_utf8_lossy(&out.stdout);
    if ip.trim().is_empty() {
        return Err(format!("{cluster}/{service} has no load-balancer IP").into());
    }
    Ok(())
}

/// Apply operator base and confirm each site published a SWIM IP.
fn deploy_operator_bases(session: &Session) -> Result<(), Box<dyn std::error::Error>> {
    apply_per_site(session, "-operator-base")?;
    for cluster in CLUSTERS {
        verify_lb_ip(cluster, "grid-operator-swim")?;
    }
    Ok(())
}

/// Apply provider gateways and confirm each site published its gateway IP.
fn deploy_provider_gateways(session: &Session) -> Result<(), Box<dyn std::error::Error>> {
    apply_shared(session, "provider-gateway")?;
    for cluster in CLUSTERS {
        verify_lb_ip(cluster, "provider-gateway")?;
    }
    Ok(())
}

/// Apply Grid sites and trust in the required order (peer pins before self-pin).
fn deploy_sites_and_trust(session: &Session) -> Result<(), Box<dyn std::error::Error>> {
    apply_per_site(session, "-site")?;
    apply_per_site(session, "-trust-bootstrap")?;
    apply_shared(session, "site-trust-bootstrap")?;
    Ok(())
}

/// Apply the west-only Valkey and both consumer gateways.
fn deploy_consumers(session: &Session) -> Result<(), Box<dyn std::error::Error>> {
    apply_stack(session, "west", "valkey")?;
    apply_stack(session, "west", "consumer-west-a")?;
    apply_stack(session, "west", "consumer-west-b")?;
    Ok(())
}

/// Emit a progress line to stderr (never includes secrets).
fn note(message: &str) {
    eprintln!("[token-rate-limit] {message}");
}

/// Deploy the whole topology in explicit dependency order.
fn deploy(session: &Session) -> Result<(), Box<dyn std::error::Error>> {
    crate::env::certs::generate_all(
        &CERTIFICATE_IDENTITIES
            .iter()
            .map(|identity| (*identity).to_owned())
            .collect::<Vec<_>>(),
    )?;
    note("forge up (clusters + network)");
    forge_up(session)?;
    note("loading immutable images into all clusters");
    load_images(session)?;
    note("phase: metallb");
    apply_shared(session, "metallb")?;
    note("phase: operator bases + SWIM captures");
    deploy_operator_bases(session)?;
    note("phase: operator seeds");
    apply_per_site(session, "-operator-seed")?;
    note("phase: vcr backends + provider boundary");
    apply_shared(session, "vcr-backend")?;
    apply_shared(session, "provider-boundary")?;
    note("phase: provider gateways + captures");
    deploy_provider_gateways(session)?;
    note("phase: sites + trust");
    deploy_sites_and_trust(session)?;
    note("phase: valkey + consumers");
    deploy_consumers(session)?;
    wait_for_consumers()?;
    Ok(())
}

/// Wait for both consumer gateway deployments to become available.
fn wait_for_consumers() -> Result<(), Box<dyn std::error::Error>> {
    let context = context_for("west");
    for gateway in CONSUMERS {
        crate::env::kubectl::wait_for_rollout_ns(&context, gateway, NAMESPACE, "deployment")?;
    }
    Ok(())
}

/// Read and parse one consumer gateway's accepted overlay `ConfigMap`.
fn read_overlay(gateway: &str) -> Result<OverlayView, Box<dyn std::error::Error>> {
    let name = format!("grid-overlay-{LOGICAL_NETWORK}-{gateway}");
    let out = kubectl("west", &["get", "configmap", &name, "-o", "json"], 30)?;
    let map: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    parse_overlay(&map)
}

/// Parse the routing overlay JSON embedded in a `ConfigMap` value.
fn parse_overlay(config_map: &serde_json::Value) -> Result<OverlayView, Box<dyn std::error::Error>> {
    let raw = config_map
        .get("data")
        .and_then(|data| data.get("routing-overlay.json"))
        .and_then(serde_json::Value::as_str)
        .ok_or("overlay ConfigMap lacks routing-overlay.json")?;
    let value: serde_json::Value = serde_json::from_str(raw)?;
    let overlay = value.get("overlay").ok_or("overlay payload missing")?;
    let candidates = overlay.get("candidates").ok_or("overlay lacks candidates")?;
    let candidates: Vec<OverlayCandidate> = serde_json::from_value(candidates.clone())?;
    let revision = json_str(&value, &["revision", "value"]).ok_or("overlay lacks revision")?;
    let policy = json_str(overlay, &["selection_policy", "mode"]).ok_or("overlay lacks policy")?;
    Ok(OverlayView {
        revision,
        selection_policy: policy,
        candidates,
    })
}

/// Follow a JSON path of object keys to a string leaf.
fn json_str(value: &serde_json::Value, path: &[&str]) -> Option<String> {
    let mut current = value;
    for key in path {
        current = current.get(key)?;
    }
    current.as_str().map(str::to_owned)
}

/// Confirm an overlay has three round-robin candidates spanning all sites.
fn validate_overlay(view: &OverlayView) -> Result<(), Box<dyn std::error::Error>> {
    if view.selection_policy != "roundRobin" || view.candidates.len() != 3 {
        return Err("overlay must contain three roundRobin candidates".into());
    }
    let sites: Vec<&str> = view.candidates.iter().map(|c| c.site.as_str()).collect();
    let missing = CLUSTERS.iter().any(|site| !sites.contains(site));
    let unstable = view
        .candidates
        .iter()
        .any(|c| c.stable_id.is_empty() || c.selection_group != 0);
    if missing || unstable {
        return Err("overlay candidates lack stable per-site group-zero identities".into());
    }
    Ok(())
}

/// A single consumer gateway's convergence observation.
struct ConsumerObservation {
    /// Consumer gateway release name.
    gateway: String,
    /// Parsed accepted overlay from the Grid `ConfigMap`, when readable.
    overlay: Option<OverlayView>,
    /// Praxis-reported accepted revision from the gateway log, if present.
    praxis_accepted: Option<String>,
    /// Praxis-reported serving revision from the gateway log, if present.
    praxis_serving: Option<String>,
}

/// Strip ANSI SGR (CSI) sequences emitted by the gateway tracing subscriber.
fn strip_csi_sgr(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(character) = chars.next() {
        if character == '\x1b' {
            if chars.next() == Some('[') {
                for final_byte in chars.by_ref() {
                    if final_byte.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else {
            output.push(character);
        }
    }
    output
}

/// Return the latest exact `field=value` from logs.
///
/// The `field=` prefix must sit at a whitespace boundary, so `serving_revision`
/// never matches inside `previous_serving_revision` or `retained_serving_revision`.
/// Both quoted (`field="v"`) and unquoted (`field=v`) values are supported.
fn latest_log_field(logs: &str, field: &str) -> Option<String> {
    let prefix = format!("{field}=");
    logs.lines()
        .rev()
        .find_map(|line| {
            line.match_indices(&prefix).find_map(|(index, _)| {
                let at_boundary = index == 0
                    || line
                        .get(..index)
                        .and_then(|value| value.chars().next_back())
                        .is_some_and(char::is_whitespace);
                if !at_boundary {
                    return None;
                }
                let value = line.get(index + prefix.len()..)?;
                let parsed = value.strip_prefix('"').map_or_else(
                    || value.split_whitespace().next().unwrap_or(""),
                    |quoted| quoted.split('"').next().unwrap_or(""),
                );
                Some(parsed.to_owned())
            })
        })
        .filter(|value| !value.is_empty())
}

/// Read a consumer gateway's Praxis-reported `(accepted, serving)` revisions.
fn consumer_praxis_revisions(gateway: &str) -> (Option<String>, Option<String>) {
    let context = context_for("west");
    let deployment = format!("deployment/{gateway}");
    let args = [
        "--context",
        &context,
        "-n",
        NAMESPACE,
        "logs",
        &deployment,
        "-c",
        "praxis",
        "--tail=400",
    ];
    let logs = match spawn_timed("kubectl", &args, 30) {
        Ok(output) if output.status.success() => strip_csi_sgr(&String::from_utf8_lossy(&output.stdout)),
        _ => return (None, None),
    };
    (
        latest_log_field(&logs, "accepted_revision"),
        latest_log_field(&logs, "serving_revision"),
    )
}

/// Observe one consumer: its accepted overlay plus Praxis accepted/serving revisions.
fn observe_consumer(gateway: &str) -> ConsumerObservation {
    let (praxis_accepted, praxis_serving) = consumer_praxis_revisions(gateway);
    ConsumerObservation {
        gateway: gateway.to_owned(),
        overlay: read_overlay(gateway).ok(),
        praxis_accepted,
        praxis_serving,
    }
}

/// Observe every consumer gateway once.
fn observe_consumers() -> Vec<ConsumerObservation> {
    CONSUMERS.iter().map(|gateway| observe_consumer(gateway)).collect()
}

/// First 12 characters of a revision, for compact diagnostics.
fn short_rev(value: &str) -> &str {
    value.get(..value.len().min(12)).unwrap_or(value)
}

/// Decide whether every consumer is serving the exact accepted Grid revision.
///
/// Returns the validated overlays and the shared revision only when, for both
/// consumers: the overlay is valid, the Grid revision is nonempty, and Praxis's
/// accepted and serving revisions both equal it, and both consumers share one
/// current revision.
fn convergence_ready(observations: &[ConsumerObservation]) -> Option<(Overlays, String)> {
    if observations.len() != CONSUMERS.len() {
        return None;
    }
    let mut overlays: Overlays = BTreeMap::new();
    let mut revisions: Vec<String> = Vec::new();
    for observation in observations {
        let overlay = observation.overlay.as_ref()?;
        validate_overlay(overlay).ok()?;
        let grid = overlay.revision.as_str();
        if grid.is_empty()
            || observation.praxis_accepted.as_deref() != Some(grid)
            || observation.praxis_serving.as_deref() != Some(grid)
        {
            return None;
        }
        overlays.insert(observation.gateway.clone(), overlay.clone());
        revisions.push(grid.to_owned());
    }
    let first = revisions.first()?;
    revisions
        .iter()
        .all(|revision| revision == first)
        .then(|| (overlays, first.clone()))
}

/// Compact per-consumer last-observed revisions for timeout diagnostics.
fn convergence_diagnostics(observations: &[ConsumerObservation]) -> String {
    observations
        .iter()
        .map(|observation| {
            let grid = observation
                .overlay
                .as_ref()
                .map_or("none", |overlay| overlay.revision.as_str());
            let accepted = observation.praxis_accepted.as_deref().unwrap_or("none");
            let serving = observation.praxis_serving.as_deref().unwrap_or("none");
            let sites = observation.overlay.as_ref().map_or_else(
                || "none".to_owned(),
                |overlay| {
                    overlay
                        .candidates
                        .iter()
                        .map(|candidate| candidate.site.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                },
            );
            format!(
                "{}[grid={} sites={} praxis_accepted={} praxis_serving={}]",
                observation.gateway,
                short_rev(grid),
                sites,
                short_rev(accepted),
                short_rev(serving)
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Gate traffic until both consumer gateways are serving the exact overlay
/// revision Grid accepted.
///
/// State-based polling (no fixed success sleep): requires, for both consumers,
/// a valid three-candidate overlay whose Grid revision equals Praxis's accepted
/// and serving revisions, with both consumers on one shared revision, held
/// stable across one poll before returning. On timeout it reports each
/// consumer's last observed Grid/accepted/serving revisions.
fn await_overlay_convergence() -> Result<Overlays, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + OVERLAY_CONVERGENCE_TIMEOUT;
    let mut pending: Option<String> = None;
    loop {
        let observations = observe_consumers();
        if let Some((overlays, revision)) = convergence_ready(&observations) {
            if pending.as_deref() == Some(revision.as_str()) {
                return Ok(overlays);
            }
            pending = Some(revision);
        } else {
            pending = None;
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "consumers did not reach a stable serving revision matching Grid within {}s: {}",
                OVERLAY_CONVERGENCE_TIMEOUT.as_secs(),
                convergence_diagnostics(&observations)
            )
            .into());
        }
        std::thread::park_timeout(Duration::from_secs(5));
    }
}

/// Return the site set represented in an accepted consumer overlay.
fn overlay_sites(view: &OverlayView) -> BTreeSet<String> {
    view.candidates.iter().map(|candidate| candidate.site.clone()).collect()
}

/// Determine whether both quota consumers are serving one expected
/// regional-policy candidate set and one exact Grid revision.
fn regional_policy_convergence_ready(
    observations: &[ConsumerObservation],
    expected_sites: &BTreeSet<String>,
    previous_revision: Option<&str>,
) -> Option<(Overlays, String)> {
    if observations.len() != CONSUMERS.len() {
        return None;
    }
    let mut overlays = Overlays::new();
    let mut revision: Option<String> = None;
    for observation in observations {
        let overlay = observation.overlay.as_ref()?;
        if overlay.revision.is_empty()
            || previous_revision.is_some_and(|previous| overlay.revision == previous)
            || overlay_sites(overlay) != *expected_sites
            || overlay
                .candidates
                .iter()
                .any(|candidate| candidate.stable_id.is_empty())
            || observation.praxis_accepted.as_deref() != Some(overlay.revision.as_str())
            || observation.praxis_serving.as_deref() != Some(overlay.revision.as_str())
        {
            return None;
        }
        if revision.as_deref().is_some_and(|current| current != overlay.revision) {
            return None;
        }
        revision = Some(overlay.revision.clone());
        overlays.insert(observation.gateway.clone(), overlay.clone());
    }
    revision.map(|revision| (overlays, revision))
}

/// Wait until both consumers have served a stable regional-policy revision.
fn await_regional_policy_convergence(
    expected_sites: &BTreeSet<String>,
    previous_revision: Option<&str>,
    expected_revision: Option<&str>,
) -> Result<(Overlays, String), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + OVERLAY_CONVERGENCE_TIMEOUT;
    let mut pending: Option<String> = None;
    loop {
        let observations = observe_consumers();
        if let Some((overlays, revision)) =
            regional_policy_convergence_ready(&observations, expected_sites, previous_revision)
                .filter(|(_, revision)| expected_revision.is_none_or(|expected| revision == expected))
        {
            if pending.as_deref() == Some(revision.as_str()) {
                return Ok((overlays, revision));
            }
            pending = Some(revision);
        } else {
            pending = None;
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "regional policy did not converge to {expected_sites:?} at revision {expected_revision:?} across both consumers: {}",
                convergence_diagnostics(&observations)
            )
            .into());
        }
        std::thread::park_timeout(Duration::from_secs(5));
    }
}

/// Build a passed/failed scenario result.
fn scenario(name: &str, passed: bool, detail: String, facts: BTreeMap<String, serde_json::Value>) -> ScenarioResult {
    ScenarioResult {
        name: name.to_owned(),
        passed,
        detail,
        facts,
    }
}

/// Record a probe into the shared results log and return its outcome.
fn record(results: &mut Vec<HttpResult>, result: HttpResult) -> Outcome {
    let outcome = classify(result.status);
    results.push(result);
    outcome
}

/// Whether a probe failed before receiving any HTTP response.
fn is_transport_failure(status: u16) -> bool {
    status == 0
}

/// Retry only transport failures while retaining every attempt as evidence.
/// Real HTTP responses, including quota and provider errors, are never retried.
fn probe_with_transport_retry(
    results: &mut Vec<HttpResult>,
    label: &str,
    gateway: &str,
    credential: Credential,
) -> Result<HttpResult, Box<dyn std::error::Error>> {
    for retry in 0..=TRANSPORT_RETRIES {
        let mut result = probe(&format!("{label}-transport-{retry}"), gateway, credential)?;
        if !is_transport_failure(result.status) || retry == TRANSPORT_RETRIES {
            label.clone_into(&mut result.label);
            return Ok(result);
        }
        results.push(result);
    }
    Err("transport retry loop ended without a result".into())
}

/// Scenario: valid Alice auth is admitted on both gateways with attribution.
fn scenario_valid_auth(results: &mut Vec<HttpResult>) -> Result<ScenarioResult, Box<dyn std::error::Error>> {
    let mut facts = BTreeMap::new();
    let mut ok = true;
    for gateway in CONSUMERS {
        let result = probe_with_transport_retry(results, &format!("valid-{gateway}"), gateway, Credential::Valid)?;
        let site = result.provider_site.clone();
        let admitted = record(results, result) == Outcome::Admitted;
        facts.insert(
            gateway.to_owned(),
            serde_json::json!({ "admitted": admitted, "site": site }),
        );
        ok = ok && admitted && site.is_some();
    }
    Ok(scenario(
        "valid_auth",
        ok,
        "Alice admitted with regional attribution".to_owned(),
        facts,
    ))
}

/// Issue one probe, record it, and return its classified outcome.
fn probe_and_record(
    results: &mut Vec<HttpResult>,
    label: &str,
    gateway: &str,
    credential: Credential,
) -> Result<Outcome, Box<dyn std::error::Error>> {
    let result = probe(label, gateway, credential)?;
    Ok(record(results, result))
}

/// Scenario: rejected credentials do not charge the shared quota window.
fn scenario_auth_rejection(results: &mut Vec<HttpResult>) -> Result<ScenarioResult, Box<dyn std::error::Error>> {
    reset_window();
    await_reservations_settled()?;
    let before = quota_usage_tokens()?;
    if before != 0 {
        return Err(
            format!("rejected-credentials proof requires an empty quota window; observed {before} tokens").into(),
        );
    }
    let mut outcomes = Vec::new();
    let mut usage_after_each = Vec::new();
    let mut observation_millis = Vec::new();
    for (label, credential) in [
        ("missing-auth", Credential::Missing),
        ("malformed-auth", Credential::Malformed),
        ("wrong-password", Credential::WrongPassword),
    ] {
        let started = Instant::now();
        let outcome = probe_and_record(results, label, CONSUMER_A, credential)?;
        let usage = quota_usage_tokens()?;
        let elapsed = started.elapsed();
        if !auth_observation_is_current(elapsed) {
            return Err(format!("{label}: quota observation took {elapsed:?}, exceeding the rolling window").into());
        }
        outcomes.push(outcome);
        usage_after_each.push(usage);
        observation_millis.push(elapsed.as_millis());
    }
    let after = usage_after_each
        .last()
        .copied()
        .ok_or("no rejected-credential probes were recorded")?;
    let all_401 = outcomes.iter().all(|outcome| *outcome == Outcome::Unauthorized);
    let statuses = outcomes
        .iter()
        .map(|outcome| format!("{outcome:?}"))
        .collect::<Vec<_>>();
    let facts = BTreeMap::from([
        ("statuses".to_owned(), serde_json::json!(statuses)),
        (
            "quota_usage_tokens_after_each".to_owned(),
            serde_json::json!(usage_after_each),
        ),
        ("observation_millis".to_owned(), serde_json::json!(observation_millis)),
        (
            "quota_usage_tokens_delta".to_owned(),
            serde_json::json!(after.saturating_sub(before)),
        ),
    ]);
    let detail = "bad auth rejected without charging quota".to_owned();
    Ok(scenario(
        "auth_rejection",
        all_401 && usage_after_each.iter().all(|usage| *usage == 0),
        detail,
        facts,
    ))
}

/// A rejected-credential charge cannot expire within its own observation.
fn auth_observation_is_current(elapsed: Duration) -> bool {
    elapsed < Duration::from_secs(WINDOW_SECS)
}

/// Scenario: readiness/probe traffic does not consume the inference quota.
fn scenario_probe_no_quota() -> Result<ScenarioResult, Box<dyn std::error::Error>> {
    let before = quota_usage_tokens()?;
    std::thread::park_timeout(Duration::from_secs(15));
    let after = quota_usage_tokens()?;
    let spec = kubectl(
        "west",
        &[
            "get",
            "deploy",
            CONSUMER_A,
            "-o",
            "jsonpath={.spec.template.spec.containers[0].readinessProbe}",
        ],
        30,
    )?;
    let probe_spec = String::from_utf8_lossy(&spec.stdout).trim().to_owned();
    let facts = BTreeMap::from([
        ("quota_usage_tokens_before".to_owned(), serde_json::json!(before)),
        ("quota_usage_tokens_after".to_owned(), serde_json::json!(after)),
        ("readiness_probe".to_owned(), serde_json::json!(probe_spec)),
    ]);
    Ok(scenario(
        "probe_no_quota",
        after == before,
        "quota state unchanged across a probe-only interval (no reservation)".to_owned(),
        facts,
    ))
}

/// Exhaust the shared budget from one gateway; return admitted provider sites.
fn exhaust_budget(results: &mut Vec<HttpResult>) -> Result<ExhaustOutcome, Box<dyn std::error::Error>> {
    let attempts = (CAPACITY_TOKENS / RESERVED_TOKENS).saturating_add(4);
    let mut sites = Vec::new();
    let mut saw_denied = false;
    for index in 0..attempts {
        let gateway = consumer_for(index as usize);
        let result = probe_with_transport_retry(results, &format!("exhaust-{index}"), gateway, Credential::Valid)?;
        if let Some(site) = result.provider_site.clone() {
            sites.push(site);
        }
        if record(results, result) == Outcome::QuotaDenied {
            saw_denied = true;
        }
    }
    Ok((sites, saw_denied))
}

/// Scenario: both gateways share one Alice budget and route across all sites.
fn scenario_shared_budget(
    results: &mut Vec<HttpResult>,
    distribution: &mut BTreeMap<String, u32>,
) -> Result<ScenarioResult, Box<dyn std::error::Error>> {
    reset_window();
    let (sites, saw_denied) = exhaust_budget(results)?;
    for site in &sites {
        *distribution.entry(site.clone()).or_insert(0) += 1;
    }
    let denied_b =
        classify(probe_with_transport_retry(results, "shared-b-after-exhaust", CONSUMER_B, Credential::Valid)?.status);
    let all_sites = CLUSTERS.iter().all(|site| distribution.contains_key(*site));
    let facts = BTreeMap::from([
        ("distribution".to_owned(), serde_json::json!(distribution)),
        (
            "second_gateway_denied".to_owned(),
            serde_json::json!(denied_b == Outcome::QuotaDenied),
        ),
    ]);
    let passed = saw_denied && all_sites && denied_b == Outcome::QuotaDenied;
    Ok(scenario(
        "shared_budget_and_distribution",
        passed,
        "shared budget; routed across sites".to_owned(),
        facts,
    ))
}

/// Hold admitted requests at all backends while the remaining probes reach
/// the shared quota decision.
///
/// One pre-created client pod forks all curl processes in its own network
/// namespace. This is a real simultaneous burst: unlike independent `kubectl
/// exec` calls, it cannot be serialized by the Kubernetes API server.
fn concurrent_admitted(count: usize) -> Result<ConcurrentEvidence, Box<dyn std::error::Error>> {
    let client = create_concurrency_client()?;
    let clients = ConcurrencyClients(vec![client.clone()]);
    await_reservations_settled()?;
    let mut barrier = BackendBarrier::pause()?;
    barrier.verify_held()?;
    let probe_client = client.clone();
    let burst_started = Instant::now();
    let handle =
        std::thread::spawn(move || exec_concurrent_probes(&probe_client, count).map_err(|error| error.to_string()));
    let held = await_held_quota_decisions(&client, count).and_then(|facts| {
        if burst_started.elapsed() >= BACKEND_BARRIER_VERIFY_BUDGET {
            return Err("quota decisions arrived too late to verify and release held probes".into());
        }
        barrier.verify_held()?;
        if burst_started.elapsed() >= BACKEND_BARRIER_RELEASE_BUDGET {
            return Err("backend verification left too little time to release held probes".into());
        }
        Ok(facts)
    });
    let release = barrier.release();
    let release_elapsed_millis = burst_started.elapsed().as_millis();
    let joined = handle
        .join()
        .map_err(|_panic| "concurrent probe thread panicked".to_owned())
        .and_then(std::convert::identity);
    let errors = [
        held.as_ref().err().map(ToString::to_string),
        release.as_ref().err().map(ToString::to_string),
        joined.as_ref().err().cloned(),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();
    if !errors.is_empty() {
        return Err(errors.join("; ").into());
    }
    if release_elapsed_millis >= u128::from(RESERVATION_TIMEOUT_SECS).saturating_mul(1_000) {
        return Err("backend release exceeded the quota reservation lifetime".into());
    }
    let (held_reservations, held_denials) = held?;
    release?;
    let results = joined.map_err(std::io::Error::other)?;
    let admitted = results
        .iter()
        .filter(|result| classify(result.status) == Outcome::Admitted)
        .count();
    let max_active = held_reservations;
    let max_active_tokens = held_reservations.saturating_mul(u64::from(RESERVED_TOKENS));
    drop(clients);
    Ok(ConcurrentEvidence {
        admitted,
        held_reservations,
        held_denials,
        release_elapsed_millis,
        max_active,
        max_active_tokens,
        results,
    })
}

/// Scenario: concurrent reservations never admit more than the window allows.
///
/// The VCR engines keep admitted requests open until the Valkey ledger shows
/// four overlapping reservations and the other four requests report 429.
fn scenario_concurrency(results: &mut Vec<HttpResult>) -> Result<ScenarioResult, Box<dyn std::error::Error>> {
    reset_window();
    let burst = 8;
    let concurrent = concurrent_admitted(burst)?;
    let saw_quota_denial = concurrent
        .results
        .iter()
        .any(|result| classify(result.status) == Outcome::QuotaDenied);
    let terminal_outcomes = concurrent_results_are_quota_decisions(&concurrent.results);
    let unexpected_statuses = concurrent
        .results
        .iter()
        .filter_map(|result| {
            (!matches!(classify(result.status), Outcome::Admitted | Outcome::QuotaDenied)).then_some(result.status)
        })
        .collect::<Vec<_>>();
    results.extend(concurrent.results);
    let usage = quota_usage_tokens()?;
    let facts = BTreeMap::from([
        ("concurrent_burst".to_owned(), serde_json::json!(burst)),
        ("concurrent_admitted".to_owned(), serde_json::json!(concurrent.admitted)),
        (
            "held_reservations".to_owned(),
            serde_json::json!(concurrent.held_reservations),
        ),
        (
            "held_quota_denials".to_owned(),
            serde_json::json!(concurrent.held_denials),
        ),
        (
            "release_elapsed_millis".to_owned(),
            serde_json::json!(concurrent.release_elapsed_millis),
        ),
        (
            "max_active_reservations".to_owned(),
            serde_json::json!(concurrent.max_active),
        ),
        (
            "max_active_reserved_tokens".to_owned(),
            serde_json::json!(concurrent.max_active_tokens),
        ),
        (
            "reservation_admission_ceiling".to_owned(),
            serde_json::json!(CAPACITY_TOKENS / RESERVED_TOKENS),
        ),
        (
            "all_requests_reached_quota_boundary".to_owned(),
            serde_json::json!(terminal_outcomes),
        ),
        ("unexpected_statuses".to_owned(), serde_json::json!(unexpected_statuses)),
        ("quota_usage_tokens".to_owned(), serde_json::json!(usage)),
    ]);
    let passed = concurrent.admitted == usize::try_from(CAPACITY_TOKENS / RESERVED_TOKENS)?
        && saw_quota_denial
        && terminal_outcomes
        && concurrent.held_reservations == u64::from(CAPACITY_TOKENS / RESERVED_TOKENS)
        && concurrent.held_denials == burst - concurrent.admitted
        && concurrent_admission_within_reservation_capacity(concurrent.admitted)
        && usage <= u64::from(CAPACITY_TOKENS);
    Ok(scenario(
        "concurrency_no_over_admission",
        passed,
        "no over-admission under load".to_owned(),
        facts,
    ))
}

/// Poll until a fresh valid request is admitted after natural window expiry.
fn await_window_reset() -> Result<(), Box<dyn std::error::Error>> {
    let timeout = Duration::from_secs(WINDOW_SECS.saturating_add(90));
    poll_until(timeout, Duration::from_secs(5), || {
        let result = probe("window-probe", CONSUMER_A, Credential::Valid)?;
        Ok((classify(result.status) == Outcome::Admitted).then_some(()))
    })
}

/// Wait until one consumer can again reserve quota after a Valkey restart.
///
/// A Kubernetes rollout proves only that the Valkey pod is Ready. It does not
/// prove that each independent gateway's pooled Valkey connection has recovered
/// from the broken pipe caused by the outage. An admitted request is the
/// data-plane proof required before the next scenario can make policy claims.
fn await_consumer_quota_backend_ready(consumer: &str) -> Result<u32, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut attempts = 0_u32;
    loop {
        attempts = attempts.saturating_add(1);
        let result = probe(&format!("quota-backend-ready-{consumer}"), consumer, Credential::Valid)?;
        if classify(result.status) == Outcome::Admitted {
            return Ok(attempts);
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "consumer {consumer} did not recover Valkey-backed quota admission within 90s (last HTTP {})",
                result.status
            )
            .into());
        }
        std::thread::park_timeout(Duration::from_secs(1));
    }
}

/// Prove that every quota consumer has recovered its own Valkey connection.
fn await_all_consumers_quota_backend_ready() -> Result<BTreeMap<String, u32>, Box<dyn std::error::Error>> {
    let mut attempts = BTreeMap::new();
    for consumer in CONSUMERS {
        attempts.insert(consumer.to_owned(), await_consumer_quota_backend_ready(consumer)?);
    }
    Ok(attempts)
}

/// Scenario: the sliding window recovers admission naturally (no mutation).
fn scenario_window_expiry(results: &mut Vec<HttpResult>) -> Result<ScenarioResult, Box<dyn std::error::Error>> {
    reset_window();
    exhaust_budget(results)?;
    let start = Instant::now();
    let recovered = await_window_reset().is_ok();
    let facts = BTreeMap::from([(
        "recovery_seconds".to_owned(),
        serde_json::json!(start.elapsed().as_secs()),
    )]);
    Ok(scenario(
        "window_expiry_recovery",
        recovered,
        "admission recovered after real expiry".to_owned(),
        facts,
    ))
}

/// Scenario: restarting a consumer preserves Valkey-backed quota state.
fn scenario_restart_persistence(results: &mut Vec<HttpResult>) -> Result<ScenarioResult, Box<dyn std::error::Error>> {
    reset_window();
    exhaust_budget(results)?;
    let before = quota_usage_tokens()?;
    let peer_before = probe("peer-before-restart", CONSUMER_B, Credential::Valid)?;
    let peer_before_outcome = classify(peer_before.status);
    record(results, peer_before);
    restart_consumer(CONSUMER_A)?;
    let after = quota_usage_tokens()?;
    let peer_after = probe("peer-after-restart", CONSUMER_B, Credential::Valid)?;
    let peer_after_outcome = classify(peer_after.status);
    record(results, peer_after);
    let post_restart = probe("restarted-consumer", CONSUMER_A, Credential::Valid)?;
    let post_restart_status = post_restart.status;
    let post_restart_outcome = classify(post_restart.status);
    record(results, post_restart);
    let evidence = RestartEvidence {
        before,
        after,
        peer_before: peer_before_outcome,
        peer_after: peer_after_outcome,
        restarted_status: post_restart_status,
        restarted_outcome: post_restart_outcome,
    };
    Ok(scenario(
        "restart_persistence",
        evidence.passed(),
        "shared exhausted quota remained visible during and after consumer restart".to_owned(),
        evidence.facts(),
    ))
}

/// Restart one west consumer and wait for the namespace-scoped rollout.
fn restart_consumer(consumer: &str) -> Result<(), Box<dyn std::error::Error>> {
    let context = context_for("west");
    kubectl("west", &["rollout", "restart", &format!("deployment/{consumer}")], 60)?;
    crate::env::kubectl::wait_for_rollout_ns(&context, consumer, NAMESPACE, "deployment")
}

/// Scale the Valkey deployment to a replica count and wait for rollout.
fn scale_valkey(replicas: u32) -> Result<(), Box<dyn std::error::Error>> {
    kubectl(
        "west",
        &[
            "scale",
            &format!("deploy/{VALKEY_DEPLOY}"),
            &format!("--replicas={replicas}"),
        ],
        60,
    )?;
    if replicas == 0 {
        return kubectl(
            "west",
            &[
                "wait",
                "--for=delete",
                "pod",
                "-l",
                "app.kubernetes.io/name=valkey",
                "--timeout=120s",
            ],
            130,
        )
        .map(drop);
    }
    let context = context_for("west");
    crate::env::kubectl::wait_for_rollout_ns(&context, VALKEY_DEPLOY, NAMESPACE, "deployment")
}

/// Scenario: Valkey outage fails closed (503) and recovery restores service.
fn scenario_valkey_outage(results: &mut Vec<HttpResult>) -> Result<ScenarioResult, Box<dyn std::error::Error>> {
    await_window_reset()?;
    scale_valkey(0)?;
    let outage = probe("valkey-down", CONSUMER_A, Credential::Valid)?;
    let provider_not_contacted = outage.provider_site.is_none();
    let failed_closed = classify(outage.status) == Outcome::FailClosed && provider_not_contacted;
    record(results, outage);
    scale_valkey(1)?;
    let (recovered, recovery_attempts, recovery_error) = match await_all_consumers_quota_backend_ready() {
        Ok(attempts) => (true, Some(attempts), None),
        Err(error) => (false, None, Some(error.to_string())),
    };
    let facts = BTreeMap::from([
        ("failed_closed".to_owned(), serde_json::json!(failed_closed)),
        (
            "provider_not_contacted".to_owned(),
            serde_json::json!(provider_not_contacted),
        ),
        ("recovered".to_owned(), serde_json::json!(recovered)),
        (
            "consumer_recovery_attempts".to_owned(),
            serde_json::json!(recovery_attempts),
        ),
        ("recovery_error".to_owned(), serde_json::json!(recovery_error)),
    ]);
    let detail = recovery_error.map_or_else(
        || "fail-closed then recovered".to_owned(),
        |error| format!("Valkey recovered incompletely: {error}"),
    );
    Ok(scenario(
        "valkey_outage_fail_closed",
        failed_closed && recovered,
        detail,
        facts,
    ))
}

/// Replace the regional policy on both west consumer references and retain
/// each exact previous value for cleanup.
fn replace_token_regional_policy(
    policy: &serde_json::Value,
    original_policies: &mut Option<BTreeMap<String, Option<serde_json::Value>>>,
) -> Result<BTreeMap<String, Option<serde_json::Value>>, Box<dyn std::error::Error>> {
    let network = kubectl("west", &["get", "gridnetwork", LOGICAL_NETWORK, "-o", "json"], 30)?;
    let network: serde_json::Value = serde_json::from_slice(&network.stdout)?;
    let mut gateways = network
        .pointer("/spec/consumerGateways")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .ok_or("token-rate-limit GridNetwork has no consumerGateways array")?;
    let mut previous = BTreeMap::new();
    for name in REGIONAL_POLICY_CONSUMERS {
        let gateway = gateways
            .iter_mut()
            .find(|gateway| gateway.get("name").and_then(serde_json::Value::as_str) == Some(name))
            .ok_or_else(|| format!("token-rate-limit GridNetwork has no {name} reference"))?;
        previous.insert(name.to_owned(), gateway.get("regionalPolicy").cloned());
        gateway["regionalPolicy"] = policy.clone();
    }
    if original_policies.is_none() {
        *original_policies = Some(previous.clone());
    }
    let patch = serde_json::json!({"spec": {"consumerGateways": gateways}}).to_string();
    kubectl(
        "west",
        &[
            "patch",
            "gridnetwork",
            LOGICAL_NETWORK,
            "--type=merge",
            "--patch",
            &patch,
        ],
        30,
    )?;
    Ok(previous)
}

/// Restore exactly the regional-policy values observed before qualification.
fn restore_token_regional_policies(
    previous: &BTreeMap<String, Option<serde_json::Value>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let network = kubectl("west", &["get", "gridnetwork", LOGICAL_NETWORK, "-o", "json"], 30)?;
    let network: serde_json::Value = serde_json::from_slice(&network.stdout)?;
    let mut gateways = network
        .pointer("/spec/consumerGateways")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .ok_or("token-rate-limit GridNetwork has no consumerGateways array during restoration")?;
    for (name, policy) in previous {
        let gateway = gateways
            .iter_mut()
            .find(|gateway| gateway.get("name").and_then(serde_json::Value::as_str) == Some(name.as_str()))
            .ok_or_else(|| format!("token-rate-limit GridNetwork lost {name} during restoration"))?;
        match policy {
            Some(policy) => gateway["regionalPolicy"] = policy.clone(),
            None => {
                gateway
                    .as_object_mut()
                    .ok_or_else(|| format!("token-rate-limit {name} reference is not an object"))?
                    .remove("regionalPolicy");
            },
        }
    }
    let patch = serde_json::json!({"spec": {"consumerGateways": gateways}}).to_string();
    kubectl(
        "west",
        &[
            "patch",
            "gridnetwork",
            LOGICAL_NETWORK,
            "--type=merge",
            "--patch",
            &patch,
        ],
        30,
    )?;
    Ok(())
}

/// Resolve a local or auto-discovered `GridSite` by its stable routing site ID.
///
/// SWIM discovery creates resources named with the network prefix, so its
/// `grid.praxis.fast/site-id` annotation is authoritative for remote sites.
fn token_regional_grid_site_resource(site_id: &str) -> Result<String, Box<dyn std::error::Error>> {
    let output = kubectl("west", &["get", "gridsites", "-o", "json"], 30)?;
    let sites: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    sites
        .get("items")
        .and_then(serde_json::Value::as_array)
        .and_then(|items| {
            items.iter().find_map(|site| {
                let name = site.pointer("/metadata/name").and_then(serde_json::Value::as_str)?;
                let discovered_id = site
                    .pointer("/metadata/annotations/grid.praxis.fast~1site-id")
                    .and_then(serde_json::Value::as_str);
                (name == site_id || discovered_id == Some(site_id)).then(|| name.to_owned())
            })
        })
        .ok_or_else(|| format!("could not find GridSite representing token-rate-limit site {site_id:?}").into())
}

/// Patch the trusted regional metadata of one topology-owned `GridSite`.
fn patch_token_regional_grid_site_region(
    resource: &str,
    region: &serde_json::Value,
) -> Result<(), Box<dyn std::error::Error>> {
    let patch = serde_json::json!({"spec": {"region": region}}).to_string();
    kubectl(
        "west",
        &["patch", "gridsite", resource, "--type=merge", "--patch", &patch],
        30,
    )
    .map(drop)
}

/// Configure topology-owned trusted regions before proving regional policy.
///
/// SWIM confirms peer identity and reachability, but deliberately does not
/// treat a peer's self-declared geography as trusted. The qualification records
/// locally controlled region metadata for each simulated site, then restores it
/// exactly after the proof.
fn set_token_regional_policy_geography(
    original: &mut Vec<TokenRegionalSiteState>,
) -> Result<(), Box<dyn std::error::Error>> {
    for site_id in CLUSTERS {
        let resource = token_regional_grid_site_resource(site_id)?;
        let site = kubectl("west", &["get", "gridsite", &resource, "-o", "json"], 30)?;
        let site: serde_json::Value = serde_json::from_slice(&site.stdout)?;
        original.push(TokenRegionalSiteState {
            site_id: site_id.to_owned(),
            resource: resource.clone(),
            region: site.pointer("/spec/region").cloned(),
        });
        let expected = serde_json::json!(site_id);
        patch_token_regional_grid_site_region(&resource, &expected)?;
        let configured = kubectl("west", &["get", "gridsite", &resource, "-o", "json"], 30)?;
        let configured: serde_json::Value = serde_json::from_slice(&configured.stdout)?;
        if configured.pointer("/spec/region") != Some(&expected) {
            return Err(format!("GridSite/{resource} did not retain regional-policy region {site_id:?}").into());
        }
    }
    Ok(())
}

/// Restore the exact trusted regional metadata captured before qualification.
fn restore_token_regional_policy_geography(
    original: &[TokenRegionalSiteState],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut errors = Vec::new();
    for site in original {
        if let Err(error) = patch_token_regional_grid_site_region(
            &site.resource,
            site.region.as_ref().unwrap_or(&serde_json::Value::Null),
        ) {
            errors.push(format!("{} ({}): {error}", site.site_id, site.resource));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!("could not restore GridSite regions: {}", errors.join("; ")).into())
    }
}

/// Read one preferred provider's complete selector before temporary withdrawal.
fn read_provider_selector(site: &str) -> Result<ProviderSelectorSnapshot, Box<dyn std::error::Error>> {
    let resource = format!("vcr-{site}-provider");
    let output = kubectl(site, &["get", "inferenceprovider", &resource, "-o", "json"], 30)?;
    let value: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let selector = value
        .pointer("/spec/siteSelector")
        .filter(|selector| selector.is_object())
        .cloned()
        .ok_or_else(|| format!("{site}: InferenceProvider has no object-valued spec.siteSelector"))?;
    Ok(ProviderSelectorSnapshot {
        site: site.to_owned(),
        selector,
    })
}

/// Patch one provider selector with a full object value.
fn patch_provider_selector(
    snapshot: &ProviderSelectorSnapshot,
    selector: &serde_json::Value,
) -> Result<(), Box<dyn std::error::Error>> {
    let resource = format!("vcr-{}-provider", snapshot.site);
    let patch = serde_json::json!({"spec": {"siteSelector": selector}}).to_string();
    kubectl(
        &snapshot.site,
        &[
            "patch",
            "inferenceprovider",
            &resource,
            "--type=merge",
            "--patch",
            &patch,
        ],
        30,
    )?;
    Ok(())
}

/// Return a selector that cannot match any `GridSite` in this run.
fn excluded_provider_selector(
    snapshot: &ProviderSelectorSnapshot,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let mut selector = snapshot.selector.clone();
    let labels = selector
        .get_mut("matchLabels")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or_else(|| format!("{}: selector has no matchLabels object", snapshot.site))?;
    labels.insert(
        "grid.praxis.fast/provider-site".to_owned(),
        serde_json::json!(format!("regional-policy-withdrawn-{}", snapshot.site)),
    );
    Ok(selector)
}

/// Own a metrics port-forward for one bounded collection operation.
struct MetricsPortForward {
    /// Child process terminated once its metrics request completes.
    child: Option<Child>,
}

impl Drop for MetricsPortForward {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            drop(child.kill());
            drop(child.wait());
        }
    }
}

/// Read metrics from one resource through an ephemeral local port-forward.
fn read_metrics(site: &str, resource: &str, remote_port: u16) -> Result<String, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let local_port = listener.local_addr()?.port();
    drop(listener);
    let mapping = format!("{local_port}:{remote_port}");
    let context = context_for(site);
    let child = Command::new("kubectl")
        .args([
            "--context",
            &context,
            "-n",
            NAMESPACE,
            "port-forward",
            resource,
            &mapping,
            "--address",
            "127.0.0.1",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let _forward = MetricsPortForward { child: Some(child) };
    let ready = poll_until(Duration::from_secs(10), Duration::from_millis(100), || {
        Ok(TcpStream::connect(("127.0.0.1", local_port)).is_ok().then_some(()))
    });
    ready.map_err(|_error| format!("{site}: metrics port-forward for {resource} did not become ready"))?;
    let url = format!("http://127.0.0.1:{local_port}/metrics");
    let output = run_timed(
        "curl",
        &[
            "--fail",
            "--silent",
            "--show-error",
            "--connect-timeout",
            "2",
            "--max-time",
            "5",
            &url,
        ],
        10,
    )?;
    String::from_utf8(output.stdout).map_err(Into::into)
}

/// Sum integral Prometheus counter samples matching an optional label fragment.
fn metric_counter_total(
    metrics: &str,
    prefix: &str,
    required_fragment: Option<&str>,
) -> Result<u64, Box<dyn std::error::Error>> {
    let mut found = false;
    let mut total = 0_u64;
    for line in metrics
        .lines()
        .filter(|line| required_fragment.is_none_or(|fragment| line.contains(fragment)))
    {
        let Some(suffix) = line.strip_prefix(prefix) else {
            continue;
        };
        let sample = if prefix.ends_with('{') || suffix.starts_with('{') {
            suffix
                .rsplit_once('}')
                .ok_or("malformed Prometheus counter label set")?
                .1
        } else if suffix.chars().next().is_some_and(char::is_whitespace) {
            suffix
        } else {
            continue;
        };
        let value = sample
            .split_whitespace()
            .next()
            .ok_or("malformed Prometheus counter sample")?
            .parse::<f64>()?;
        if !value.is_finite() || value < 0.0 || value.fract() != 0.0 {
            return Err(format!("invalid Prometheus counter sample value {value}").into());
        }
        let value = value.to_string().parse::<u64>()?;
        total = total.checked_add(value).ok_or("Prometheus counter sum overflow")?;
        found = true;
    }
    found
        .then_some(total)
        .ok_or_else(|| format!("metrics had no {prefix} counter samples").into())
}

/// Identity of the one running provider-gateway process being scraped.
#[derive(Debug, PartialEq, Eq, Serialize)]
struct GatewayProcess {
    /// Kubernetes pod name.
    pod: String,
    /// Kubernetes pod UID, which changes on recreation.
    uid: String,
    /// Restart count of the Praxis container in this pod.
    restart_count: u64,
}

/// Require one stable provider-gateway pod before and after its counter scrape.
fn provider_gateway_process(site: &str) -> Result<GatewayProcess, Box<dyn std::error::Error>> {
    let output = kubectl(
        site,
        &[
            "get",
            "pods",
            "-l",
            "app.kubernetes.io/instance=provider-gateway",
            "-o",
            "json",
        ],
        30,
    )?;
    let list: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let pods = list
        .pointer("/items")
        .and_then(serde_json::Value::as_array)
        .ok_or("pod list has no items")?;
    let active = pods
        .iter()
        .filter(|pod| pod.pointer("/metadata/deletionTimestamp").is_none())
        .collect::<Vec<_>>();
    let [pod] = active.as_slice() else {
        return Err(format!(
            "{site}: expected exactly one active provider-gateway pod, found {}",
            active.len()
        )
        .into());
    };
    let name = pod
        .pointer("/metadata/name")
        .and_then(serde_json::Value::as_str)
        .ok_or("gateway pod has no name")?;
    let uid = pod
        .pointer("/metadata/uid")
        .and_then(serde_json::Value::as_str)
        .ok_or("gateway pod has no UID")?;
    let statuses = pod
        .pointer("/status/containerStatuses")
        .and_then(serde_json::Value::as_array)
        .ok_or("gateway pod has no container status")?;
    let praxis = statuses
        .iter()
        .find(|status| status.get("name").and_then(serde_json::Value::as_str) == Some("praxis"))
        .ok_or("gateway pod has no Praxis container status")?;
    let restart_count = praxis
        .get("restartCount")
        .and_then(serde_json::Value::as_u64)
        .ok_or("gateway Praxis container has no restart count")?;
    Ok(GatewayProcess {
        pod: name.to_owned(),
        uid: uid.to_owned(),
        restart_count,
    })
}

/// Snapshot all backend and provider-gateway POST counters for no-contact proof.
fn read_provider_activity() -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let mut backends = BTreeMap::new();
    let mut gateways = BTreeMap::new();
    let mut gateway_processes = BTreeMap::new();
    for site in CLUSTERS {
        let backend_service = format!("service/vcr-inference-{site}");
        let backend_metrics = read_metrics(site, &backend_service, 8000)?;
        let process = provider_gateway_process(site)?;
        let gateway_metrics = read_metrics(site, &format!("pod/{}", process.pod), 9901)?;
        if provider_gateway_process(site)? != process {
            return Err(format!("{site}: provider gateway restarted during metrics collection").into());
        }
        backends.insert(
            site.to_owned(),
            metric_counter_total(&backend_metrics, "vllm:request_success_total", None)?,
        );
        gateways.insert(
            site.to_owned(),
            metric_counter_total(&gateway_metrics, "praxis_http_requests_total{", Some("method=\"POST\""))?,
        );
        gateway_processes.insert(site.to_owned(), process);
    }
    Ok(serde_json::json!({
        "backend_success_total": backends,
        "provider_gateway_post_total": gateways,
        "provider_gateway_process": gateway_processes,
    }))
}

/// Compare both provider-boundary counter groups without relying on response headers alone.
fn provider_activity_unchanged(before: &serde_json::Value, after: &serde_json::Value) -> bool {
    before.pointer("/backend_success_total") == after.pointer("/backend_success_total")
        && before.pointer("/provider_gateway_post_total") == after.pointer("/provider_gateway_post_total")
        && before.pointer("/provider_gateway_process") == after.pointer("/provider_gateway_process")
}

/// Record a probe and require an attributed success from exactly one site.
fn require_site(
    results: &mut Vec<HttpResult>,
    response: HttpResult,
    expected: &str,
    step: &str,
) -> Result<HttpResult, Box<dyn std::error::Error>> {
    let passed = response.status == 200 && response.provider_site.as_deref() == Some(expected);
    results.push(response.clone());
    if passed {
        return Ok(response);
    }
    Err(format!("{step}: expected HTTP 200 from {expected}, got {response:?}").into())
}

/// Record a probe and require an attributed success from one known topology site.
fn require_known_site(
    results: &mut Vec<HttpResult>,
    response: HttpResult,
    allowed_sites: &BTreeSet<String>,
    step: &str,
) -> Result<HttpResult, Box<dyn std::error::Error>> {
    let expected = response
        .provider_site
        .clone()
        .unwrap_or_else(|| "<missing provider-site attribution>".to_owned());
    let response = require_site(results, response, &expected, step)?;
    if allowed_sites.contains(&expected) {
        Ok(response)
    } else {
        Err(format!("{step}: provider-site attribution is outside the topology: {expected:?}").into())
    }
}

/// Select a remote policy preference that contrasts with both observed baselines.
fn remote_token_preference_after_baselines(
    consumer_a: &HttpResult,
    consumer_b: &HttpResult,
) -> Result<&'static str, Box<dyn std::error::Error>> {
    for (consumer, baseline) in [(CONSUMER_A, consumer_a), (CONSUMER_B, consumer_b)] {
        if baseline.status != 200
            || !baseline
                .provider_site
                .as_deref()
                .is_some_and(|site| CLUSTERS.contains(&site))
        {
            return Err(format!("{consumer} baseline has no attributed token-quota provider: {baseline:?}").into());
        }
    }
    ["east", "central"]
        .into_iter()
        .find(|site| {
            consumer_a.provider_site.as_deref() != Some(*site) && consumer_b.provider_site.as_deref() != Some(*site)
        })
        .ok_or_else(|| {
            format!(
                "baseline pair leaves no shared contrasting remote site: {CONSUMER_A}={consumer_a:?}, \
                 {CONSUMER_B}={consumer_b:?}"
            )
            .into()
        })
}

/// Require one consumer's affinity response to move from its baseline to the remote preference.
fn require_token_preference_shift(
    consumer: &str,
    baseline: &HttpResult,
    preferred: &HttpResult,
    preferred_site: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if baseline.status != 200
        || baseline.provider_site.is_none()
        || baseline.provider_site.as_deref() == Some(preferred_site)
    {
        return Err(format!("{consumer} baseline does not contrast with {preferred_site}: {baseline:?}").into());
    }
    if preferred.status != 200 || preferred.provider_site.as_deref() != Some(preferred_site) {
        return Err(format!(
            "{consumer} affinity did not change selection from {:?} to {preferred_site}: after={preferred:?}",
            baseline.provider_site
        )
        .into());
    }
    Ok(())
}

/// Require every fresh-session sample from one consumer to honor remote affinity.
fn prove_token_preferred_samples(
    results: &mut Vec<HttpResult>,
    consumer: &str,
    baseline: &HttpResult,
    preferred_site: &str,
    session_prefix: &str,
) -> Result<Vec<HttpResult>, Box<dyn std::error::Error>> {
    let mut samples = Vec::with_capacity(REGIONAL_POLICY_REMOTE_AFFINITY_SAMPLES);
    for sample in 0..REGIONAL_POLICY_REMOTE_AFFINITY_SAMPLES {
        let session_id = if sample == 0 {
            session_prefix.to_owned()
        } else {
            format!("{session_prefix}-{sample}")
        };
        let response = require_site(
            results,
            probe_with_session(
                &format!("{session_prefix}-sample-{sample}"),
                consumer,
                Credential::Valid,
                &session_id,
            )?,
            preferred_site,
            &format!("{consumer} regional affinity sample {sample}"),
        )?;
        require_token_preference_shift(consumer, baseline, &response, preferred_site)?;
        samples.push(response);
    }
    Ok(samples)
}

/// Observe both unmodified quota consumers until one pair admits a common remote preference.
fn observe_token_regional_policy_baseline(
    results: &mut Vec<HttpResult>,
    all_sites: &BTreeSet<String>,
    facts: &mut BTreeMap<String, serde_json::Value>,
) -> Result<(HttpResult, HttpResult, &'static str), Box<dyn std::error::Error>> {
    let mut attempts = Vec::new();
    let mut last_error = None;
    for attempt in 0..REGIONAL_POLICY_BASELINE_ATTEMPTS {
        reset_window();
        let consumer_a = require_known_site(
            results,
            probe_with_session(
                &format!("regional-baseline-a-{attempt}"),
                CONSUMER_A,
                Credential::Valid,
                &format!("regional-baseline-a-{attempt}"),
            )?,
            all_sites,
            "consumer A regional-policy baseline",
        )?;
        let consumer_b = require_known_site(
            results,
            probe_with_session(
                &format!("regional-baseline-b-{attempt}"),
                CONSUMER_B,
                Credential::Valid,
                &format!("regional-baseline-b-{attempt}"),
            )?,
            all_sites,
            "consumer B regional-policy baseline",
        )?;
        let preferred_site = remote_token_preference_after_baselines(&consumer_a, &consumer_b);
        attempts.push(serde_json::json!({
            "attempt": attempt,
            "consumer_a": consumer_a,
            "consumer_b": consumer_b,
        }));
        facts.insert(
            "positive_affinity_baseline_attempts".to_owned(),
            serde_json::json!(attempts),
        );
        match preferred_site {
            Ok(preferred_site) => return Ok((consumer_a, consumer_b, preferred_site)),
            Err(error) => last_error = Some(error.to_string()),
        }
    }
    Err(format!(
        "could not observe a baseline pair with one shared contrasting remote site after \
         {REGIONAL_POLICY_BASELINE_ATTEMPTS} attempts: {}",
        last_error.as_deref().unwrap_or("no attributed baseline pair")
    )
    .into())
}

/// Record a probe and require an attributed success from any permitted site.
fn require_fallback_site(
    results: &mut Vec<HttpResult>,
    response: HttpResult,
    permitted: &BTreeSet<String>,
    step: &str,
) -> Result<HttpResult, Box<dyn std::error::Error>> {
    let passed = response.status == 200
        && response
            .provider_site
            .as_ref()
            .is_some_and(|site| permitted.contains(site));
    results.push(response.clone());
    if passed {
        return Ok(response);
    }
    Err(format!("{step}: expected HTTP 200 from {permitted:?}, got {response:?}").into())
}

/// Prove that a remote affinity policy changes selection for each quota consumer.
fn prove_token_remote_affinity(
    results: &mut Vec<HttpResult>,
    all_sites: &BTreeSet<String>,
    facts: &mut BTreeMap<String, serde_json::Value>,
    original_policies: &mut Option<BTreeMap<String, Option<serde_json::Value>>>,
    regional_site_geography: &mut Vec<TokenRegionalSiteState>,
) -> Result<TokenRemoteAffinityPhase, Box<dyn std::error::Error>> {
    let (baseline_overlays, baseline_revision) = await_regional_policy_convergence(all_sites, None, None)?;
    let (baseline_a, baseline_b, preferred_site) = observe_token_regional_policy_baseline(results, all_sites, facts)?;
    facts.insert(
        "positive_affinity_before".to_owned(),
        serde_json::json!({
            "policy": null,
            "revision": baseline_revision,
            "overlays": baseline_overlays,
            "candidate_sites": all_sites,
            "consumer_a": baseline_a,
            "consumer_b": baseline_b,
            "preferred_site": preferred_site,
        }),
    );
    set_token_regional_policy_geography(regional_site_geography)?;
    facts.insert(
        "configured_geography".to_owned(),
        serde_json::json!(
            regional_site_geography
                .iter()
                .map(|site| {
                    serde_json::json!({
                        "site": site.site_id,
                        "resource": site.resource,
                        "previous_region": site.region,
                        "configured_region": site.site_id,
                    })
                })
                .collect::<Vec<_>>()
        ),
    );
    let affinity = serde_json::json!({
        "mode": "affinity",
        "preferredRegions": [preferred_site],
        "crossRegionFallback": "allow",
    });
    let previous_baseline_policy = replace_token_regional_policy(&affinity, original_policies)?;
    if previous_baseline_policy.values().any(Option::is_some) {
        return Err("regional-policy baseline was not unmodified on both consumers".into());
    }
    let (affinity_overlays, affinity_revision) =
        await_regional_policy_convergence(all_sites, Some(&baseline_revision), None)?;
    reset_window();
    facts.insert(
        "positive_affinity_after".to_owned(),
        serde_json::json!({
            "policy": affinity,
            "revision": affinity_revision,
            "overlays": affinity_overlays,
            "candidate_sites": all_sites,
            "preferred_site": preferred_site,
            "consumer_a": [],
            "consumer_b": [],
        }),
    );
    let affinity_a =
        prove_token_preferred_samples(results, CONSUMER_A, &baseline_a, preferred_site, "regional-affinity-a")?;
    let affinity_b =
        prove_token_preferred_samples(results, CONSUMER_B, &baseline_b, preferred_site, "regional-affinity-b")?;
    facts.insert(
        "positive_affinity_after".to_owned(),
        serde_json::json!({
            "revision": affinity_revision,
            "overlays": affinity_overlays,
            "policy": affinity,
            "candidate_sites": all_sites,
            "preferred_site": preferred_site,
            "consumer_a": affinity_a,
            "consumer_b": affinity_b,
        }),
    );
    reset_window();
    Ok(TokenRemoteAffinityPhase {
        baseline_revision,
        affinity_revision,
        affinity,
        preferred_site: preferred_site.to_owned(),
    })
}

/// Prove regional policy for both independent quota consumers.
#[expect(
    clippy::too_many_lines,
    reason = "both consumers, policy transitions, quota resets, and unconditional restoration form one runtime proof"
)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the scenario runner requires an error-shaped result for every named qualification"
)]
fn scenario_regional_policy_consumers(
    results: &mut Vec<HttpResult>,
) -> Result<ScenarioResult, Box<dyn std::error::Error>> {
    let all_sites = BTreeSet::from(["west".to_owned(), "central".to_owned(), "east".to_owned()]);
    let west_only = BTreeSet::from(["west".to_owned()]);
    let no_sites = BTreeSet::new();
    let locked = serde_json::json!({
        "mode": "locked",
        "allowedRegions": ["west"],
    });
    let mut facts = BTreeMap::new();
    let mut original_policies = None;
    let mut preferred = None;
    let mut preferred_withdrawn = false;
    let mut locked_west = None;
    let mut locked_west_withdrawn = false;
    let mut regional_site_geography = Vec::new();
    let mut baseline_revision = None;

    let body = (|| -> Result<(), Box<dyn std::error::Error>> {
        let remote = prove_token_remote_affinity(
            results,
            &all_sites,
            &mut facts,
            &mut original_policies,
            &mut regional_site_geography,
        )?;
        baseline_revision = Some(remote.baseline_revision);
        let affinity_revision = remote.affinity_revision;
        let affinity = remote.affinity;
        let preferred_site = remote.preferred_site;

        let fallback_sites = all_sites
            .iter()
            .filter(|site| site.as_str() != preferred_site)
            .cloned()
            .collect::<BTreeSet<_>>();
        let preferred_snapshot = read_provider_selector(&preferred_site)?;
        let withdrawn_selector = excluded_provider_selector(&preferred_snapshot)?;
        preferred = Some(preferred_snapshot);
        preferred_withdrawn = true;
        patch_provider_selector(
            preferred.as_ref().ok_or("west provider selector was not retained")?,
            &withdrawn_selector,
        )?;
        let (fallback_overlays, fallback_revision) =
            await_regional_policy_convergence(&fallback_sites, Some(&affinity_revision), None)?;
        let fallback_a = require_fallback_site(
            results,
            probe_with_session(
                "regional-fallback-a",
                CONSUMER_A,
                Credential::Valid,
                "regional-affinity-a",
            )?,
            &fallback_sites,
            "consumer A permitted fallback",
        )?;
        let fallback_b = require_fallback_site(
            results,
            probe_with_session(
                "regional-fallback-b",
                CONSUMER_B,
                Credential::Valid,
                "regional-affinity-b",
            )?,
            &fallback_sites,
            "consumer B permitted fallback",
        )?;
        facts.insert(
            "permitted_fallback".to_owned(),
            serde_json::json!({
                "revision": fallback_revision,
                "overlays": fallback_overlays,
                "consumer_a": fallback_a,
                "consumer_b": fallback_b,
            }),
        );

        let restored_preferred = preferred.as_ref().ok_or("west provider selector was not retained")?;
        patch_provider_selector(restored_preferred, &restored_preferred.selector)?;
        preferred_withdrawn = false;
        let (recovered_overlays, recovered_revision) =
            await_regional_policy_convergence(&all_sites, Some(&fallback_revision), None)?;
        reset_window();
        let recovered_a = require_site(
            results,
            probe("regional-recovery-a", CONSUMER_A, Credential::Valid)?,
            &preferred_site,
            "consumer A affinity recovery",
        )?;
        let recovered_b = require_site(
            results,
            probe("regional-recovery-b", CONSUMER_B, Credential::Valid)?,
            &preferred_site,
            "consumer B affinity recovery",
        )?;
        facts.insert(
            "recovery".to_owned(),
            serde_json::json!({
                "revision": recovered_revision,
                "overlays": recovered_overlays,
                "consumer_a": recovered_a,
                "consumer_b": recovered_b,
            }),
        );

        let previous_affinity = replace_token_regional_policy(&locked, &mut original_policies)?;
        if previous_affinity
            .values()
            .any(|policy| policy.as_ref() != Some(&affinity))
        {
            return Err("hard lock did not replace the affinity policy on both consumers".into());
        }
        let (locked_overlays, locked_revision) =
            await_regional_policy_convergence(&west_only, Some(&recovered_revision), None)?;
        reset_window();
        let locked_a = require_site(
            results,
            probe_with_session("regional-locked-a", CONSUMER_A, Credential::Valid, "regional-locked-a")?,
            "west",
            "consumer A locked request",
        )?;
        let locked_b = require_site(
            results,
            probe_with_session("regional-locked-b", CONSUMER_B, Credential::Valid, "regional-locked-b")?,
            "west",
            "consumer B locked request",
        )?;
        facts.insert(
            "locked".to_owned(),
            serde_json::json!({
                "revision": locked_revision,
                "overlays": locked_overlays,
                "consumer_a": locked_a,
                "consumer_b": locked_b,
            }),
        );

        let locked_west_snapshot = read_provider_selector("west")?;
        let locked_withdrawal_selector = excluded_provider_selector(&locked_west_snapshot)?;
        locked_west = Some(locked_west_snapshot);
        let activity_before = read_provider_activity()?;
        locked_west_withdrawn = true;
        patch_provider_selector(
            locked_west.as_ref().ok_or("west provider selector was not retained")?,
            &locked_withdrawal_selector,
        )?;
        let (empty_overlays, empty_revision) =
            await_regional_policy_convergence(&no_sites, Some(&locked_revision), None)?;
        let no_route_a = probe_with_session(
            "regional-no-route-a",
            CONSUMER_A,
            Credential::Valid,
            "regional-locked-a",
        )?;
        let no_route_b = probe_with_session(
            "regional-no-route-b",
            CONSUMER_B,
            Credential::Valid,
            "regional-locked-b",
        )?;
        results.extend([no_route_a.clone(), no_route_b.clone()]);
        if [no_route_a.status, no_route_b.status] != [404, 404]
            || no_route_a.provider_site.is_some()
            || no_route_b.provider_site.is_some()
        {
            return Err(format!(
                "hard lock did not fail closed for both consumers: A={no_route_a:?}, B={no_route_b:?}"
            )
            .into());
        }
        let activity_after = read_provider_activity()?;
        if !provider_activity_unchanged(&activity_before, &activity_after) {
            return Err("hard-lock no-route requests contacted a provider gateway or backend".into());
        }
        facts.insert(
            "locked_empty".to_owned(),
            serde_json::json!({
                "revision": empty_revision,
                "overlays": empty_overlays,
                "consumer_a": no_route_a,
                "consumer_b": no_route_b,
                "provider_activity_before": activity_before,
                "provider_activity_after": activity_after,
            }),
        );
        Ok(())
    })();

    let mut restoration_errors = Vec::new();
    if locked_west_withdrawn
        && let Some(snapshot) = locked_west.as_ref()
        && let Err(error) = patch_provider_selector(snapshot, &snapshot.selector)
    {
        restoration_errors.push(format!("west provider selector: {error}"));
    }
    if preferred_withdrawn
        && let Some(snapshot) = preferred.as_ref()
        && let Err(error) = patch_provider_selector(snapshot, &snapshot.selector)
    {
        restoration_errors.push(format!("preferred provider selector: {error}"));
    }
    if let Some(policies) = original_policies.as_ref()
        && let Err(error) = restore_token_regional_policies(policies)
    {
        restoration_errors.push(format!("regional policies: {error}"));
    }
    if !regional_site_geography.is_empty()
        && let Err(error) = restore_token_regional_policy_geography(&regional_site_geography)
    {
        restoration_errors.push(format!("regional-policy geography: {error}"));
    }
    if restoration_errors.is_empty()
        && original_policies.is_some()
        && let Some(baseline) = baseline_revision.as_deref()
        && let Err(error) = await_regional_policy_convergence(&all_sites, None, Some(baseline))
    {
        restoration_errors.push(format!("restored overlay and serving revisions: {error}"));
    }
    facts.insert("restoration_errors".to_owned(), serde_json::json!(restoration_errors));

    let passed = body.is_ok() && restoration_errors.is_empty();
    let detail = match (body, restoration_errors.is_empty()) {
        (Ok(()), true) => {
            "both consumers passed affinity, permitted fallback, recovery, locked fail-closed, serving revisions, session safety, and backend non-contact".to_owned()
        },
        (Err(error), _) => format!("regional-policy qualification failed: {error}"),
        (Ok(()), false) => "regional-policy qualification passed but restoration failed".to_owned(),
    };
    Ok(scenario("regional_policy_consumers", passed, detail, facts))
}

/// Create a long-lived, restricted probe pod. Keeping it alive lets the
/// qualification independently prove admission, Running, DNS, and network
/// behavior instead of treating a rejected `kubectl run --rm` as a policy hit.
#[expect(
    clippy::too_many_lines,
    reason = "probe creation, evidence, and idempotent deletion form one lifecycle"
)]
fn network_probe_pod(
    label: &str,
    allowed: bool,
) -> Result<BTreeMap<String, serde_json::Value>, Box<dyn std::error::Error>> {
    let sequence = PROBE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let pod = format!("{label}-{sequence}");
    let context = context_for("west");
    let overrides = serde_json::json!({
        "spec": {
            "automountServiceAccountToken": false,
            "securityContext": {
                "runAsNonRoot": true,
                "runAsUser": 1000,
                "seccompProfile": { "type": "RuntimeDefault" }
            },
            "containers": [{
                "name": pod,
                "image": CURL_IMAGE,
                "command": ["sleep", "300"],
                "securityContext": {
                    "runAsNonRoot": true,
                    "runAsUser": 1000,
                    "allowPrivilegeEscalation": false,
                    "capabilities": { "drop": ["ALL"] }
                }
            }]
        }
    })
    .to_string();
    let labels = if allowed {
        "grid.praxis.fast/quota-client=true"
    } else {
        "qualification=network-policy-negative"
    };
    let run_args = [
        "run",
        &pod,
        &format!("--image={CURL_IMAGE}"),
        "--context",
        &context,
        "-n",
        NAMESPACE,
        "--restart=Never",
        "--labels",
        labels,
        "--overrides",
        &overrides,
        "--command",
        "--",
        "sleep",
        "300",
    ];
    run_timed("kubectl", &run_args, 60)?;
    let phase = poll_until(Duration::from_secs(60), Duration::from_secs(2), || {
        let output = kubectl("west", &["get", "pod", &pod, "-o", "json"], 20)?;
        let value: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        Ok((value.pointer("/status/phase").and_then(serde_json::Value::as_str) == Some("Running")).then_some(value))
    });
    let mut facts = BTreeMap::new();
    let running = phase.is_ok();
    facts.insert("pod".to_owned(), serde_json::json!(pod));
    facts.insert("running".to_owned(), serde_json::json!(running));
    if running {
        let dns = kubectl(
            "west",
            &["exec", &pod, "--", "nslookup", "valkey.grid-system.svc.cluster.local"],
            20,
        );
        let dns_ok = dns.as_ref().is_ok_and(|output| output.status.success());
        facts.insert("dns_succeeded".to_owned(), serde_json::json!(dns_ok));
        let connect = kubectl_unchecked(
            "west",
            &[
                "exec",
                &pod,
                "--",
                "sh",
                "-c",
                "printf '*1\\r\\n$4\\r\\nPING\\r\\n' | curl -sS --connect-timeout 3 --max-time 5 --upload-file - telnet://valkey.grid-system.svc.cluster.local:6379",
            ],
            20,
        );
        let connection_output = connect.as_ref().map_or_else(ToString::to_string, |output| {
            format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
            .trim()
            .to_owned()
        });
        let command_succeeded = connect.as_ref().is_ok_and(|output| output.status.success());
        let connect_ok = redis_connection_reached(command_succeeded, &connection_output);
        facts.insert("connection_allowed".to_owned(), serde_json::json!(connect_ok));
        facts.insert("connection_output".to_owned(), serde_json::json!(connection_output));
        facts.insert(
            "policy_expectation_met".to_owned(),
            serde_json::json!(dns_ok && (connect_ok == allowed)),
        );
    }
    let deleted = kubectl(
        "west",
        &["delete", "pod", &pod, "--ignore-not-found=true", "--wait=true"],
        60,
    )
    .is_ok();
    facts.insert("pod_deleted".to_owned(), serde_json::json!(deleted));
    Ok(facts)
}

/// A Redis protocol response proves the `NetworkPolicy` allowed the connection,
/// even when curl later times out waiting for the persistent socket to close.
fn redis_connection_reached(command_succeeded: bool, output: &str) -> bool {
    command_succeeded || output.contains("+PONG") || output.contains("-NOAUTH")
}

/// Scenario: restricted unlabeled traffic is denied and an allowed quota
/// client can connect. Admission, image, and DNS failures never count as a
/// `NetworkPolicy` success.
fn scenario_network_policy() -> Result<ScenarioResult, Box<dyn std::error::Error>> {
    let negative = network_probe_pod("np-negative", false)?;
    let positive = network_probe_pod("np-positive", true)?;
    let blocked = negative
        .get("policy_expectation_met")
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    let positive_control = positive
        .get("policy_expectation_met")
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    let facts = BTreeMap::from([
        ("unauthorized_probe".to_owned(), serde_json::to_value(negative)?),
        ("permitted_quota_client".to_owned(), serde_json::to_value(positive)?),
        ("blocked".to_owned(), serde_json::json!(blocked)),
        ("positive_control".to_owned(), serde_json::json!(positive_control)),
    ]);
    Ok(scenario(
        "network_policy_denies_unauthorized",
        blocked && positive_control,
        "unlabeled pod denied while permitted quota client connects".to_owned(),
        facts,
    ))
}

/// Tear down all clusters via `forge down`.
fn teardown(session: &Session) -> Result<(), Box<dyn std::error::Error>> {
    let config = session.config.to_string_lossy().into_owned();
    let state_dir = session.state_dir.to_string_lossy().into_owned();
    let forge = session.forge.to_string_lossy().into_owned();
    let output = spawn_timed(
        &forge,
        &[
            "--config",
            &config,
            "--state-dir",
            &state_dir,
            "--non-interactive",
            "down",
        ],
        300,
    )?;
    if !output.status.success() {
        return Err(format!("Forge down failed with {}", output.status).into());
    }
    if session.state_dir.exists() {
        fs::remove_dir_all(&session.state_dir)
            .map_err(|error| format!("remove run-scoped Forge state {}: {error}", session.state_dir.display()))?;
    }
    fs::remove_file(&session.config).map_err(|error| {
        format!(
            "remove run-scoped resolved Forge config {}: {error}",
            session.config.display()
        )
    })?;
    Ok(())
}

/// Write a value as pretty JSON with a trailing newline.
fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), Box<dyn std::error::Error>> {
    let mut file = File::create(path)?;
    serde_json::to_writer_pretty(&mut file, value)?;
    file.write_all(b"\n")?;
    Ok(())
}

/// Materialize the Forge config with the requested image tag and verify it.
fn materialize(
    options: &Options,
    names: &RunIdentity,
    state_dir: &Path,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let tag = options
        .image_tag
        .as_deref()
        .ok_or("--image-tag is required for a Never-pull run")?;
    let content = fs::read_to_string(&options.forge_config)?;
    let mut config: serde_yaml::Value = serde_yaml::from_str(&content)?;
    apply_run_identity(&mut config, names);
    rewrite_context_references(&mut config, names);
    rewrite_exec_state_references(&mut config, state_dir);
    apply_image_tag(&mut config, tag);
    let rendered = serde_yaml::to_string(&config)?;
    let parent = options
        .forge_config
        .parent()
        .ok_or("Forge config must have a parent directory")?;
    let resolved = parent.join(format!(".forge.resolved.{}.yaml", names.run_id));
    fs::write(&resolved, rendered)?;
    verify_resolved_tag(&resolved, tag)?;
    verify_resolved_names(&resolved, names)?;
    Ok(resolved)
}

/// Point shell steps at the run-scoped Forge state while preserving
/// `template-file` targets, whose `.forge/` prefix Forge resolves itself.
fn rewrite_exec_state_references(value: &mut serde_yaml::Value, state_dir: &Path) {
    match value {
        serde_yaml::Value::Mapping(mapping) => {
            let is_exec = mapping
                .get(serde_yaml::Value::String("type".to_owned()))
                .and_then(serde_yaml::Value::as_str)
                == Some("exec");
            if is_exec {
                if let Some(command) = mapping.get_mut(serde_yaml::Value::String("command".to_owned())) {
                    rewrite_state_path_strings(command, state_dir);
                }
            } else {
                for child in mapping.values_mut() {
                    rewrite_exec_state_references(child, state_dir);
                }
            }
        },
        serde_yaml::Value::Sequence(sequence) => {
            for child in sequence {
                rewrite_exec_state_references(child, state_dir);
            }
        },
        serde_yaml::Value::Null
        | serde_yaml::Value::Bool(_)
        | serde_yaml::Value::Number(_)
        | serde_yaml::Value::String(_)
        | serde_yaml::Value::Tagged(_) => {},
    }
}

/// Rewrite `.forge/` paths contained in one exec command value.
fn rewrite_state_path_strings(value: &mut serde_yaml::Value, state_dir: &Path) {
    match value {
        serde_yaml::Value::String(string) => {
            *string = string.replace(".forge/runtime/", &format!("{}/runtime/", state_dir.display()));
        },
        serde_yaml::Value::Sequence(sequence) => {
            for child in sequence {
                rewrite_state_path_strings(child, state_dir);
            }
        },
        serde_yaml::Value::Mapping(mapping) => {
            for child in mapping.values_mut() {
                rewrite_state_path_strings(child, state_dir);
            }
        },
        serde_yaml::Value::Null
        | serde_yaml::Value::Bool(_)
        | serde_yaml::Value::Number(_)
        | serde_yaml::Value::Tagged(_) => {},
    }
}

/// Inject the physical Forge environment identity while preserving logical
/// Grid resource names inside the checked-in manifests.
fn apply_run_identity(config: &mut serde_yaml::Value, names: &RunIdentity) {
    if let Some(metadata) = config.get_mut("metadata").and_then(serde_yaml::Value::as_mapping_mut) {
        metadata.insert(
            serde_yaml::Value::String("name".to_owned()),
            serde_yaml::Value::String(names.forge_name.clone()),
        );
    }
    if let Some(runtime) = config
        .get_mut("spec")
        .and_then(serde_yaml::Value::as_mapping_mut)
        .and_then(|spec| spec.get_mut("runtime"))
        .and_then(serde_yaml::Value::as_mapping_mut)
    {
        runtime.insert(
            serde_yaml::Value::String("clusterPrefix".to_owned()),
            serde_yaml::Value::String(names.cluster_prefix.clone()),
        );
    }
}

/// Rewrite only the topology's known fixed kubectl context tokens. Logical
/// Kubernetes object names and DNS identities are intentionally untouched.
fn rewrite_context_references(value: &mut serde_yaml::Value, names: &RunIdentity) {
    match value {
        serde_yaml::Value::Mapping(mapping) => {
            for child in mapping.values_mut() {
                rewrite_context_references(child, names);
            }
        },
        serde_yaml::Value::Sequence(sequence) => {
            for child in sequence {
                rewrite_context_references(child, names);
            }
        },
        serde_yaml::Value::String(string) => {
            let old_template = format!("kind-{PHYSICAL_PREFIX}-{{{{ cluster.name }}}}");
            let new_template = format!("kind-{}-{{{{ cluster.name }}}}", names.cluster_prefix);
            *string = string.replace(&old_template, &new_template);
            for site in CLUSTERS {
                let old = format!("kind-{PHYSICAL_PREFIX}-{site}");
                let new = names.context(site);
                *string = string.replace(&old, new);
            }
        },
        serde_yaml::Value::Null
        | serde_yaml::Value::Bool(_)
        | serde_yaml::Value::Number(_)
        | serde_yaml::Value::Tagged(_) => {},
    }
}

/// Rewrite every cluster's image properties to the local `tag` under Never.
fn apply_image_tag(config: &mut serde_yaml::Value, tag: &str) {
    let clusters = config
        .get_mut("spec")
        .and_then(|spec| spec.get_mut("clusters"))
        .and_then(serde_yaml::Value::as_sequence_mut);
    let Some(clusters) = clusters else {
        return;
    };
    for cluster in clusters {
        if let Some(props) = cluster
            .get_mut("properties")
            .and_then(serde_yaml::Value::as_mapping_mut)
        {
            set_image_properties(props, tag);
        }
    }
}

/// Set the image repo/tag/pull-policy properties for one cluster.
fn set_image_properties(props: &mut serde_yaml::Mapping, tag: &str) {
    let pairs = [
        ("gatewayImage", format!("praxis-ai:{tag}")),
        ("gatewayImageRepo", "praxis-ai".to_owned()),
        ("gatewayImageTag", tag.to_owned()),
        ("operatorImage", format!("grid-operator:{tag}")),
        ("operatorImageRepo", "grid-operator".to_owned()),
        ("operatorImageTag", tag.to_owned()),
        ("overlaySyncImage", format!("grid-overlay-sync:{tag}")),
        ("overlaySyncImageRepo", "grid-overlay-sync".to_owned()),
        ("overlaySyncImageTag", tag.to_owned()),
        ("imagePullPolicy", "Never".to_owned()),
    ];
    for (key, value) in pairs {
        props.insert(
            serde_yaml::Value::String(key.to_owned()),
            serde_yaml::Value::String(value),
        );
    }
}

/// Verify every managed image reference in the resolved config carries `tag`.
fn verify_resolved_tag(resolved: &Path, tag: &str) -> Result<(), Box<dyn std::error::Error>> {
    let content = fs::read_to_string(resolved)?;
    for repo in ["praxis-ai", "grid-operator", "grid-overlay-sync"] {
        if !content.contains(&format!("{repo}:{tag}")) {
            return Err(format!("resolved config missing {repo}:{tag} (image mismatch under Never)").into());
        }
    }
    Ok(())
}

/// Ensure all physical names were rendered exactly into the resolved config.
fn verify_resolved_names(resolved: &Path, names: &RunIdentity) -> Result<(), Box<dyn std::error::Error>> {
    let content = fs::read_to_string(resolved)?;
    let config: serde_yaml::Value = serde_yaml::from_str(&content)?;
    let metadata_name = config
        .get("metadata")
        .and_then(|metadata| metadata.get("name"))
        .and_then(serde_yaml::Value::as_str);
    let cluster_prefix = config
        .get("spec")
        .and_then(|spec| spec.get("runtime"))
        .and_then(|runtime| runtime.get("clusterPrefix"))
        .and_then(serde_yaml::Value::as_str);
    if metadata_name != Some(names.forge_name.as_str()) {
        return Err(format!(
            "resolved Forge metadata.name {:?} does not equal {:?}",
            metadata_name, names.forge_name
        )
        .into());
    }
    if cluster_prefix != Some(names.cluster_prefix.as_str()) {
        return Err(format!(
            "resolved Forge runtime.clusterPrefix {:?} does not equal {:?}",
            cluster_prefix, names.cluster_prefix
        )
        .into());
    }
    Ok(())
}

/// Execute every qualification scenario, collecting evidence.
///
/// A scenario that hits an operational error is recorded as a failed scenario
/// (with the error in its detail) rather than aborting the run, so evidence is
/// always written and no failure is hidden.
fn run_scenarios(results: &mut Vec<HttpResult>, distribution: &mut BTreeMap<String, u32>) -> Vec<ScenarioResult> {
    vec![
        guarded("probe_no_quota", scenario_probe_no_quota()),
        guarded("valid_auth", scenario_valid_auth(results)),
        guarded("auth_rejection", scenario_auth_rejection(results)),
        guarded(
            "shared_budget_and_distribution",
            scenario_shared_budget(results, distribution),
        ),
        guarded("concurrency_no_over_admission", scenario_concurrency(results)),
        guarded("window_expiry_recovery", scenario_window_expiry(results)),
        guarded("restart_persistence", scenario_restart_persistence(results)),
        guarded("valkey_outage_fail_closed", scenario_valkey_outage(results)),
        guarded("regional_policy_consumers", scenario_regional_policy_consumers(results)),
        guarded("network_policy_denies_unauthorized", scenario_network_policy()),
    ]
}

/// Convert a scenario outcome into a logged result; errors become failures.
fn guarded(name: &str, outcome: Result<ScenarioResult, Box<dyn std::error::Error>>) -> ScenarioResult {
    match outcome {
        Ok(result) => logged(result),
        Err(error) => logged(scenario(
            name,
            false,
            format!("scenario error: {error}"),
            BTreeMap::new(),
        )),
    }
}

/// Log a completed scenario's outcome and pass it through.
fn logged(result: ScenarioResult) -> ScenarioResult {
    note(&format!(
        "scenario {}: {}",
        result.name,
        if result.passed { "PASS" } else { "FAIL" }
    ));
    if !result.passed {
        note(&format!("scenario {} facts: {:?}", result.name, result.facts));
    }
    result
}

/// Assemble and persist the evidence document plus a human summary.
fn persist_evidence(
    session: &Session,
    collected: Collected,
    cleanup_succeeded: Option<bool>,
) -> Result<bool, Box<dyn std::error::Error>> {
    let all_passed = cleanup_succeeded != Some(false) && collected.scenarios.iter().all(|scenario| scenario.passed);
    let summary = summarize(&collected.scenarios, &collected.distribution);
    let evidence = Evidence {
        schema_version: "1",
        topology: LOGICAL_NETWORK,
        run_id: session.names.run_id.clone(),
        run_identity: session.names.clone(),
        ownership: session.ownership.borrow().clone(),
        image_tag: session.image_tag.clone(),
        required_gateway_features: REQUIRED_GATEWAY_FEATURES,
        resolved_config: session.config.to_string_lossy().into_owned(),
        overlays: collected.overlays,
        http_results: collected.results,
        distribution: collected.distribution,
        scenarios: collected.scenarios,
        warmup_window_reset_seconds: collected.warmup_window_reset_seconds,
        cleanup_succeeded,
    };
    write_json(&session.evidence.join("results.json"), &evidence)?;
    fs::write(session.evidence.join("summary.txt"), summary)?;
    Ok(all_passed)
}

/// Build a concise human-readable summary.
fn summarize(scenarios: &[ScenarioResult], distribution: &BTreeMap<String, u32>) -> String {
    let mut lines = vec!["grid-token-rate-limit qualification".to_owned(), String::new()];
    for scenario in scenarios {
        let mark = if scenario.passed { "PASS" } else { "FAIL" };
        lines.push(format!("[{mark}] {}: {}", scenario.name, scenario.detail));
    }
    lines.push(String::new());
    lines.push(format!("provider distribution: {distribution:?}"));
    lines.join("\n")
}

/// Finalize exactly once so evidence and the exit code reflect the same cleanup attempt.
fn finish_run(guard: &mut CleanupGuard<'_>, mut collected: Collected) -> Result<(), Box<dyn std::error::Error>> {
    let session = guard.session;
    let cleanup = (!session.keep).then(|| teardown(session));
    guard.disarmed = true;
    let succeeded = cleanup.as_ref().map(Result::is_ok);
    if let Some(Err(error)) = cleanup {
        collected
            .scenarios
            .push(scenario("teardown", false, error.to_string(), BTreeMap::new()));
    }
    if persist_evidence(session, collected, succeeded)? {
        Ok(())
    } else {
        Err("qualification or teardown failed, see evidence".into())
    }
}

/// Entry point for `cargo xtask env run-grid-token-rate-limit-qualification`.
///
/// # Errors
/// Returns an error if setup, deployment, a scenario, or evidence writing fails.
pub(crate) fn run(options: &Options) -> Result<(), Box<dyn std::error::Error>> {
    let session = prepare(options)?;
    drop(RUN_IDENTITY.set(session.names.clone()));
    note(&format!("required Praxis AI features: {REQUIRED_GATEWAY_FEATURES}"));
    note(&format!(
        "verifying praxis-ai:{} label {GATEWAY_FEATURES_LABEL}",
        session.image_tag
    ));
    verify_gateway_image_features(&session.image_tag)?;
    let mut guard = CleanupGuard {
        session: &session,
        disarmed: false,
    };
    let mut collected = Collected::default();
    let result = qualify(&session, &mut collected);
    if let Err(error) = &result {
        note(&format!("qualification stopped: {error}"));
        collected
            .scenarios
            .push(scenario("qualification", false, error.to_string(), BTreeMap::new()));
    }
    finish_run(&mut guard, collected)
}

/// Validate tooling, materialize the config, and build the session.
fn prepare(options: &Options) -> Result<Session, Box<dyn std::error::Error>> {
    require_tools()?;
    let names = select_run_identity(options)?;
    let evidence = resolve_evidence_dir(options)?;
    fs::create_dir_all(&evidence)?;
    let state_dir = options
        .forge_config
        .parent()
        .ok_or("Forge config must have a parent directory")?
        .join(format!(".forge.{}", names.run_id));
    let config = materialize(options, &names, &state_dir)?;
    let forge = PathBuf::from(
        super::glb::resolve_forge_binary()
            .ok_or("pinned praxis-forge is unavailable; run scripts/forge.sh install or set FORGE_BIN")?,
    );
    Ok(Session {
        forge,
        config,
        state_dir,
        evidence,
        image_tag: options.image_tag.clone().unwrap_or_default(),
        keep: options.keep,
        names,
        ownership: std::cell::RefCell::new(OwnershipPlan {
            preexisting_clusters: Vec::new(),
            preexisting_network: false,
            owned_clusters: Vec::new(),
            owned_network: false,
        }),
    })
}

/// Deploy the topology, await convergence, warm the data plane, run scenarios.
fn qualify(session: &Session, collected: &mut Collected) -> Result<(), Box<dyn std::error::Error>> {
    deploy(session).map_err(|error| {
        note(&format!("deployment failed: {error}"));
        "deployment failed before readiness"
    })?;
    {
        let mut ownership = session.ownership.borrow_mut();
        ownership.owned_clusters = session.names.kind_clusters.values().cloned().collect();
        ownership.owned_network = true;
    }
    collected.overlays = await_overlay_convergence().map_err(|error| {
        note(&format!("overlay convergence failed: {error}"));
        "overlay convergence failed before readiness"
    })?;
    note("warming data plane (both gateways must return 200 + provider-site)");
    await_data_plane_ready(
        &mut collected.results,
        |gateway| probe("warmup", gateway, Credential::Valid),
        |start| {
            if start.elapsed() >= Duration::from_secs(300) {
                return false;
            }
            std::thread::park_timeout(Duration::from_secs(5));
            true
        },
    )?;
    note("aging authenticated warmup reservations before qualification scenarios");
    collected.warmup_window_reset_seconds = reset_window();
    note(&format!(
        "warmup quota reset completed after {}s of natural window aging",
        collected.warmup_window_reset_seconds
    ));
    collected.scenarios = run_scenarios(&mut collected.results, &mut collected.distribution);
    Ok(())
}

/// Poll bounded authenticated requests until each gateway returns 200 with a
/// valid provider-site header. Every intermediate status is recorded as
/// evidence; a persistent non-ready state fails the qualification (it is never
/// hidden or treated as normal). This readiness gate is distinct from overlay
/// convergence; the overlay existing does not mean routing is live.
fn await_data_plane_ready(
    results: &mut Vec<HttpResult>,
    mut request: impl FnMut(&str) -> Result<HttpResult, Box<dyn std::error::Error>>,
    mut wait: impl FnMut(Instant) -> bool,
) -> Result<(), Box<dyn std::error::Error>> {
    for gateway in CONSUMERS {
        let start = Instant::now();
        loop {
            let Ok(result) = request(gateway) else {
                // The transport error can carry request details that do not belong in evidence.
                return Err(format!("gateway {gateway} warmup probe failed").into());
            };
            let ready = classify(result.status) == Outcome::Admitted && result.provider_site.is_some();
            note(&format!(
                "warmup {gateway}: status={} site={:?}",
                result.status, result.provider_site
            ));
            results.push(result);
            if ready {
                break;
            }
            if !wait(start) {
                return Err(format!("gateway {gateway} not ready (200 + provider-site) within 300s").into());
            }
        }
    }
    Ok(())
}

/// Wait for the sliding window to fully age so the next request starts clean.
///
/// The limiter reads fixed sub-window counters. Waiting one full window plus a
/// margin guarantees every counter containing a prior request falls outside the
/// next admission's trailing range. This is a genuine time condition, not a
/// pollable readiness signal, and it never mutates Valkey state.
fn reset_window() -> u64 {
    let deadline = Duration::from_secs(WINDOW_SECS.saturating_add(5));
    let start = Instant::now();
    while start.elapsed() < deadline {
        std::thread::park_timeout(deadline.saturating_sub(start.elapsed()));
    }
    start.elapsed().as_secs()
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn teardown_failure_overrides_passing_scenarios_unless_kept() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        for keep in [false, true] {
            let session = stub_session(directory.path(), keep);
            let mut collected = Collected::default();
            collected
                .scenarios
                .push(scenario("functional", true, "passed".to_owned(), BTreeMap::new()));
            let mut guard = CleanupGuard {
                session: &session,
                disarmed: false,
            };
            let outcome = finish_run(&mut guard, collected);
            assert_eq!(outcome.is_ok(), keep);
            assert!(guard.disarmed);
            let json: serde_json::Value = serde_json::from_slice(&fs::read(session.evidence.join("results.json"))?)?;
            assert_eq!(
                json.get("cleanup_succeeded").and_then(serde_json::Value::as_bool),
                (!keep).then_some(false)
            );
            let summary = fs::read_to_string(session.evidence.join("summary.txt"))?;
            assert_eq!(summary.contains("Forge down failed"), !keep);
        }
        Ok(())
    }

    #[test]
    fn warmup_deadline_retains_each_observation_and_terminal_failure() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let session = stub_session(directory.path(), false);
        let mut guard = CleanupGuard {
            session: &session,
            disarmed: false,
        };
        let mut collected = Collected::default();
        let mut remaining = 1_u8;
        let error = await_data_plane_ready(
            &mut collected.results,
            |gateway| {
                Ok(HttpResult {
                    label: gateway.to_owned(),
                    status: 503,
                    provider_site: None,
                })
            },
            |_| {
                let retry = remaining > 0;
                remaining = remaining.saturating_sub(1);
                retry
            },
        )
        .expect_err("the gateway never answers successfully");
        collected
            .scenarios
            .push(scenario("qualification", false, error.to_string(), BTreeMap::new()));
        assert!(finish_run(&mut guard, collected).is_err());
        let json: serde_json::Value = serde_json::from_slice(&fs::read(session.evidence.join("results.json"))?)?;
        for index in 0..2 {
            assert_eq!(
                json.pointer(&format!("/http_results/{index}/status"))
                    .and_then(serde_json::Value::as_u64),
                Some(503)
            );
        }
        let summary = fs::read_to_string(session.evidence.join("summary.txt"))?;
        assert!(summary.contains("not ready") && summary.contains("Forge down failed"));
        Ok(())
    }

    fn stub_session(directory: &Path, keep: bool) -> Session {
        Session {
            forge: PathBuf::from("false"),
            config: directory.join("config"),
            state_dir: directory.join("state"),
            evidence: directory.to_path_buf(),
            image_tag: "test".to_owned(),
            keep,
            names: RunIdentity::new("stub"),
            ownership: std::cell::RefCell::new(OwnershipPlan {
                preexisting_clusters: Vec::new(),
                preexisting_network: false,
                owned_clusters: Vec::new(),
                owned_network: false,
            }),
        }
    }

    #[test]
    fn parses_status_and_provider_site_despite_kubectl_pod_deleted_suffix() {
        let raw = "HTTP/1.1 200 OK\r\nX-Grid-Provider-Site: central\r\nConnection: close\r\n\r\npod \"probe-7\" deleted from grid-system namespace\n";
        let (status, site) = parse_probe_output(raw);
        assert_eq!(status, 200);
        assert_eq!(site.as_deref(), Some("central"));
    }

    #[test]
    fn denied_request_has_status_but_no_provider_site() {
        let raw = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\n\r\npod \"probe-8\" deleted from grid-system namespace\n";
        let (status, site) = parse_probe_output(raw);
        assert_eq!(status, 429);
        assert_eq!(site, None);
    }

    #[test]
    fn classifies_status_codes() {
        assert_eq!(classify(200), Outcome::Admitted);
        assert_eq!(classify(429), Outcome::QuotaDenied);
        assert_eq!(classify(503), Outcome::FailClosed);
        assert_eq!(classify(401), Outcome::Unauthorized);
        assert_eq!(classify(418), Outcome::Other);
    }

    #[test]
    fn gateway_feature_label_requires_quota_and_basic_auth() {
        assert!(declares_required_gateway_features(REQUIRED_GATEWAY_FEATURES));
        assert!(declares_required_gateway_features(
            "http-callout-filter,praxis-filter/basic-auth-filter,token-rate-limit-filter"
        ));
        assert!(!declares_required_gateway_features("token-rate-limit-filter"));
        assert!(!declares_required_gateway_features("praxis-filter/basic-auth-filter"));
    }

    #[test]
    fn missing_credential_sends_no_auth_args() {
        assert!(credential_args(Credential::Missing).is_empty());
        assert_eq!(
            credential_args(Credential::Valid),
            vec!["-u".to_owned(), "alice:alice-secret".to_owned()]
        );
        assert!(credential_args(Credential::Malformed).contains(&"Authorization: Basic not-valid-base64".to_owned()));
    }

    #[test]
    fn rejected_auth_observation_expires_at_the_quota_window_boundary() {
        assert!(auth_observation_is_current(Duration::from_secs(WINDOW_SECS - 1)));
        assert!(!auth_observation_is_current(Duration::from_secs(WINDOW_SECS)));
    }

    #[test]
    fn curl_pod_overrides_meet_restricted_pod_security() {
        let overrides: serde_json::Value = serde_json::from_str(&curl_pod_overrides(
            "probe",
            &curl_args("http://example.test", Credential::Missing, REQUEST_BODY),
        ))
        .unwrap();
        assert_eq!(
            overrides.pointer("/spec/securityContext/runAsNonRoot"),
            Some(&serde_json::json!(true))
        );
        assert_eq!(
            overrides.pointer("/spec/securityContext/seccompProfile/type"),
            Some(&serde_json::json!("RuntimeDefault"))
        );
        assert_eq!(
            overrides.pointer("/spec/containers/0/securityContext/runAsUser"),
            Some(&serde_json::json!(1000))
        );
        assert_eq!(
            overrides.pointer("/spec/containers/0/securityContext/allowPrivilegeEscalation"),
            Some(&serde_json::json!(false))
        );
        assert_eq!(
            overrides.pointer("/spec/containers/0/securityContext/capabilities/drop/0"),
            Some(&serde_json::json!("ALL"))
        );
    }

    #[test]
    fn redis_response_proves_connectivity_despite_curl_timeout() {
        assert!(redis_connection_reached(false, "-NOAUTH Authentication required"));
        assert!(redis_connection_reached(false, "+PONG"));
        assert!(!redis_connection_reached(
            false,
            "curl: (28) Connection timed out after 3000 milliseconds"
        ));
    }

    #[test]
    fn overlay_requires_three_group_zero_sites() {
        let view = OverlayView {
            revision: "r".into(),
            selection_policy: "roundRobin".into(),
            candidates: CLUSTERS
                .iter()
                .map(|site| OverlayCandidate {
                    site: (*site).into(),
                    stable_id: format!("id-{site}"),
                    selection_group: 0,
                })
                .collect(),
        };
        validate_overlay(&view).unwrap();
    }

    #[test]
    fn overlay_rejects_wrong_policy_or_missing_site() {
        let view = OverlayView {
            revision: "r".into(),
            selection_policy: "deterministic".into(),
            candidates: Vec::new(),
        };
        validate_overlay(&view).unwrap_err();
    }

    fn gate_overlay(revision: &str) -> OverlayView {
        OverlayView {
            revision: revision.into(),
            selection_policy: "roundRobin".into(),
            candidates: CLUSTERS
                .iter()
                .map(|site| OverlayCandidate {
                    site: (*site).into(),
                    stable_id: format!("id-{site}"),
                    selection_group: 0,
                })
                .collect(),
        }
    }

    fn gate_observation(gateway: &str, grid: &str, accepted: &str, serving: &str) -> ConsumerObservation {
        ConsumerObservation {
            gateway: gateway.into(),
            overlay: Some(gate_overlay(grid)),
            praxis_accepted: Some(accepted.into()),
            praxis_serving: Some(serving.into()),
        }
    }

    #[test]
    fn serving_gate_ready_on_exact_accepted_serving_match() {
        let observations = vec![
            gate_observation(CONSUMER_A, "revA", "revA", "revA"),
            gate_observation(CONSUMER_B, "revA", "revA", "revA"),
        ];
        let (overlays, revision) = convergence_ready(&observations).unwrap();
        assert_eq!(revision, "revA");
        assert_eq!(overlays.len(), 2);
    }

    #[test]
    fn serving_gate_not_ready_when_one_consumer_serves_older_revision() {
        let observations = vec![
            gate_observation(CONSUMER_A, "revA", "revA", "revA"),
            gate_observation(CONSUMER_B, "revA", "revA", "revOLD"),
        ];
        assert!(convergence_ready(&observations).is_none());
    }

    #[test]
    fn serving_gate_not_ready_when_consumers_serve_different_revisions() {
        let observations = vec![
            gate_observation(CONSUMER_A, "rev1", "rev1", "rev1"),
            gate_observation(CONSUMER_B, "rev2", "rev2", "rev2"),
        ];
        assert!(convergence_ready(&observations).is_none());
    }

    #[test]
    fn regional_policy_gate_requires_both_consumers_to_serve_the_changed_revision() {
        let expected = BTreeSet::from(["west".to_owned(), "central".to_owned(), "east".to_owned()]);
        let observations = vec![
            gate_observation(CONSUMER_A, "regional-rev", "regional-rev", "regional-rev"),
            gate_observation(CONSUMER_B, "regional-rev", "regional-rev", "regional-rev"),
        ];
        assert!(regional_policy_convergence_ready(&observations, &expected, Some("previous")).is_some());
        assert!(regional_policy_convergence_ready(&observations, &expected, Some("regional-rev")).is_none());
    }

    #[test]
    fn regional_policy_preference_shift_rejects_one_consumer_ignoring_remote_preference()
    -> Result<(), Box<dyn std::error::Error>> {
        let baseline_a = HttpResult {
            label: "baseline-a".to_owned(),
            status: 200,
            provider_site: Some("west".to_owned()),
        };
        let baseline_b = HttpResult {
            label: "baseline-b".to_owned(),
            status: 200,
            provider_site: Some("west".to_owned()),
        };
        let preferred_a = HttpResult {
            label: "preferred-a".to_owned(),
            status: 200,
            provider_site: Some("east".to_owned()),
        };
        let ignored_by_b = HttpResult {
            label: "preferred-b".to_owned(),
            status: 200,
            provider_site: Some("west".to_owned()),
        };

        require_token_preference_shift(CONSUMER_A, &baseline_a, &preferred_a, "east")?;
        let mut results = Vec::new();
        let site_error = require_site(
            &mut results,
            ignored_by_b.clone(),
            "east",
            "consumer B regional affinity sample",
        )
        .err()
        .ok_or("a successful response from the wrong site must fail immediately")?;
        assert!(
            site_error.to_string().contains("expected HTTP 200 from east"),
            "the runtime probe gate must reject the ignored preference"
        );
        assert_eq!(results, vec![ignored_by_b.clone()]);
        let error = require_token_preference_shift(CONSUMER_B, &baseline_b, &ignored_by_b, "east")
            .err()
            .ok_or("a consumer that ignores the remote preference must fail")?;
        assert!(
            error.to_string().contains("did not change selection"),
            "the independent consumer proof must reject an attributed baseline route after the policy revision"
        );
        Ok(())
    }

    #[test]
    fn concurrent_reservation_ceiling_accepts_a_fast_settled_burst() {
        assert!(concurrent_admission_within_reservation_capacity(4));
        assert!(!concurrent_admission_within_reservation_capacity(5));
    }

    #[test]
    fn barrier_release_budget_precedes_reservation_and_curl_expiry() {
        let latest_release = BACKEND_BARRIER_RELEASE_BUDGET + Duration::from_secs(BACKEND_BARRIER_COMMAND_SECS + 1);
        assert!(latest_release < Duration::from_secs(RESERVATION_TIMEOUT_SECS));
        assert!(latest_release < Duration::from_secs(CONCURRENT_PROBE_TIMEOUT_SECS));
    }

    #[test]
    fn concurrent_burst_requires_every_request_to_reach_a_quota_decision() {
        let terminal = [
            HttpResult {
                label: "accepted".to_owned(),
                status: 200,
                provider_site: Some("west".to_owned()),
            },
            HttpResult {
                label: "denied".to_owned(),
                status: 429,
                provider_site: None,
            },
        ];
        let transport_failed = [HttpResult {
            label: "transport-failed".to_owned(),
            status: 0,
            provider_site: None,
        }];
        let fail_closed = [HttpResult {
            label: "backend-unavailable".to_owned(),
            status: 503,
            provider_site: None,
        }];

        assert!(concurrent_results_are_quota_decisions(&terminal));
        assert!(!concurrent_results_are_quota_decisions(&transport_failed));
        assert!(!concurrent_results_are_quota_decisions(&fail_closed));
    }

    #[test]
    fn consumer_stack_failure_diagnostics_target_the_gateway_deployment() {
        assert_eq!(
            stack_failure_target("west", "consumer-west-a"),
            (NAMESPACE.to_owned(), CONSUMER_A.to_owned())
        );
        assert_eq!(
            stack_failure_target("west", "consumer-west-b"),
            (NAMESPACE.to_owned(), CONSUMER_B.to_owned())
        );
    }

    #[test]
    fn consumer_configs_declare_the_required_local_session_affinity_store() {
        for source in [
            include_str!(
                "../../../../tests/e2e/topologies/grid-token-rate-limit/configs/consumer/praxis-valkey-a.yaml"
            ),
            include_str!(
                "../../../../tests/e2e/topologies/grid-token-rate-limit/configs/consumer/praxis-valkey-b.yaml"
            ),
        ] {
            let config: serde_yaml::Value = serde_yaml::from_str(source).expect("parse consumer config");
            let affinity = config
                .get("filter_chains")
                .and_then(serde_yaml::Value::as_sequence)
                .and_then(|chains| chains.first())
                .and_then(|chain| chain.get("filters"))
                .and_then(serde_yaml::Value::as_sequence)
                .and_then(|filters| {
                    filters.iter().find(|filter| {
                        filter.get("filter").and_then(serde_yaml::Value::as_str) == Some("intelligent_route")
                    })
                })
                .and_then(|route| route.get("session_affinity"))
                .expect("consumer config has intelligent-route session affinity");
            assert_eq!(affinity.get("enabled").and_then(serde_yaml::Value::as_bool), Some(true));
            assert_eq!(affinity.get("store").and_then(serde_yaml::Value::as_str), Some("local"));
        }
    }

    #[test]
    fn quota_counter_window_matches_the_backend_bucket_boundary() {
        let now = 120_500;
        assert!(counter_bucket_is_current(60, now));
        assert!(counter_bucket_is_current(120, now));
        assert!(!counter_bucket_is_current(59, now));
        assert!(!counter_bucket_is_current(121, now));
    }

    #[test]
    fn concurrent_probe_script_forks_every_request_before_waiting() {
        let script = concurrent_probe_script(2);
        let second_launch = script.find("quota_pid_1=$!").unwrap();
        let first_wait = script.find("wait \"$quota_pid_0\"").unwrap();
        assert!(second_launch < first_wait);
        assert!(script.contains(CONSUMER_A));
        assert!(script.contains(CONSUMER_B));
    }

    #[test]
    fn concurrent_probe_output_keeps_each_header_dump_separate() {
        let raw = concat!(
            "__GRID_CONCURRENT_PROBE_0__\n",
            "HTTP/1.1 200 OK\r\nX-Grid-Provider-Site: west\r\n\r\n",
            "__GRID_CONCURRENT_PROBE_1__\n",
            "HTTP/1.1 429 Too Many Requests\r\n\r\n"
        );
        let results = parse_concurrent_probe_output(raw, 2).unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results.first().map(|result| result.status), Some(200));
        assert_eq!(
            results.first().and_then(|result| result.provider_site.as_deref()),
            Some("west")
        );
        assert_eq!(results.get(1).map(|result| result.status), Some(429));
    }

    #[test]
    fn restart_evidence_accepts_a_shared_quota_proof_without_settled_entries() {
        let evidence = RestartEvidence {
            before: 0,
            after: 0,
            peer_before: Outcome::QuotaDenied,
            peer_after: Outcome::QuotaDenied,
            restarted_status: 429,
            restarted_outcome: Outcome::QuotaDenied,
        };
        assert!(evidence.passed());
    }

    #[test]
    fn provider_gateway_activity_counts_only_post_requests() {
        let metrics = concat!(
            "praxis_http_requests_total{method=\"GET\",status=\"200\"} 19\n",
            "praxis_http_requests_total{method=\"POST\",status=\"200\"} 7\n",
            "praxis_http_requests_total{method=\"POST\",status=\"404\"} 3\n",
        );
        assert_eq!(
            metric_counter_total(metrics, "praxis_http_requests_total{", Some("method=\"POST\"")).unwrap(),
            10
        );
    }

    #[test]
    fn metric_counters_accept_integral_floats_and_optional_timestamps() {
        let metrics = concat!(
            "vllm:request_success_total{model=\"test\"} 7.0\n",
            "vllm:request_success_total{model=\"other\"} 2 1700000000000\n",
            "vllm:request_success_total{model=\"brace}label\"} 1\n",
        );
        assert_eq!(
            metric_counter_total(metrics, "vllm:request_success_total", None).unwrap(),
            10
        );
        for invalid in ["-1", "1.5", "+Inf", "NaN", "18446744073709551616"] {
            let sample = format!("vllm:request_success_total {invalid}\n");
            metric_counter_total(&sample, "vllm:request_success_total", None).unwrap_err();
        }
    }

    #[test]
    fn provider_activity_requires_same_gateway_process() {
        let before = serde_json::json!({
            "backend_success_total": {"west": 3},
            "provider_gateway_post_total": {"west": 3},
            "provider_gateway_process": {"west": {"pod": "gateway-1", "uid": "uid-1", "restart_count": 0}},
        });
        let mut after = before.clone();
        assert!(provider_activity_unchanged(&before, &after));
        *after
            .pointer_mut("/provider_gateway_process/west/restart_count")
            .expect("test gateway process restart count exists") = serde_json::json!(1);
        assert!(!provider_activity_unchanged(&before, &after));
    }

    #[test]
    fn latest_log_field_handles_ansi_colored_output() {
        let raw = "\x1b[32mserving_revision=abc123\x1b[0m";
        let logs = strip_csi_sgr(raw);
        assert_eq!(latest_log_field(&logs, "serving_revision").as_deref(), Some("abc123"));
    }

    #[test]
    fn latest_log_field_handles_quoted_and_unquoted_values() {
        assert_eq!(
            latest_log_field("accepted_revision=plain rest", "accepted_revision").as_deref(),
            Some("plain")
        );
        assert_eq!(
            latest_log_field("accepted_revision=\"quoted value\"", "accepted_revision").as_deref(),
            Some("quoted value")
        );
    }

    #[test]
    fn latest_log_field_rejects_previous_serving_revision_false_match() {
        let line = "previous_serving_revision=OLD serving_revision=NEW retained_serving_revision=KEEP";
        assert_eq!(latest_log_field(line, "serving_revision").as_deref(), Some("NEW"));
        assert_eq!(
            latest_log_field(line, "previous_serving_revision").as_deref(),
            Some("OLD")
        );
    }

    #[test]
    fn timeout_diagnostics_include_both_consumer_revisions() {
        let observations = vec![
            gate_observation(CONSUMER_A, "revAaaaa", "revAaaaa", "revAaaaa"),
            gate_observation(CONSUMER_B, "revBbbbb", "revBbbbb", "revBstale"),
        ];
        let diagnostics = convergence_diagnostics(&observations);
        assert!(diagnostics.contains(CONSUMER_A));
        assert!(diagnostics.contains(CONSUMER_B));
        assert!(diagnostics.contains("revAaaaa"));
        assert!(diagnostics.contains("revBstale"));
    }

    #[test]
    fn http_result_round_trips() {
        let result = HttpResult {
            label: "x".into(),
            status: 429,
            provider_site: None,
        };
        let encoded = serde_json::to_string(&result).unwrap();
        assert_eq!(serde_json::from_str::<HttpResult>(&encoded).unwrap(), result);
    }

    #[test]
    fn only_missing_http_response_is_transport_retryable() {
        assert!(is_transport_failure(0));
        for status in [200, 401, 429, 503] {
            assert!(!is_transport_failure(status));
        }
    }

    #[test]
    fn explicit_run_id_validation_is_strict() {
        for valid in ["quota-a1b2c3", "run1", "a-b"] {
            validate_run_id(valid).unwrap();
        }
        for invalid in [
            "",
            "-leading",
            "trailing-",
            "Upper",
            "has_under",
            "a.b",
            "1234567890123456789",
        ] {
            assert!(validate_run_id(invalid).is_err(), "{invalid} must be rejected");
        }
    }

    #[test]
    fn run_identity_separates_physical_names_from_logical_sites() {
        let names = RunIdentity::new("quota-a1b2c3");
        assert_eq!(names.kind_cluster("west"), "grid-token-rate-limit-quota-a1b2c3-west");
        assert_eq!(names.context("west"), "kind-grid-token-rate-limit-quota-a1b2c3-west");
        assert_eq!(names.network, "grid-token-rate-limit-quota-a1b2c3-net");
        assert_eq!(CLUSTERS, ["west", "central", "east"]);
        assert!(names.kind_clusters.values().all(|value| value.len() <= 63));
        assert!(names.network.len() <= 63);
    }

    #[test]
    fn generated_run_ids_are_valid_and_distinct() {
        let first = generated_run_id(0).unwrap();
        let second = generated_run_id(1).unwrap();
        validate_run_id(&first).unwrap();
        validate_run_id(&second).unwrap();
        assert_ne!(first, second);
        let names = RunIdentity::new(&first);
        assert!(
            names
                .kind_clusters
                .values()
                .all(|cluster| format!("{cluster}-control-plane").len() <= 63)
        );
    }

    #[test]
    fn materialized_config_contains_run_identity_and_preserves_logical_resources() {
        let mut config: serde_yaml::Value = serde_yaml::from_str(
            "apiVersion: forge.praxis.dev/v1alpha1\nkind: Environment\nmetadata:\n  name: grid-token-rate-limit\nspec:\n  runtime:\n    provider: docker\n    clusterPrefix: grid-token-rate-limit\n  clusters: []\n",
        )
        .unwrap();
        let names = RunIdentity::new("quota-a1b2c3");
        apply_run_identity(&mut config, &names);
        let mut context =
            serde_yaml::Value::String("kubectl --context kind-grid-token-rate-limit-west get pods".to_owned());
        rewrite_context_references(&mut context, &names);
        rewrite_context_references(&mut config, &names);
        let rendered = serde_yaml::to_string(&config).unwrap();
        assert!(rendered.contains("name: grid-token-rate-limit-quota-a1b2c3"));
        assert!(rendered.contains("clusterPrefix: grid-token-rate-limit-quota-a1b2c3"));
        assert!(!rendered.contains("clusterPrefix: grid-token-rate-limit\n"));
        assert_eq!(
            context.as_str(),
            Some("kubectl --context kind-grid-token-rate-limit-quota-a1b2c3-west get pods")
        );
        let mut template = serde_yaml::Value::String("kind-grid-token-rate-limit-{{ cluster.name }}".to_owned());
        rewrite_context_references(&mut template, &names);
        assert_eq!(
            template.as_str(),
            Some("kind-grid-token-rate-limit-quota-a1b2c3-{{ cluster.name }}")
        );
    }

    #[test]
    fn run_state_rewrite_changes_exec_paths_but_not_template_targets() {
        let mut config: serde_yaml::Value = serde_yaml::from_str(
            "spec:\n  stacks:\n    test:\n      steps:\n        - type: template-file\n          target: .forge/runtime/west/provider/praxis.yaml\n          source: source.yaml\n        - type: exec\n          command: [bash, -c, 'cat .forge/runtime/west/provider/praxis.yaml']\n",
        )
        .unwrap();
        rewrite_exec_state_references(&mut config, Path::new("topology/.forge.quota-a1b2c3"));
        let rendered = serde_yaml::to_string(&config).unwrap();
        assert!(rendered.contains("target: .forge/runtime/west/provider/praxis.yaml"));
        assert!(rendered.contains("cat topology/.forge.quota-a1b2c3/runtime/west/provider/praxis.yaml"));
    }
}
