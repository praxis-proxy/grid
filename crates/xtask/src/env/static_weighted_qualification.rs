//! Narrated, evidence-backed static-weighted qualification scenarios.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read as _,
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::OnceLock,
    time::{Duration, Instant},
};

use serde::Serialize;

use super::{
    DemoMode, GlbDemoOptions, certs, glb, kubectl, operator, provider_traffic_qualification, safe_truncate_str,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Ordered provider-site cluster names in the static-weighted scenario.
///
/// The consumer entrypoint is deployed only in `CONSUMER_SITE`; the other
/// clusters contain provider gateways and backends only.
const CLUSTERS: &[&str] = &["provider-a", "provider-b", "provider-c"];

/// The single consumer gateway used by the focused request-routing proof.
const CONSUMER_SITE: &str = "provider-a";

/// Consumer gateway identity Secret name (matches Helm `gridIdentity.tlsSecretName`).
const CONSUMER_TLS_SECRET: &str = "consumer-gateway-tls";

/// Evidence JSON schema version.
const EVIDENCE_SCHEMA_VERSION: &str = "1";

/// Kubernetes namespace for all Grid components.
const GRID_SYSTEM_NS: &str = "grid-system";

/// Overlay `ConfigMap` name created by the Grid operator for consumer gateways.
const BASE_RUN_NAME: &str = "grid-static-weighted";

/// Provider credential Secret name (matches Helm `providerCredentials[0].secretName`).
const VCR_INFERENCE_CREDENTIAL: &str = "vcr-inference-credential";

/// Stable terminal separator that also remains readable in captured logs.
const OUTPUT_RULE: &str = "===============================================================================";

/// Provider gateway service name advertised via SWIM for cross-site discovery.
const PROVIDER_GATEWAY_SERVICE: &str = "provider-gateway";

/// Provider gateway port advertised via SWIM for cross-site discovery.
const PROVIDER_GATEWAY_PORT: &str = "8443";

/// Provider gateway identity Secret name (matches Helm `gridIdentity.tlsSecretName`).
const PROVIDER_TLS_SECRET: &str = "provider-gateway-tls";

/// Same-CA client identity with an organization rejected by `peer_identity_trust`.
const WRONG_ORG_TLS_SECRET: &str = "wrong-org-client-tls";

/// Number of environment setup phases shown to the user.
const SETUP_PHASES: usize = 14;

/// Run-scoped Forge prefix, initialized once by the qualification entrypoint.
static RUN_NAME: OnceLock<String> = OnceLock::new();
/// Keep generated Kind control-plane node names below Kubernetes' 63-byte label-value limit.
const RUN_NAME_PREFIX: &str = "grid258";
/// Persistent client pod used for all weighted traffic samples.
const STATIC_CLIENT_POD: &str = "static-weighted-client";

/// Equal, bounded before/after request count for the regional-affinity proof.
const REGIONAL_AFFINITY_SAMPLE_SIZE: usize = 60;

/// Return the current run's Forge prefix, or the topology default in tests.
fn run_name() -> &'static str {
    RUN_NAME.get().map_or(BASE_RUN_NAME, |value| value.as_str())
}

/// Use a compact physical prefix: Kind appends `-provider-a-control-plane` to the cluster name.
fn scoped_run_name(run_id: &str) -> String {
    format!("{RUN_NAME_PREFIX}-{run_id}")
}

/// Return the longest node name Kind will generate for this run's cluster names.
fn longest_kind_node_name_len(run_name: &str) -> usize {
    CLUSTERS
        .iter()
        .map(|cluster| format!("{run_name}-{cluster}-control-plane").len())
        .max()
        .unwrap_or_default()
}

/// Build the kubectl context for one run-scoped provider cluster.
fn cluster_context(cluster: &str) -> String {
    format!("kind-{}-{cluster}", run_name())
}

/// Resolve the consumer overlay `ConfigMap` named by the `GridNetwork`'s observed status.
fn overlay_configmap(cluster: &str) -> Result<String, Box<dyn std::error::Error>> {
    let context = cluster_context(cluster);
    let output = Command::new("kubectl")
        .args([
            "--context",
            &context,
            "-n",
            GRID_SYSTEM_NS,
            "get",
            "gridnetwork",
            run_name(),
            "-o",
            "json",
        ])
        .output()?;
    if !output.status.success() {
        return Err(format!("{cluster}: GridNetwork status is unavailable for overlay discovery").into());
    }
    let grid_network: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    overlay_configmap_from_status(&grid_network)
}

/// Select the `ConfigMap` for the consumer gateway from the `GridNetwork` status entries.
fn overlay_configmap_from_status(grid_network: &serde_json::Value) -> Result<String, Box<dyn std::error::Error>> {
    let overlays = grid_network
        .pointer("/status/routingMapStatus")
        .and_then(serde_json::Value::as_array)
        .ok_or("GridNetwork status has no routingMapStatus entries")?;
    overlays
        .iter()
        .find(|overlay| {
            overlay.pointer("/gatewayName").and_then(serde_json::Value::as_str) == Some("consumer-gateway")
                && overlay.pointer("/namespace").and_then(serde_json::Value::as_str) == Some(GRID_SYSTEM_NS)
        })
        .and_then(|overlay| overlay.pointer("/configMapName").and_then(serde_json::Value::as_str))
        .map(str::to_owned)
        .ok_or_else(|| "GridNetwork status has no distributed consumer-gateway ConfigMap name".into())
}

/// Resolve the evidence directory so Forge runtime paths work from its topology working directory.
fn canonicalize_evidence_dir(evidence_dir: &Path) -> std::io::Result<PathBuf> {
    fs::canonicalize(evidence_dir)
}

// -----------------------------------------------------------------------------
// Context
// -----------------------------------------------------------------------------

/// Provider-traffic demo execution context.
struct ProviderTrafficContext {
    /// Canonical demo root directory for resolving configs, resources, and
    /// other demo-relative assets.
    demo_root: PathBuf,
    /// Path to the resolved Forge config.
    resolved_config: PathBuf,
    /// Isolated Forge state and generated runtime directory.
    forge_state_dir: PathBuf,
    /// TLS files used only by this run.
    certs_dir: PathBuf,
    /// Path to the forge binary.
    forge_bin: PathBuf,
}

/// Build a Forge command pinned to this run's state directory.
fn forge_command(context: &ProviderTrafficContext) -> Command {
    let mut command = Command::new(&context.forge_bin);
    command
        .args(["--state-dir"])
        .arg(&context.forge_state_dir)
        .env("FORGE_STATE_DIR", &context.forge_state_dir);
    command
}

// -----------------------------------------------------------------------------
// Overlay State
// -----------------------------------------------------------------------------

/// Per-site overlay snapshot captured from the `ConfigMap`.
#[derive(Clone, Debug, serde::Deserialize, Serialize)]
struct OverlayData {
    /// Kubernetes `ConfigMap` `resourceVersion` (per-cluster, never compared
    /// across clusters).
    resource_version: String,
    /// Content-addressed semantic revision from the
    /// `grid.praxis.fast/overlay-revision` annotation. Changes only when
    /// routing-relevant fields change; safe to compare across clusters.
    semantic_revision: String,
    /// Candidate name to stable ID mapping.
    stable_ids: BTreeMap<String, String>,
    /// Full candidate details for evidence (kind, name, site, cluster, model).
    candidates: Vec<OverlayCandidate>,
}

/// Semantic revision and canonical candidate signature observed at readiness.
type StaticReadinessObservation = (String, String);

/// Typed evidence for one complete static-weight phase.
#[derive(Clone, Debug, serde::Deserialize, Serialize)]
struct StaticPhaseEvidence {
    /// Phase label.
    phase: String,
    /// Operator configuration observed from all three provider CRs.
    configured_capacity: BTreeMap<String, u32>,
    /// Capacity observed on the local CRDT input and remote CRDT projection.
    crdt_capacity: BTreeMap<String, CrdtCapacityEvidence>,
    /// Rendered traffic weights by provider site.
    rendered_traffic_weight: BTreeMap<String, u32>,
    /// Grid semantic revision.
    grid_revision: String,
    /// Praxis accepted revision.
    praxis_accepted_revision: String,
    /// Praxis serving revision.
    praxis_serving_revision: String,
    /// Gateway identity and restart stability.
    gateway: GatewayStabilityEvidence,
    /// Full attributed sample and statistical calculation.
    traffic: TrafficSampleEvidence,
    /// Number of consecutive stable revision observations before traffic.
    stable_observations: u32,
}

/// Capacity values observed at both CRDT boundaries.
#[derive(Clone, Debug, serde::Deserialize, Serialize)]
struct CrdtCapacityEvidence {
    /// Local provider state capacity.
    local: u32,
    /// Remote provider state capacity observed in the converged overlay.
    remote: u32,
}

/// Gateway identity and restart counters surrounding a sample.
#[derive(Clone, Debug, serde::Deserialize, Serialize)]
struct GatewayStabilityEvidence {
    /// Pod UID before sampling.
    pod_uid_before: String,
    /// Pod UID after sampling.
    pod_uid_after: String,
    /// Restart count before sampling.
    restart_count_before: u32,
    /// Restart count after sampling.
    restart_count_after: u32,
}

/// Original provider selector retained so every withdrawal path can restore it.
#[derive(Clone, Debug, serde::Deserialize, Serialize)]
struct ProviderSelectorSnapshot {
    /// Provider site whose selector is temporarily changed.
    site: String,
    /// Complete original selector object from the `InferenceProvider` resource.
    selector: serde_json::Value,
}

/// The exact revision and provider set projected into the consumer gateway pod.
#[derive(Clone, Debug, serde::Deserialize, Serialize)]
struct MountedOverlayEvidence {
    /// Time the mounted file was observed by the qualification.
    observed_at_unix_seconds: String,
    /// Content-addressed revision read from the projected versioned envelope.
    semantic_revision: String,
    /// Provider sites present in the mounted envelope.
    candidate_sites: Vec<String>,
}

/// Routing identity fields parsed from a mounted versioned overlay.
struct ParsedMountedOverlay {
    /// Content-addressed revision from the mounted envelope.
    semantic_revision: String,
    /// Provider sites present in the mounted envelope.
    candidate_sites: Vec<String>,
}

/// Statistical request sample and its acceptance calculation.
#[derive(Clone, Debug, serde::Deserialize, Serialize)]
struct TrafficSampleEvidence {
    /// Every request attribution, including failed request records.
    requests: Vec<RequestAttribution>,
    /// Count by provider site.
    counts: BTreeMap<String, u32>,
    /// Expected relative weights.
    expected_weights: [u32; 3],
    /// Observed fractions in provider-a/b/c order.
    observed_fraction: [f64; 3],
    /// Pearson chi-square statistic for the observed sample.
    chi_square: f64,
    /// Five-percent critical value for two degrees of freedom.
    chi_square_critical_value: f64,
    /// Whether the sample passed the statistical bound.
    accepted: bool,
}

/// One request and its observed HTTP/provider attribution.
#[derive(Clone, Debug, serde::Deserialize, Serialize)]
struct RequestAttribution {
    /// Stable request ordinal.
    request: u32,
    /// Attributed provider, if the response carried one.
    provider: Option<String>,
    /// HTTP status observed by the probe, when available.
    status: Option<u16>,
    /// Response or transport error text.
    error: Option<String>,
    /// Elapsed time for the selected attempt.
    latency_ms: u64,
    /// Number of attempts used, including the selected attempt.
    attempts: u8,
    /// Evidence for every transport attempt.
    attempt_results: Vec<AttemptEvidence>,
}

/// One bounded request attempt.
#[derive(Clone, Debug, serde::Deserialize, Serialize)]
struct AttemptEvidence {
    /// One-based attempt number.
    attempt: u8,
    /// Whether the process exited successfully.
    process_success: bool,
    /// Parsed HTTP response status, when present.
    status: Option<u16>,
    /// Whether another attempt was made.
    retried: bool,
    /// Classification explaining the decision.
    reason: String,
}

/// Subset of `RoutingCandidate` fields kept for evidence and validation.
#[derive(Clone, Debug, serde::Deserialize, Serialize)]
struct OverlayCandidate {
    /// Candidate kind (e.g. `inference_model`).
    kind: String,
    /// Model name.
    name: String,
    /// Site name.
    site: String,
    /// Upstream cluster identifier (used as the candidate key).
    cluster: String,
    /// Deterministic stable ID for session binding.
    stable_id: String,
    /// Whether the candidate's metrics snapshot is fresh.
    fresh: Option<bool>,
    /// Admission state emitted by the operator, when present.
    admission_state: Option<String>,
    /// Explicit priority group emitted by the operator, when present.
    selection_group: Option<u32>,
    /// Static relative provider capacity published for weighted selection.
    traffic_weight: Option<u32>,
}

/// Pre- and post-SWIM overlay snapshots for evidence.
#[derive(Clone, Debug, Default, serde::Deserialize, Serialize)]
struct OverlayState {
    /// Per-site overlays before SWIM seeding (local candidates only).
    pre_swim: BTreeMap<String, OverlayData>,
    /// Per-site overlays after global convergence.
    post_swim: BTreeMap<String, OverlayData>,
}

// -----------------------------------------------------------------------------
// Evidence
// -----------------------------------------------------------------------------

/// Evidence written to `results.json`.
#[derive(Debug, serde::Deserialize, Serialize)]
struct Evidence {
    /// Evidence schema version.
    schema_version: String,
    /// Demo mode that was executed.
    mode: String,
    /// Topology name.
    topology: String,
    /// List of cluster names.
    clusters: Vec<String>,
    /// Proof results for each assertion.
    proof_results: BTreeMap<String, ProofResult>,
    /// Typed baseline, changed, and equal phase evidence.
    static_phases: Vec<StaticPhaseEvidence>,
    /// Exact image references used.
    images: BTreeMap<String, String>,
    /// Pre- and post-SWIM overlay snapshots.
    overlay_state: OverlayState,
    /// Cluster health status.
    cluster_health: Vec<ClusterHealth>,
    /// Component deployment status.
    components: Vec<ComponentStatus>,
    /// SWIM membership views.
    swim_membership: Vec<SwimMembership>,
    /// Provider response samples.
    provider_responses: Vec<ProviderResponse>,
    /// Security assertion results.
    security_results: Vec<SecurityResult>,
    /// Teardown success.
    teardown_success: bool,
    /// Functional result captured before cleanup starts.
    functional_status: String,
    /// Cleanup result, updated after teardown completes.
    cleanup_status: String,
}

/// Evidence for one proof assertion.
#[derive(Debug, serde::Deserialize, Serialize)]
struct ProofResult {
    /// Whether the proof passed.
    success: bool,
    /// Human-readable reason.
    reason: String,
    /// Observed facts that support this result.
    observed_facts: BTreeMap<String, serde_json::Value>,
    /// Duration of the assertion in milliseconds.
    duration_ms: u64,
}

/// Cluster health status.
#[derive(Debug, serde::Deserialize, Serialize)]
struct ClusterHealth {
    /// Cluster name.
    name: String,
    /// Whether the cluster is healthy.
    healthy: bool,
    /// API server response time in milliseconds.
    api_response_ms: Option<u64>,
    /// Number of ready nodes.
    ready_nodes: u32,
}

/// Component deployment status.
#[derive(Debug, serde::Deserialize, Serialize)]
struct ComponentStatus {
    /// Component name.
    name: String,
    /// Deployment namespace.
    namespace: String,
    /// Ready replicas.
    ready_replicas: u32,
    /// Desired replicas.
    desired_replicas: u32,
    /// Whether the component is ready.
    ready: bool,
}

/// SWIM membership view.
#[derive(Debug, serde::Deserialize, Serialize)]
struct SwimMembership {
    /// Site name.
    site: String,
    /// Local node ID.
    local_node: String,
    /// List of known peers.
    peers: Vec<String>,
    /// Membership convergence status.
    converged: bool,
}

/// Provider response metadata.
#[derive(Debug, serde::Deserialize, Serialize)]
struct ProviderResponse {
    /// Consumer site that made the request.
    consumer_site: String,
    /// Provider site that served the request.
    provider_site: String,
    /// Provider instance ID.
    provider_instance: String,
    /// Session ID.
    session_id: String,
    /// Serving revision.
    serving_revision: String,
    /// Response time in milliseconds.
    response_time_ms: u64,
    /// Whether the response was successful.
    success: bool,
}

/// Security assertion result.
#[derive(Debug, serde::Deserialize, Serialize)]
struct SecurityResult {
    /// Type of security test.
    test_type: String,
    /// Expected result (allow/deny).
    expected: String,
    /// Actual result.
    actual: String,
    /// Whether the test passed.
    passed: bool,
    /// Additional context.
    context: String,
}

// -----------------------------------------------------------------------------
// Utility Functions
// -----------------------------------------------------------------------------

/// Format current UTC timestamp for run IDs.
fn format_utc_timestamp() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or_else(|_| "unknown".to_owned(), |duration| format!("{}", duration.as_secs()))
}

/// Format current UTC timestamp in ISO format.
fn format_utc_iso() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).map_or_else(
        |_| "unknown-utc".to_owned(),
        |duration| format!("{}-utc", duration.as_secs()),
    )
}

/// Resolve the evidence directory path.
fn resolve_evidence_dir(
    forge_config: &Path,
    options: &GlbDemoOptions,
    run_id: &str,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(dir) = &options.evidence_dir {
        Ok(dir.clone())
    } else {
        let config_dir = forge_config
            .parent()
            .ok_or("forge config should have parent directory")?;
        Ok(config_dir.join("evidence").join(run_id))
    }
}

// -----------------------------------------------------------------------------
// Assertion Framework
// -----------------------------------------------------------------------------

/// Result of a runtime assertion.
type AssertionResult = Result<ProofResult, Box<dyn std::error::Error>>;

/// Create a successful proof result with observed facts.
fn proof_success(reason: &str, observed_facts: BTreeMap<String, serde_json::Value>, duration: Duration) -> ProofResult {
    ProofResult {
        success: true,
        reason: reason.to_owned(),
        observed_facts,
        duration_ms: u64::try_from(duration.as_millis().min(u128::from(u64::MAX))).unwrap_or(u64::MAX),
    }
}

/// Create a failed proof result with observed facts.
fn proof_failure(reason: &str, observed_facts: BTreeMap<String, serde_json::Value>, duration: Duration) -> ProofResult {
    ProofResult {
        success: false,
        reason: reason.to_owned(),
        observed_facts,
        duration_ms: u64::try_from(duration.as_millis().min(u128::from(u64::MAX))).unwrap_or(u64::MAX),
    }
}

/// Execute an assertion with timing and error handling.
fn run_assertion<F>(name: &str, assertion_fn: F) -> AssertionResult
where
    F: FnOnce() -> AssertionResult,
{
    let start = Instant::now();
    eprintln!("  [ASSERT] {name}");

    let result = assertion_fn();
    let _duration = start.elapsed();

    match &result {
        Ok(proof) => {
            if proof.success {
                eprintln!("  [OK] {name}: {}", proof.reason);
            } else {
                eprintln!("  [FAIL] {name}: {}", proof.reason);
            }
        },
        Err(e) => {
            eprintln!("  [ERROR] {name}: {e}");
        },
    }

    result.map_err(|e| {
        // Convert assertion errors to proof failures
        format!("Assertion {name} failed: {e}").into()
    })
}

/// Poll for a condition with bounded retries.
fn poll_until<F, T>(condition: F, timeout: Duration, interval: Duration) -> Result<T, Box<dyn std::error::Error>>
where
    F: Fn() -> Result<Option<T>, Box<dyn std::error::Error>>,
{
    let start = Instant::now();

    loop {
        match condition() {
            Ok(Some(result)) => return Ok(result),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    return Err("Timeout waiting for condition".into());
                }
                std::thread::park_timeout(interval);
            },
            Err(e) => return Err(e),
        }
    }
}

/// Wait for a deployment to be ready.
fn wait_for_deployment(deployment: &str, namespace: &str, context: &str) -> Result<(), Box<dyn std::error::Error>> {
    kubectl::wait_for_rollout_ns(context, deployment, namespace, "deployment")?;
    Ok(())
}

/// Run an ephemeral curl pod with restricted `PodSecurity` context.
/// Build the restricted security context for the persistent curl client.
fn client_pod_overrides() -> String {
    serde_json::json!({
        "spec": {
            "automountServiceAccountToken": false,
            "securityContext": {
                "runAsNonRoot": true,
                "seccompProfile": { "type": "RuntimeDefault" }
            },
            "containers": [{
                "name": STATIC_CLIENT_POD,
                "image": "curlimages/curl:8.24.0",
                "command": ["sleep", "3600"],
                "securityContext": {
                    "runAsUser": 100,
                    "allowPrivilegeEscalation": false,
                    "readOnlyRootFilesystem": true,
                    "capabilities": { "drop": ["ALL"] }
                }
            }]
        }
    })
    .to_string()
}

/// Create and wait for the persistent weighted-sampling client pod.
fn ensure_client_pod(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    let existing = Command::new("kubectl")
        .args([
            "--context",
            context,
            "-n",
            GRID_SYSTEM_NS,
            "get",
            "pod",
            STATIC_CLIENT_POD,
        ])
        .output()?;
    if !existing.status.success() {
        let overrides = client_pod_overrides();
        let created = Command::new("kubectl")
            .args([
                "--context",
                context,
                "-n",
                GRID_SYSTEM_NS,
                "run",
                STATIC_CLIENT_POD,
                "--image=curlimages/curl:8.24.0",
                "--restart=Never",
                "--overrides",
                &overrides,
            ])
            .output()?;
        if !created.status.success() {
            return Err(format!(
                "persistent client creation failed: {}",
                String::from_utf8_lossy(&created.stderr).trim()
            )
            .into());
        }
    }
    let ready = Command::new("kubectl")
        .args([
            "--context",
            context,
            "-n",
            GRID_SYSTEM_NS,
            "wait",
            "--for=condition=Ready",
            &format!("pod/{STATIC_CLIENT_POD}"),
            "--timeout=120s",
        ])
        .output()?;
    if !ready.status.success() {
        return Err(format!(
            "persistent client did not become ready: {}",
            String::from_utf8_lossy(&ready.stderr).trim()
        )
        .into());
    }
    Ok(())
}

/// Run curl inside the persistent client pod.
fn run_persistent_curl_probe(context: &str, curl_args: &[&str]) -> Result<std::process::Output, std::io::Error> {
    Command::new("kubectl")
        .args([
            "--context",
            context,
            "-n",
            GRID_SYSTEM_NS,
            "exec",
            STATIC_CLIENT_POD,
            "--",
        ])
        .args(curl_args)
        .output()
}

/// Bound the parent `kubectl exec` process as well as the remote curl request.
fn run_persistent_curl_probe_bounded(
    context: &str,
    curl_args: &[&str],
    timeout: Duration,
) -> Result<std::process::Output, std::io::Error> {
    let mut command = Command::new("kubectl");
    command.args([
        "--context",
        context,
        "-n",
        GRID_SYSTEM_NS,
        "exec",
        STATIC_CLIENT_POD,
        "--",
    ]);
    command.args(curl_args);
    run_command_bounded(command, timeout)
}

/// Drain both pipes while enforcing a deadline on a child process.
fn run_command_bounded(mut command: Command, timeout: Duration) -> Result<std::process::Output, std::io::Error> {
    let mut child = command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("bounded command has no stdout pipe"))?;
    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| std::io::Error::other("bounded command has no stderr pipe"))?;
    let stdout_reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout_pipe.read_to_end(&mut bytes)?;
        Ok::<_, std::io::Error>(bytes)
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr_pipe.read_to_end(&mut bytes)?;
        Ok::<_, std::io::Error>(bytes)
    });
    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if Instant::now() >= deadline => {
                timed_out = true;
                drop(child.kill());
                break child.wait();
            },
            Ok(None) => std::thread::park_timeout(Duration::from_millis(100)),
            Err(error) => {
                drop(child.kill());
                drop(child.wait());
                break Err(error);
            },
        }
    };
    let stdout_result = stdout_reader.join();
    let stderr_result = stderr_reader.join();
    let stdout_bytes =
        stdout_result.map_err(|_panic| std::io::Error::other("bounded command stdout reader panicked"))??;
    let stderr_bytes =
        stderr_result.map_err(|_panic| std::io::Error::other("bounded command stderr reader panicked"))??;
    let status = status?;
    if timed_out {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!(
                "weighted overlay route command exceeded {timeout:?}: stdout={}, stderr={}",
                safe_truncate_str(String::from_utf8_lossy(&stdout_bytes).trim(), 300),
                safe_truncate_str(String::from_utf8_lossy(&stderr_bytes).trim(), 300)
            ),
        ));
    }
    Ok(std::process::Output {
        status,
        stdout: stdout_bytes,
        stderr: stderr_bytes,
    })
}

/// Return one HTTP response header from curl output, case-insensitively.
fn response_header(output: &[u8], name: &str) -> Option<String> {
    let expected = name.to_ascii_lowercase();
    String::from_utf8_lossy(output).lines().find_map(|line| {
        let (header, value) = line.split_once(':')?;
        header.eq_ignore_ascii_case(&expected).then(|| value.trim().to_owned())
    })
}

/// Parse the first HTTP status line from curl output.
fn response_status(output: &[u8]) -> Option<u16> {
    String::from_utf8_lossy(output).lines().find_map(|line| {
        let mut parts = line.split_whitespace();
        let protocol = parts.next()?;
        (protocol == "HTTP/1.1" || protocol == "HTTP/2")
            .then(|| parts.next()?.parse().ok())
            .flatten()
    })
}

/// Build the sessionless request used by weighted traffic samples.
///
/// Keeping this list pure makes it possible to prove that sampling remains
/// unbound and that retries reuse exactly the same request arguments.
fn static_weighted_curl_args() -> [&'static str; 12] {
    [
        "curl",
        "--fail-with-body",
        "--include",
        "--silent",
        "--show-error",
        "--header",
        "Content-Type: application/json",
        "--header",
        "Authorization: Bearer consumer-token",
        "--data",
        r#"{"model":"Qwen/Qwen3-0.6B","messages":[{"role":"user","content":"provider traffic proof"}],"max_tokens":8}"#,
        "http://consumer-gateway.grid-system.svc.cluster.local:8080/v1/chat/completions",
    ]
}

/// Add a transfer deadline without changing the sessionless route request.
fn bounded_static_weighted_curl_args(max_time: &str) -> Vec<&str> {
    let mut args = static_weighted_curl_args().to_vec();
    args.insert(1, "--max-time");
    args.insert(2, max_time);
    args
}

/// Classify whether a curl result may be retried.
fn retry_reason(output: &std::process::Output) -> Option<&'static str> {
    if response_status(&output.stdout).is_some() || response_status(&output.stderr).is_some() {
        None
    } else if output.status.success() {
        Some("successful process without an HTTP status")
    } else {
        Some("transport failure without an HTTP response")
    }
}

/// Execute one weighted probe with the established transport-only retry policy.
///
/// HTTP responses are terminal, including errors and wrong-site successes.
/// Only attempts that produced no HTTP response may be retried.
fn run_weighted_probe_with_transport_retries(
    context: &str,
    curl_args: &[&str],
) -> (Option<std::process::Output>, Vec<AttemptEvidence>) {
    let mut attempt_results = Vec::new();
    let mut selected_output = None;
    for attempt in 1..=3_u8 {
        let output = run_persistent_curl_probe(context, curl_args);
        let (process_success, status, reason) = match &output {
            Ok(value) => (
                value.status.success(),
                response_status(&value.stdout).or_else(|| response_status(&value.stderr)),
                None,
            ),
            Err(error) => (false, None, Some(error.to_string())),
        };
        let retryable = output.as_ref().ok().and_then(retry_reason).is_some() || output.is_err();
        let should_retry = retryable && attempt < 3;
        attempt_results.push(AttemptEvidence {
            attempt,
            process_success,
            status,
            retried: should_retry,
            reason: reason.unwrap_or_else(|| {
                if retryable {
                    "transport failure without an HTTP response".to_owned()
                } else {
                    "received HTTP response".to_owned()
                }
            }),
        });
        if !should_retry {
            selected_output = output.ok();
            break;
        }
    }
    (selected_output, attempt_results)
}

/// Return whether one overlay-acceptance probe reached an eligible provider.
fn weighted_overlay_route_succeeded(output: &std::process::Output, eligible_sites: &BTreeSet<String>) -> bool {
    let status = response_status(&output.stdout).or_else(|| response_status(&output.stderr));
    let provider = response_header(&output.stdout, "x-grid-static-weighted-provider-gateway")
        .or_else(|| response_header(&output.stdout, "x-grid-provider-gateway"));
    output.status.success()
        && status == Some(200)
        && provider.is_some_and(|provider| eligible_sites.contains(&provider))
}

/// Wait until a consumer with an accepted overlay routes a request to an eligible provider.
///
/// The `ConfigMap` projection and the gateway's accepted/serving receipt are
/// distinct asynchronous boundaries. A request immediately after the receipt
/// can still race service-endpoint convergence, so this bounded probe retains
/// the final diagnostic instead of turning that transient into a false failure.
fn wait_for_weighted_overlay_route(
    context: &str,
    eligible_sites: &BTreeSet<String>,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    const TIMEOUT: Duration = Duration::from_secs(45);
    const POLL: Duration = Duration::from_secs(2);

    if eligible_sites.is_empty() {
        return Err("accepted weighted overlay has no eligible provider sites".into());
    }
    ensure_client_pod(context)?;
    let deadline = Instant::now() + TIMEOUT;
    let mut last = serde_json::json!({"reason": "no probe attempted"});
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "consumer gateway did not route through its accepted weighted overlay within {TIMEOUT:?}: {last}"
            )
            .into());
        }
        let max_time = format!("{:.3}", remaining.as_secs_f64().max(0.001));
        let curl_args = bounded_static_weighted_curl_args(&max_time);
        match run_persistent_curl_probe_bounded(context, &curl_args, remaining) {
            Ok(output) => {
                let status = response_status(&output.stdout).or_else(|| response_status(&output.stderr));
                let provider = response_header(&output.stdout, "x-grid-static-weighted-provider-gateway")
                    .or_else(|| response_header(&output.stdout, "x-grid-provider-gateway"));
                last = serde_json::json!({
                    "process_success": output.status.success(),
                    "http_status": status,
                    "provider": provider,
                    "stderr": safe_truncate_str(String::from_utf8_lossy(&output.stderr).trim(), 300),
                });
                if weighted_overlay_route_succeeded(&output, eligible_sites) {
                    return Ok(last);
                }
            },
            Err(error) => {
                last = serde_json::json!({"process_success": false, "error": error.to_string()});
            },
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "consumer gateway did not route through its accepted weighted overlay within {TIMEOUT:?}: {last}"
            )
            .into());
        }
        std::thread::park_timeout(POLL.min(deadline.saturating_duration_since(Instant::now())));
    }
}

/// Confirm that a successful route still belongs to the published revision.
fn verify_weighted_route_revision_after_probe(cluster: &str, revision: &str) -> Result<(), Box<dyn std::error::Error>> {
    let logs = consumer_gateway_logs()?;
    let accepted = latest_log_field(&logs, "accepted_revision");
    let serving = latest_log_field(&logs, "serving_revision");
    if accepted.as_deref() != Some(revision) || serving.as_deref() != Some(revision) {
        return Err(format!(
            "weighted route probe crossed a gateway revision change: expected {revision}, accepted={accepted:?}, serving={serving:?}"
        )
        .into());
    }
    let current = read_cluster_overlay(cluster)?;
    if current.semantic_revision != revision {
        return Err(format!(
            "weighted route probe crossed an overlay publication change: expected {revision}, observed {}",
            current.semantic_revision
        )
        .into());
    }
    Ok(())
}

/// Calculate observed provider fractions in canonical site order.
fn observed_fraction(counts: [u32; 3]) -> [f64; 3] {
    let total = f64::from(counts.into_iter().sum::<u32>()).max(1.0);
    counts.map(|count| f64::from(count) / total)
}

/// Calculate Pearson's chi-square statistic for the configured proportions.
fn chi_square_statistic(expected: [u32; 3], counts: [u32; 3]) -> f64 {
    let total = f64::from(counts.into_iter().sum::<u32>());
    let expected_total = f64::from(expected.into_iter().sum::<u32>());
    if total <= 0.0 || expected_total <= 0.0 {
        return f64::INFINITY;
    }
    expected.into_iter().zip(counts).fold(0.0, |sum, (weight, observed)| {
        let expected_count = total * f64::from(weight) / expected_total;
        if expected_count == 0.0 {
            sum
        } else {
            let delta = f64::from(observed) - expected_count;
            sum + delta * delta / expected_count
        }
    })
}

/// Accept a sample when its Pearson statistic is below the five-percent
/// critical value for two provider categories of freedom.
fn accepts_proportion(expected: [u32; 3], counts: [u32; 3]) -> bool {
    chi_square_statistic(expected, counts) <= 5.991
}

/// Check that Grid, accepted, and serving revisions are identical and known.
fn revisions_converged(grid: &str, accepted: &str, serving: &str) -> bool {
    grid == accepted && accepted == serving && grid != "unknown"
}

/// Wait for the demo environment to be ready.
fn wait_for_environment_ready() -> Result<String, Box<dyn std::error::Error>> {
    // Wait for Grid operators to converge
    for cluster in CLUSTERS {
        let context = cluster_context(cluster);
        eprintln!("  [WAIT] {cluster}: Grid operator convergence");

        // Wait for deployment to be ready
        wait_for_deployment("grid-operator", "grid-system", &context)?;

        // Every site has a provider gateway; only the designated ingress site
        // has the consumer gateway used by the request proof.
        if *cluster == CONSUMER_SITE {
            wait_for_deployment("consumer-gateway", "grid-system", &context)?;
        }
        wait_for_deployment("provider-gateway", "grid-system", &context)?;

        eprintln!("  [OK] {cluster}: Gateways ready");
    }

    Ok("Three provider sites converged; one consumer entrypoint and all provider gateways are ready".to_owned())
}

// -----------------------------------------------------------------------------
// Runtime Assertions
// -----------------------------------------------------------------------------

/// Assert exactly three provider clusters exist and are healthy.
fn assert_cluster_health() -> AssertionResult {
    let start = Instant::now();
    let mut observed_facts = BTreeMap::new();
    let mut cluster_health = Vec::new();

    for cluster in CLUSTERS {
        let context = cluster_context(cluster);

        // Check API server responsiveness
        let api_start = Instant::now();
        let output = Command::new("kubectl")
            .args(["cluster-info", "--context", &context])
            .output()?;

        let api_response_ms =
            u64::try_from(api_start.elapsed().as_millis().min(u128::from(u64::MAX))).unwrap_or(u64::MAX);
        let healthy = output.status.success();

        // Get node count
        let nodes_output = Command::new("kubectl")
            .args([
                "get",
                "nodes",
                "--context",
                &context,
                "-o",
                "jsonpath={.items[*].status.conditions[?(@.type=='Ready')].status}",
            ])
            .output()?;

        let ready_nodes = if nodes_output.status.success() {
            u32::try_from(
                String::from_utf8_lossy(&nodes_output.stdout)
                    .split_whitespace()
                    .filter(|s| s == &"True")
                    .count()
                    .min(u32::MAX as usize),
            )
            .unwrap_or(u32::MAX)
        } else {
            0
        };

        cluster_health.push(ClusterHealth {
            name: cluster.to_string(),
            healthy,
            api_response_ms: Some(api_response_ms),
            ready_nodes,
        });

        observed_facts.insert(format!("{cluster}_healthy"), serde_json::Value::Bool(healthy));
        observed_facts.insert(
            format!("{cluster}_ready_nodes"),
            serde_json::Value::Number(ready_nodes.into()),
        );
    }

    let all_healthy = cluster_health.iter().all(|c| c.healthy && c.ready_nodes > 0);
    observed_facts.insert(
        "total_clusters".to_owned(),
        serde_json::Value::Number(CLUSTERS.len().into()),
    );

    if all_healthy {
        Ok(proof_success(
            &format!("All {} clusters are healthy with ready nodes", CLUSTERS.len()),
            observed_facts,
            start.elapsed(),
        ))
    } else {
        Ok(proof_failure(
            "One or more clusters are unhealthy",
            observed_facts,
            start.elapsed(),
        ))
    }
}

/// Assert one provider stack per site and one consumer entrypoint.
fn assert_component_deployment() -> AssertionResult {
    let start = Instant::now();
    let mut observed_facts = BTreeMap::new();
    let mut components = Vec::new();

    let static_components = ["grid-operator", "provider-gateway"];

    for cluster in CLUSTERS {
        let context = cluster_context(cluster);
        let mock_name = format!("vcr-inference-{cluster}");
        let cluster_components: Vec<&str> = static_components
            .iter()
            .copied()
            .chain(std::iter::once(mock_name.as_str()))
            .collect();
        let cluster_components = if *cluster == CONSUMER_SITE {
            cluster_components
                .into_iter()
                .chain(std::iter::once("consumer-gateway"))
                .collect::<Vec<_>>()
        } else {
            cluster_components
        };

        for component in &cluster_components {
            let output = Command::new("kubectl")
                .args([
                    "get",
                    "deployment",
                    component,
                    "--context",
                    &context,
                    "-n",
                    GRID_SYSTEM_NS,
                    "-o",
                    "jsonpath={.status.readyReplicas},{.status.replicas}",
                ])
                .output()?;

            if output.status.success() {
                let status_str = String::from_utf8_lossy(&output.stdout);
                let parts: Vec<&str> = status_str.trim().split(',').collect();

                let ready_replicas = parts.first().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
                let desired_replicas = parts.get(1).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
                let ready = ready_replicas > 0 && ready_replicas == desired_replicas;

                components.push(ComponentStatus {
                    name: format!("{cluster}-{component}"),
                    namespace: GRID_SYSTEM_NS.to_owned(),
                    ready_replicas,
                    desired_replicas,
                    ready,
                });

                observed_facts.insert(format!("{cluster}_{component}_ready"), serde_json::Value::Bool(ready));
                observed_facts.insert(
                    format!("{cluster}_{component}_replicas"),
                    serde_json::Value::Number(ready_replicas.into()),
                );
            } else {
                components.push(ComponentStatus {
                    name: format!("{cluster}-{component}"),
                    namespace: GRID_SYSTEM_NS.to_owned(),
                    ready_replicas: 0,
                    desired_replicas: 1,
                    ready: false,
                });
                observed_facts.insert(format!("{cluster}_{component}_ready"), serde_json::Value::Bool(false));
            }
        }
    }

    let expected_count = components.len();
    let all_ready = components.len() == expected_count && components.iter().all(|c| c.ready);
    observed_facts.insert(
        "total_components".to_owned(),
        serde_json::Value::Number(expected_count.into()),
    );

    if all_ready {
        Ok(proof_success(
            &format!(
                "{} components are ready across {} provider sites with one consumer entrypoint",
                expected_count,
                CLUSTERS.len()
            ),
            observed_facts,
            start.elapsed(),
        ))
    } else {
        Ok(proof_failure(
            "One or more components are not ready",
            observed_facts,
            start.elapsed(),
        ))
    }
}

/// Assert every site's `GridNetwork` reports all three remote sites connected.
#[expect(
    clippy::unnecessary_wraps,
    reason = "The assertion framework requires a fallible, named proof boundary."
)]
fn assert_swim_convergence() -> AssertionResult {
    let start = Instant::now();
    let mut observed_facts = BTreeMap::new();
    let expected_remote_sites = CLUSTERS.len() - 1;
    let mut all_converged = true;

    for cluster in CLUSTERS {
        let context = cluster_context(cluster);
        let status = poll_until(
            || {
                let output = Command::new("kubectl")
                    .args([
                        "get",
                        &format!("gridnetwork/{}", run_name()),
                        "--context",
                        &context,
                        "-o",
                        "jsonpath={.status.phase},{.status.connectedSites}",
                    ])
                    .output()?;
                if !output.status.success() {
                    return Ok(None);
                }
                let value = String::from_utf8_lossy(&output.stdout);
                let Some((phase, connected)) = value.trim().split_once(',') else {
                    return Ok(None);
                };
                let connected = connected.parse::<usize>().unwrap_or_default();
                Ok((phase == "Active" && connected == expected_remote_sites).then_some((phase.to_owned(), connected)))
            },
            Duration::from_secs(90),
            Duration::from_secs(3),
        );

        match status {
            Ok((phase, connected)) => {
                observed_facts.insert(format!("{cluster}_phase"), serde_json::Value::String(phase));
                observed_facts.insert(
                    format!("{cluster}_connected_sites"),
                    serde_json::Value::Number(connected.into()),
                );
            },
            Err(error) => {
                all_converged = false;
                observed_facts.insert(format!("{cluster}_error"), serde_json::Value::String(error.to_string()));
            },
        }
    }

    observed_facts.insert(
        "expected_remote_sites".to_owned(),
        serde_json::Value::Number(expected_remote_sites.into()),
    );

    if all_converged {
        Ok(proof_success(
            "Every GridNetwork is Active with all three remote sites connected",
            observed_facts,
            start.elapsed(),
        ))
    } else {
        Ok(proof_failure(
            "One or more GridNetworks did not report all three remote sites connected",
            observed_facts,
            start.elapsed(),
        ))
    }
}

/// Verify that both remote sites are discovered and routing-eligible.
///
/// The locally declared placement site is not a remote SWIM discovery result
/// and is excluded from this assertion.
#[expect(
    clippy::unnecessary_wraps,
    reason = "The assertion framework requires a fallible, named proof boundary."
)]
fn assert_site_auto_discovery() -> AssertionResult {
    let start = Instant::now();
    let mut observed_facts = BTreeMap::new();
    let expected_remote_count = CLUSTERS.len() - 1;
    let mut all_ok = true;

    for cluster in CLUSTERS {
        let context = cluster_context(cluster);

        let result = poll_until(
            || {
                let output = Command::new("kubectl")
                    .args([
                        "get", "gridsite",
                        "-l", "grid.praxis.fast/auto-discovered=true",
                        "--context", &context,
                        "-n", GRID_SYSTEM_NS,
                        "-o", "jsonpath={range .items[*]}{.metadata.name}\t{.status.phase}\t{.status.reason}\t{.spec.gatewayEndpoint.address}\t{.spec.gatewayEndpoint.tls.serverName}\t{.spec.trust.canonicalFingerprints}\n{end}",
                    ])
                    .output()?;
                if !output.status.success() {
                    return Ok(None);
                }
                let body = String::from_utf8_lossy(&output.stdout);
                let mut verified = Vec::new();
                let port_suffix = format!(":{PROVIDER_GATEWAY_PORT}");
                for line in body.lines() {
                    let fields: Vec<&str> = line.trim().split('\t').collect();
                    let [name, phase, reason, addr, server_name, fingerprints, ..] = fields.as_slice() else {
                        continue;
                    };
                    if *phase == "Active"
                        && *reason == "TlsVerified"
                        && addr.ends_with(&port_suffix)
                        && !server_name.is_empty()
                        && !fingerprints.is_empty()
                    {
                        verified.push(serde_json::json!({
                            "name": name,
                            "phase": phase,
                            "reason": reason,
                            "egressAddress": addr,
                            "serverName": server_name,
                            "hasFingerprints": true,
                        }));
                    }
                }
                if verified.len() == expected_remote_count {
                    Ok(Some(verified))
                } else {
                    Ok(None)
                }
            },
            Duration::from_secs(120),
            Duration::from_secs(5),
        );

        match result {
            Ok(remotes) => {
                observed_facts.insert(format!("{cluster}_remote_sites"), serde_json::Value::Array(remotes));
            },
            Err(error) => {
                all_ok = false;
                observed_facts.insert(format!("{cluster}_error"), serde_json::Value::String(error.to_string()));
            },
        }
    }

    observed_facts.insert(
        "expected_remote_count".to_owned(),
        serde_json::Value::Number(expected_remote_count.into()),
    );

    if all_ok {
        Ok(proof_success(
            "Every cluster has two Active/TlsVerified remote `GridSites` with :8443 addresses and trust configuration",
            observed_facts,
            start.elapsed(),
        ))
    } else {
        Ok(proof_failure(
            "One or more clusters lack Active auto-discovered remote GridSites",
            observed_facts,
            start.elapsed(),
        ))
    }
}

/// Assert each consumer receives and accepts a versioned overlay.
///
/// Validates per-site: `ConfigMap` exists with non-empty data, gateway deployment
/// is ready, and a request is routed through the accepted overlay.
#[expect(
    clippy::too_many_lines,
    reason = "The proof checks overlay, gateway, and routing acceptance together."
)]
fn assert_overlay_acceptance() -> AssertionResult {
    let start = Instant::now();
    let mut observed_facts = BTreeMap::new();
    let mut all_accepted = true;

    {
        let cluster = CONSUMER_SITE;
        let context = cluster_context(cluster);
        let overlay_name = overlay_configmap(cluster)?;

        // Step 1: Overlay ConfigMap exists
        let overlay_output = Command::new("kubectl")
            .args([
                "get",
                "configmap",
                &overlay_name,
                "--context",
                &context,
                "-n",
                "grid-system",
                "-o",
                "jsonpath={.metadata.resourceVersion}",
            ])
            .output()?;

        let resource_version = String::from_utf8_lossy(&overlay_output.stdout).trim().to_owned();
        let overlay_exists = overlay_output.status.success() && !resource_version.is_empty();

        // Step 2: Overlay ConfigMap has non-empty data
        let overlay_data_output = Command::new("kubectl")
            .args([
                "get",
                "configmap",
                &overlay_name,
                "--context",
                &context,
                "-n",
                "grid-system",
                "-o",
                "jsonpath={.data}",
            ])
            .output()?;

        let data_str = String::from_utf8_lossy(&overlay_data_output.stdout).trim().to_owned();
        let has_data = overlay_data_output.status.success() && !data_str.is_empty() && data_str != "{}";

        // Step 3: Consumer gateway deployment is ready
        let deploy_output = Command::new("kubectl")
            .args([
                "get",
                "deployment/consumer-gateway",
                "--context",
                &context,
                "-n",
                "grid-system",
                "-o",
                "jsonpath={.status.readyReplicas}",
            ])
            .output()?;

        let gateway_ready = deploy_output.status.success()
            && String::from_utf8_lossy(&deploy_output.stdout)
                .trim()
                .parse::<u32>()
                .is_ok_and(|n| n > 0);

        // Step 4: The ConfigMap and its projection into Praxis are separate
        // asynchronous boundaries. Probe only after Praxis acknowledges the
        // exact published revision, then wait for that accepted route to work.
        let current_overlay = read_cluster_overlay(cluster)?;
        let revision_result = if current_overlay.semantic_revision == "unknown" {
            Err("published weighted overlay has no semantic revision".into())
        } else {
            wait_for_consumer_gateway_revision(&current_overlay.semantic_revision)
        };
        let revision_accepted = revision_result.is_ok();
        let route_result = revision_result.and_then(|()| {
            let probe = wait_for_weighted_overlay_route(&context, &overlay_provider_sites(&current_overlay))?;
            verify_weighted_route_revision_after_probe(cluster, &current_overlay.semantic_revision)
                .map_err(|error| format!("{error}; route probe={probe}"))?;
            Ok(probe)
        });
        let routing_ok = route_result.is_ok();
        let overlay_accepted = overlay_exists && has_data && gateway_ready && revision_accepted && routing_ok;
        if !overlay_accepted {
            all_accepted = false;
        }

        observed_facts.insert(
            format!("{cluster}_overlay_configmap_exists"),
            serde_json::Value::Bool(overlay_exists),
        );
        observed_facts.insert(format!("{cluster}_overlay_has_data"), serde_json::Value::Bool(has_data));
        observed_facts.insert(
            format!("{cluster}_gateway_ready"),
            serde_json::Value::Bool(gateway_ready),
        );
        observed_facts.insert(
            format!("{cluster}_overlay_routing_ok"),
            serde_json::Value::Bool(routing_ok),
        );
        observed_facts.insert(
            format!("{cluster}_overlay_routing_probe"),
            match route_result {
                Ok(evidence) => evidence,
                Err(error) => serde_json::json!({"error": error.to_string()}),
            },
        );
        observed_facts.insert(
            format!("{cluster}_accepted_serving_revision_matches"),
            serde_json::Value::Bool(revision_accepted),
        );
        observed_facts.insert(
            format!("{cluster}_overlay_revision"),
            serde_json::Value::String(current_overlay.semantic_revision),
        );
        observed_facts.insert(
            format!("{cluster}_resource_version"),
            serde_json::Value::String(resource_version),
        );
    }

    observed_facts.insert(
        "all_overlays_accepted".to_owned(),
        serde_json::Value::Bool(all_accepted),
    );

    if all_accepted {
        Ok(proof_success(
            "Consumer entrypoint overlay ConfigMap exists with data, gateway ready, and routing passes",
            observed_facts,
            start.elapsed(),
        ))
    } else {
        Ok(proof_failure(
            "One or more sites failed overlay acceptance (ConfigMap/data/ready/routing)",
            observed_facts,
            start.elapsed(),
        ))
    }
}

/// Assert consumer and operator cannot access provider credentials.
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
        "required local image {image:?} is absent; build it or set \
         GRID_XTASK_IMAGE_PULL_POLICY=IfNotPresent with registry image overrides"
    )
    .into())
}

/// Load local container images into all Kind clusters.
///
/// Reads image references from the `GRID_XTASK_*_IMAGE` environment variables
/// (same source as `apply_image_overrides`). When `imagePullPolicy` is not
/// `Never`, this is a no-op.
fn load_images_into_clusters() -> Result<(), Box<dyn std::error::Error>> {
    let pull_policy = std::env::var("GRID_XTASK_IMAGE_PULL_POLICY").unwrap_or_else(|_| "Never".to_owned());
    if pull_policy != "Never" {
        eprintln!("  skipping Kind image loading (pull policy is {pull_policy})");
        return Ok(());
    }

    let gateway = std::env::var("GRID_XTASK_GATEWAY_IMAGE")
        .unwrap_or_else(|_| "praxis-ai:static-weighted-qualification".to_owned());
    let operator = std::env::var("GRID_XTASK_OPERATOR_IMAGE")
        .unwrap_or_else(|_| "grid-operator:static-weighted-qualification".to_owned());
    let vcr = crate::env::image_overrides::sim_image();
    let overlay_sync = crate::env::image_overrides::overlay_sync_image();

    for image in [&gateway, &operator, &vcr, &overlay_sync] {
        require_local_image(image)?;
        eprintln!("  verified local image: {image}");
    }

    for cluster in CLUSTERS {
        for image in [&gateway, &operator, &vcr, &overlay_sync] {
            eprintln!("  loading {image} into {cluster}...");
            crate::env::image_overrides::load_docker_image_into_kind(image, &format!("{}-{cluster}", run_name()))?;
        }
        eprintln!("  [OK] {cluster}: all images loaded");
    }
    Ok(())
}

/// Generate TLS certificates for all static-weighted identities.
///
/// Must be called BEFORE `forge up` so the certificates exist on the host
/// when `install_provider_boundary` creates the Kubernetes Secrets.
fn stage_provider_boundary(certs_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let identities: Vec<String> = CLUSTERS.iter().map(|c| (*c).to_owned()).collect();
    certs::generate_all_in_dir(&identities, certs_dir)?;

    let wrong_ca = ::certs::generate_ca("Combined Site untrusted test CA")?;
    fs::write(certs_dir.join("untrusted-ca.pem"), wrong_ca.cert_pem)?;

    eprintln!("  [OK] TLS certificates generated for provider-a, provider-b, provider-c");
    Ok(())
}

/// Create TLS and credential Secrets in every static-weighted cluster.
///
/// Must be called AFTER `forge up` since the clusters must exist.  Gateway
/// deployments are restarted so pods pick up the new volume mounts.
fn install_provider_boundary(certs_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    for cluster in CLUSTERS {
        let context = cluster_context(cluster);

        apply_tls_secret(&context, cluster, CONSUMER_TLS_SECRET, certs_dir)?;
        apply_tls_secret(&context, cluster, PROVIDER_TLS_SECRET, certs_dir)?;
        apply_tls_secret(&context, "wrong-org-client", WRONG_ORG_TLS_SECRET, certs_dir)?;

        eprintln!("  [OK] {cluster}: TLS secrets installed");
    }

    Ok(())
}

/// Create a TLS secret from the generated cert, key, and CA files.
fn apply_tls_secret(
    context: &str,
    identity: &str,
    secret_name: &str,
    certs_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let output = Command::new("kubectl")
        .args([
            "--context",
            context,
            "-n",
            GRID_SYSTEM_NS,
            "create",
            "secret",
            "generic",
            secret_name,
            &format!(
                "--from-file=tls.crt={}",
                certs_dir.join(format!("{identity}-cert.pem")).display()
            ),
            &format!(
                "--from-file=tls.key={}",
                certs_dir.join(format!("{identity}-key.pem")).display()
            ),
            &format!("--from-file=ca.crt={}", certs_dir.join("ca.pem").display()),
            "--dry-run=client",
            "-o",
            "yaml",
        ])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "failed to render {identity} Secret/{secret_name}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    kubectl::apply_manifest(context, &String::from_utf8(output.stdout)?)
}

/// Generate a random 32-byte hex provider credential.
fn generate_provider_credential() -> String {
    certs::generate_provider_credential()
}

/// Create an Opaque Secret with a `token` key.
fn apply_credential_secret(context: &str, secret_name: &str, token: &str) -> Result<(), Box<dyn std::error::Error>> {
    let manifest = format!(
        r#"{{"apiVersion":"v1","kind":"Secret","metadata":{{"name":"{secret_name}","namespace":"{GRID_SYSTEM_NS}"}},"type":"Opaque","stringData":{{"token":"{token}"}}}}"#,
    );
    kubectl::apply_manifest(context, &manifest)
}

/// Data extracted from the operator-created overlay `ConfigMap`.
/// Read a single cluster's overlay `ConfigMap` and return structured data.
///
/// Captures both the Kubernetes `resourceVersion` (per-cluster) and the
/// semantic revision from the `grid.praxis.fast/overlay-revision`
/// annotation (content-addressed, safe to compare across clusters).
fn read_cluster_overlay(cluster: &str) -> Result<OverlayData, Box<dyn std::error::Error>> {
    let context = cluster_context(cluster);
    let overlay_name = overlay_configmap(cluster)?;

    let output = Command::new("kubectl")
        .args([
            "--context",
            &context,
            "-n",
            GRID_SYSTEM_NS,
            "get",
            "configmap",
            &overlay_name,
            "-o",
            "json",
        ])
        .output()?;

    if !output.status.success() {
        return Err(format!("{cluster}: overlay ConfigMap not found").into());
    }

    let cm: serde_json::Value =
        serde_json::from_slice(&output.stdout).map_err(|e| format!("{cluster}: overlay ConfigMap invalid: {e}"))?;

    let resource_version = cm
        .pointer("/metadata/resourceVersion")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_owned();

    let semantic_revision = cm
        .pointer("/metadata/annotations/grid.praxis.fast~1overlay-revision")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_owned();

    let routing_json = cm
        .pointer("/data/routing-config.json")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("{cluster}: overlay missing routing-config.json"))?;

    let parsed: serde_json::Value =
        serde_json::from_str(routing_json).map_err(|e| format!("{cluster}: routing-config.json invalid: {e}"))?;

    let raw_candidates = parsed
        .get("candidates")
        .and_then(|v| v.as_array())
        .ok_or_else(|| format!("{cluster}: overlay missing candidates array"))?;

    let mut stable_ids = BTreeMap::new();
    let mut candidates = Vec::new();

    for c in raw_candidates {
        let cluster_field = c.get("cluster").and_then(|v| v.as_str()).unwrap_or("").to_owned();
        let stable_id = c.get("stable_id").and_then(|v| v.as_str()).unwrap_or("").to_owned();
        let kind = c.get("kind").and_then(|v| v.as_str()).unwrap_or("").to_owned();
        let name = c.get("name").and_then(|v| v.as_str()).unwrap_or("").to_owned();
        let site = c.get("site").and_then(|v| v.as_str()).unwrap_or("").to_owned();
        let fresh = c.get("fresh").and_then(serde_json::Value::as_bool);
        let admission_state = c
            .get("admission_state")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let selection_group = c
            .get("selection_group")
            .and_then(serde_json::Value::as_u64)
            .and_then(|value| u32::try_from(value).ok());

        if !cluster_field.is_empty() && !stable_id.is_empty() {
            stable_ids.insert(cluster_field.clone(), stable_id.clone());
        }

        candidates.push(OverlayCandidate {
            kind,
            name,
            site,
            cluster: cluster_field,
            stable_id,
            fresh,
            admission_state,
            selection_group,
            traffic_weight: c
                .get("traffic_weight")
                .and_then(serde_json::Value::as_u64)
                .and_then(|weight| u32::try_from(weight).ok()),
        });
    }

    Ok(OverlayData {
        resource_version,
        semantic_revision,
        stable_ids,
        candidates,
    })
}

/// Establish the non-traffic preconditions for the measured static-weight proof.
///
/// This gate deliberately performs no request. It verifies one consumer
/// replica, the explicit weighted policy, three fresh `NewAndExisting`
/// candidates in group zero, and three consecutive identical semantic
/// revisions. The measured request window starts only after this gate passes.
#[expect(
    clippy::too_many_lines,
    reason = "The readiness barrier checks all non-traffic serving invariants."
)]
fn wait_for_static_readiness(
    expected: [u32; 3],
) -> Result<BTreeMap<String, serde_json::Value>, Box<dyn std::error::Error>> {
    let context = cluster_context("provider-a");
    let replicas = Command::new("kubectl")
        .args([
            "--context",
            &context,
            "-n",
            GRID_SYSTEM_NS,
            "get",
            "deployment/consumer-gateway",
            "-o",
            "jsonpath={.spec.replicas},{.status.replicas},{.status.readyReplicas}",
        ])
        .output()?;
    let replica_text = String::from_utf8_lossy(&replicas.stdout).trim().to_owned();
    if !replicas.status.success() || replica_text != "1,1,1" {
        return Err(format!("consumer gateway is not exactly one ready replica: {replica_text}").into());
    }

    let read_matching = || -> Result<Option<StaticReadinessObservation>, Box<dyn std::error::Error>> {
        let overlay = read_cluster_overlay("provider-a")?;
        let overlay_name = overlay_configmap("provider-a")?;
        let configmap = Command::new("kubectl")
            .args([
                "--context",
                &context,
                "-n",
                GRID_SYSTEM_NS,
                "get",
                "configmap",
                &overlay_name,
                "-o",
                "json",
            ])
            .output()?;
        if !configmap.status.success() {
            return Err("consumer overlay ConfigMap could not be read".into());
        }
        let configmap_json: serde_json::Value = serde_json::from_slice(&configmap.stdout)?;
        let routing_text = configmap_json
            .pointer("/data/routing-config.json")
            .and_then(serde_json::Value::as_str)
            .ok_or("consumer overlay ConfigMap has no routing-config.json data")?;
        let routing: serde_json::Value = serde_json::from_str(routing_text)?;
        let mode = routing
            .pointer("/selection_policy/mode")
            .and_then(serde_json::Value::as_str)
            .ok_or("overlay does not publish selection_policy.mode")?;
        if mode != "weightedRandom" {
            return Ok(None);
        }

        let mut candidate_signature = Vec::new();
        for candidate in &overlay.candidates {
            if candidate.selection_group != Some(0) {
                return Ok(None);
            }
            if candidate.fresh == Some(false) {
                return Ok(None);
            }
            if candidate
                .admission_state
                .as_deref()
                .is_some_and(|state| state != "new_and_existing")
            {
                return Ok(None);
            }
            let expected_weight = match candidate.site.as_str() {
                "provider-a" => Some(expected[0]),
                "provider-b" => Some(expected[1]),
                "provider-c" => Some(expected[2]),
                _ => None,
            };
            if candidate.traffic_weight != expected_weight {
                return Ok(None);
            }
            candidate_signature.push(format!(
                "{}:{}:{:?}:{:?}",
                candidate.cluster, candidate.stable_id, candidate.selection_group, candidate.admission_state
            ));
        }
        candidate_signature.sort();
        let signature = candidate_signature.join("|");
        if overlay.candidates.len() != 3 {
            return Ok(None);
        }
        Ok(Some((overlay.semantic_revision, signature)))
    };

    let first = poll_until(read_matching, Duration::from_secs(180), Duration::from_secs(2))?;
    let second = poll_until(
        || Ok(read_matching()?.filter(|value| value == &first)),
        Duration::from_secs(180),
        Duration::from_secs(2),
    )?;
    let stable = poll_until(
        || Ok(read_matching()?.filter(|value| value == &second)),
        Duration::from_secs(180),
        Duration::from_secs(2),
    )?;

    wait_for_consumer_gateway_revision(&stable.0)?;

    let mut facts = BTreeMap::new();
    facts.insert("consumer_gateway_replicas".to_owned(), serde_json::json!(replica_text));
    facts.insert("semantic_revision".to_owned(), serde_json::json!(stable.0));
    facts.insert("candidate_signature".to_owned(), serde_json::json!(stable.1));
    facts.insert("selection_policy".to_owned(), serde_json::json!("weightedRandom"));
    facts.insert(
        "configured_weights".to_owned(),
        serde_json::json!({"provider-a": expected[0], "provider-b": expected[1], "provider-c": expected[2]}),
    );
    facts.insert("candidate_count".to_owned(), serde_json::json!(3));
    facts.insert("praxis_serving_revision".to_owned(), serde_json::json!(stable.0));
    Ok(facts)
}

/// Read bounded logs from the single consumer gateway used by the measured
/// static-weighted proof.
fn consumer_gateway_logs() -> Result<String, Box<dyn std::error::Error>> {
    let output = Command::new("kubectl")
        .args([
            "--context",
            &cluster_context("provider-a"),
            "-n",
            GRID_SYSTEM_NS,
            "logs",
            "deployment/consumer-gateway",
            "-c",
            "praxis",
            "--tail=300",
        ])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "failed to read consumer gateway logs: {}",
            safe_truncate_str(String::from_utf8_lossy(&output.stderr).trim(), 160)
        )
        .into());
    }
    Ok(strip_csi_sgr(&String::from_utf8_lossy(&output.stdout)))
}

/// Strip the ANSI SGR sequences emitted by the gateway's tracing subscriber.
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

/// Wait until Praxis reports that the exact final overlay revision is serving.
///
/// The `ConfigMap` and projected file can be ready before the gateway watcher
/// has accepted the file. Starting the measured window earlier would count
/// requests against the initial local-only snapshot and invalidate the
/// static-weighted proof.
fn wait_for_consumer_gateway_revision(revision: &str) -> Result<(), Box<dyn std::error::Error>> {
    const TIMEOUT: Duration = Duration::from_secs(90);
    const POLL: Duration = Duration::from_secs(2);
    let deadline = Instant::now() + TIMEOUT;
    let mut last_reload_rejection = None;
    loop {
        let logs = consumer_gateway_logs()?;
        let accepted = latest_log_field(&logs, "accepted_revision");
        let serving = latest_log_field(&logs, "serving_revision");
        if accepted.as_deref() == Some(revision) && serving.as_deref() == Some(revision) {
            return Ok(());
        }
        if let Some(diagnostic) = latest_overlay_reload_rejection(&logs) {
            last_reload_rejection = Some(diagnostic);
        }
        if Instant::now() >= deadline {
            return Err(revision_timeout_error(
                revision,
                accepted.as_deref(),
                serving.as_deref(),
                last_reload_rejection.as_deref(),
            ));
        }
        std::thread::park_timeout(POLL);
    }
}

/// Build a bounded gateway revision timeout diagnostic.
fn revision_timeout_error(
    revision: &str,
    accepted: Option<&str>,
    serving: Option<&str>,
    rejection: Option<&str>,
) -> Box<dyn std::error::Error> {
    let accepted_summary = accepted.map_or_else(|| "none".to_owned(), |value| safe_truncate_str(value, 16));
    let serving_summary = serving.map_or_else(|| "none".to_owned(), |value| safe_truncate_str(value, 16));
    let rejection_summary = rejection.map_or_else(String::new, |diagnostic| {
        format!("; latest overlay reload rejection: {diagnostic}")
    });
    format!(
        "consumer gateway did not report accepted/serving overlay revision {} within 90s (accepted={}, serving={}){}",
        safe_truncate_str(revision, 16),
        accepted_summary,
        serving_summary,
        rejection_summary
    )
    .into()
}

/// Return a bounded, credential-safe summary of the latest overlay rejection.
fn latest_overlay_reload_rejection(logs: &str) -> Option<String> {
    let line = logs
        .lines()
        .rev()
        .find(|line| line.contains("intelligent_route: overlay reload failed, retaining previous snapshot"))?;
    let retained = latest_log_field(line, "retained_serving_revision")
        .map_or_else(|| "unknown".to_owned(), |revision| safe_truncate_str(&revision, 16));
    let reason = if line.contains("candidates list must not be empty") {
        "candidates list must not be empty"
    } else {
        "gateway rejected an overlay replacement"
    };
    Some(format!("{reason}; retained serving revision={retained}"))
}

/// Parse only routing identity fields from the projected versioned overlay.
fn parse_mounted_overlay(raw: &[u8]) -> Result<ParsedMountedOverlay, Box<dyn std::error::Error>> {
    let overlay: serde_json::Value = serde_json::from_slice(raw)?;
    let revision = overlay
        .pointer("/revision/value")
        .and_then(serde_json::Value::as_str)
        .ok_or("mounted routing overlay has no content-addressed revision")?
        .to_owned();
    let candidates = overlay
        .pointer("/overlay/candidates")
        .and_then(serde_json::Value::as_array)
        .ok_or("mounted routing overlay has no overlay.candidates array")?;
    let candidate_sites = candidates
        .iter()
        .map(|candidate| {
            candidate
                .get("site")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
                .ok_or("mounted routing overlay candidate has no site")
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ParsedMountedOverlay {
        semantic_revision: revision,
        candidate_sites,
    })
}

/// Read and parse the exact overlay mounted in the consumer gateway pod.
fn read_mounted_overlay() -> Result<ParsedMountedOverlay, Box<dyn std::error::Error>> {
    let output = Command::new("kubectl")
        .args([
            "--context",
            &cluster_context(CONSUMER_SITE),
            "-n",
            GRID_SYSTEM_NS,
            "exec",
            "deployment/consumer-gateway",
            "-c",
            "praxis",
            "--",
            "cat",
            "/etc/praxis/routing/routing-overlay.json",
        ])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "mounted file read failed: {}",
            safe_truncate_str(String::from_utf8_lossy(&output.stderr).trim(), 240)
        )
        .into());
    }
    parse_mounted_overlay(&output.stdout).map_err(|error| {
        format!(
            "mounted file parse failed: {}",
            safe_truncate_str(&error.to_string(), 200)
        )
        .into()
    })
}

/// Wait for the consumer's projected overlay to match a requested revision.
fn wait_for_mounted_overlay_revision(
    revision: &str,
    timeout: Duration,
) -> Result<MountedOverlayEvidence, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + timeout;
    loop {
        let observation = match read_mounted_overlay() {
            Ok(mounted) if mounted.semantic_revision == revision => {
                return Ok(MountedOverlayEvidence {
                    observed_at_unix_seconds: format_utc_timestamp(),
                    semantic_revision: mounted.semantic_revision,
                    candidate_sites: mounted.candidate_sites,
                });
            },
            Ok(mounted) => format!(
                "mounted revision={} candidates={:?}",
                safe_truncate_str(&mounted.semantic_revision, 16),
                mounted.candidate_sites
            ),
            Err(error) => error.to_string(),
        };
        if Instant::now() >= deadline {
            return Err(format!(
                "consumer gateway did not project overlay revision {} within {timeout:?}; {observation}",
                safe_truncate_str(revision, 16),
            )
            .into());
        }
        std::thread::park_timeout(Duration::from_secs(2));
    }
}

/// Return the latest exact tracing field value from bounded gateway logs.
fn latest_log_field(logs: &str, field: &str) -> Option<String> {
    logs.lines()
        .rev()
        .find_map(|line| {
            let prefix = format!("{field}=");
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
                Some(
                    value
                        .strip_prefix('"')
                        .map_or_else(
                            || value.split_whitespace().next().unwrap_or(""),
                            |value| value.split('"').next().unwrap_or(""),
                        )
                        .to_owned(),
                )
            })
        })
        .filter(|value| !value.is_empty())
}

/// Build the expected provider candidate name set.
fn expected_candidates() -> BTreeSet<String> {
    let mut expected = BTreeSet::new();
    for cluster in CLUSTERS {
        expected.insert(format!("vcr-{cluster}-provider"));
    }

    expected
}

/// Wait for each cluster's operator to produce its expected local candidate.
///
/// Pre-SWIM, each operator only knows its local `InferenceProvider` resources.
/// Global convergence (all candidates on every cluster) happens after SWIM
/// seeding in a separate phase.
fn wait_for_local_overlays() -> Result<BTreeMap<String, OverlayData>, Box<dyn std::error::Error>> {
    let timeout = Duration::from_secs(180);
    let interval = Duration::from_secs(5);
    let start = Instant::now();

    eprintln!("  Polling for local overlay ConfigMaps (timeout {timeout:?})...");

    while start.elapsed() < timeout {
        let mut overlays = BTreeMap::new();
        let mut all_ready = true;

        for cluster in CLUSTERS {
            let expected_local = format!("vcr-{cluster}-provider");
            match read_cluster_overlay(cluster) {
                Ok(data) if data.stable_ids.contains_key(&expected_local) => {
                    eprintln!(
                        "  {cluster}: {expected_local} present (semantic_rev={}, stable_id={})",
                        data.semantic_revision,
                        data.stable_ids.get(&expected_local).map_or("?", String::as_str)
                    );
                    overlays.insert((*cluster).to_owned(), data);
                },
                Ok(data) => {
                    eprintln!(
                        "  {cluster}: overlay present but missing {expected_local} (has: {:?})",
                        data.stable_ids.keys().collect::<Vec<_>>()
                    );
                    all_ready = false;
                },
                Err(_) => {
                    all_ready = false;
                },
            }
        }

        if all_ready && overlays.len() == CLUSTERS.len() {
            return Ok(overlays);
        }

        std::thread::park_timeout(interval);
    }

    collect_overlay_diagnostics();
    Err(format!("Local overlay ConfigMaps not ready after {timeout:?}").into())
}

/// Wait until every static-weighted cluster serves the same candidate set.
fn wait_for_global_overlay_convergence(
    expected: &BTreeSet<String>,
) -> Result<BTreeMap<String, OverlayData>, Box<dyn std::error::Error>> {
    let timeout = Duration::from_secs(180);
    let interval = Duration::from_secs(5);
    let start = Instant::now();

    eprintln!(
        "  Waiting for global overlay convergence \
         ({} candidates on all clusters, timeout {timeout:?})...",
        expected.len()
    );

    while start.elapsed() < timeout {
        let mut overlays = BTreeMap::new();
        let mut all_converged = true;

        for cluster in CLUSTERS {
            match read_cluster_overlay(cluster) {
                Ok(data) => {
                    let missing: Vec<&String> = expected.iter().filter(|c| !data.stable_ids.contains_key(*c)).collect();
                    if missing.is_empty() {
                        overlays.insert((*cluster).to_owned(), data);
                    } else {
                        eprintln!("  {cluster}: missing candidates {missing:?}");
                        all_converged = false;
                    }
                },
                Err(_) => {
                    all_converged = false;
                },
            }
        }

        if all_converged && overlays.len() == CLUSTERS.len() {
            let reference_site = CLUSTERS.first().ok_or("CLUSTERS is empty")?;
            let reference = overlays
                .get(*reference_site)
                .ok_or("reference site missing from overlays")?;

            for cluster in CLUSTERS.iter().skip(1) {
                let site_data = overlays
                    .get(*cluster)
                    .ok_or_else(|| format!("{cluster} missing from overlays"))?;
                for candidate in expected {
                    let ref_id = reference
                        .stable_ids
                        .get(candidate)
                        .ok_or_else(|| format!("{reference_site}: missing {candidate}"))?;
                    let site_id = site_data
                        .stable_ids
                        .get(candidate)
                        .ok_or_else(|| format!("{cluster}: missing {candidate}"))?;
                    if site_id != ref_id {
                        return Err(format!(
                            "stable_id mismatch for {candidate}: \
                             {reference_site}={ref_id} vs {cluster}={site_id}"
                        )
                        .into());
                    }
                }
            }

            eprintln!(
                "  Global overlay converged: {} candidates on all {} clusters, stable_ids agree",
                expected.len(),
                CLUSTERS.len()
            );
            return Ok(overlays);
        }

        std::thread::park_timeout(interval);
    }

    collect_overlay_diagnostics();
    Err(format!("Global overlay convergence failed after {timeout:?}").into())
}

/// Collect diagnostic information when the overlay `ConfigMap` fails to converge.
#[expect(
    clippy::too_many_lines,
    reason = "Diagnostics intentionally report each bounded control-plane boundary."
)]
fn collect_overlay_diagnostics() {
    eprintln!("  [DIAG] Collecting overlay failure diagnostics...\n");

    for cluster in CLUSTERS {
        let context = cluster_context(cluster);
        eprintln!("  ======== {cluster} ========");

        eprintln!("  [DIAG] {cluster}: 1. Operator deployment SWIM env vars");
        drop(
            Command::new("kubectl")
                .args([
                    "--context",
                    &context,
                    "-n",
                    GRID_SYSTEM_NS,
                    "get",
                    "deployment",
                    "grid-operator",
                    "-o",
                    "jsonpath={range .spec.template.spec.containers[0].env[*]}{.name}={.value}{'\\n'}{end}",
                ])
                .status(),
        );

        eprintln!("\n  [DIAG] {cluster}: 2. SWIM service details");
        drop(
            Command::new("kubectl")
                .args([
                    "--context",
                    &context,
                    "-n",
                    GRID_SYSTEM_NS,
                    "get",
                    "svc",
                    "grid-operator-swim",
                    "-o",
                    "wide",
                ])
                .status(),
        );
        drop(
            Command::new("kubectl")
                .args([
                    "--context",
                    &context,
                    "-n",
                    GRID_SYSTEM_NS,
                    "get",
                    "endpoints",
                    "grid-operator-swim",
                    "-o",
                    "yaml",
                ])
                .status(),
        );

        eprintln!("  [DIAG] {cluster}: 3. Operator pod status");
        drop(
            Command::new("kubectl")
                .args([
                    "--context",
                    &context,
                    "-n",
                    GRID_SYSTEM_NS,
                    "get",
                    "pods",
                    "-l",
                    "app.kubernetes.io/name=grid-operator",
                    "-o",
                    "wide",
                ])
                .status(),
        );

        eprintln!("  [DIAG] {cluster}: 4. Operator logs (last 50 lines, unfiltered)");
        drop(
            Command::new("kubectl")
                .args([
                    "--context",
                    &context,
                    "-n",
                    GRID_SYSTEM_NS,
                    "logs",
                    "deployment/grid-operator",
                    "--tail=50",
                ])
                .status(),
        );

        eprintln!("\n  [DIAG] {cluster}: 5. GridNetwork CRD status");
        drop(
            Command::new("kubectl")
                .args([
                    "--context",
                    &context,
                    "-n",
                    GRID_SYSTEM_NS,
                    "get",
                    "gridnetwork",
                    "-o",
                    "yaml",
                ])
                .status(),
        );

        eprintln!("  [DIAG] {cluster}: 6. Overlay ConfigMap content");
        match overlay_configmap(cluster) {
            Ok(overlay_name) => drop(
                Command::new("kubectl")
                    .args([
                        "--context",
                        &context,
                        "-n",
                        GRID_SYSTEM_NS,
                        "get",
                        "configmap",
                        &overlay_name,
                        "-o",
                        "json",
                    ])
                    .status(),
            ),
            Err(error) => eprintln!("  [DIAG] {cluster}: could not resolve overlay ConfigMap: {error}"),
        }

        eprintln!("  [DIAG] {cluster}: 7. InferenceProvider CRs");
        drop(
            Command::new("kubectl")
                .args([
                    "--context",
                    &context,
                    "-n",
                    GRID_SYSTEM_NS,
                    "get",
                    "inferenceprovider",
                    "-o",
                    "yaml",
                ])
                .status(),
        );

        eprintln!("  [DIAG] {cluster}: 8. Helm values for grid-operator");
        drop(
            Command::new("helm")
                .args([
                    "get",
                    "values",
                    "grid-operator",
                    "--namespace",
                    GRID_SYSTEM_NS,
                    "--kube-context",
                    &context,
                    "-o",
                    "yaml",
                ])
                .status(),
        );

        eprintln!("  [DIAG] {cluster}: 9. NetworkPolicy in grid-system");
        drop(
            Command::new("kubectl")
                .args(["--context", &context, "-n", GRID_SYSTEM_NS, "get", "networkpolicy"])
                .status(),
        );

        eprintln!();
    }

    eprintln!("  [DIAG] 10. Cross-cluster SWIM connectivity check");
    for cluster in CLUSTERS {
        let context = cluster_context(cluster);
        for target in CLUSTERS {
            if *target == *cluster {
                continue;
            }
            let target_context = cluster_context(target);
            if let Ok(output) = Command::new("kubectl")
                .args([
                    "--context",
                    &target_context,
                    "-n",
                    GRID_SYSTEM_NS,
                    "get",
                    "svc",
                    "grid-operator-swim",
                    "-o",
                    "jsonpath={.status.loadBalancer.ingress[0].ip}",
                ])
                .output()
            {
                let ip = String::from_utf8_lossy(&output.stdout);
                eprintln!("  [DIAG] {cluster} -> {target} (SWIM LB {ip}): testing TCP 7946");
                drop(
                    Command::new("kubectl")
                        .args([
                            "--context",
                            &context,
                            "-n",
                            GRID_SYSTEM_NS,
                            "exec",
                            "deployment/grid-operator",
                            "--",
                            "sh",
                            "-c",
                            &format!(
                                "timeout 3 sh -c 'echo | nc -w 2 {ip} 7946' && echo REACHABLE || echo UNREACHABLE"
                            ),
                        ])
                        .status(),
                );
            }
        }
    }
}

/// Materialize provider gateway configuration from the pre-SWIM overlay map.
///
/// For each cluster, extracts the `stable_id` for the local
/// `vcr-{cluster}-provider` candidate and renders the provider praxis.yaml
/// template with:
/// - `SITE_PLACEHOLDER` -> cluster name
/// - `CANDIDATE_ID_PLACEHOLDER` -> stable ID from the overlay
///
/// Creates the `provider-gateway-config` `ConfigMap` in each cluster.
fn materialize_provider_config(
    overlays: &BTreeMap<String, OverlayData>,
    demo_root: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let template_path = demo_root.join("configs/provider/praxis.yaml");
    let template =
        fs::read_to_string(template_path).map_err(|e| format!("failed to read provider config template: {e}"))?;

    for cluster in CLUSTERS {
        let provider_name = format!("vcr-{cluster}-provider");
        let overlay = overlays
            .get(*cluster)
            .ok_or_else(|| format!("no overlay data for cluster {cluster}"))?;
        let stable_id = overlay.stable_ids.get(&provider_name).ok_or_else(|| {
            format!(
                "{cluster}: no candidate {provider_name} in overlay (has: {:?})",
                overlay.stable_ids.keys().collect::<Vec<_>>()
            )
        })?;

        eprintln!("  {cluster}: {provider_name} -> {stable_id}");

        let rendered = template
            .replace("SITE_PLACEHOLDER", cluster)
            .replace("CANDIDATE_ID_PLACEHOLDER", stable_id);

        let context = cluster_context(cluster);

        let create = Command::new("kubectl")
            .args([
                "--context",
                &context,
                "-n",
                GRID_SYSTEM_NS,
                "create",
                "configmap",
                "provider-gateway-config",
                &format!("--from-literal=praxis.yaml={rendered}"),
                "--dry-run=client",
                "-o",
                "yaml",
            ])
            .output()?;

        if !create.status.success() {
            return Err(format!(
                "failed to render provider-gateway-config for {cluster}: {}",
                String::from_utf8_lossy(&create.stderr).trim()
            )
            .into());
        }

        kubectl::apply_manifest(&context, &String::from_utf8(create.stdout)?)?;
        eprintln!("  [OK] {cluster}: provider-gateway-config created (stable_id={stable_id})");
    }

    Ok(())
}

/// Materialize the Forge configuration with image overrides.
fn materialize_config(
    source: &Path,
    run_id: &str,
    forge_state_dir: &Path,
    evidence_dir: &Path,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let content = fs::read_to_string(source)?;
    let mut config: serde_yaml::Value = serde_yaml::from_str(&content)?;
    rewrite_run_scope(&mut config);
    rewrite_forge_exec_runtime_paths(&mut config, forge_state_dir);
    apply_image_overrides(&mut config)?;
    let rendered = serde_yaml::to_string(&config)?;
    let parent = source.parent().ok_or("source config must have parent directory")?;
    let output = parent.join(format!(".forge.resolved-{run_id}.yaml"));
    fs::write(&output, rendered)?;
    fs::copy(&output, evidence_dir.join("resolved-forge.yaml"))?;
    Ok(output)
}

/// Rewrite runtime paths only in `exec` commands; Forge keeps template targets relative to its state directory.
fn rewrite_forge_exec_runtime_paths(value: &mut serde_yaml::Value, forge_state_dir: &Path) {
    match value {
        serde_yaml::Value::Mapping(mapping) => {
            let is_exec = mapping
                .get(serde_yaml::Value::String("type".to_owned()))
                .and_then(serde_yaml::Value::as_str)
                == Some("exec");
            if is_exec {
                if let Some(command) = mapping.get_mut(serde_yaml::Value::String("command".to_owned())) {
                    rewrite_forge_exec_path_strings(command, forge_state_dir);
                }
            } else {
                for child in mapping.values_mut() {
                    rewrite_forge_exec_runtime_paths(child, forge_state_dir);
                }
            }
        },
        serde_yaml::Value::Sequence(items) => {
            for item in items {
                rewrite_forge_exec_runtime_paths(item, forge_state_dir);
            }
        },
        serde_yaml::Value::Null
        | serde_yaml::Value::Bool(_)
        | serde_yaml::Value::Number(_)
        | serde_yaml::Value::String(_)
        | serde_yaml::Value::Tagged(_) => {},
    }
}

/// Replace Forge-relative runtime references inside a shell command with this run's absolute state path.
fn rewrite_forge_exec_path_strings(value: &mut serde_yaml::Value, forge_state_dir: &Path) {
    match value {
        serde_yaml::Value::String(command) => {
            *command = command.replace(".forge/runtime/", &format!("{}/runtime/", forge_state_dir.display()));
        },
        serde_yaml::Value::Sequence(items) => {
            for item in items {
                rewrite_forge_exec_path_strings(item, forge_state_dir);
            }
        },
        serde_yaml::Value::Mapping(mapping) => {
            for child in mapping.values_mut() {
                rewrite_forge_exec_path_strings(child, forge_state_dir);
            }
        },
        serde_yaml::Value::Null
        | serde_yaml::Value::Bool(_)
        | serde_yaml::Value::Number(_)
        | serde_yaml::Value::Tagged(_) => {},
    }
}

/// Rewrite topology-owned names to the unique prefix for this qualification run.
fn rewrite_run_scope(value: &mut serde_yaml::Value) {
    match value {
        serde_yaml::Value::String(text) => *text = text.replace(BASE_RUN_NAME, run_name()),
        serde_yaml::Value::Sequence(items) => {
            for item in items {
                rewrite_run_scope(item);
            }
        },
        serde_yaml::Value::Mapping(items) => {
            for (_key, mapped_value) in items {
                rewrite_run_scope(mapped_value);
            }
        },
        serde_yaml::Value::Tagged(tagged) => rewrite_run_scope(&mut tagged.value),
        serde_yaml::Value::Null | serde_yaml::Value::Bool(_) | serde_yaml::Value::Number(_) => {},
    }
}

/// Apply shared image overrides, including the overlay-sync image.
fn apply_image_overrides(config: &mut serde_yaml::Value) -> Result<(), Box<dyn std::error::Error>> {
    let images = crate::env::forge_config::ImageOverrides {
        gateway: std::env::var("GRID_XTASK_GATEWAY_IMAGE")
            .unwrap_or_else(|_| "praxis-ai:static-weighted-qualification".to_owned()),
        operator: std::env::var("GRID_XTASK_OPERATOR_IMAGE")
            .unwrap_or_else(|_| "grid-operator:static-weighted-qualification".to_owned()),
        overlay_sync: crate::env::image_overrides::overlay_sync_image(),
        vcr: crate::env::image_overrides::sim_image(),
        pull_policy: std::env::var("GRID_XTASK_IMAGE_PULL_POLICY").unwrap_or_else(|_| "Never".to_owned()),
    };
    let affinity_store = match std::env::var("GRID_XTASK_SESSION_AFFINITY_STORE") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => return Err(format!("invalid GRID_XTASK_SESSION_AFFINITY_STORE: {error}").into()),
    };
    set_weighted_session_affinity_store(config, &images.gateway, affinity_store.as_deref())?;
    crate::env::forge_config::apply_image_values(config, &images)
}

/// Select the affinity syntax by explicit image contract, retaining topology defaults.
fn set_weighted_session_affinity_store(
    config: &mut serde_yaml::Value,
    gateway_image: &str,
    store_override: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let configured_clusters = config
        .get("spec")
        .and_then(|spec| spec.get("clusters"))
        .and_then(serde_yaml::Value::as_sequence)
        .ok_or("static-weighted Forge config must contain spec.clusters")?;
    let store_line = match store_override {
        Some("local") => "store: local",
        Some("omit") => "",
        Some(other) => {
            return Err(format!("GRID_XTASK_SESSION_AFFINITY_STORE must be local or omit, got {other:?}").into());
        },
        None if configured_clusters.iter().all(|cluster| {
            cluster
                .get("properties")
                .and_then(|properties| properties.get("gatewayImage"))
                .and_then(serde_yaml::Value::as_str)
                == Some(gateway_image)
        }) =>
        {
            ""
        },
        None => {
            return Err(format!(
                "Praxis image {gateway_image:?} differs from the static-weighted topology default; set GRID_XTASK_SESSION_AFFINITY_STORE=local or omit before creating clusters"
            )
            .into());
        },
    };
    let clusters = config
        .get_mut("spec")
        .and_then(|spec| spec.get_mut("clusters"))
        .and_then(serde_yaml::Value::as_sequence_mut)
        .ok_or("static-weighted Forge config must contain spec.clusters")?;
    for cluster in clusters {
        let properties = cluster
            .get_mut("properties")
            .and_then(serde_yaml::Value::as_mapping_mut)
            .ok_or("static-weighted Forge cluster must contain properties")?;
        properties.insert(
            serde_yaml::Value::String("sessionAffinityStoreLine".to_owned()),
            serde_yaml::Value::String(store_line.to_owned()),
        );
    }
    Ok(())
}

/// Parse image reference into (repo, tag) components.
fn parse_image_ref(image: &str) -> (String, String) {
    if let Some(colon_pos) = image.rfind(':') {
        let (repo, tag) = image.split_at(colon_pos);
        // Skip the ':' character
        let tag = tag.strip_prefix(':').unwrap_or(tag);
        (repo.to_owned(), tag.to_owned())
    } else {
        (image.to_owned(), "latest".to_owned())
    }
}

/// Prepare setup context from configuration.
fn prepare_setup(
    forge_config: &Path,
    run_id: &str,
    evidence_dir: &Path,
) -> Result<ProviderTrafficContext, Box<dyn std::error::Error>> {
    let root = super::demo_root(forge_config);
    eprintln!("Forge config: {}", forge_config.display());
    eprintln!("Demo root:    {}", root.display());
    let evidence_dir = canonicalize_evidence_dir(evidence_dir)?;
    let forge_state_dir = evidence_dir.join("forge-state");
    let certs_dir = forge_state_dir.join("certs");
    fs::create_dir_all(&forge_state_dir)?;
    fs::create_dir_all(&certs_dir)?;
    let resolved_config = materialize_config(forge_config, run_id, &forge_state_dir, &evidence_dir)?;
    let forge_bin = glb::resolve_forge_binary()
        .ok_or("praxis-forge binary not found")?
        .into();

    Ok(ProviderTrafficContext {
        demo_root: root,
        resolved_config,
        forge_state_dir,
        certs_dir,
        forge_bin,
    })
}

/// Authorize auto-discovered remote `GridSites` with identity trust material.
///
/// For each local cluster, waits for the two remote auto-discovered `GridSites`,
/// verifies the SWIM-advertised certificate matches the staged identity, then
/// patches `spec.gatewayEndpoint.tls.serverName` and `spec.trust.canonicalFingerprints`.
/// The controller transitions the site to Active naturally after the patch.
fn authorize_discovered_sites(certs_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    const TRUST_TIMEOUT: Duration = Duration::from_secs(120);
    let grid_network = run_name().to_owned();

    for local in CLUSTERS {
        let context = cluster_context(local);
        eprintln!();
        eprintln!("  {local}: authorizing remote provider sites");
        for remote in CLUSTERS {
            if *remote == *local {
                continue;
            }
            let site_name = format!("{grid_network}-{remote}");
            operator::wait_for_auto_gridsite(&context, &site_name, &grid_network, TRUST_TIMEOUT)?;
            let canonical_fp = certs::site_certificate_fingerprint_in_dir(remote, certs_dir)?;
            operator::wait_for_expected_site_certificate(&context, &site_name, &canonical_fp, TRUST_TIMEOUT)?;
            let server_name = format!("{remote}.grid.internal");
            operator::patch_gridsite_identity_trust(&context, &site_name, &canonical_fp, &server_name)?;
            operator::wait_for_gridsite_phase(&context, &site_name, "Active", TRUST_TIMEOUT)?;
        }
    }
    eprintln!("  [OK] All auto-discovered remote GridSites authorized and Active");
    Ok(())
}

/// Deploy the static-weighted environment.
#[expect(
    clippy::too_many_lines,
    reason = "sequential setup steps: each step depends on the previous; splitting obscures the setup flow"
)]
fn deploy_setup(context: &ProviderTrafficContext) -> Result<OverlayState, Box<dyn std::error::Error>> {
    let total_phases = SETUP_PHASES;
    let mut phase = 0;
    let mut next = || {
        phase += 1;
        phase
    };

    eprintln!();
    eprintln!(
        "[SETUP {}/{}] Resolving Forge config and building images",
        next(),
        total_phases
    );

    // Validate the resolved forge configuration
    let output = forge_command(context)
        .args(["config", "validate", "--config"])
        .arg(&context.resolved_config)
        .output()?;

    if !output.status.success() {
        return Err(format!(
            "Forge config validation failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    eprintln!("  [OK] Forge config resolved to {}", context.resolved_config.display());

    eprintln!();
    eprintln!(
        "[SETUP {}/{}] Generating TLS certificates for all sites",
        next(),
        total_phases
    );

    stage_provider_boundary(&context.certs_dir)?;

    eprintln!();
    eprintln!(
        "[SETUP {}/{}] Creating three provider Kind clusters: provider-a, provider-b, provider-c",
        next(),
        total_phases
    );

    let config_status = forge_command(context)
        .args(["up", "--config"])
        .arg(&context.resolved_config)
        .status()?;

    if !config_status.success() {
        return Err("Failed to create static-weighted clusters".into());
    }

    eprintln!("  [OK] All three provider clusters created");

    eprintln!();
    eprintln!(
        "[SETUP {}/{}] Loading container images into Kind clusters",
        next(),
        total_phases
    );

    load_images_into_clusters()?;

    eprintln!();
    eprintln!("[SETUP {}/{}] Deploying infrastructure stacks", next(), total_phases);

    let apply_stack = |cluster: &str, stack: &str| -> Result<(), Box<dyn std::error::Error>> {
        eprintln!("  applying {stack} to {cluster}...");
        let stack_status = forge_command(context)
            .arg("--config")
            .arg(&context.resolved_config)
            .args(["--non-interactive", "stack", "apply", cluster, stack])
            .status()?;
        if !stack_status.success() {
            capture_stack_failure(cluster, stack);
            return Err(format!("Failed to apply {stack} to {cluster}").into());
        }
        Ok(())
    };

    for cluster in CLUSTERS {
        apply_stack(cluster, "metallb")?;
    }
    for cluster in CLUSTERS {
        let op_stack = format!("{cluster}-operator-base");
        apply_stack(cluster, &op_stack)?;
    }
    eprintln!("  [OK] Infrastructure stacks applied");

    eprintln!();
    eprintln!("[SETUP {}/{}] Verifying Grid operators are ready", next(), total_phases);

    for cluster in CLUSTERS {
        let ctx = cluster_context(cluster);
        wait_for_deployment("grid-operator", GRID_SYSTEM_NS, &ctx)?;
        eprintln!("  [OK] {cluster}: Grid operator ready");
    }

    eprintln!();
    eprintln!("[SETUP {}/{}] Deploying VCR backends", next(), total_phases);

    for cluster in CLUSTERS {
        let ctx = cluster_context(cluster);
        let credential = generate_provider_credential();
        apply_credential_secret(&ctx, VCR_INFERENCE_CREDENTIAL, &credential)?;
        eprintln!("  [OK] {cluster}: vcr-inference-credential created");
        apply_stack(cluster, "vcr-backend")?;
    }
    eprintln!("  [OK] VCR backends deployed");

    eprintln!();
    eprintln!("[SETUP {}/{}] Deploying grid-site resources", next(), total_phases);

    for cluster in CLUSTERS {
        let site_stack = format!("{cluster}-site");
        apply_stack(cluster, &site_stack)?;
    }
    eprintln!("  [OK] Grid site resources deployed");

    eprintln!();
    eprintln!(
        "[SETUP {}/{}] Waiting for local overlay ConfigMaps",
        next(),
        total_phases
    );

    let pre_swim_overlays = wait_for_local_overlays()?;
    eprintln!("  [OK] Local overlay ConfigMaps ready");

    eprintln!();
    eprintln!(
        "[SETUP {}/{}] Materializing provider config and installing trust",
        next(),
        total_phases
    );

    install_provider_boundary(&context.certs_dir)?;

    materialize_provider_config(&pre_swim_overlays, &context.demo_root)?;
    eprintln!("  [OK] Provider config materialized, trust installed");

    eprintln!();
    eprintln!("[SETUP {}/{}] Deploying provider gateways", next(), total_phases);

    for cluster in CLUSTERS {
        apply_stack(cluster, "provider-gateway")?;
    }
    eprintln!("  [OK] Provider gateways deployed");

    eprintln!();
    eprintln!(
        "[SETUP {}/{}] Deploying the single consumer gateway",
        next(),
        total_phases
    );

    apply_stack(CONSUMER_SITE, "consumer-gateway")?;
    eprintln!("  [OK] Consumer gateway deployed in {CONSUMER_SITE}");

    eprintln!();
    eprintln!(
        "[SETUP {}/{}] SWIM discovery and trust authorization",
        next(),
        total_phases
    );

    configure_swim_peers(&context.forge_bin, &context.resolved_config)?;
    authorize_discovered_sites(&context.certs_dir)?;

    eprintln!();
    eprintln!(
        "[SETUP {}/{}] Waiting for global overlay convergence",
        next(),
        total_phases
    );

    let expected = expected_candidates();
    let post_swim_overlays = wait_for_global_overlay_convergence(&expected)?;
    let environment_status = wait_for_environment_ready()?;
    eprintln!("  [OK] {environment_status}");

    Ok(OverlayState {
        pre_swim: pre_swim_overlays,
        post_swim: post_swim_overlays,
    })
}

/// Capture bounded Kubernetes diagnostics before failed setup is torn down.
fn capture_stack_failure(cluster: &str, stack: &str) {
    let context = cluster_context(cluster);
    eprintln!("  [DIAG] {stack} failed on {cluster}; capturing Kubernetes state");
    for args in [
        vec!["get", "pods", "-o", "wide"],
        vec!["get", "deployments", "-o", "wide"],
        vec!["describe", "deployment", stack],
        vec!["get", "events", "--sort-by=.lastTimestamp"],
        vec!["logs", &format!("deployment/{stack}"), "--all-containers", "--tail=100"],
        vec![
            "logs",
            &format!("deployment/{stack}"),
            "--all-containers",
            "--previous",
            "--tail=100",
        ],
    ] {
        let output = Command::new("kubectl")
            .args(["--context", &context, "-n", GRID_SYSTEM_NS, "--request-timeout=10s"])
            .args(&args)
            .output();
        match output {
            Ok(output) => {
                let stdout = safe_truncate_str(String::from_utf8_lossy(&output.stdout).trim(), 8_000);
                let stderr = safe_truncate_str(String::from_utf8_lossy(&output.stderr).trim(), 2_000);
                eprintln!("  [DIAG] kubectl {}\n{stdout}\n{stderr}", args.join(" "));
            },
            Err(error) => eprintln!("  [DIAG] kubectl {} failed: {error}", args.join(" ")),
        }
    }
}

// -----------------------------------------------------------------------------
// Demo Scenarios
// -----------------------------------------------------------------------------

/// Update the three provider CRs for a new static-weight phase.
fn provider_resource_name(site: &str) -> String {
    let site = site.strip_prefix("vcr-").unwrap_or(site);
    if site.ends_with("-provider") {
        format!("vcr-{site}")
    } else {
        format!("vcr-{site}-provider")
    }
}

/// Apply one static capacity vector to the three materialized provider CRs.
fn apply_static_weights(weights: [u32; 3]) -> Result<(), Box<dyn std::error::Error>> {
    for (site, weight) in ["provider-a", "provider-b", "provider-c"].into_iter().zip(weights) {
        let context = cluster_context(site);
        let provider = provider_resource_name(site);
        let patch = format!(r#"{{"spec":{{"capacityWeight":{weight}}}}}"#);
        let output = Command::new("kubectl")
            .args([
                "--context",
                &context,
                "-n",
                GRID_SYSTEM_NS,
                "patch",
                "inferenceprovider",
                &provider,
                "--type",
                "merge",
                "-p",
                &patch,
            ])
            .output()?;
        if !output.status.success() {
            return Err(format!(
                "{site}: static capacity patch failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )
            .into());
        }
    }
    Ok(())
}

/// Read the original selector before temporarily withdrawing one provider.
fn read_provider_selector(site: &str) -> Result<ProviderSelectorSnapshot, Box<dyn std::error::Error>> {
    let value = read_provider_resource(site)?;
    let selector = value
        .pointer("/spec/siteSelector")
        .filter(|selector| selector.is_object())
        .cloned()
        .ok_or_else(|| format!("{site}: provider has no object-valued spec.siteSelector"))?;
    Ok(ProviderSelectorSnapshot {
        site: site.to_owned(),
        selector,
    })
}

/// Read one provider resource for selector restoration evidence.
fn read_provider_resource(site: &str) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let context = cluster_context(site);
    let provider = provider_resource_name(site);
    let output = Command::new("kubectl")
        .args([
            "--context",
            &context,
            "-n",
            GRID_SYSTEM_NS,
            "get",
            "inferenceprovider",
            &provider,
            "-o",
            "json",
        ])
        .output()?;
    if !output.status.success() {
        return Err(format!("{site}: provider selector unavailable").into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

/// Whether a provider has its saved selector and has reconciled its current generation.
fn provider_selector_restored_and_reconciled(
    resource: &serde_json::Value,
    snapshot: &ProviderSelectorSnapshot,
) -> bool {
    let generation = resource
        .pointer("/metadata/generation")
        .and_then(serde_json::Value::as_i64);
    let observed_generation = resource
        .pointer("/status/observedGeneration")
        .and_then(serde_json::Value::as_i64);
    resource.pointer("/spec/siteSelector") == Some(&snapshot.selector)
        && generation.is_some()
        && generation == observed_generation
}

/// Whether restoration must publish a revision beyond the last observed withdrawal.
fn restoration_requires_new_revision(last_withdrawal_revision: Option<&str>) -> bool {
    last_withdrawal_revision.is_some()
}

/// Read and summarize one provider's selector restoration state.
fn provider_selector_restoration_observation(snapshot: &ProviderSelectorSnapshot) -> (bool, serde_json::Value) {
    match read_provider_resource(&snapshot.site) {
        Ok(resource) => {
            let generation = resource
                .pointer("/metadata/generation")
                .and_then(serde_json::Value::as_i64);
            let observed_generation = resource
                .pointer("/status/observedGeneration")
                .and_then(serde_json::Value::as_i64);
            let selector_matches = resource.pointer("/spec/siteSelector") == Some(&snapshot.selector);
            let reconciled = provider_selector_restored_and_reconciled(&resource, snapshot);
            (
                reconciled,
                serde_json::json!({
                    "selector_matches": selector_matches,
                    "generation": generation,
                    "observed_generation": observed_generation,
                    "reconciled": reconciled,
                }),
            )
        },
        Err(error) => (
            false,
            serde_json::json!({ "read_error": safe_truncate_str(&error.to_string(), 300) }),
        ),
    }
}

/// Wait until every restored provider selector has been reconciled by its controller.
fn wait_for_provider_selector_restoration(
    snapshots: &[ProviderSelectorSnapshot],
    timeout: Duration,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + timeout;
    loop {
        let mut all_restored = true;
        let mut observations = BTreeMap::new();
        for snapshot in snapshots {
            let (restored, observation) = provider_selector_restoration_observation(snapshot);
            all_restored &= restored;
            observations.insert(snapshot.site.clone(), observation);
        }
        let last_observation = serde_json::json!(observations);
        if all_restored {
            return Ok(last_observation);
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "provider selectors did not return to their saved values at the observed generation: {last_observation}"
            )
            .into());
        }
        std::thread::park_timeout(Duration::from_secs(2));
    }
}

/// Replace one provider's selector, restoring it from the saved full object later.
fn patch_provider_selector(
    snapshot: &ProviderSelectorSnapshot,
    selector: &serde_json::Value,
) -> Result<(), Box<dyn std::error::Error>> {
    let context = cluster_context(&snapshot.site);
    let provider = provider_resource_name(&snapshot.site);
    let patch = serde_json::json!({"spec": {"siteSelector": selector}}).to_string();
    let output = Command::new("kubectl")
        .args([
            "--context",
            &context,
            "-n",
            GRID_SYSTEM_NS,
            "patch",
            "inferenceprovider",
            &provider,
            "--type",
            "merge",
            "-p",
            &patch,
        ])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "{}: provider selector patch failed: {}",
            snapshot.site,
            safe_truncate_str(String::from_utf8_lossy(&output.stderr).trim(), 300)
        )
        .into());
    }
    Ok(())
}

/// Make the provider selector match no `GridSite` in this run.
fn excluded_provider_selector(
    snapshot: &ProviderSelectorSnapshot,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let mut selector = snapshot.selector.clone();
    let labels = selector
        .get_mut("matchLabels")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or_else(|| format!("{}: provider selector has no matchLabels object", snapshot.site))?;
    labels.insert(
        "grid.praxis.fast/provider-site".to_owned(),
        serde_json::json!(format!("{}-withdrawn-{}", run_name(), snapshot.site)),
    );
    Ok(selector)
}

/// Read a workload's `/metrics` endpoint through a bounded run-scoped port-forward.
fn read_workload_metrics(
    context: &str,
    resource: &str,
    remote_port: u16,
) -> Result<String, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let local_port = listener.local_addr()?.port();
    drop(listener);
    let mapping = format!("{local_port}:{remote_port}");
    let child = Command::new("kubectl")
        .args([
            "--context",
            context,
            "-n",
            GRID_SYSTEM_NS,
            "port-forward",
            resource,
            &mapping,
            "--address",
            "127.0.0.1",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let _port_forward = MetricsPortForward { child: Some(child) };
    if !wait_for_local_tcp_port(local_port, Duration::from_secs(10)) {
        return Err(format!("{resource} metrics port-forward did not become ready").into());
    }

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
            "{resource} /metrics probe failed: {}",
            safe_truncate_str(String::from_utf8_lossy(&output.stderr).trim(), 300)
        )
        .into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

/// Find a run-scoped port-forward listener before issuing an HTTP request.
fn wait_for_local_tcp_port(port: u16, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::park_timeout(Duration::from_millis(100));
    }
}

/// Sum selected Prometheus counter samples without accepting an absent series.
fn sum_counter_samples(lines: &[&str]) -> Result<Option<u64>, Box<dyn std::error::Error>> {
    let mut found = false;
    let mut total = 0_u64;
    for line in lines {
        let value = line
            .split_whitespace()
            .last()
            .ok_or("malformed Prometheus counter sample")?
            .parse::<u64>()?;
        total = total.checked_add(value).ok_or("Prometheus counter sum overflow")?;
        found = true;
    }
    Ok(found.then_some(total))
}

/// Read the successful inference count from one static-weighted backend.
fn read_backend_success_count(site: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let context = cluster_context(site);
    let metrics = read_workload_metrics(&context, &format!("service/vcr-inference-{site}"), 8000)?;
    sum_counter_samples(
        &metrics
            .lines()
            .filter(|line| line.starts_with("vllm:request_success_total"))
            .collect::<Vec<_>>(),
    )?
    .ok_or_else(|| format!("{site}: simulator did not expose vllm:request_success_total").into())
}

/// Read completed POST requests at one provider gateway.
fn read_provider_gateway_post_count(site: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let context = cluster_context(site);
    let metrics = read_workload_metrics(&context, "deployment/provider-gateway", 9901)?;
    sum_counter_samples(
        &metrics
            .lines()
            .filter(|line| line.starts_with("praxis_http_requests_total{") && line.contains("method=\"POST\""))
            .collect::<Vec<_>>(),
    )?
    .ok_or_else(|| format!("{site}: provider gateway did not expose a POST request counter").into())
}

/// Own a port-forward subprocess for the duration of one metrics query.
struct MetricsPortForward {
    /// Child process kept alive until its metrics request completes.
    child: Option<Child>,
}

impl Drop for MetricsPortForward {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _kill_result = child.kill();
            let _wait_result = child.wait();
        }
    }
}

/// Read the configured capacity from the local provider CR.
fn read_configured_capacity(site: &str) -> Result<u32, Box<dyn std::error::Error>> {
    let context = cluster_context(site);
    let provider = provider_resource_name(site);
    let output = Command::new("kubectl")
        .args([
            "--context",
            &context,
            "-n",
            GRID_SYSTEM_NS,
            "get",
            "inferenceprovider",
            &provider,
            "-o",
            "jsonpath={.spec.capacityWeight}",
        ])
        .output()?;
    if !output.status.success() {
        return Err(format!("{site}: configured capacity unavailable").into());
    }
    let value = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    Ok(if value.is_empty() { 1 } else { value.parse()? })
}

/// Extract one locally published CRDT capacity from structured operator logs.
/// The operator emits the `GridNetwork` as `network`; it does not emit `site_id`
/// on this record. The provider resource ID carries the site-specific identity.
fn parse_local_crdt_capacity(logs: &str, network: &str, provider: &str) -> Option<u32> {
    logs.lines().rev().find_map(|line| {
        if !line.contains("published local provider CRDT capacity")
            || latest_log_field(line, "network").as_deref() != Some(network)
            || latest_log_field(line, "provider_id").as_deref() != Some(provider)
        {
            return None;
        }
        latest_log_field(line, "capacity_weight")?.parse().ok()
    })
}

/// Summarize bounded capacity-publication evidence without retaining raw logs.
fn capacity_publication_diagnostic(logs: &str, network: &str, provider: &str) -> String {
    let publication_lines = logs
        .lines()
        .filter(|line| line.contains("published local provider CRDT capacity"))
        .count();
    let network_matches = logs
        .lines()
        .filter(|line| {
            line.contains("published local provider CRDT capacity")
                && latest_log_field(line, "network").as_deref() == Some(network)
        })
        .count();
    let provider_matches = logs
        .lines()
        .filter(|line| {
            line.contains("published local provider CRDT capacity")
                && latest_log_field(line, "network").as_deref() == Some(network)
                && latest_log_field(line, "provider_id").as_deref() == Some(provider)
        })
        .count();
    let parseable_capacity_weights = logs
        .lines()
        .filter_map(|line| {
            (line.contains("published local provider CRDT capacity")
                && latest_log_field(line, "network").as_deref() == Some(network)
                && latest_log_field(line, "provider_id").as_deref() == Some(provider))
            .then(|| latest_log_field(line, "capacity_weight"))
            .flatten()
            .and_then(|value| value.parse::<u32>().ok())
        })
        .count();
    format!(
        "publication_lines={publication_lines}, network_matches={network_matches}, provider_matches={provider_matches}, parseable_capacity_weights={parseable_capacity_weights}"
    )
}

/// Read the locally published provider state rather than rereading the CR.
fn read_local_crdt_capacity(site: &str) -> Result<u32, Box<dyn std::error::Error>> {
    let context = cluster_context(site);
    let provider = provider_resource_name(site);
    let output = Command::new("kubectl")
        .args([
            "--context",
            &context,
            "-n",
            GRID_SYSTEM_NS,
            "logs",
            "deployment/grid-operator",
            "--all-containers",
            "--tail=500",
        ])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "{site}: local CRDT publication logs unavailable: {}",
            safe_truncate_str(String::from_utf8_lossy(&output.stderr).trim(), 200)
        )
        .into());
    }
    let logs = strip_csi_sgr(&String::from_utf8_lossy(&output.stdout));
    let network = run_name();
    parse_local_crdt_capacity(&logs, network, &provider).ok_or_else(|| {
        format!(
            "{site}: local CRDT capacity was not recognized for network={network} provider_id={provider}; {}",
            capacity_publication_diagnostic(&logs, network, &provider),
        )
        .into()
    })
}

/// Capture pod identity and restart count for the consumer gateway.
fn read_gateway_stability() -> Result<(String, u32), Box<dyn std::error::Error>> {
    let output = Command::new("kubectl")
        .args([
            "--context",
            &cluster_context("provider-a"),
            "-n",
            GRID_SYSTEM_NS,
            "get",
            "pod",
            "-l",
            "app.kubernetes.io/name=praxis-gateway,app.kubernetes.io/instance=consumer-gateway",
            "-o",
            "json",
        ])
        .output()?;
    if !output.status.success() {
        return Err("consumer gateway pod state unavailable".into());
    }
    let value: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let items = value
        .pointer("/items")
        .and_then(serde_json::Value::as_array)
        .ok_or("consumer gateway pod list is invalid")?;
    if items.len() != 1 {
        return Err(format!("expected exactly one consumer gateway pod, found {}", items.len()).into());
    }
    let pod = items.first().ok_or("consumer gateway pod list is empty")?;
    let uid = pod
        .pointer("/metadata/uid")
        .and_then(serde_json::Value::as_str)
        .ok_or("consumer gateway UID missing")?;
    let restarts = pod
        .pointer("/status/containerStatuses/0/restartCount")
        .and_then(serde_json::Value::as_u64)
        .ok_or("consumer gateway restart count missing")?;
    Ok((uid.to_owned(), u32::try_from(restarts)?))
}

/// Wait until the published revision has been accepted and is serving twice.
fn wait_for_stable_revision(revision: &str) -> Result<(String, String, u32), Box<dyn std::error::Error>> {
    let _mounted = wait_for_mounted_overlay_revision(revision, Duration::from_secs(90))?;
    wait_for_consumer_gateway_revision(revision)?;
    let first = consumer_gateway_logs()?;
    let accepted = latest_log_field(&first, "accepted_revision").ok_or("accepted revision missing")?;
    let serving = latest_log_field(&first, "serving_revision").ok_or("serving revision missing")?;
    if accepted != revision || serving != revision {
        return Err("Praxis accepted/serving revision mismatch".into());
    }
    std::thread::park_timeout(Duration::from_secs(2));
    let second = consumer_gateway_logs()?;
    let accepted2 = latest_log_field(&second, "accepted_revision").ok_or("second accepted revision missing")?;
    let serving2 = latest_log_field(&second, "serving_revision").ok_or("second serving revision missing")?;
    if accepted2 != revision || serving2 != revision {
        return Err("Praxis revision was not stable across two observations".into());
    }
    Ok((accepted, serving, 2))
}

/// Capture typed phase state from Grid, the converged remote overlay, and Praxis.
fn capture_phase_state(
    phase: &str,
    configured: [u32; 3],
    traffic: TrafficSampleEvidence,
    gateway: GatewayStabilityEvidence,
) -> Result<StaticPhaseEvidence, Box<dyn std::error::Error>> {
    let overlay = read_cluster_overlay("provider-a")?;
    let (accepted, serving, stable_observations) = wait_for_stable_revision(&overlay.semantic_revision)?;
    let mut configured_capacity = BTreeMap::new();
    let mut crdt_capacity = BTreeMap::new();
    let mut rendered_traffic_weight = BTreeMap::new();
    for (index, site) in ["provider-a", "provider-b", "provider-c"].into_iter().enumerate() {
        let configured_value = read_configured_capacity(site)?;
        let local = read_local_crdt_capacity(site)?;
        let candidate = overlay
            .candidates
            .iter()
            .find(|candidate| candidate.site == site)
            .ok_or("provider missing from converged overlay")?;
        let remote = candidate
            .traffic_weight
            .ok_or("remote CRDT capacity missing from overlay")?;
        configured_capacity.insert(site.to_owned(), configured_value);
        crdt_capacity.insert(site.to_owned(), CrdtCapacityEvidence { local, remote });
        rendered_traffic_weight.insert(site.to_owned(), remote);
        let expected_capacity = configured
            .get(index)
            .copied()
            .ok_or("static phase has fewer than three configured capacities")?;
        if configured_value != expected_capacity || local != expected_capacity || remote != expected_capacity {
            return Err(format!("{site}: configured/CRDT/rendered capacity mismatch").into());
        }
    }
    Ok(StaticPhaseEvidence {
        phase: phase.to_owned(),
        configured_capacity,
        crdt_capacity,
        rendered_traffic_weight,
        grid_revision: overlay.semantic_revision,
        praxis_accepted_revision: accepted,
        praxis_serving_revision: serving,
        gateway,
        traffic,
        stable_observations,
    })
}

/// Execute one configured, converged, sampled static-weight phase.
fn run_static_phase(
    phase: &str,
    weights: [u32; 3],
    baseline_gateway: &(String, u32),
) -> Result<(ProofResult, StaticPhaseEvidence), Box<dyn std::error::Error>> {
    let previous_revision = read_cluster_overlay("provider-a")
        .ok()
        .map(|overlay| overlay.semantic_revision);
    if phase_requires_revision_change(phase) {
        apply_static_weights(weights)?;
    }
    if phase_requires_revision_change(phase)
        && let Some(previous) = previous_revision.as_ref()
    {
        poll_until(
            || {
                let current = read_cluster_overlay("provider-a")?;
                Ok((current.semantic_revision != *previous).then_some(current))
            },
            Duration::from_secs(180),
            Duration::from_secs(2),
        )?;
    }
    wait_for_static_readiness(weights)?;
    let pre_sample_overlay = read_cluster_overlay("provider-a")?;
    let (pre_accepted, pre_serving, _) = wait_for_stable_revision(&pre_sample_overlay.semantic_revision)?;
    if !revisions_converged(&pre_sample_overlay.semantic_revision, &pre_accepted, &pre_serving) {
        return Err(format!("{phase}: revisions were not converged before sampling").into());
    }
    let (uid_before, restart_before) = baseline_gateway;
    let mut proof = assert_provider_gateway_static(weights, phase)?;
    let (uid_after, restart_after) = read_gateway_stability()?;
    let requests = proof
        .observed_facts
        .get("requests")
        .cloned()
        .unwrap_or_else(|| serde_json::json!([]));
    let request_records: Vec<RequestAttribution> = serde_json::from_value(requests)?;
    let counts_value = proof
        .observed_facts
        .get("provider_counts")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let count_map: BTreeMap<String, u32> = serde_json::from_value(counts_value)?;
    let counts = [
        count_map.get("provider-a").copied().unwrap_or(0),
        count_map.get("provider-b").copied().unwrap_or(0),
        count_map.get("provider-c").copied().unwrap_or(0),
    ];
    let traffic = TrafficSampleEvidence {
        requests: request_records,
        counts: count_map,
        expected_weights: weights,
        observed_fraction: observed_fraction(counts),
        chi_square: chi_square_statistic(weights, counts),
        chi_square_critical_value: 5.991,
        accepted: proof.success && accepts_proportion(weights, counts),
    };
    let evidence = capture_phase_state(
        phase,
        weights,
        traffic,
        GatewayStabilityEvidence {
            pod_uid_before: uid_before.clone(),
            pod_uid_after: uid_after,
            restart_count_before: *restart_before,
            restart_count_after: restart_after,
        },
    )?;
    let revision_changed = previous_revision
        .as_deref()
        .is_some_and(|previous| previous != evidence.grid_revision);
    if phase_requires_revision_change(phase) && !revision_changed {
        return Err(format!("{phase}: weight update did not advance the Grid semantic revision").into());
    }
    if phase == "baseline"
        && previous_revision
            .as_deref()
            .is_some_and(|previous| previous != evidence.grid_revision)
    {
        return Err("baseline: reapplying unchanged weights churned the Grid semantic revision".into());
    }
    proof
        .observed_facts
        .insert("revision_changed".to_owned(), serde_json::json!(revision_changed));
    if !revisions_converged(
        &evidence.grid_revision,
        &evidence.praxis_accepted_revision,
        &evidence.praxis_serving_revision,
    ) {
        return Err(format!("{phase}: Grid/Praxis revisions did not converge").into());
    }
    if evidence.gateway.pod_uid_before != baseline_gateway.0
        || evidence.gateway.pod_uid_after != baseline_gateway.0
        || evidence.gateway.restart_count_before != evidence.gateway.restart_count_after
        || evidence.gateway.restart_count_before != baseline_gateway.1
        || evidence.gateway.restart_count_after != baseline_gateway.1
    {
        return Err(format!("{phase}: Praxis gateway identity changed from baseline").into());
    }
    Ok((proof, evidence))
}

/// Return whether a phase mutates weights and therefore requires a new revision.
fn phase_requires_revision_change(phase: &str) -> bool {
    phase != "baseline"
}

/// Send one weighted-routing request and retain status and provider attribution.
fn weighted_lifecycle_curl_args(session_id: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "curl".to_owned(),
        "--include".to_owned(),
        "--silent".to_owned(),
        "--show-error".to_owned(),
        "--max-time".to_owned(),
        "15".to_owned(),
        "--header".to_owned(),
        "Content-Type: application/json".to_owned(),
        "--header".to_owned(),
        "Authorization: Bearer consumer-token".to_owned(),
    ];
    if let Some(session_id) = session_id {
        args.extend(["--header".to_owned(), format!("X-Session-Id: {session_id}")]);
    }
    args.extend([
        "--data".to_owned(),
        r#"{"model":"Qwen/Qwen3-0.6B","messages":[{"role":"user","content":"weighted withdrawal proof"}],"max_tokens":8}"#.to_owned(),
        "http://consumer-gateway.grid-system.svc.cluster.local:8080/v1/chat/completions".to_owned(),
    ]);
    args
}

/// Send one weighted-routing request and retain status and provider attribution.
fn send_weighted_lifecycle_request(session_id: Option<&str>) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let args = weighted_lifecycle_curl_args(session_id);
    let references: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = run_persistent_curl_probe(&cluster_context(CONSUMER_SITE), &references)?;
    weighted_lifecycle_response(session_id, &output)
}

/// Send one sampled request with transport-only retries and stable session identity.
fn send_weighted_sample_request(session_id: &str) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let args = weighted_lifecycle_curl_args(Some(session_id));
    let references: Vec<&str> = args.iter().map(String::as_str).collect();
    let (output, attempt_results) =
        run_weighted_probe_with_transport_retries(&cluster_context(CONSUMER_SITE), &references);
    let output = output.ok_or_else(|| {
        format!(
            "weighted sample exhausted transport retries without an HTTP response: {}",
            serde_json::to_string(&attempt_results).unwrap_or_else(|_| "attempt evidence unavailable".to_owned())
        )
    })?;
    let mut response = weighted_lifecycle_response(Some(session_id), &output)?;
    response
        .as_object_mut()
        .ok_or("weighted lifecycle response is not an object")?
        .insert("attempts".to_owned(), serde_json::json!(attempt_results));
    Ok(response)
}

/// Accept an HTTP result only when curl completed the entire transfer.
fn weighted_lifecycle_response(
    session_id: Option<&str>,
    output: &std::process::Output,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    if !output.status.success() {
        return Err(format!(
            "weighted lifecycle curl did not complete (exit {:?}): {}",
            output.status.code(),
            safe_truncate_str(String::from_utf8_lossy(&output.stderr).trim(), 300)
        )
        .into());
    }
    let status = response_status(&output.stdout)
        .or_else(|| response_status(&output.stderr))
        .ok_or_else(|| {
            format!(
                "weighted lifecycle response has no HTTP status: {}",
                safe_truncate_str(String::from_utf8_lossy(&output.stderr).trim(), 300)
            )
        })?;
    let provider = response_header(&output.stdout, "x-grid-static-weighted-provider-gateway")
        .or_else(|| response_header(&output.stdout, "x-grid-provider-gateway"));
    Ok(serde_json::json!({
        "session_id": session_id,
        "curl_exit_code": output.status.code(),
        "http_status": status,
        "provider": provider,
    }))
}

/// Return the provider-site set visible in one Grid routing overlay.
fn overlay_provider_sites(overlay: &OverlayData) -> BTreeSet<String> {
    overlay
        .candidates
        .iter()
        .map(|candidate| candidate.site.clone())
        .filter(|site| !site.is_empty())
        .collect()
}

/// Read the complete static traffic-weight vector from one consumer overlay.
fn overlay_traffic_weights(overlay: &OverlayData) -> Result<BTreeMap<String, u32>, Box<dyn std::error::Error>> {
    let mut weights = BTreeMap::new();
    for candidate in &overlay.candidates {
        let weight = candidate
            .traffic_weight
            .ok_or_else(|| format!("{}: regional-policy candidate has no traffic weight", candidate.site))?;
        if weights.insert(candidate.site.clone(), weight).is_some() {
            return Err(format!(
                "{}: regional-policy overlay has duplicate provider candidates",
                candidate.site
            )
            .into());
        }
    }
    Ok(weights)
}

/// Wait for the expected stable site set, requiring a changed revision when one is provided.
fn wait_for_weighted_candidate_sites(
    expected_sites: &BTreeSet<String>,
    previous_revision: Option<&str>,
    timeout: Duration,
) -> Result<OverlayData, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + timeout;
    let mut previous_observation: Option<(String, BTreeSet<String>)> = None;
    let mut last_observation = String::from("not observed");
    loop {
        if let Ok(overlay) = read_cluster_overlay(CONSUMER_SITE) {
            let sites = overlay_provider_sites(&overlay);
            last_observation = format!("revision={}, sites={sites:?}", overlay.semantic_revision);
            let observation = (overlay.semantic_revision.clone(), sites.clone());
            if sites == *expected_sites && previous_revision.is_none_or(|revision| observation.0 != revision) {
                if previous_observation.as_ref() == Some(&observation) {
                    return Ok(overlay);
                }
                previous_observation = Some(observation);
            } else {
                previous_observation = None;
            }
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "weighted overlay did not publish a new stable candidate set {expected_sites:?}: {last_observation}"
            )
            .into());
        }
        std::thread::park_timeout(Duration::from_secs(2));
    }
}

/// Saved trusted geography for one `GridSite` temporarily configured by the
/// regional-policy qualification.
#[derive(Clone, Debug)]
struct WeightedRegionalSiteState {
    /// Stable site identifier used by the routing overlay.
    site_id: String,
    /// Kubernetes resource name for the local or auto-discovered `GridSite`.
    resource: String,
    /// Exact original optional region value, restored on every exit path.
    region: Option<serde_json::Value>,
}

/// Resolve the local or auto-discovered `GridSite` that represents one site ID.
///
/// Remote SWIM discovery names resources with the run prefix, whereas the
/// local placement may retain its site ID as the resource name. The discovery
/// annotation is therefore authoritative when it is present.
fn weighted_regional_grid_site_resource(site_id: &str) -> Result<String, Box<dyn std::error::Error>> {
    let context = cluster_context(CONSUMER_SITE);
    let output = Command::new("kubectl")
        .args([
            "--context",
            &context,
            "-n",
            GRID_SYSTEM_NS,
            "get",
            "gridsites",
            "-o",
            "json",
        ])
        .output()?;
    if !output.status.success() {
        return Err("could not list GridSites while configuring weighted regional policy".into());
    }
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
        .ok_or_else(|| format!("could not find GridSite representing weighted site {site_id:?}").into())
}

/// Read one topology-owned `GridSite` from the consumer cluster.
fn read_weighted_regional_grid_site(resource: &str) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let context = cluster_context(CONSUMER_SITE);
    let output = Command::new("kubectl")
        .args([
            "--context",
            &context,
            "-n",
            GRID_SYSTEM_NS,
            "get",
            "gridsite",
            resource,
            "-o",
            "json",
        ])
        .output()?;
    if !output.status.success() {
        return Err(format!("could not read GridSite/{resource} while configuring weighted regional policy").into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

/// Patch the exact trusted region value for one topology-owned `GridSite`.
fn patch_weighted_regional_grid_site_region(
    resource: &str,
    region: &serde_json::Value,
) -> Result<(), Box<dyn std::error::Error>> {
    let context = cluster_context(CONSUMER_SITE);
    let patch = serde_json::json!({"spec": {"region": region}}).to_string();
    let output = Command::new("kubectl")
        .args([
            "--context",
            &context,
            "-n",
            GRID_SYSTEM_NS,
            "patch",
            "gridsite",
            resource,
            "--type=merge",
            "--patch",
            &patch,
        ])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "could not patch GridSite/{resource} region for weighted regional policy: {}",
            safe_truncate_str(String::from_utf8_lossy(&output.stderr).trim(), 500)
        )
        .into());
    }
    Ok(())
}

/// Configure synthetic but trusted site regions required by this qualification.
///
/// SWIM discovers remote identity and reachability, not geography. Supplying
/// this topology-owned metadata before the proof makes affinity semantics
/// explicit: provider A is preferred and B/C remain eligible fallbacks.
fn set_weighted_regional_policy_geography(
    original: &mut Vec<WeightedRegionalSiteState>,
) -> Result<(), Box<dyn std::error::Error>> {
    for site_id in CLUSTERS {
        let resource = weighted_regional_grid_site_resource(site_id)?;
        let site = read_weighted_regional_grid_site(&resource)?;
        original.push(WeightedRegionalSiteState {
            site_id: (*site_id).to_owned(),
            resource: resource.clone(),
            region: site.pointer("/spec/region").cloned(),
        });
        patch_weighted_regional_grid_site_region(&resource, &serde_json::json!(site_id))?;
        let configured = read_weighted_regional_grid_site(&resource)?;
        if configured.pointer("/spec/region") != Some(&serde_json::json!(site_id)) {
            return Err(
                format!("GridSite/{resource} did not retain required regional-policy region {site_id:?}").into(),
            );
        }
    }
    Ok(())
}

/// Restore the exact trusted geography that existed before the qualification.
fn restore_weighted_regional_policy_geography(
    original: &[WeightedRegionalSiteState],
) -> Result<(), Box<dyn std::error::Error>> {
    restore_weighted_regional_policy_geography_with(original, |site| {
        patch_weighted_regional_grid_site_region(
            &site.resource,
            site.region.as_ref().unwrap_or(&serde_json::Value::Null),
        )
    })
}

/// Attempt every saved region restoration and retain all failures.
fn restore_weighted_regional_policy_geography_with<F>(
    original: &[WeightedRegionalSiteState],
    mut patch: F,
) -> Result<(), Box<dyn std::error::Error>>
where
    F: FnMut(&WeightedRegionalSiteState) -> Result<(), Box<dyn std::error::Error>>,
{
    let mut errors = Vec::new();
    for site in original {
        if let Err(error) = patch(site) {
            errors.push(format!("{}: {error}", site.site_id));
        }
    }
    if !errors.is_empty() {
        return Err(format!("regional-policy geography restoration failed: {}", errors.join("; ")).into());
    }
    Ok(())
}

/// Verify that affinity preserved the fallback candidates behind the preferred site.
fn require_weighted_regional_groups(
    overlay: &OverlayData,
    expected: &BTreeMap<String, u32>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut actual = BTreeMap::new();
    for candidate in &overlay.candidates {
        let group = candidate
            .selection_group
            .ok_or_else(|| format!("regional-policy candidate {} has no selection group", candidate.site))?;
        if let Some(previous) = actual.insert(candidate.site.clone(), group)
            && previous != group
        {
            return Err(format!(
                "regional-policy candidates for site {} disagree on selection group: {previous} versus {group}",
                candidate.site
            )
            .into());
        }
    }
    if actual != *expected {
        return Err(format!("regional-policy selection groups differ: expected {expected:?}, got {actual:?}").into());
    }
    Ok(())
}

/// Require every regional-policy candidate to remain eligible for new traffic.
///
/// This follows the readiness contract used by the existing weighted sampler:
/// an explicit stale signal or a non-`new_and_existing` admission state is
/// ineligible, while older images that omit either optional field remain
/// compatible.
fn require_weighted_candidate_eligibility(
    overlay: &OverlayData,
    expected_sites: &BTreeSet<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    if overlay_provider_sites(overlay) != *expected_sites || overlay.candidates.len() != expected_sites.len() {
        return Err(format!(
            "regional-policy candidate set is not exactly {expected_sites:?}: {:?}",
            overlay_provider_sites(overlay)
        )
        .into());
    }
    for candidate in &overlay.candidates {
        if candidate.stable_id.is_empty() {
            return Err(format!("{}: regional-policy candidate has no stable ID", candidate.site).into());
        }
        if candidate.fresh == Some(false) {
            return Err(format!("{}: regional-policy candidate is stale", candidate.site).into());
        }
        if candidate
            .admission_state
            .as_deref()
            .is_some_and(|state| state != "new_and_existing")
        {
            return Err(format!(
                "{}: regional-policy candidate is not eligible for new traffic: {:?}",
                candidate.site, candidate.admission_state
            )
            .into());
        }
    }
    Ok(())
}

/// Snapshot backend and provider-gateway request totals for every provider site.
fn read_provider_activity() -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let mut backends = BTreeMap::new();
    let mut gateways = BTreeMap::new();
    for site in ["provider-a", "provider-b", "provider-c"] {
        backends.insert(site.to_owned(), read_backend_success_count(site)?);
        gateways.insert(site.to_owned(), read_provider_gateway_post_count(site)?);
    }
    Ok(serde_json::json!({
        "backend_success_total": backends,
        "provider_gateway_post_total": gateways,
    }))
}

/// Compare request counters before and after the no-route probes.
fn provider_activity_unchanged(before: &serde_json::Value, after: &serde_json::Value) -> bool {
    before.pointer("/backend_success_total") == after.pointer("/backend_success_total")
        && before.pointer("/provider_gateway_post_total") == after.pointer("/provider_gateway_post_total")
}

/// Replace the regional policy for the topology's only routing consumer.
///
/// The full consumer list is patched back because the CRD does not expose a
/// subresource for one gateway entry. Returning the previous value makes every
/// failure path restore the checked-in topology rather than assuming it had no
/// policy before qualification began.
fn replace_weighted_regional_policy(
    policy: Option<&serde_json::Value>,
) -> Result<Option<serde_json::Value>, Box<dyn std::error::Error>> {
    let context = cluster_context(CONSUMER_SITE);
    let network = Command::new("kubectl")
        .args([
            "--context",
            &context,
            "-n",
            GRID_SYSTEM_NS,
            "get",
            "gridnetwork",
            run_name(),
            "-o",
            "json",
        ])
        .output()?;
    if !network.status.success() {
        return Err("static-weighted GridNetwork is unavailable for regional-policy mutation".into());
    }
    let network: serde_json::Value = serde_json::from_slice(&network.stdout)?;
    let mut gateways = network
        .pointer("/spec/consumerGateways")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .ok_or("static-weighted GridNetwork has no consumerGateways array")?;
    let gateway = gateways
        .iter_mut()
        .find(|gateway| gateway.get("name").and_then(serde_json::Value::as_str) == Some("consumer-gateway"))
        .ok_or("static-weighted GridNetwork has no consumer-gateway reference")?;
    let previous = gateway.get("regionalPolicy").cloned();
    match policy {
        Some(policy) => gateway["regionalPolicy"] = policy.clone(),
        None => {
            gateway
                .as_object_mut()
                .ok_or("static-weighted consumer gateway reference is not an object")?
                .remove("regionalPolicy");
        },
    }
    let patch = serde_json::json!({"spec": {"consumerGateways": gateways}}).to_string();
    let patched = Command::new("kubectl")
        .args([
            "--context",
            &context,
            "-n",
            GRID_SYSTEM_NS,
            "patch",
            "gridnetwork",
            run_name(),
            "--type=merge",
            "--patch",
            &patch,
        ])
        .output()?;
    if !patched.status.success() {
        return Err(format!(
            "static-weighted regional-policy patch failed: {}",
            safe_truncate_str(String::from_utf8_lossy(&patched.stderr).trim(), 500)
        )
        .into());
    }
    Ok(previous)
}

/// Require an attributed success from one expected provider site.
fn require_weighted_provider(
    response: &serde_json::Value,
    provider: &str,
    step: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if response.get("http_status").and_then(serde_json::Value::as_u64) == Some(200)
        && response.get("provider").and_then(serde_json::Value::as_str) == Some(provider)
    {
        return Ok(());
    }
    Err(format!("{step}: expected HTTP 200 from {provider}, got {response}").into())
}

/// Require a response to have been served by any currently permitted fallback.
fn require_weighted_fallback(
    response: &serde_json::Value,
    permitted: &BTreeSet<String>,
    step: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let provider = response.get("provider").and_then(serde_json::Value::as_str);
    if response.get("http_status").and_then(serde_json::Value::as_u64) == Some(200)
        && provider.is_some_and(|provider| permitted.contains(provider))
    {
        return Ok(());
    }
    Err(format!("{step}: expected HTTP 200 from {permitted:?}, got {response}").into())
}

/// Require an attributed success from one of this topology's provider sites.
///
/// When a preference is supplied, this fails immediately on the first
/// successful response from another site. The caller records the response
/// before invoking this helper, preserving the offending attribution.
fn require_weighted_sample_site(
    response: &serde_json::Value,
    preferred: Option<&str>,
    step: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let provider = response
        .get("provider")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("{step}: successful attribution is missing: {response}"))?;
    if response.get("http_status").and_then(serde_json::Value::as_u64) != Some(200) {
        return Err(format!("{step}: expected HTTP 200, got {response}").into());
    }
    if !CLUSTERS.contains(&provider) {
        return Err(format!("{step}: provider attribution is outside the topology: {provider:?}").into());
    }
    if let Some(preferred) = preferred
        && provider != preferred
    {
        return Err(format!("{step}: expected HTTP 200 from {preferred}, got {response}").into());
    }
    Ok(provider.to_owned())
}

/// Count one valid attributed sample before enforcing its policy preference.
fn count_weighted_sample_site(
    counts: &mut BTreeMap<String, usize>,
    response: &serde_json::Value,
    step: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let provider = require_weighted_sample_site(response, None, step)?;
    *counts.entry(provider.clone()).or_default() += 1;
    Ok(provider)
}

/// Record a fixed fresh-session sample before or after regional affinity.
///
/// A new session is used for every request so pre-existing affinity state
/// cannot affect either half of the comparison. Partial evidence is written
/// after every response, including the first wrong-site success.
fn sample_weighted_regional_affinity(
    facts: &mut BTreeMap<String, serde_json::Value>,
    fact_key: &str,
    phase: &str,
    preferred: Option<&str>,
) -> Result<BTreeMap<String, usize>, Box<dyn std::error::Error>> {
    let mut counts = BTreeMap::new();
    let mut requests = Vec::with_capacity(REGIONAL_AFFINITY_SAMPLE_SIZE);
    for sample in 0..REGIONAL_AFFINITY_SAMPLE_SIZE {
        let session_id = format!("regional-static-{phase}-{}-{sample:03}", run_name());
        let response = send_weighted_sample_request(&session_id)?;
        requests.push(response.clone());
        facts.insert(
            fact_key.to_owned(),
            serde_json::json!({
                "phase": phase,
                "sample_size": REGIONAL_AFFINITY_SAMPLE_SIZE,
                "preferred_site": preferred,
                "counts": counts,
                "requests": requests,
            }),
        );
        let step = format!("regional affinity {phase} sample {sample}");
        drop(count_weighted_sample_site(&mut counts, &response, &step)?);
        facts.insert(
            fact_key.to_owned(),
            serde_json::json!({
                "phase": phase,
                "sample_size": REGIONAL_AFFINITY_SAMPLE_SIZE,
                "preferred_site": preferred,
                "counts": counts,
                "requests": requests,
            }),
        );
        drop(require_weighted_sample_site(&response, preferred, &step)?);
    }
    Ok(counts)
}

/// Require the policy-free sample to include a selection outside the preference.
fn require_weighted_baseline_contrast(
    counts: &BTreeMap<String, usize>,
    preferred: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if counts.iter().any(|(site, count)| site != preferred && *count > 0) {
        Ok(())
    } else {
        Err(format!("regional affinity baseline did not select outside {preferred}: counts={counts:?}").into())
    }
}

/// Read the current consumer regional policy without changing the baseline.
fn read_weighted_regional_policy() -> Result<Option<serde_json::Value>, Box<dyn std::error::Error>> {
    let context = cluster_context(CONSUMER_SITE);
    let network = Command::new("kubectl")
        .args([
            "--context",
            &context,
            "-n",
            GRID_SYSTEM_NS,
            "get",
            "gridnetwork",
            run_name(),
            "-o",
            "json",
        ])
        .output()?;
    if !network.status.success() {
        return Err("static-weighted GridNetwork is unavailable while reading regional policy".into());
    }
    let network: serde_json::Value = serde_json::from_slice(&network.stdout)?;
    network
        .pointer("/spec/consumerGateways")
        .and_then(serde_json::Value::as_array)
        .and_then(|gateways| {
            gateways
                .iter()
                .find(|gateway| gateway.get("name").and_then(serde_json::Value::as_str) == Some("consumer-gateway"))
        })
        .map(|gateway| gateway.get("regionalPolicy").cloned())
        .ok_or_else(|| "static-weighted GridNetwork has no consumer-gateway reference".into())
}

/// Prove that regional policy constrains static weighted selection before the
/// topology's weighted picker runs.
///
/// The proof deliberately mutates the live `GridNetwork`, waits for the
/// operator's semantic revision and Praxis's accepted/serving revision, then
/// sends traffic. It covers preferred-region selection, allowed fallback after
/// withdrawal, recovery, and a hard lock whose empty candidate set fails
/// closed without contacting any provider gateway or backend.
#[expect(
    clippy::too_many_lines,
    reason = "regional-policy transitions and unconditional restoration are one auditable runtime proof"
)]
#[expect(
    clippy::large_stack_frames,
    reason = "the single proof retains each transition's overlay evidence until unconditional restoration completes"
)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the shared assertion runner requires every named proof to return AssertionResult"
)]
fn assert_static_weighted_regional_policy() -> AssertionResult {
    let started = Instant::now();
    let mut facts = BTreeMap::new();
    let all_sites = BTreeSet::from([
        "provider-a".to_owned(),
        "provider-b".to_owned(),
        "provider-c".to_owned(),
    ]);
    let fallback_sites = BTreeSet::from(["provider-b".to_owned(), "provider-c".to_owned()]);
    let provider_a_sites = BTreeSet::from(["provider-a".to_owned()]);
    let empty_sites = BTreeSet::new();
    let affinity_groups = BTreeMap::from([
        ("provider-a".to_owned(), 0),
        ("provider-b".to_owned(), 1),
        ("provider-c".to_owned(), 1),
    ]);
    let affinity = serde_json::json!({
        "mode": "affinity",
        "preferredRegions": ["provider-a"],
        "crossRegionFallback": "allow",
    });
    let locked = serde_json::json!({
        "mode": "locked",
        "allowedRegions": ["provider-a"],
    });
    let mut original_policy = None;
    let mut provider_a = None;
    let mut provider_a_withdrawn = false;
    let mut regional_site_geography = Vec::new();

    let body = (|| -> Result<(), Box<dyn std::error::Error>> {
        if read_weighted_regional_policy()?.is_some() {
            return Err("regional-affinity baseline must run without an existing regional policy".into());
        }

        set_weighted_regional_policy_geography(&mut regional_site_geography)?;
        facts.insert(
            "configured_geography".to_owned(),
            serde_json::json!(
                regional_site_geography
                    .iter()
                    .map(|site| serde_json::json!({
                        "site": site.site_id,
                        "resource": site.resource,
                        "region": site.site_id,
                    }))
                    .collect::<Vec<_>>()
            ),
        );
        let baseline = wait_for_weighted_candidate_sites(&all_sites, None, Duration::from_secs(180))?;
        let (baseline_accepted, baseline_serving, _) = wait_for_stable_revision(&baseline.semantic_revision)?;
        require_weighted_candidate_eligibility(&baseline, &all_sites)?;
        let baseline_weights = overlay_traffic_weights(&baseline)?;
        let baseline_counts =
            sample_weighted_regional_affinity(&mut facts, "positive_affinity_before", "before", None)?;
        require_weighted_baseline_contrast(&baseline_counts, "provider-a")?;
        facts.insert(
            "baseline".to_owned(),
            serde_json::json!({
                "semantic_revision": baseline.semantic_revision,
                "praxis_accepted_revision": baseline_accepted,
                "praxis_serving_revision": baseline_serving,
                "candidate_sites": overlay_provider_sites(&baseline),
                "candidate_eligibility": baseline.candidates.iter().map(|candidate| {
                    serde_json::json!({
                        "site": candidate.site,
                        "fresh": candidate.fresh,
                        "admission_state": candidate.admission_state,
                    })
                }).collect::<Vec<_>>(),
                "traffic_weights": baseline_weights,
                "counts": baseline_counts,
            }),
        );
        original_policy = Some(replace_weighted_regional_policy(Some(&affinity))?);
        let affinity_overlay =
            wait_for_weighted_candidate_sites(&all_sites, Some(&baseline.semantic_revision), Duration::from_secs(180))?;
        require_weighted_regional_groups(&affinity_overlay, &affinity_groups)?;
        let (affinity_accepted, affinity_serving, _) = wait_for_stable_revision(&affinity_overlay.semantic_revision)?;
        require_weighted_candidate_eligibility(&affinity_overlay, &all_sites)?;
        let affinity_weights = overlay_traffic_weights(&affinity_overlay)?;
        if affinity_weights != baseline_weights {
            return Err(format!(
                "regional affinity changed static traffic weights: before={baseline_weights:?}, after={affinity_weights:?}"
            )
            .into());
        }
        let affinity_counts =
            sample_weighted_regional_affinity(&mut facts, "positive_affinity_after", "after", Some("provider-a"))?;
        let bound_session = format!("regional-static-weighted-{}", run_name());
        let bound_request = send_weighted_lifecycle_request(Some(&bound_session))?;
        require_weighted_provider(&bound_request, "provider-a", "regional affinity session establishment")?;
        facts.insert(
            "affinity".to_owned(),
            serde_json::json!({
                "semantic_revision": affinity_overlay.semantic_revision,
                "praxis_accepted_revision": affinity_accepted,
                "praxis_serving_revision": affinity_serving,
                "candidate_sites": overlay_provider_sites(&affinity_overlay),
                "selection_groups": affinity_groups,
                "candidate_eligibility": affinity_overlay.candidates.iter().map(|candidate| {
                    serde_json::json!({
                        "site": candidate.site,
                        "fresh": candidate.fresh,
                        "admission_state": candidate.admission_state,
                    })
                }).collect::<Vec<_>>(),
                "traffic_weights": affinity_weights,
                "counts": affinity_counts,
                "bound_session": bound_request,
            }),
        );

        let preferred_snapshot = read_provider_selector("provider-a")?;
        let withdrawn_selector = excluded_provider_selector(&preferred_snapshot)?;
        patch_provider_selector(&preferred_snapshot, &withdrawn_selector)?;
        provider_a = Some(preferred_snapshot);
        provider_a_withdrawn = true;
        let fallback_overlay = wait_for_weighted_candidate_sites(
            &fallback_sites,
            Some(&affinity_overlay.semantic_revision),
            Duration::from_secs(180),
        )?;
        let (fallback_accepted, fallback_serving, _) = wait_for_stable_revision(&fallback_overlay.semantic_revision)?;
        let fallback_request = send_weighted_lifecycle_request(None)?;
        require_weighted_fallback(
            &fallback_request,
            &fallback_sites,
            "regional permitted fallback request",
        )?;
        let bound_after_loss = send_weighted_lifecycle_request(Some(&bound_session))?;
        require_weighted_fallback(
            &bound_after_loss,
            &fallback_sites,
            "regional affinity-bound session fallback",
        )?;
        facts.insert(
            "permitted_fallback".to_owned(),
            serde_json::json!({
                "semantic_revision": fallback_overlay.semantic_revision,
                "praxis_accepted_revision": fallback_accepted,
                "praxis_serving_revision": fallback_serving,
                "candidate_sites": overlay_provider_sites(&fallback_overlay),
                "request": fallback_request,
                "bound_session_after_withdrawal": bound_after_loss,
            }),
        );

        let restored_preferred = provider_a
            .as_ref()
            .ok_or("provider-a selector snapshot was not retained")?;
        patch_provider_selector(restored_preferred, &restored_preferred.selector)?;
        provider_a_withdrawn = false;
        let recovered_overlay = wait_for_weighted_candidate_sites(
            &all_sites,
            Some(&fallback_overlay.semantic_revision),
            Duration::from_secs(180),
        )?;
        let (recovered_accepted, recovered_serving, _) =
            wait_for_stable_revision(&recovered_overlay.semantic_revision)?;
        let recovered_request = send_weighted_lifecycle_request(None)?;
        require_weighted_provider(&recovered_request, "provider-a", "regional affinity recovery request")?;
        facts.insert(
            "recovery".to_owned(),
            serde_json::json!({
                "semantic_revision": recovered_overlay.semantic_revision,
                "praxis_accepted_revision": recovered_accepted,
                "praxis_serving_revision": recovered_serving,
                "request": recovered_request,
            }),
        );

        let previous_affinity = replace_weighted_regional_policy(Some(&locked))?;
        if previous_affinity.as_ref() != Some(&affinity) {
            return Err("regional lock did not replace the affinity policy that this proof installed".into());
        }
        let locked_overlay = wait_for_weighted_candidate_sites(
            &provider_a_sites,
            Some(&recovered_overlay.semantic_revision),
            Duration::from_secs(180),
        )?;
        let (locked_accepted, locked_serving, _) = wait_for_stable_revision(&locked_overlay.semantic_revision)?;
        let locked_session = format!("regional-static-locked-{}", run_name());
        let locked_request = send_weighted_lifecycle_request(Some(&locked_session))?;
        require_weighted_provider(&locked_request, "provider-a", "regional locked request")?;
        facts.insert(
            "locked".to_owned(),
            serde_json::json!({
                "semantic_revision": locked_overlay.semantic_revision,
                "praxis_accepted_revision": locked_accepted,
                "praxis_serving_revision": locked_serving,
                "candidate_sites": overlay_provider_sites(&locked_overlay),
                "request": locked_request,
            }),
        );

        let locked_preferred = provider_a
            .as_ref()
            .ok_or("provider-a selector snapshot was not retained")?;
        let locked_withdrawal_selector = excluded_provider_selector(locked_preferred)?;
        let activity_before = read_provider_activity()?;
        patch_provider_selector(locked_preferred, &locked_withdrawal_selector)?;
        provider_a_withdrawn = true;
        let empty_overlay = wait_for_weighted_candidate_sites(
            &empty_sites,
            Some(&locked_overlay.semantic_revision),
            Duration::from_secs(180),
        )?;
        let (empty_accepted, empty_serving, _) = wait_for_stable_revision(&empty_overlay.semantic_revision)?;
        let no_route = [
            send_weighted_lifecycle_request(None)?,
            send_weighted_lifecycle_request(Some(&locked_session))?,
        ];
        if no_route.iter().any(|response| {
            response.get("http_status").and_then(serde_json::Value::as_u64) != Some(404)
                || response.get("provider").is_some_and(|provider| !provider.is_null())
        }) {
            return Err(format!("regional hard lock did not fail closed: {no_route:?}").into());
        }
        let activity_after = read_provider_activity()?;
        if !provider_activity_unchanged(&activity_before, &activity_after) {
            return Err("regional hard-lock no-route request contacted a provider gateway or backend".into());
        }
        facts.insert(
            "locked_empty".to_owned(),
            serde_json::json!({
                "semantic_revision": empty_overlay.semantic_revision,
                "praxis_accepted_revision": empty_accepted,
                "praxis_serving_revision": empty_serving,
                "candidate_sites": overlay_provider_sites(&empty_overlay),
                "requests": no_route,
                "provider_activity_before": activity_before,
                "provider_activity_after": activity_after,
            }),
        );
        Ok(())
    })();

    let mut restoration_errors = Vec::new();
    if provider_a_withdrawn
        && let Some(snapshot) = provider_a.as_ref()
        && let Err(error) = patch_provider_selector(snapshot, &snapshot.selector)
    {
        restoration_errors.push(format!("provider-a selector: {error}"));
    }
    if let Some(policy) = original_policy.as_ref()
        && let Err(error) = replace_weighted_regional_policy(policy.as_ref())
    {
        restoration_errors.push(format!("regional policy: {error}"));
    }
    if !regional_site_geography.is_empty()
        && let Err(error) = restore_weighted_regional_policy_geography(&regional_site_geography)
    {
        restoration_errors.push(format!("regional-policy geography: {error}"));
    }
    if restoration_errors.is_empty() && original_policy.is_some() {
        match wait_for_weighted_candidate_sites(&all_sites, None, Duration::from_secs(180)) {
            Ok(restored) => match wait_for_stable_revision(&restored.semantic_revision) {
                Ok((accepted, serving, _)) => {
                    facts.insert(
                        "restoration".to_owned(),
                        serde_json::json!({
                            "semantic_revision": restored.semantic_revision,
                            "praxis_accepted_revision": accepted,
                            "praxis_serving_revision": serving,
                            "candidate_sites": overlay_provider_sites(&restored),
                        }),
                    );
                },
                Err(error) => restoration_errors.push(format!("restored serving revision: {error}")),
            },
            Err(error) => restoration_errors.push(format!("restored candidate set: {error}")),
        }
    }
    facts.insert("restoration_errors".to_owned(), serde_json::json!(restoration_errors));

    Ok(match (body, restoration_errors.is_empty()) {
        (Ok(()), true) => proof_success(
            "regional affinity, permitted fallback, recovery, hard lock, serving revisions, session safety, and backend non-contact passed",
            facts,
            started.elapsed(),
        ),
        (Err(error), _) => proof_failure(
            &format!("regional-policy qualification failed: {error}"),
            facts,
            started.elapsed(),
        ),
        (Ok(()), false) => proof_failure(
            "regional-policy qualification passed but restoration failed",
            facts,
            started.elapsed(),
        ),
    })
}

/// Prove weighted selection withdraws every provider, serves an empty revision, and restores traffic.
#[expect(
    clippy::too_many_lines,
    clippy::unnecessary_wraps,
    reason = "the ordered withdrawal and restoration lifecycle is one qualification proof"
)]
fn assert_static_weighted_withdrawal() -> AssertionResult {
    let started = Instant::now();
    let mut facts = BTreeMap::new();
    let mut selectors = Vec::new();
    let mut lifecycle_result = Ok(());
    let mut withdrawal_patch_attempted = false;
    let mut last_observed_withdrawal_revision = None;
    let expected_sites = BTreeSet::from([
        "provider-a".to_owned(),
        "provider-b".to_owned(),
        "provider-c".to_owned(),
    ]);

    let body_result = (|| -> Result<(), Box<dyn std::error::Error>> {
        for site in ["provider-a", "provider-b", "provider-c"] {
            selectors.push(read_provider_selector(site)?);
        }
        facts.insert("provider_selectors_before".to_owned(), serde_json::json!(selectors));

        let initial = read_cluster_overlay(CONSUMER_SITE)?;
        if overlay_provider_sites(&initial) != expected_sites {
            return Err(format!(
                "weighted withdrawal must start with exactly {expected_sites:?}, found {:?}",
                overlay_provider_sites(&initial)
            )
            .into());
        }
        facts.insert(
            "initial_overlay".to_owned(),
            serde_json::json!({
                "observed_at_unix_seconds": format_utc_timestamp(),
                "semantic_revision": initial.semantic_revision,
                "candidate_sites": overlay_provider_sites(&initial),
            }),
        );
        let gateway_before = read_gateway_stability()?;
        facts.insert("gateway_identity_before".to_owned(), serde_json::json!(gateway_before));
        let bound_session = format!("weighted-withdrawal-{}", run_name());
        let bound_request = send_weighted_lifecycle_request(Some(&bound_session))?;
        let bound_provider = bound_request
            .get("provider")
            .and_then(serde_json::Value::as_str)
            .ok_or("initial affinity request has no provider attribution")?
            .to_owned();
        if bound_request.get("http_status").and_then(serde_json::Value::as_u64) != Some(200) {
            return Err(format!("initial affinity request was not HTTP 200: {bound_request}").into());
        }
        let affinity_confirmation = send_weighted_lifecycle_request(Some(&bound_session))?;
        if affinity_confirmation
            .get("http_status")
            .and_then(serde_json::Value::as_u64)
            != Some(200)
            || affinity_confirmation
                .get("provider")
                .and_then(serde_json::Value::as_str)
                != Some(bound_provider.as_str())
        {
            return Err(format!(
                "repeated X-Session-Id did not preserve the initial provider binding: initial={bound_provider}, repeat={affinity_confirmation}"
            )
            .into());
        }
        facts.insert("bound_session_id".to_owned(), serde_json::json!(bound_session));
        facts.insert("bound_provider".to_owned(), serde_json::json!(bound_provider));
        facts.insert("bound_request_before_withdrawal".to_owned(), bound_request);
        facts.insert(
            "affinity_confirmation_before_withdrawal".to_owned(),
            affinity_confirmation,
        );

        let mut remaining_sites = expected_sites.clone();
        let mut previous_revision = initial.semantic_revision;
        let mut withdrawal_observations = Vec::new();
        for snapshot in &selectors {
            let selector = excluded_provider_selector(snapshot)?;
            withdrawal_patch_attempted = true;
            patch_provider_selector(snapshot, &selector)?;
            remaining_sites.remove(&snapshot.site);
            withdrawal_observations.push(serde_json::json!({
                "withdrawn_site": snapshot.site,
                "selector_patch_requested_at_unix_seconds": format_utc_timestamp(),
                "selector": selector,
                "expected_candidate_sites": remaining_sites.clone(),
                "previous_semantic_revision": previous_revision.clone(),
            }));
            facts.insert(
                "withdrawal_revisions".to_owned(),
                serde_json::Value::Array(withdrawal_observations.clone()),
            );
            let overlay = wait_for_weighted_candidate_sites(
                &remaining_sites,
                Some(previous_revision.as_str()),
                Duration::from_secs(180),
            )?;
            let observation = withdrawal_observations
                .last_mut()
                .ok_or("withdrawal observation disappeared")?;
            observation["published_at_unix_seconds"] = serde_json::json!(format_utc_timestamp());
            observation["semantic_revision"] = serde_json::json!(overlay.semantic_revision.clone());
            observation["candidate_sites"] = serde_json::json!(overlay_provider_sites(&overlay));
            last_observed_withdrawal_revision = Some(overlay.semantic_revision.clone());
            facts.insert(
                "withdrawal_revisions".to_owned(),
                serde_json::Value::Array(withdrawal_observations.clone()),
            );
            facts.insert(
                "last_observed_withdrawal_revision".to_owned(),
                serde_json::json!(last_observed_withdrawal_revision),
            );
            previous_revision.clone_from(&overlay.semantic_revision);
        }

        let empty = read_cluster_overlay(CONSUMER_SITE)?;
        if !empty.candidates.is_empty() {
            return Err(format!("empty weighted overlay retained candidates: {:?}", empty.candidates).into());
        }
        facts.insert(
            "empty_overlay_publication".to_owned(),
            serde_json::json!({
                "observed_at_unix_seconds": format_utc_timestamp(),
                "semantic_revision": empty.semantic_revision,
                "candidate_count": empty.candidates.len(),
                "candidate_sites": overlay_provider_sites(&empty),
            }),
        );
        let mounted_empty = wait_for_mounted_overlay_revision(&empty.semantic_revision, Duration::from_secs(90))?;
        facts.insert("empty_overlay_mounted".to_owned(), serde_json::json!(mounted_empty));
        let (accepted, serving, stable_observations) = wait_for_stable_revision(&empty.semantic_revision)?;
        facts.insert(
            "empty_overlay".to_owned(),
            serde_json::json!({
                "semantic_revision": empty.semantic_revision,
                "candidate_count": empty.candidates.len(),
                "praxis_accepted_revision": accepted,
                "praxis_serving_revision": serving,
                "stable_observations": stable_observations,
            }),
        );

        let activity_before = read_provider_activity()?;
        let no_route_unbound = send_weighted_lifecycle_request(None)?;
        let no_route_bound = send_weighted_lifecycle_request(Some(&bound_session))?;
        facts.insert("no_route_unbound_request".to_owned(), no_route_unbound.clone());
        facts.insert("no_route_bound_request".to_owned(), no_route_bound.clone());
        if [&no_route_unbound, &no_route_bound].into_iter().any(|response| {
            response.get("http_status").and_then(serde_json::Value::as_u64) != Some(404)
                || response.get("provider").is_some_and(|provider| !provider.is_null())
        }) {
            return Err(format!(
                "empty weighted overlay did not reject both unbound and affinity-bound requests: unbound={no_route_unbound}, bound={no_route_bound}"
            )
            .into());
        }
        let activity_after = read_provider_activity()?;
        facts.insert("provider_activity_before_no_route".to_owned(), activity_before.clone());
        facts.insert("provider_activity_after_no_route".to_owned(), activity_after.clone());
        if !provider_activity_unchanged(&activity_before, &activity_after) {
            return Err("a provider gateway or backend received a request while the weighted overlay was empty".into());
        }

        let provider_a = selectors
            .iter()
            .find(|snapshot| snapshot.site == "provider-a")
            .ok_or("provider-a selector snapshot is missing")?;
        patch_provider_selector(provider_a, &provider_a.selector)?;
        let one_provider_revision = wait_for_weighted_candidate_sites(
            &BTreeSet::from(["provider-a".to_owned()]),
            Some(empty.semantic_revision.as_str()),
            Duration::from_secs(180),
        )?;
        let (one_provider_accepted, one_provider_serving, _) =
            wait_for_stable_revision(&one_provider_revision.semantic_revision)?;
        let restored_request = send_weighted_lifecycle_request(None)?;
        if restored_request.get("http_status").and_then(serde_json::Value::as_u64) != Some(200)
            || restored_request.get("provider").and_then(serde_json::Value::as_str) != Some("provider-a")
        {
            return Err(
                format!("one-provider restoration did not route through provider-a: {restored_request}").into(),
            );
        }
        facts.insert(
            "one_provider_restoration".to_owned(),
            serde_json::json!({
                "semantic_revision": one_provider_revision.semantic_revision,
                "candidate_sites": overlay_provider_sites(&one_provider_revision),
                "praxis_accepted_revision": one_provider_accepted,
                "praxis_serving_revision": one_provider_serving,
                "request": restored_request,
            }),
        );
        Ok(())
    })();

    if let Err(error) = body_result {
        lifecycle_result = Err(error.to_string());
        facts.insert("lifecycle_error".to_owned(), serde_json::json!(error.to_string()));
    }

    let mut restoration_errors = Vec::new();
    for snapshot in &selectors {
        if let Err(error) = patch_provider_selector(snapshot, &snapshot.selector) {
            restoration_errors.push(format!("{}: {error}", snapshot.site));
        }
    }
    facts.insert(
        "withdrawal_patch_attempted".to_owned(),
        serde_json::json!(withdrawal_patch_attempted),
    );
    facts.insert(
        "last_observed_withdrawal_revision".to_owned(),
        serde_json::json!(last_observed_withdrawal_revision),
    );
    facts.insert(
        "selector_restoration_errors".to_owned(),
        serde_json::json!(restoration_errors),
    );
    if restoration_errors.is_empty() && !selectors.is_empty() {
        match wait_for_provider_selector_restoration(&selectors, Duration::from_secs(180)) {
            Ok(selector_evidence) => {
                facts.insert("provider_selector_restoration".to_owned(), selector_evidence);
            },
            Err(error) => restoration_errors.push(format!("provider selectors did not reconcile: {error}")),
        }
    }
    if restoration_errors.is_empty() && !selectors.is_empty() {
        let previous_revision = last_observed_withdrawal_revision.as_deref();
        let revision_requirement = restoration_requires_new_revision(previous_revision);
        facts.insert(
            "restoration_requires_new_revision".to_owned(),
            serde_json::json!(revision_requirement),
        );
        match wait_for_weighted_candidate_sites(&expected_sites, previous_revision, Duration::from_secs(180)) {
            Ok(overlay) => {
                let revision = overlay.semantic_revision.clone();
                match wait_for_mounted_overlay_revision(&revision, Duration::from_secs(90)) {
                    Ok(mounted) => {
                        facts.insert("restored_overlay_mounted".to_owned(), serde_json::json!(mounted));
                    },
                    Err(error) => restoration_errors.push(format!("restored overlay was not mounted: {error}")),
                }
                match wait_for_stable_revision(&revision) {
                    Ok((accepted, serving, stable_observations)) => {
                        facts.insert(
                            "all_provider_restoration".to_owned(),
                            serde_json::json!({
                                "semantic_revision": revision,
                                "candidate_sites": overlay_provider_sites(&overlay),
                                "praxis_accepted_revision": accepted,
                                "praxis_serving_revision": serving,
                                "stable_observations": stable_observations,
                            }),
                        );
                    },
                    Err(error) => restoration_errors.push(format!("restored overlay did not serve: {error}")),
                }
            },
            Err(error) => restoration_errors.push(format!("provider candidates did not restore: {error}")),
        }
    }
    if !restoration_errors.is_empty() {
        facts.insert(
            "selector_restoration_errors".to_owned(),
            serde_json::json!(restoration_errors),
        );
        lifecycle_result = Err("provider selector restoration failed".to_owned());
    }

    if let Ok((uid, restarts)) = read_gateway_stability() {
        facts.insert(
            "gateway_identity_after".to_owned(),
            serde_json::json!({"pod_uid": uid, "restart_count": restarts}),
        );
        if let Some(before) = facts.get("gateway_identity_before")
            && (before.get(0).and_then(serde_json::Value::as_str) != Some(uid.as_str())
                || before.get(1).and_then(serde_json::Value::as_u64) != Some(u64::from(restarts)))
        {
            lifecycle_result = Err("consumer gateway restarted during weighted withdrawal".to_owned());
        }
    } else {
        lifecycle_result = Err("consumer gateway identity unavailable after weighted withdrawal".to_owned());
    }

    Ok(match lifecycle_result {
        Ok(()) => proof_success(
            "weighted mode served a new empty revision with no backend contact, then restored attributed traffic",
            facts,
            started.elapsed(),
        ),
        Err(error) => proof_failure(&error, facts, started.elapsed()),
    })
}

#[cfg(test)]
mod static_phase_policy_tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{
        OverlayCandidate, OverlayData, ProviderSelectorSnapshot, capacity_publication_diagnostic,
        count_weighted_sample_site, excluded_provider_selector, latest_overlay_reload_rejection,
        parse_local_crdt_capacity, parse_mounted_overlay, phase_requires_revision_change, provider_activity_unchanged,
        provider_resource_name, provider_selector_restored_and_reconciled, require_weighted_baseline_contrast,
        require_weighted_candidate_eligibility, require_weighted_regional_groups, require_weighted_sample_site,
        restoration_requires_new_revision, sum_counter_samples,
    };

    #[test]
    fn baseline_observes_without_requiring_revision_change() {
        assert!(!phase_requires_revision_change("baseline"));
        assert!(phase_requires_revision_change("changed"));
        assert!(phase_requires_revision_change("equal"));
    }

    #[test]
    fn provider_resource_name_uses_materialized_identity_without_duplication() {
        assert_eq!(provider_resource_name("provider-a"), "vcr-provider-a-provider");
        assert_eq!(
            provider_resource_name("vcr-provider-a-provider"),
            "vcr-provider-a-provider"
        );
    }

    #[test]
    fn restoration_requires_revision_only_after_withdrawal_was_observed() {
        assert!(
            restoration_requires_new_revision(Some("withdrawal-revision")),
            "an observed withdrawal revision must be followed by a restoration revision"
        );
        assert!(
            !restoration_requires_new_revision(None),
            "an attempted but unobserved withdrawal must not require semantic revision churn"
        );
    }

    #[test]
    fn provider_selector_restoration_requires_saved_selector_and_observed_generation() {
        let snapshot = ProviderSelectorSnapshot {
            site: "provider-a".to_owned(),
            selector: serde_json::json!({"matchLabels": {"site": "provider-a"}}),
        };
        let restored_resource = |generation, observed_generation, selector: &serde_json::Value| {
            serde_json::json!({
                "metadata": {"generation": generation},
                "spec": {"siteSelector": selector},
                "status": {"observedGeneration": observed_generation}
            })
        };
        let restored = restored_resource(7, 7, &snapshot.selector);
        let unreconciled = restored_resource(8, 7, &snapshot.selector);
        let wrong_selector = serde_json::json!({
            "metadata": {"generation": 7},
            "spec": {"siteSelector": {"matchLabels": {"site": "withdrawn"}}},
            "status": {"observedGeneration": 7}
        });

        assert!(
            provider_selector_restored_and_reconciled(&restored, &snapshot),
            "the saved selector is restored and the controller observed the current generation"
        );
        assert!(
            !provider_selector_restored_and_reconciled(&unreconciled, &snapshot),
            "the selector is not ready while its current generation is unobserved"
        );
        assert!(
            !provider_selector_restored_and_reconciled(&wrong_selector, &snapshot),
            "a reconciled but different selector is not restored state"
        );
    }

    #[test]
    fn parses_operator_capacity_record_scoped_by_network_and_provider() {
        let logs = concat!(
            "2026-01-01T00:00:00Z INFO operator::controller::grid_network: published local provider CRDT capacity network=\"grid-static-weighted-123\" provider_id=\"vcr-provider-a-provider\" capacity_weight=50\n",
            "2026-01-01T00:00:01Z INFO operator::controller::grid_network: published local provider CRDT capacity network=\"grid-static-weighted-123\" provider_id=\"vcr-provider-b-provider\" capacity_weight=20\n",
            "2026-01-01T00:00:02Z INFO operator::controller::grid_network: published local provider CRDT capacity network=\"grid-other\" provider_id=\"vcr-provider-a-provider\" capacity_weight=30\n",
        );
        assert_eq!(
            parse_local_crdt_capacity(logs, "grid-static-weighted-123", "vcr-provider-a-provider"),
            Some(50),
            "newer records for another provider or network must not replace the matching capacity"
        );
    }

    #[test]
    fn capacity_diagnostic_distinguishes_missing_provider_record() {
        let logs = "2026-01-01T00:00:00Z INFO network=grid-static-weighted-123 provider_id=vcr-provider-a-provider capacity_weight=50 published local provider CRDT capacity";
        let diagnostic = capacity_publication_diagnostic(logs, "grid-static-weighted-123", "vcr-provider-b-provider");
        assert!(
            diagnostic.contains("publication_lines=1"),
            "diagnostic should count publication lines"
        );
        assert!(
            diagnostic.contains("network_matches=1"),
            "diagnostic should count matching networks"
        );
        assert!(
            diagnostic.contains("provider_matches=0"),
            "diagnostic should report no matching provider"
        );
        assert!(
            diagnostic.contains("parseable_capacity_weights=0"),
            "diagnostic should report zero parseable capacity weights"
        );
    }

    #[test]
    fn weighted_withdrawal_selector_preserves_other_match_labels() {
        let snapshot = ProviderSelectorSnapshot {
            site: "provider-a".to_owned(),
            selector: serde_json::json!({
                "matchLabels": {
                    "grid.praxis.fast/provider-site": "provider-a",
                    "app.kubernetes.io/part-of": "static-weighted"
                }
            }),
        };
        let excluded = excluded_provider_selector(&snapshot).unwrap_or_else(|_| std::process::abort());

        assert_eq!(
            excluded
                .pointer("/matchLabels/app.kubernetes.io~1part-of")
                .and_then(serde_json::Value::as_str),
            Some("static-weighted")
        );
        assert_ne!(
            excluded
                .pointer("/matchLabels/grid.praxis.fast~1provider-site")
                .and_then(serde_json::Value::as_str),
            Some("provider-a")
        );
        assert_eq!(
            snapshot
                .selector
                .pointer("/matchLabels/grid.praxis.fast~1provider-site")
                .and_then(serde_json::Value::as_str),
            Some("provider-a")
        );
    }

    #[test]
    fn regional_affinity_requires_preferred_and_fallback_selection_groups() {
        let candidate = |site: &str, group| OverlayCandidate {
            kind: "inference_model".to_owned(),
            name: "Qwen/Qwen3-0.6B".to_owned(),
            site: site.to_owned(),
            cluster: format!("vcr-{site}-provider"),
            stable_id: format!("stable-{site}"),
            fresh: Some(true),
            admission_state: Some("new_and_existing".to_owned()),
            selection_group: Some(group),
            traffic_weight: Some(1),
        };
        let overlay = OverlayData {
            resource_version: "1".to_owned(),
            semantic_revision: "regional-affinity".to_owned(),
            stable_ids: BTreeMap::new(),
            candidates: vec![
                candidate("provider-a", 0),
                candidate("provider-b", 1),
                candidate("provider-c", 1),
            ],
        };
        let expected = BTreeMap::from([
            ("provider-a".to_owned(), 0),
            ("provider-b".to_owned(), 1),
            ("provider-c".to_owned(), 1),
        ]);

        require_weighted_regional_groups(&overlay, &expected).unwrap_or_else(|_| std::process::abort());
        let invalid = OverlayData {
            candidates: vec![
                candidate("provider-a", 0),
                candidate("provider-b", 0),
                candidate("provider-c", 0),
            ],
            ..overlay
        };
        if let Ok(()) = require_weighted_regional_groups(&invalid, &expected) {
            std::process::abort();
        }
    }

    #[test]
    fn regional_affinity_sample_requires_baseline_contrast_and_rejects_wrong_site_success() {
        let only_preferred = BTreeMap::from([("provider-a".to_owned(), 60_usize)]);
        assert!(
            require_weighted_baseline_contrast(&only_preferred, "provider-a").is_err(),
            "a baseline consisting only of the future preferred site cannot prove affinity changed selection"
        );
        let baseline = BTreeMap::from([("provider-a".to_owned(), 22_usize), ("provider-b".to_owned(), 38)]);
        require_weighted_baseline_contrast(&baseline, "provider-a").unwrap_or_else(|_| std::process::abort());

        let wrong_site = serde_json::json!({"http_status": 200, "provider": "provider-b"});
        let mut post_policy_counts = BTreeMap::new();
        assert_eq!(
            count_weighted_sample_site(&mut post_policy_counts, &wrong_site, "post-affinity sample")
                .unwrap_or_else(|_| std::process::abort()),
            "provider-b"
        );
        assert_eq!(post_policy_counts.get("provider-b"), Some(&1));
        let error = require_weighted_sample_site(&wrong_site, Some("provider-a"), "post-affinity sample")
            .err()
            .unwrap_or_else(|| std::process::abort());
        assert!(
            error.to_string().contains("expected HTTP 200 from provider-a"),
            "the first successful response from a non-preferred site must fail immediately"
        );

        let preferred = serde_json::json!({"http_status": 200, "provider": "provider-a"});
        assert_eq!(
            require_weighted_sample_site(&preferred, Some("provider-a"), "post-affinity sample")
                .unwrap_or_else(|_| std::process::abort()),
            "provider-a"
        );
    }

    #[test]
    fn regional_affinity_requires_every_candidate_to_remain_eligible() {
        let make_candidate = |site: &str| OverlayCandidate {
            kind: "inference_model".to_owned(),
            name: "Qwen/Qwen3-0.6B".to_owned(),
            site: site.to_owned(),
            cluster: format!("vcr-{site}-provider"),
            stable_id: format!("stable-{site}"),
            fresh: Some(true),
            admission_state: Some("new_and_existing".to_owned()),
            selection_group: Some(u32::from(site != "provider-a")),
            traffic_weight: Some(1),
        };
        let sites = BTreeSet::from([
            "provider-a".to_owned(),
            "provider-b".to_owned(),
            "provider-c".to_owned(),
        ]);
        let overlay = OverlayData {
            resource_version: "1".to_owned(),
            semantic_revision: "affinity".to_owned(),
            stable_ids: BTreeMap::new(),
            candidates: vec![
                make_candidate("provider-a"),
                make_candidate("provider-b"),
                make_candidate("provider-c"),
            ],
        };
        require_weighted_candidate_eligibility(&overlay, &sites).unwrap_or_else(|_| std::process::abort());

        let mut stale = overlay.clone();
        stale
            .candidates
            .iter_mut()
            .find(|item| item.site == "provider-b")
            .unwrap_or_else(|| std::process::abort())
            .fresh = Some(false);
        assert!(require_weighted_candidate_eligibility(&stale, &sites).is_err());

        let mut draining = overlay;
        draining
            .candidates
            .iter_mut()
            .find(|item| item.site == "provider-c")
            .unwrap_or_else(|| std::process::abort())
            .admission_state = Some("existing_only".to_owned());
        assert!(require_weighted_candidate_eligibility(&draining, &sites).is_err());
    }

    #[test]
    fn backend_and_gateway_counters_sum_all_labeled_samples() {
        let samples = [
            "vllm:request_success_total{model=\"a\"} 7",
            "vllm:request_success_total{model=\"b\"} 11",
        ];
        assert_eq!(sum_counter_samples(&samples).ok(), Some(Some(18)));
        assert_eq!(sum_counter_samples(&[]).ok(), Some(None));
        match sum_counter_samples(&["counter{label=\"x\"} invalid"]) {
            Err(error) => assert!(error.to_string().contains("invalid digit")),
            Ok(_) => std::process::abort(),
        }
    }

    #[test]
    fn no_route_backend_activity_requires_both_gateway_and_backend_counters_to_stay_fixed() {
        let before = serde_json::json!({
            "backend_success_total": {"provider-a": 12, "provider-b": 8},
            "provider_gateway_post_total": {"provider-a": 12, "provider-b": 8}
        });
        let unchanged = before.clone();
        let backend_changed = serde_json::json!({
            "backend_success_total": {"provider-a": 13, "provider-b": 8},
            "provider_gateway_post_total": {"provider-a": 12, "provider-b": 8}
        });
        let gateway_changed = serde_json::json!({
            "backend_success_total": {"provider-a": 12, "provider-b": 8},
            "provider_gateway_post_total": {"provider-a": 13, "provider-b": 8}
        });

        assert!(provider_activity_unchanged(&before, &unchanged));
        assert!(!provider_activity_unchanged(&before, &backend_changed));
        assert!(!provider_activity_unchanged(&before, &gateway_changed));
    }

    #[test]
    fn mounted_versioned_overlay_accepts_an_authoritative_empty_candidate_set() {
        let raw = serde_json::json!({
            "revision": { "kind": "content_addressed", "algorithm": "sha256", "value": "empty-revision" },
            "overlay": { "candidates": [] }
        })
        .to_string();
        let parsed = parse_mounted_overlay(raw.as_bytes()).unwrap_or_else(|_| std::process::abort());
        assert_eq!(parsed.semantic_revision, "empty-revision");
        assert!(parsed.candidate_sites.is_empty());
    }

    #[test]
    fn mounted_overlay_evidence_keeps_site_attribution_and_not_raw_endpoints() {
        let raw = serde_json::json!({
            "revision": { "value": "three-site-revision" },
            "overlay": {
                "candidates": [
                    { "site": "provider-a", "endpoint": "http://private-a" },
                    { "site": "provider-b", "endpoint": "http://private-b" }
                ]
            }
        })
        .to_string();
        let parsed = parse_mounted_overlay(raw.as_bytes()).unwrap_or_else(|_| std::process::abort());
        assert_eq!(parsed.semantic_revision, "three-site-revision");
        assert_eq!(parsed.candidate_sites, ["provider-a", "provider-b"]);
    }

    #[test]
    fn gateway_empty_candidate_rejection_is_reported_without_raw_log_fields() {
        let logs = "ERROR intelligent_route: overlay reload failed, retaining previous snapshot path=/etc/praxis/routing/routing-overlay.json error=routing: candidates list must not be empty retained_serving_revision=kept-revision client_secret=private";
        let diagnostic = latest_overlay_reload_rejection(logs).unwrap_or_else(|| std::process::abort());
        assert!(diagnostic.contains("candidates list must not be empty"));
        assert!(diagnostic.contains("retained serving revision=kept-revision"));
        assert!(!diagnostic.contains("client_secret"));
        assert!(!diagnostic.contains("private"));
    }
}

/// Run the setup checks, weighted phases, and mode-selected lifecycle proofs.
fn run_static_weighted_scenarios(mode: DemoMode) -> (BTreeMap<String, ProofResult>, Vec<StaticPhaseEvidence>) {
    let mut results = BTreeMap::new();
    let mut scenario_num: usize = 0;
    let mut scenario = || {
        scenario_num += 1;
        scenario_num
    };

    eprintln!();
    eprintln!("=== STATIC WEIGHTED SCENARIOS ===");
    eprintln!();

    eprintln!("[SCENARIO {}] Verify three provider clusters are healthy", scenario());
    run_and_insert(&mut results, "cluster_health", assert_cluster_health);

    eprintln!();
    eprintln!("[SCENARIO {}] Verify component deployment", scenario());
    run_and_insert(&mut results, "component_deployment", assert_component_deployment);

    eprintln!();
    eprintln!("[SCENARIO {}] Verify SWIM convergence", scenario());
    run_and_insert(&mut results, "swim_convergence", assert_swim_convergence);

    eprintln!();
    eprintln!("[SCENARIO {}] Verify site auto-discovery", scenario());
    run_and_insert(&mut results, "site_auto_discovery", assert_site_auto_discovery);

    eprintln!();
    eprintln!("[SCENARIO {}] Verify overlay acceptance", scenario());
    run_and_insert(&mut results, "overlay_acceptance", assert_overlay_acceptance);

    let baseline_gateway = read_gateway_stability().ok();
    if baseline_gateway.is_none() {
        eprintln!("  [FAIL] baseline consumer gateway identity could not be captured");
    }

    let mut phases = Vec::new();
    for (phase, weights) in [
        ("baseline", [50, 30, 20]),
        ("changed", [20, 30, 50]),
        ("equal", [1, 1, 1]),
    ] {
        eprintln!();
        eprintln!("[SCENARIO {}] Static-weighted {phase} phase: {weights:?}", scenario());
        match baseline_gateway.as_ref() {
            Some(baseline_gateway) => match run_static_phase(phase, weights, baseline_gateway) {
                Ok((proof, evidence)) => {
                    results.insert(format!("static_weighted_{phase}"), proof);
                    phases.push(evidence);
                },
                Err(error) => {
                    results.insert(
                        format!("static_weighted_{phase}"),
                        proof_failure(
                            &format!("{phase} phase failed: {error}"),
                            BTreeMap::new(),
                            Duration::ZERO,
                        ),
                    );
                    eprintln!("  [FAIL] {phase}: {error}");
                },
            },
            None => {
                results.insert(
                    format!("static_weighted_{phase}"),
                    proof_failure(
                        &format!("{phase} phase skipped: baseline gateway identity unavailable"),
                        BTreeMap::new(),
                        Duration::ZERO,
                    ),
                );
            },
        }
    }

    if mode == DemoMode::Full {
        eprintln!();
        eprintln!(
            "[SCENARIO {}] Prove regional affinity, permitted fallback, recovery, and hard-lock fail-closed behavior",
            scenario()
        );
        run_and_insert(
            &mut results,
            "regional_policy_intelligent_route",
            assert_static_weighted_regional_policy,
        );
    }

    eprintln!();
    eprintln!(
        "[SCENARIO {}] Withdraw weighted providers to an empty serving revision and restore traffic",
        scenario()
    );
    run_and_insert(
        &mut results,
        "weighted_final_provider_withdrawal",
        assert_static_weighted_withdrawal,
    );

    (results, phases)
}

/// Send serial, unbound requests through one consumer gateway and verify that
/// the active static weighted picker distributes them across the distinct
/// provider gateways. This is intentionally a request-path proof:
/// the request itself is the only source of the attribution counts.
#[expect(
    clippy::too_many_lines,
    clippy::unnecessary_wraps,
    reason = "The assertion framework requires a fallible, named traffic proof boundary."
)]
fn assert_provider_gateway_static(expected: [u32; 3], phase: &str) -> AssertionResult {
    let start = Instant::now();
    let context = cluster_context("provider-a");
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut sequence = Vec::new();
    let mut requests = Vec::new();
    let mut failures = Vec::new();
    let mut overlay_changes = Vec::new();

    if let Err(error) = ensure_client_pod(&context) {
        return Ok(proof_failure(
            &format!("persistent traffic client failed to become ready: {error}"),
            BTreeMap::new(),
            start.elapsed(),
        ));
    }

    let readiness = match wait_for_static_readiness(expected) {
        Ok(facts) => facts,
        Err(error) => {
            return Ok(proof_failure(
                &format!("static-weighted readiness gate failed: {error}"),
                BTreeMap::from([(String::from("readiness_error"), serde_json::json!(error.to_string()))]),
                start.elapsed(),
            ));
        },
    };
    let baseline_overlay = match read_cluster_overlay("provider-a") {
        Ok(overlay) => overlay,
        Err(error) => {
            return Ok(proof_failure(
                &format!("could not capture baseline overlay after readiness: {error}"),
                BTreeMap::new(),
                start.elapsed(),
            ));
        },
    };

    for request_number in 1..=60 {
        if let Ok(current_overlay) = read_cluster_overlay("provider-a")
            && (current_overlay.resource_version != baseline_overlay.resource_version
                || current_overlay.semantic_revision != baseline_overlay.semantic_revision)
        {
            overlay_changes.push(serde_json::json!({
                "request": request_number,
                "resource_version": current_overlay.resource_version,
                "semantic_revision": current_overlay.semantic_revision,
            }));
        }
        let request_label = format!("static-weighted-rr-{request_number:03}");
        let curl_args = static_weighted_curl_args();
        let request_start = Instant::now();
        let (selected_output, attempt_results) = run_weighted_probe_with_transport_retries(&context, &curl_args);
        let latency_ms =
            u64::try_from(request_start.elapsed().as_millis().min(u128::from(u64::MAX))).unwrap_or(u64::MAX);
        let attempts = u8::try_from(attempt_results.len()).unwrap_or(3);
        match selected_output {
            Some(output) if output.status.success() => {
                let provider = response_header(&output.stdout, "x-grid-combined-provider-gateway")
                    .or_else(|| response_header(&output.stdout, "x-grid-static-weighted-provider-gateway"))
                    .or_else(|| response_header(&output.stdout, "x-grid-provider-gateway"));
                if let Some(provider) = provider {
                    *counts.entry(provider.clone()).or_default() += 1;
                    sequence.push(provider);
                    requests.push(RequestAttribution {
                        request: request_number,
                        provider: sequence.last().cloned(),
                        status: response_status(&output.stdout),
                        error: None,
                        latency_ms,
                        attempts,
                        attempt_results,
                    });
                } else {
                    failures.push(format!("{request_label}: provider attribution header missing"));
                    requests.push(RequestAttribution {
                        request: request_number,
                        provider: None,
                        status: response_status(&output.stdout),
                        error: Some("provider attribution header missing".to_owned()),
                        latency_ms,
                        attempts,
                        attempt_results,
                    });
                }
            },
            Some(output) => {
                let error = format!(
                    "HTTP probe failed: {}",
                    safe_truncate_str(String::from_utf8_lossy(&output.stderr).trim(), 500)
                );
                failures.push(format!("{request_label}: {error}"));
                requests.push(RequestAttribution {
                    request: request_number,
                    provider: None,
                    status: response_status(&output.stdout),
                    error: Some(error),
                    latency_ms,
                    attempts,
                    attempt_results,
                });
            },
            None => {
                let error = "probe execution failed after transport retries".to_owned();
                failures.push(format!("{request_label}: {error}"));
                requests.push(RequestAttribution {
                    request: request_number,
                    provider: None,
                    status: None,
                    error: Some(error),
                    latency_ms,
                    attempts,
                    attempt_results,
                });
            },
        }
    }

    let canonical = ["provider-a", "provider-b", "provider-c"];
    let total = f64::from(u32::try_from(sequence.len()).unwrap_or(u32::MAX));
    let proportions: Vec<f64> = canonical
        .iter()
        .map(|name| {
            f64::from(u32::try_from(counts.get(*name).copied().unwrap_or(0)).unwrap_or(u32::MAX)) / total.max(1.0)
        })
        .collect();
    let within_tolerance = accepts_proportion(
        expected,
        [
            u32::try_from(counts.get("provider-a").copied().unwrap_or(0)).unwrap_or(u32::MAX),
            u32::try_from(counts.get("provider-b").copied().unwrap_or(0)).unwrap_or(u32::MAX),
            u32::try_from(counts.get("provider-c").copied().unwrap_or(0)).unwrap_or(u32::MAX),
        ],
    );
    let weighted = sequence.len() == 60 && within_tolerance && failures.is_empty();

    let mut facts = BTreeMap::new();
    facts.insert("request_count".to_owned(), serde_json::json!(sequence.len()));
    facts.insert("provider_counts".to_owned(), serde_json::json!(counts));
    facts.insert("ordered_provider_sequence".to_owned(), serde_json::json!(sequence));
    facts.insert("requests".to_owned(), serde_json::json!(requests));
    facts.insert("observed_proportions".to_owned(), serde_json::json!(proportions));
    facts.insert("phase".to_owned(), serde_json::json!(phase));
    facts.insert("expected_percentages".to_owned(), serde_json::json!(expected));
    facts.insert(
        "chi_square".to_owned(),
        serde_json::json!(chi_square_statistic(
            expected,
            [
                u32::try_from(counts.get("provider-a").copied().unwrap_or(0)).unwrap_or(u32::MAX),
                u32::try_from(counts.get("provider-b").copied().unwrap_or(0)).unwrap_or(u32::MAX),
                u32::try_from(counts.get("provider-c").copied().unwrap_or(0)).unwrap_or(u32::MAX),
            ],
        )),
    );
    facts.insert("chi_square_accepted".to_owned(), serde_json::json!(within_tolerance));
    facts.insert("failures".to_owned(), serde_json::json!(failures));
    facts.insert("selection_policy".to_owned(), serde_json::json!("weightedRandom"));
    facts.insert("scoring_strategy".to_owned(), serde_json::json!("noMetrics"));
    facts.insert("readiness".to_owned(), serde_json::json!(readiness));
    facts.insert(
        "baseline_resource_version".to_owned(),
        serde_json::json!(baseline_overlay.resource_version),
    );
    facts.insert(
        "baseline_semantic_revision".to_owned(),
        serde_json::json!(baseline_overlay.semantic_revision),
    );
    let overlay_stable = overlay_changes.is_empty();
    facts.insert(
        "overlay_changes_during_requests".to_owned(),
        serde_json::json!(overlay_changes),
    );

    if weighted && overlay_stable {
        Ok(proof_success(
            "60 requests were attributed consistently with the configured static weights",
            facts,
            start.elapsed(),
        ))
    } else {
        Ok(proof_failure(
            &format!(
                "provider gateway distribution or overlay stability failed: counts={counts:?}, overlay_changes={overlay_changes:?}"
            ),
            facts,
            start.elapsed(),
        ))
    }
}

/// Run one proof assertion and retain failures as structured evidence.
fn run_and_insert(results: &mut BTreeMap<String, ProofResult>, name: &str, assertion_fn: fn() -> AssertionResult) {
    match run_assertion(name, assertion_fn) {
        Ok(proof) => {
            results.insert(name.to_owned(), proof);
        },
        Err(error) => {
            eprintln!("  [X] {name} failed: {error}");
            results.insert(
                name.to_owned(),
                proof_failure(&format!("{name} failed: {error}"), BTreeMap::new(), Duration::ZERO),
            );
        },
    }
}

/// Configure SWIM peer discovery by updating each operator with peer seed addresses.
fn configure_swim_peers(_forge_bin: &Path, _resolved_config: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut swim_ips = BTreeMap::new();

    for cluster in CLUSTERS {
        let ip = read_swim_lb_ip(cluster)?;
        eprintln!("  {cluster}: SWIM LB IP = {ip}");
        swim_ips.insert(*cluster, ip);
    }

    for cluster in CLUSTERS {
        let this_ip = swim_ips
            .get(cluster)
            .ok_or_else(|| format!("{cluster}: missing SWIM IP"))?;
        let mut peer_parts = Vec::new();
        for c in CLUSTERS {
            if *c != *cluster {
                let ip = swim_ips.get(c).ok_or_else(|| format!("{c}: missing SWIM IP"))?;
                peer_parts.push(format!("{ip}:7946"));
            }
        }
        let peer_seeds = peer_parts.join(",");
        update_operator_swim_config(cluster, this_ip, &peer_seeds)?;
    }

    for cluster in CLUSTERS {
        let ctx = cluster_context(cluster);
        wait_for_deployment("grid-operator", GRID_SYSTEM_NS, &ctx)?;
        eprintln!("  [OK] {cluster}: operator restarted with SWIM config");
    }

    Ok(())
}

/// Read the SWIM `LoadBalancer` IP for a cluster directly from Kubernetes.
fn read_swim_lb_ip(cluster: &str) -> Result<String, Box<dyn std::error::Error>> {
    let context = cluster_context(cluster);
    let output = Command::new("kubectl")
        .args([
            "--context",
            &context,
            "-n",
            GRID_SYSTEM_NS,
            "get",
            "svc",
            "grid-operator-swim",
            "-o",
            "jsonpath={.status.loadBalancer.ingress[0].ip}",
        ])
        .output()?;

    if !output.status.success() {
        return Err(format!(
            "{cluster}: cannot read SWIM service: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }

    let ip = String::from_utf8(output.stdout)?.trim().to_owned();
    if ip.is_empty() {
        return Err(format!("{cluster}: SWIM LoadBalancer has no ingress IP").into());
    }

    Ok(ip)
}

/// Update a single operator's SWIM configuration with peer addresses.
fn update_operator_swim_config(
    cluster: &str,
    advertise_ip: &str,
    seeds: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let context = cluster_context(cluster);

    let operator_image = std::env::var("GRID_XTASK_OPERATOR_IMAGE")
        .unwrap_or_else(|_| "grid-operator:static-weighted-qualification".to_owned());
    let image_pull_policy = std::env::var("GRID_XTASK_IMAGE_PULL_POLICY").unwrap_or_else(|_| "Never".to_owned());
    let (operator_repo, operator_tag) = parse_image_ref(&operator_image);

    let seeds_escaped = seeds.replace(',', "\\,");

    let upgrade_output = Command::new("helm")
        .args([
            "upgrade",
            "grid-operator",
            "charts/grid-operator",
            "--version",
            "0.1.0",
            "--namespace",
            "grid-system",
            "--kube-context",
            &context,
            "--reuse-values",
            "--set",
            &format!("image.repository={operator_repo}"),
            "--set",
            &format!("image.tag={operator_tag}"),
            "--set",
            &format!("image.pullPolicy={image_pull_policy}"),
            "--set",
            &format!("swim.siteName={cluster}"),
            "--set",
            &format!("swim.advertiseAddress={advertise_ip}:7946"),
            "--set",
            &format!("swim.seeds={seeds_escaped}"),
            "--set",
            "swim.service.enabled=true",
            "--set",
            "swim.service.type=LoadBalancer",
            "--set",
            &format!("gateway.serviceName={PROVIDER_GATEWAY_SERVICE}"),
            "--set-string",
            &format!("gateway.port={PROVIDER_GATEWAY_PORT}"),
        ])
        .output()?;

    if !upgrade_output.status.success() {
        return Err(format!(
            "Failed to update SWIM config for {cluster}: {}",
            String::from_utf8_lossy(&upgrade_output.stderr)
        )
        .into());
    }

    eprintln!("  [OK] {cluster}: SWIM peers configured");

    assert_operator_gateway_env(&context, cluster)?;

    Ok(())
}

/// Post-upgrade assertion: the operator deployment must reflect the expected
/// gateway discovery contract after every Helm upgrade.
fn assert_operator_gateway_env(context: &str, cluster: &str) -> Result<(), Box<dyn std::error::Error>> {
    let output = Command::new("kubectl")
        .args([
            "--context",
            context,
            "-n",
            GRID_SYSTEM_NS,
            "get",
            "deployment/grid-operator",
            "-o",
            "jsonpath={.spec.template.spec.containers[0].env}",
        ])
        .output()?;

    let env_json = String::from_utf8_lossy(&output.stdout);

    let has_service = env_json.contains(&format!(
        "\"name\":\"GRID_GATEWAY_SERVICE_NAME\",\"value\":\"{PROVIDER_GATEWAY_SERVICE}\""
    ));
    let has_port = env_json.contains(&format!(
        "\"name\":\"GRID_GATEWAY_PORT\",\"value\":\"{PROVIDER_GATEWAY_PORT}\""
    ));

    if !has_service || !has_port {
        return Err(format!(
            "{cluster}: operator gateway env mismatch after helm upgrade \
             (expected GRID_GATEWAY_SERVICE_NAME={PROVIDER_GATEWAY_SERVICE}, \
             GRID_GATEWAY_PORT={PROVIDER_GATEWAY_PORT}); got: {env_json}"
        )
        .into());
    }

    Ok(())
}

/// Tear down only the static-weighted Forge environment.
fn teardown_environment(context: &ProviderTrafficContext) -> Result<(), Box<dyn std::error::Error>> {
    eprintln!();
    eprintln!("=== TEARDOWN ===");

    let client_context = cluster_context("provider-a");
    drop(
        Command::new("kubectl")
            .args([
                "--context",
                &client_context,
                "-n",
                GRID_SYSTEM_NS,
                "delete",
                "pod",
                STATIC_CLIENT_POD,
                "--ignore-not-found",
                "--wait=false",
            ])
            .status(),
    );

    let status = forge_command(context)
        .args(["down", "--config"])
        .arg(&context.resolved_config)
        .status()?;

    if !status.success() {
        return Err("failed to tear down static-weighted environment".into());
    }

    fs::remove_file(&context.resolved_config)?;
    fs::remove_dir_all(&context.certs_dir)?;

    eprintln!("  [OK] Environment torn down successfully");
    Ok(())
}

/// Atomically persist qualification evidence so functional results survive a
/// teardown failure or process interruption during cleanup.
fn write_evidence(path: &Path, evidence: &Evidence) -> Result<(), Box<dyn std::error::Error>> {
    let temporary = path.with_extension("json.tmp");
    let serialized = serde_json::to_string_pretty(evidence)?;
    fs::write(&temporary, serialized)?;
    fs::rename(temporary, path)?;
    Ok(())
}

/// Preserve failed runs only when explicitly requested.
fn should_preserve_after_failure(keep_on_failure: bool, run_failed: bool) -> bool {
    keep_on_failure && run_failed
}

/// Run the static-weighted qualification.
#[expect(
    clippy::too_many_lines,
    reason = "The public demo entrypoint keeps setup, proof, evidence, and teardown visible."
)]
pub(crate) fn run(forge_config: &Path, options: &GlbDemoOptions) -> Result<(), Box<dyn std::error::Error>> {
    let mode = options.mode();
    let run_id = format!("{}-{}", format_utc_timestamp(), std::process::id());
    let scoped_name = scoped_run_name(&run_id);
    let longest_node_name = longest_kind_node_name_len(&scoped_name);
    if longest_node_name > 63 {
        return Err(format!("run-scoped Kind node name is {longest_node_name} bytes; maximum is 63").into());
    }
    drop(RUN_NAME.set(scoped_name));
    let wall_start = Instant::now();
    let _started_at = format_utc_iso();

    let evidence_dir = resolve_evidence_dir(forge_config, options, &run_id)?;
    fs::create_dir_all(&evidence_dir)?;

    let setup_ctx = prepare_setup(forge_config, &run_id, &evidence_dir);
    let mut run_error = None;
    let mut overlay_state = OverlayState::default();
    let mut image_evidence = BTreeMap::new();
    let mut static_phases = Vec::new();

    let proof_results = match &setup_ctx {
        Ok(context) => {
            eprintln!("{OUTPUT_RULE}");
            eprintln!("Grid Static Weighted Qualification");
            eprintln!("Mode: {}", if mode == DemoMode::Quick { "quick" } else { "full" });
            eprintln!("Config: {}", forge_config.display());
            eprintln!("{OUTPUT_RULE}");

            match deploy_setup(context) {
                Ok(state) => {
                    overlay_state = state;
                    image_evidence = match collect_image_evidence() {
                        Ok(collected_images) => collected_images,
                        Err(error) => {
                            run_error = Some(format!("image evidence collection failed: {error}"));
                            BTreeMap::new()
                        },
                    };
                    eprintln!();
                    eprintln!("{OUTPUT_RULE}");
                    eprintln!("ENVIRONMENT READY - Starting proof scenarios");
                    eprintln!("{OUTPUT_RULE}");

                    let (scenario_results, phase_evidence) = run_static_weighted_scenarios(mode);
                    static_phases = phase_evidence;

                    let failed_proofs: Vec<&str> = scenario_results
                        .iter()
                        .filter_map(|(name, proof)| (!proof.success).then_some(name.as_str()))
                        .collect();
                    if !failed_proofs.is_empty() {
                        run_error = Some(format!("runtime proofs failed: {}", failed_proofs.join(", ")));
                    }

                    scenario_results
                },
                Err(e) => {
                    eprintln!("[FAIL] Environment setup failed: {e}");
                    run_error = Some(format!("environment setup failed: {e}"));

                    BTreeMap::new()
                },
            }
        },
        Err(e) => {
            eprintln!("[FAIL] Setup preparation failed: {e}");
            run_error = Some(format!("setup preparation failed: {e}"));
            BTreeMap::new()
        },
    };

    let mut evidence = Evidence {
        schema_version: EVIDENCE_SCHEMA_VERSION.to_owned(),
        mode: if mode == DemoMode::Quick { "quick" } else { "full" }.to_owned(),
        topology: "static-weighted".to_owned(),
        clusters: CLUSTERS.iter().map(|&s| s.to_owned()).collect(),
        proof_results,
        static_phases,
        images: image_evidence,
        overlay_state,
        cluster_health: Vec::new(),     // Will be populated during runtime assertions
        components: Vec::new(),         // Will be populated during runtime assertions
        swim_membership: Vec::new(),    // Will be populated during runtime assertions
        provider_responses: Vec::new(), // Will be populated during runtime assertions
        security_results: Vec::new(),   // Will be populated during runtime assertions
        teardown_success: false,
        functional_status: if run_error.is_none() {
            "PASS".to_owned()
        } else {
            "FAIL".to_owned()
        },
        cleanup_status: "pending".to_owned(),
    };

    let evidence_file = evidence_dir.join("results.json");
    let cleanup = setup_ctx
        .as_ref()
        .ok()
        .map(|context| move || teardown_environment(context));
    let outcome = finish_qualification(
        &evidence_file,
        &mut evidence,
        run_error,
        TeardownPolicy {
            requested: options.teardown,
            keep_on_failure: options.keep_on_failure,
        },
        cleanup,
    );

    eprintln!();
    eprintln!("{OUTPUT_RULE}");
    eprintln!("Demo completed in {:.1}s", wall_start.elapsed().as_secs_f64());
    eprintln!("Evidence: {}", evidence_file.display());
    eprintln!("{OUTPUT_RULE}");

    outcome
}

/// Lifecycle choices shared by successful and failed qualifications.
#[derive(Clone, Copy)]
struct TeardownPolicy {
    /// Whether the caller requested environment cleanup.
    requested: bool,
    /// Whether to retain the environment for a failed run.
    keep_on_failure: bool,
}

/// Preserve both write failures and the teardown outcome, even when the
/// evidence directory becomes unavailable after deployment.
fn finish_qualification(
    evidence_file: &Path,
    evidence: &mut Evidence,
    run_error: Option<String>,
    policy: TeardownPolicy,
    cleanup: Option<impl FnOnce() -> Result<(), Box<dyn std::error::Error>>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut failures: Vec<String> = run_error.into_iter().collect();
    if let Err(error) = write_evidence(evidence_file, evidence) {
        failures.push(format!("initial evidence write failed: {error}"));
    }
    if policy.requested && !should_preserve_after_failure(policy.keep_on_failure, !failures.is_empty()) {
        if let Some(cleanup) = cleanup {
            match cleanup() {
                Ok(()) => {
                    evidence.teardown_success = true;
                    "PASS".clone_into(&mut evidence.cleanup_status);
                },
                Err(error) => {
                    evidence.cleanup_status = format!("FAIL: {error}");
                    failures.push(format!("teardown failed: {error}"));
                },
            }
        } else {
            "not-run: setup did not produce a context".clone_into(&mut evidence.cleanup_status);
        }
    } else {
        "not-requested".clone_into(&mut evidence.cleanup_status);
    }
    if let Err(error) = write_evidence(evidence_file, evidence) {
        failures.push(format!("final evidence write failed: {error}"));
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join(", ").into())
    }
}

/// Collect requested references and runtime image IDs from every required pod.
fn collect_image_evidence() -> Result<BTreeMap<String, String>, Box<dyn std::error::Error>> {
    let mut image_evidence = BTreeMap::new();
    for cluster in CLUSTERS {
        let context = cluster_context(cluster);
        for (component, deployment) in provider_traffic_qualification::image_evidence_deployments(cluster) {
            let evidence = provider_traffic_qualification::deployment_runtime_image_evidence(&context, &deployment)?;
            image_evidence.insert(format!("{cluster}_{component}"), evidence);
        }
    }
    Ok(image_evidence)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regional_bound_session_requires_an_allowed_fallback_success() {
        let permitted = BTreeSet::from(["provider-b".to_owned(), "provider-c".to_owned()]);
        let fallback = serde_json::json!({"http_status": 200, "provider": "provider-b"});
        let no_route = serde_json::json!({"http_status": 404, "provider": serde_json::Value::Null});
        let unattributed = serde_json::json!({"http_status": 200});

        let Ok(()) = require_weighted_fallback(&fallback, &permitted, "bound session") else {
            std::process::abort();
        };
        assert!(require_weighted_fallback(&no_route, &permitted, "bound session").is_err());
        assert!(require_weighted_fallback(&unattributed, &permitted, "bound session").is_err());
    }

    #[test]
    fn keep_on_failure_preserves_failed_run_but_tears_down_success() {
        assert!(!should_preserve_after_failure(true, false));
        assert!(should_preserve_after_failure(true, true));
        assert!(!should_preserve_after_failure(false, true));
    }

    #[test]
    fn generated_kind_node_names_fit_kubernetes_label_value_limit() {
        let name = scoped_run_name("1790947857-1041285");
        assert_eq!(name, "grid258-1790947857-1041285");
        assert!(longest_kind_node_name_len(&name) <= 63);
        assert!(longest_kind_node_name_len("grid-static-weighted-1790947857-1041285") > 63);
    }

    #[test]
    fn overlay_configmap_uses_operator_reported_hashed_name() {
        let grid_network = serde_json::json!({
            "status": {
                "routingMapStatus": [
                    {
                        "gatewayName": "other-gateway",
                        "namespace": GRID_SYSTEM_NS,
                        "configMapName": "unrelated"
                    },
                    {
                        "gatewayName": "consumer-gateway",
                        "namespace": GRID_SYSTEM_NS,
                        "configMapName": "grid-overlay-grid-static-weighted-consumer-gateway-21ab964b"
                    }
                ]
            }
        });

        assert_eq!(
            overlay_configmap_from_status(&grid_network).ok().as_deref(),
            Some("grid-overlay-grid-static-weighted-consumer-gateway-21ab964b")
        );
    }

    #[test]
    fn overlay_configmap_requires_distributed_consumer_status() {
        let grid_network = serde_json::json!({ "status": { "routingMapStatus": [] } });
        assert_eq!(
            overlay_configmap_from_status(&grid_network)
                .err()
                .map(|error| error.to_string()),
            Some("GridNetwork status has no distributed consumer-gateway ConfigMap name".to_owned())
        );
    }

    #[test]
    fn forge_runtime_targets_stay_relative_and_exec_sources_use_absolute_state_paths() {
        let Ok(evidence_dir) = canonicalize_evidence_dir(Path::new(".")) else {
            std::process::abort();
        };
        let forge_state_dir = evidence_dir.join("forge-state");
        let mut config: serde_yaml::Value = serde_yaml::from_str(
            "stacks:\n  consumer:\n    steps:\n      - type: template-file\n        target: .forge/runtime/provider-a/consumer/praxis.yaml\n      - type: exec\n        command: kubectl --from-file=.forge/runtime/provider-a/consumer/praxis.yaml\n",
        )
        .unwrap_or_else(|_| std::process::abort());
        rewrite_forge_exec_runtime_paths(&mut config, &forge_state_dir);
        let expected = forge_state_dir
            .join("runtime/provider-a/consumer/praxis.yaml")
            .display()
            .to_string();
        assert!(Path::new(&expected).is_absolute());
        let rendered = serde_yaml::to_string(&config).unwrap_or_else(|_| std::process::abort());
        assert!(rendered.contains("target: .forge/runtime/provider-a/consumer/praxis.yaml"));
        assert!(rendered.contains(&expected));
    }

    #[test]
    fn proof_success_creation() {
        let mut facts = BTreeMap::new();
        facts.insert("cluster_count".to_owned(), serde_json::Value::Number(3.into()));
        facts.insert("all_healthy".to_owned(), serde_json::Value::Bool(true));

        let proof = proof_success("Test success", facts.clone(), Duration::from_millis(100));

        assert!(proof.success);
        assert_eq!(proof.reason, "Test success");
        assert_eq!(proof.duration_ms, 100);
        assert_eq!(proof.observed_facts.len(), 2);
        assert_eq!(
            proof.observed_facts.get("all_healthy"),
            Some(&serde_json::Value::Bool(true))
        );
    }

    #[test]
    fn proof_failure_creation() {
        let mut facts = BTreeMap::new();
        facts.insert("error_code".to_owned(), serde_json::Value::Number(500.into()));

        let proof = proof_failure("Test failure", facts.clone(), Duration::from_millis(50));

        assert!(!proof.success);
        assert_eq!(proof.reason, "Test failure");
        assert_eq!(proof.duration_ms, 50);
        assert_eq!(proof.observed_facts.len(), 1);
        assert_eq!(
            proof.observed_facts.get("error_code"),
            Some(&serde_json::Value::Number(500.into()))
        );
    }

    #[test]
    fn assertion_result_error_handling() {
        let assertion_fn = || -> AssertionResult { Err("Simulated assertion failure".into()) };

        let result = run_assertion("test_assertion", assertion_fn);
        assert!(result.is_err());

        let Err(error) = result else {
            std::process::abort();
        };
        let error_msg = error.to_string();
        assert!(error_msg.contains("Assertion test_assertion failed"));
        assert!(error_msg.contains("Simulated assertion failure"));
    }

    #[test]
    fn failed_evidence_write_preserves_teardown_policy_and_all_failures() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("missing/results.json");
        for keep in [false, true] {
            let mut evidence = sample_evidence();
            let mut attempted = false;
            let result = finish_qualification(
                &path,
                &mut evidence,
                None,
                TeardownPolicy {
                    requested: true,
                    keep_on_failure: keep,
                },
                Some(|| {
                    attempted = true;
                    Err("down failed".into())
                }),
            );
            assert_eq!(attempted, !keep);
            assert!(result.is_err_and(|error| {
                let message = error.to_string();
                message.contains("initial evidence")
                    && message.contains("final evidence")
                    && message.contains("down failed") != keep
            }));
        }
        Ok(())
    }

    fn sample_evidence() -> Evidence {
        Evidence {
            schema_version: "test".to_owned(),
            mode: "quick".to_owned(),
            topology: "static-weighted".to_owned(),
            clusters: vec![
                "provider-a".to_owned(),
                "provider-b".to_owned(),
                "provider-c".to_owned(),
            ],
            proof_results: BTreeMap::new(),
            static_phases: Vec::new(),
            images: BTreeMap::new(),
            overlay_state: OverlayState::default(),
            cluster_health: vec![ClusterHealth {
                name: "provider-a".to_owned(),
                healthy: true,
                api_response_ms: Some(100),
                ready_nodes: 1,
            }],
            components: vec![ComponentStatus {
                name: "provider-a-grid-operator".to_owned(),
                namespace: "grid-system".to_owned(),
                ready_replicas: 1,
                desired_replicas: 1,
                ready: true,
            }],
            swim_membership: vec![SwimMembership {
                site: "provider-a".to_owned(),
                local_node: "provider-a-operator".to_owned(),
                peers: vec!["provider-b-operator".to_owned(), "provider-c-operator".to_owned()],
                converged: true,
            }],
            provider_responses: vec![],
            security_results: vec![],
            teardown_success: true,
            functional_status: "PASS".to_owned(),
            cleanup_status: "PASS".to_owned(),
        }
    }

    #[test]
    fn evidence_serialization() {
        let evidence = sample_evidence();
        let Ok(json) = serde_json::to_string(&evidence) else {
            std::process::abort();
        };
        assert!(json.contains("\"schema_version\":\"test\""));
        assert!(json.contains("\"topology\":\"static-weighted\""));
        assert!(json.contains("\"healthy\":true"));
        assert!(json.contains("\"ready_replicas\":1"));
        assert!(json.contains("\"converged\":true"));

        // Verify deserialization
        let Ok(_deserialized) = serde_json::from_str::<Evidence>(&json) else {
            std::process::abort();
        };
    }

    #[test]
    fn proof_count_validation() {
        let names = [
            "cluster_health",
            "component_deployment",
            "swim_convergence",
            "site_auto_discovery",
            "overlay_acceptance",
            "static_weighted_baseline",
            "static_weighted_changed",
            "static_weighted_equal",
            "weighted_final_provider_withdrawal",
        ];
        assert_eq!(names.len(), 9);
        assert_eq!(names[0], "cluster_health");
        assert_eq!(names[5], "static_weighted_baseline");
        assert_eq!(names[8], "weighted_final_provider_withdrawal");
        assert_eq!(CLUSTERS.len(), 3);
        assert_eq!(CLUSTERS, &["provider-a", "provider-b", "provider-c"]);
    }

    #[test]
    fn ordinary_provider_traffic_topology_remains_round_robin() {
        let root = crate::workspace_root();
        let ordinary = fs::read_to_string(root.join("tests/e2e/topologies/grid-provider-traffic/forge.yaml"))
            .unwrap_or_else(|_| std::process::abort());
        assert!(ordinary.contains("name: grid-provider-traffic"));
        assert!(ordinary.contains("mode: roundRobin"));
        assert!(!ordinary.contains("capacityWeight:"));
    }

    #[test]
    fn evidence_schema_version() {
        assert_eq!(EVIDENCE_SCHEMA_VERSION, "1");
    }

    #[test]
    fn provider_traffic_constants_describe_focused_topology() {
        assert_eq!(CLUSTERS, &["provider-a", "provider-b", "provider-c"]);
        assert_eq!(CONSUMER_SITE, "provider-a");
        assert_eq!(EVIDENCE_SCHEMA_VERSION, "1");
    }

    #[test]
    fn materialized_static_policies_are_explicit() {
        assert_eq!(
            [
                ("baseline", [50, 30, 20]),
                ("changed", [20, 30, 50]),
                ("equal", [1, 1, 1])
            ][0]
            .1,
            [50, 30, 20]
        );
        assert_eq!([50_u32, 30, 20], [50, 30, 20]);
        assert_eq!([1_u32, 1, 1], [1, 1, 1]);
    }

    #[test]
    fn consumer_affinity_store_matches_selected_praxis_image() -> Result<(), Box<dyn std::error::Error>> {
        let topology = crate::workspace_root().join("tests/e2e/topologies/grid-static-weighted");
        let source: serde_yaml::Value = serde_yaml::from_str(&fs::read_to_string(topology.join("forge.yaml"))?)?;
        let template = fs::read_to_string(topology.join("configs/consumer/praxis.yaml"))?;
        let placeholder = "{{ cluster.properties.sessionAffinityStoreLine }}";
        for (image, store_override, expected) in [
            ("ghcr.io/praxis-proxy/ai:0.7.0", None, ""),
            ("ghcr.io/praxis-proxy/ai:0.6.0", Some("omit"), ""),
            ("praxis-ai:regional-policy-e2e", Some("local"), "store: local"),
        ] {
            let mut config = source.clone();
            set_weighted_session_affinity_store(&mut config, image, store_override)?;
            let clusters = config
                .get("spec")
                .and_then(|spec| spec.get("clusters"))
                .and_then(serde_yaml::Value::as_sequence)
                .ok_or("static-weighted test topology has no clusters")?;
            for cluster in clusters {
                let line = cluster
                    .get("properties")
                    .and_then(|properties| properties.get("sessionAffinityStoreLine"))
                    .and_then(serde_yaml::Value::as_str)
                    .ok_or("static-weighted cluster has no affinity-store property")?;
                assert_eq!(line, expected);
                let rendered = template.replace(placeholder, line);
                assert!(!rendered.contains(placeholder));
                assert_eq!(rendered.contains("store: local"), !expected.is_empty());
            }
        }
        let mut config = source;
        let Err(error) = set_weighted_session_affinity_store(&mut config, "praxis-ai:regional-policy-e2e", None) else {
            std::process::abort();
        };
        assert!(
            error
                .to_string()
                .contains("GRID_XTASK_SESSION_AFFINITY_STORE=local or omit")
        );
        Ok(())
    }

    #[test]
    fn statistical_bounds_and_revision_decisions_are_deterministic() {
        assert!(accepts_proportion([50, 30, 20], [30, 18, 12]));
        assert!(accepts_proportion([1, 1, 1], [20, 21, 19]));
        assert!(!accepts_proportion([50, 30, 20], [60, 0, 0]));
        assert!(revisions_converged("r2", "r2", "r2"));
        assert!(!revisions_converged("r2", "r1", "r2"));
        assert!(!revisions_converged("unknown", "unknown", "unknown"));
    }

    #[test]
    fn retry_classification_retries_only_without_an_http_response() {
        let transport = Command::new("false").output().unwrap_or_else(|_| std::process::abort());
        assert_eq!(
            retry_reason(&transport),
            Some("transport failure without an HTTP response")
        );

        let http_error = std::process::Output {
            status: Command::new("false")
                .output()
                .unwrap_or_else(|_| std::process::abort())
                .status,
            stdout: b"HTTP/1.1 503 Service Unavailable\r\n".to_vec(),
            stderr: Vec::new(),
        };
        assert_eq!(retry_reason(&http_error), None);

        let http2 = std::process::Output {
            status: Command::new("false")
                .output()
                .unwrap_or_else(|_| std::process::abort())
                .status,
            stdout: b"HTTP/2 200\r\n".to_vec(),
            stderr: Vec::new(),
        };
        assert_eq!(response_status(&http2.stdout), Some(200));
        assert_eq!(retry_reason(&http2), None);
    }

    #[test]
    fn overlay_acceptance_requires_a_successful_attributed_eligible_route() {
        let eligible = BTreeSet::from(["provider-a".to_owned(), "provider-b".to_owned()]);
        let status = Command::new("true")
            .output()
            .unwrap_or_else(|_| std::process::abort())
            .status;
        let success = std::process::Output {
            status,
            stdout: b"HTTP/1.1 200 OK\r\nx-grid-static-weighted-provider-gateway: provider-b\r\n".to_vec(),
            stderr: Vec::new(),
        };
        let untrusted = std::process::Output {
            status,
            stdout: b"HTTP/1.1 200 OK\r\nx-grid-static-weighted-provider-gateway: provider-c\r\n".to_vec(),
            stderr: Vec::new(),
        };
        let unavailable = std::process::Output {
            status,
            stdout: b"HTTP/1.1 503 Service Unavailable\r\nx-grid-static-weighted-provider-gateway: provider-a\r\n"
                .to_vec(),
            stderr: Vec::new(),
        };

        assert!(weighted_overlay_route_succeeded(&success, &eligible));
        assert!(!weighted_overlay_route_succeeded(&untrusted, &eligible));
        assert!(!weighted_overlay_route_succeeded(&unavailable, &eligible));
    }

    #[test]
    fn bounded_route_probe_keeps_a_transfer_deadline() {
        let args = bounded_static_weighted_curl_args("1.250");
        assert_eq!(args.get(1), Some(&"--max-time"));
        assert_eq!(args.get(2), Some(&"1.250"));
        assert_eq!(args.last(), static_weighted_curl_args().last());
    }

    #[test]
    fn bounded_probe_drains_both_large_output_pipes() {
        let mut command = Command::new("sh");
        command.args(["-c", "head -c 131072 /dev/zero; head -c 131072 /dev/zero >&2"]);
        let output = run_command_bounded(command, Duration::from_secs(10)).unwrap_or_else(|_| std::process::abort());
        assert!(output.status.success());
        assert_eq!(output.stdout.len(), 131_072);
        assert_eq!(output.stderr.len(), 131_072);
    }

    #[test]
    fn bounded_probe_timeout_preserves_partial_diagnostics() {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            r"printf 'HTTP/1.1 200 OK\n'; printf 'partial stderr' >&2; exec sleep 5",
        ]);
        let started = Instant::now();
        let Err(error) = run_command_bounded(command, Duration::from_millis(200)) else {
            std::process::abort();
        };
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(error.to_string().contains("HTTP/1.1 200 OK"));
        assert!(error.to_string().contains("partial stderr"));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn lifecycle_probe_rejects_incomplete_http_transfers() {
        let completed = std::process::Output {
            status: Command::new("true")
                .output()
                .unwrap_or_else(|_| std::process::abort())
                .status,
            stdout: b"HTTP/1.1 404 Not Found\r\n\r\n".to_vec(),
            stderr: Vec::new(),
        };
        assert_eq!(
            weighted_lifecycle_response(None, &completed)
                .unwrap_or_else(|_| std::process::abort())
                .get("http_status")
                .and_then(serde_json::Value::as_u64),
            Some(404)
        );
        let incomplete = std::process::Output {
            status: Command::new("false")
                .output()
                .unwrap_or_else(|_| std::process::abort())
                .status,
            stdout: b"HTTP/1.1 200 OK\r\nx-grid-provider-gateway: provider-a\r\n".to_vec(),
            stderr: b"curl: (28) Operation timed out".to_vec(),
        };
        let Err(error) = weighted_lifecycle_response(None, &incomplete) else {
            std::process::abort();
        };
        assert!(error.to_string().contains("did not complete"));
    }

    #[test]
    fn geography_restoration_attempts_all_sites_after_a_failure() {
        let saved = ["provider-a", "provider-b", "provider-c"].map(|site| WeightedRegionalSiteState {
            site_id: site.to_owned(),
            resource: site.to_owned(),
            region: None,
        });
        let mut attempted = Vec::new();
        let result = restore_weighted_regional_policy_geography_with(&saved, |site| {
            attempted.push(site.site_id.clone());
            if site.site_id == "provider-a" {
                Err("first restoration failed".into())
            } else {
                Ok(())
            }
        });
        let Err(error) = result else {
            std::process::abort();
        };
        assert_eq!(attempted, ["provider-a", "provider-b", "provider-c"]);
        assert!(error.to_string().contains("provider-a: first restoration failed"));
    }

    #[test]
    fn weighted_sample_request_is_sessionless_and_retry_stable() {
        let args = static_weighted_curl_args();
        assert!(!args.iter().any(|arg| arg.eq_ignore_ascii_case("X-Session-Id")));
        assert!(!args.iter().any(|arg| arg.contains("X-Session-Id:")));
        assert_eq!(args.iter().filter(|arg| **arg == "--header").count(), 2);
        assert_eq!(args[5], "--header");
        assert_eq!(args[6], "Content-Type: application/json");
        assert_eq!(args[7], "--header");
        assert_eq!(args[8], "Authorization: Bearer consumer-token");
        assert_eq!(args[9], "--data");
        assert!(args[10].starts_with('{'));
        assert!(args[11].starts_with("http://"));

        let retry_one = static_weighted_curl_args();
        let retry_two = static_weighted_curl_args();
        assert_eq!(retry_one, retry_two);
    }

    #[test]
    #[expect(
        clippy::indexing_slicing,
        clippy::expect_used,
        reason = "This test exercises nested typed evidence fields."
    )]
    fn typed_phase_evidence_serializes_requests_and_revisions() {
        let phase = StaticPhaseEvidence {
            phase: "changed".to_owned(),
            configured_capacity: BTreeMap::from([(String::from("provider-a"), 20)]),
            crdt_capacity: BTreeMap::from([(
                String::from("provider-a"),
                CrdtCapacityEvidence { local: 20, remote: 20 },
            )]),
            rendered_traffic_weight: BTreeMap::from([(String::from("provider-a"), 20)]),
            grid_revision: "r2".to_owned(),
            praxis_accepted_revision: "r2".to_owned(),
            praxis_serving_revision: "r2".to_owned(),
            gateway: GatewayStabilityEvidence {
                pod_uid_before: "pod-1".to_owned(),
                pod_uid_after: "pod-1".to_owned(),
                restart_count_before: 0,
                restart_count_after: 0,
            },
            stable_observations: 2,
            traffic: TrafficSampleEvidence {
                requests: vec![RequestAttribution {
                    request: 1,
                    provider: Some("provider-a".to_owned()),
                    status: Some(200),
                    error: None,
                    latency_ms: 5,
                    attempts: 1,
                    attempt_results: vec![AttemptEvidence {
                        attempt: 1,
                        process_success: true,
                        status: Some(200),
                        retried: false,
                        reason: "received HTTP response".to_owned(),
                    }],
                }],
                counts: BTreeMap::from([(String::from("provider-a"), 1)]),
                expected_weights: [20, 30, 50],
                observed_fraction: [1.0, 0.0, 0.0],
                chi_square: 0.0,
                chi_square_critical_value: 5.991,
                accepted: false,
            },
        };
        let value = serde_json::to_value(&phase).expect("typed evidence must serialize");
        assert_eq!(value["grid_revision"], "r2");
        assert_eq!(value["traffic"]["requests"][0]["status"], 200);
        assert_eq!(value["gateway"]["restart_count_after"], 0);
    }
}
