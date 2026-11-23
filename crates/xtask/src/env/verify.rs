//! Provider inference baseline verification.
//!
//! Verifies that each provider cluster's configured backend is reachable
//! and serves the correct models via Chat Completions.  Supports both the
//! `inference-sim` and `mock-openai` provider backends.
//! Uses `kubectl port-forward` for host access and `curl` for HTTP.

use std::{
    collections::BTreeMap,
    net::{TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

#[cfg(test)]
use crate::env::config::ClusterRole;
use crate::env::{
    config::{ClusterDef, EnvConfig, ProviderBackend},
    kind,
};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Maximum attempts to connect after starting port-forward.
const PORT_FORWARD_RETRIES: u32 = 15;

/// Maximum time for one `kubectl port-forward` process to open its local listener.
const PORT_FORWARD_STARTUP_TIMEOUT: Duration = Duration::from_secs(20);

/// Delay between port-forward readiness retries.
const PORT_FORWARD_RETRY_DELAY: Duration = Duration::from_millis(500);

/// Initial settle time before first port-forward probe.
const PORT_FORWARD_SETTLE: Duration = Duration::from_secs(5);

/// Kubernetes namespace for inference-sim.
const NAMESPACE: &str = "default";

/// Inference-sim service port inside the cluster.
const INFERENCE_SIM_PORT: u16 = 8000;

/// `curl` connect timeout in seconds.
const CURL_CONNECT_TIMEOUT: u32 = 5;

/// `curl` maximum request time in seconds.
const CURL_MAX_TIME: u32 = 15;

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Verify all provider clusters can serve Chat Completions.
///
/// For each provider model: checks deployment readiness, opens a
/// port-forward, queries `/v1/models`, sends a Chat Completions
/// request, and validates the response shape.
///
/// # Errors
///
/// Returns an error if no providers exist or any assertion fails.
pub(crate) fn verify_providers(cfg: &EnvConfig) -> Result<(), Box<dyn std::error::Error>> {
    let mut tally = Tally::default();
    let mut providers_found = false;

    for name in &cfg.clusters.names {
        let Some(def) = cfg.clusters.definitions.get(name) else {
            continue;
        };
        if !def.role.is_provider() || def.models.is_empty() {
            continue;
        }
        providers_found = true;
        verify_one_provider(name, def, &mut tally)?;
    }

    if !providers_found {
        return Err("no provider clusters with models found".into());
    }

    tally.print_summary()
}

// ---------------------------------------------------------------------------
// Tally
// ---------------------------------------------------------------------------

/// Assertion pass/fail counter.
#[derive(Default)]
pub(crate) struct Tally {
    /// Number of passing assertions.
    pass: u32,
    /// Number of failing assertions.
    fail: u32,
}

impl Tally {
    /// Record a passing assertion.
    pub(crate) fn pass(&mut self, cluster: &str, message: &str) {
        eprintln!("  [PASS] {cluster} {message}");
        self.pass += 1;
    }

    /// Record a failing assertion with context.
    pub(crate) fn fail(&mut self, cluster: &str, message: &str, context: &str) {
        eprintln!("  [FAIL] {cluster} {message}");
        eprintln!("         context: {context}");
        eprintln!("         namespace: {NAMESPACE}");
        self.fail += 1;
    }

    /// Print summary and return error if any assertions failed.
    pub(crate) fn print_summary(self) -> Result<(), Box<dyn std::error::Error>> {
        eprintln!();
        if self.fail == 0 {
            eprintln!("RESULT: PASS provider inference baseline ({} assertions)", self.pass);
            Ok(())
        } else {
            eprintln!("RESULT: FAIL ({} passed, {} failed)", self.pass, self.fail);
            Err("provider verification failed".into())
        }
    }
}

// ---------------------------------------------------------------------------
// Per-provider verification
// ---------------------------------------------------------------------------

/// Verify one provider cluster by checking each configured model.
fn verify_one_provider(name: &str, def: &ClusterDef, tally: &mut Tally) -> Result<(), Box<dyn std::error::Error>> {
    let ctx = kind::kubectl_context(name);

    for model in &def.models {
        verify_one_model(name, &ctx, def, model, tally)?;
    }
    Ok(())
}

/// Verify one model's deployment, service, and Chat Completions.
fn verify_one_model(
    name: &str,
    ctx: &str,
    def: &ClusterDef,
    model: &str,
    tally: &mut Tally,
) -> Result<(), Box<dyn std::error::Error>> {
    let endpoint = backend_endpoint(def, model);

    if !backend_ready(name, def, model) {
        tally.fail(name, &format!("{} deployment available", endpoint.deployment), ctx);
        return Ok(());
    }
    tally.pass(name, &format!("{} deployment available", endpoint.deployment));

    let local_port = find_free_port()?;
    let mut pf = PortForwardGuard::start(ctx, &endpoint.service, local_port, endpoint.port)?;

    if !wait_for_port(local_port) {
        tally.fail(name, &format!("{} reachable via port-forward", endpoint.service), ctx);
        pf.stop();
        return Ok(());
    }
    tally.pass(name, &format!("{} reachable via port-forward", endpoint.service));

    if endpoint.requires_model_listing {
        check_model_listed(name, ctx, model, local_port, tally);
    } else {
        check_models_endpoint_reachable(name, ctx, local_port, tally);
    }
    check_chat_completions(name, ctx, model, local_port, tally);

    pf.stop();
    Ok(())
}

/// Endpoint details for a configured provider backend.
struct BackendEndpoint {
    /// Deployment name to check for readiness.
    deployment: String,
    /// Service name to port-forward.
    service: String,
    /// Service port to target.
    port: u16,
    /// Whether `/v1/models` must include the configured model.
    requires_model_listing: bool,
}

/// Return backend endpoint details for one configured model.
fn backend_endpoint(def: &ClusterDef, model: &str) -> BackendEndpoint {
    match def.backend {
        ProviderBackend::InferenceSim => {
            let service = kind::service_name(model);
            BackendEndpoint {
                deployment: service.clone(),
                service,
                port: INFERENCE_SIM_PORT,
                requires_model_listing: true,
            }
        },
        ProviderBackend::MockOpenai => BackendEndpoint {
            deployment: kind::MOCK_OPENAI_SVC.to_owned(),
            service: kind::MOCK_OPENAI_SVC.to_owned(),
            port: kind::MOCK_OPENAI_PORT,
            requires_model_listing: false,
        },
    }
}

/// Check backend readiness according to backend type.
fn backend_ready(name: &str, def: &ClusterDef, model: &str) -> bool {
    match def.backend {
        ProviderBackend::InferenceSim => kind::is_model_deployment_ready(name, model),
        ProviderBackend::MockOpenai => kind::is_provider_backend_ready(name, def),
    }
}

/// Verify the model appears in `/v1/models`.
fn check_model_listed(name: &str, ctx: &str, model: &str, port: u16, tally: &mut Tally) {
    match query_models(port) {
        Ok(models) if models.iter().any(|m| m == model) => {
            tally.pass(name, &format!("model {model} listed by /v1/models"));
        },
        Ok(models) => {
            let listed = models.join(", ");
            tally.fail(name, &format!("model {model} not in /v1/models (found: {listed})"), ctx);
        },
        Err(e) => {
            tally.fail(name, &format!("/v1/models query failed: {e}"), ctx);
        },
    }
}

/// Verify `/v1/models` is reachable without requiring configured-model listing.
fn check_models_endpoint_reachable(name: &str, ctx: &str, port: u16, tally: &mut Tally) {
    match query_models(port) {
        Ok(models) if !models.is_empty() => {
            tally.pass(name, "/v1/models returned model metadata");
        },
        Ok(_) => {
            tally.fail(name, "/v1/models returned no model metadata", ctx);
        },
        Err(e) => {
            tally.fail(name, &format!("/v1/models query failed: {e}"), ctx);
        },
    }
}

/// Send a Chat Completions request and validate the response.
fn check_chat_completions(name: &str, ctx: &str, model: &str, port: u16, tally: &mut Tally) {
    let resp = match send_chat_request(port, model) {
        Ok(r) => r,
        Err(e) => {
            tally.fail(name, &format!("chat {model} request failed: {e}"), ctx);
            return;
        },
    };

    if resp.status != 200 {
        let excerpt = safe_truncate(&resp.body, 200);
        tally.fail(
            name,
            &format!(
                "chat {model} returned {} (expected 200)\n         body: {excerpt}",
                resp.status
            ),
            ctx,
        );
        return;
    }
    tally.pass(name, &format!("chat completions {model} returned 200"));

    check_body_shape(name, ctx, model, &resp.body, tally);
}

/// Validate that the response body is Chat Completions-shaped JSON.
fn check_body_shape(name: &str, ctx: &str, model: &str, body: &str, tally: &mut Tally) {
    match serde_json::from_str::<serde_json::Value>(body) {
        Ok(json) if is_chat_completions_shaped(&json) => {
            tally.pass(name, &format!("chat {model} response is valid Chat Completions JSON"));
        },
        Ok(_) => {
            let excerpt = safe_truncate(body, 200);
            tally.fail(
                name,
                &format!("chat {model} missing expected fields\n         body: {excerpt}"),
                ctx,
            );
        },
        Err(e) => {
            tally.fail(name, &format!("chat {model} not valid JSON: {e}"), ctx);
        },
    }
}

// ---------------------------------------------------------------------------
// Port-forward guard
// ---------------------------------------------------------------------------

/// RAII guard that kills the `kubectl port-forward` child on drop.
pub(crate) struct PortForwardGuard {
    /// The port-forward child process.
    child: Option<Child>,
    /// Startup announcements written only by this child.
    startup: tempfile::NamedTempFile,
    /// Pod target port, when no Service port remapping can occur.
    target_port: Option<u16>,
}

impl PortForwardGuard {
    /// Start a `kubectl port-forward` to a named service.
    pub(crate) fn start(
        context: &str,
        svc_name: &str,
        local_port: u16,
        svc_port: u16,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let (resource, mapping) = port_forward_args("svc", svc_name, local_port, svc_port);
        Self::start_inner(context, NAMESPACE, &resource, &mapping, Stdio::null())
    }

    /// Let kubectl select a loopback port and return it only after its own announcement.
    pub(crate) fn start_resource_allocated(
        context: &str,
        namespace: &str,
        resource: &str,
        target_port: u16,
    ) -> Result<(Self, u16), Box<dyn std::error::Error>> {
        let mut guard = Self::start_inner(
            context,
            namespace,
            resource,
            &format!(":{target_port}"),
            Stdio::inherit(),
        )?;
        let port = guard.wait_for_announced_port(None, PORT_FORWARD_STARTUP_TIMEOUT)?;
        Ok((guard, port))
    }

    /// Start a port-forward with child diagnostics inherited by the xtask log.
    pub(crate) fn start_with_diagnostics(
        context: &str,
        namespace: &str,
        svc_name: &str,
        local_port: u16,
        svc_port: u16,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let (resource, mapping) = port_forward_args("svc", svc_name, local_port, svc_port);
        Self::start_inner(context, namespace, &resource, &mapping, Stdio::inherit())
    }

    /// Start a port-forward with diagnostics to an explicitly typed Kubernetes resource.
    pub(crate) fn start_resource_with_diagnostics(
        context: &str,
        namespace: &str,
        resource: &str,
        local_port: u16,
        target_port: u16,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let mapping = format!("{local_port}:{target_port}");
        Self::start_inner(context, namespace, resource, &mapping, Stdio::inherit())
    }

    /// Spawn a port-forward with the requested stderr handling.
    fn start_inner(
        context: &str,
        namespace: &str,
        resource: &str,
        mapping: &str,
        stderr: Stdio,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let startup = tempfile::NamedTempFile::new()?;
        let target_port = resource
            .starts_with("pod/")
            .then(|| mapping.rsplit_once(':').and_then(|(_, port)| port.parse().ok()))
            .flatten();
        let child = Command::new("kubectl")
            .args([
                "--context",
                context,
                "-n",
                namespace,
                "port-forward",
                "--address",
                "127.0.0.1",
                resource,
                mapping,
            ])
            .stdout(Stdio::from(startup.reopen()?))
            .stderr(stderr)
            .spawn()?;
        Ok(Self {
            child: Some(child),
            startup,
            target_port,
        })
    }

    /// Require an announcement from this child, not merely an unrelated local listener.
    pub(crate) fn wait_until_ready(&mut self, local_port: u16) -> Result<(), Box<dyn std::error::Error>> {
        self.wait_for_announced_port(Some(local_port), PORT_FORWARD_STARTUP_TIMEOUT)?;
        Ok(())
    }

    /// Read the child's startup file until its reported port is listening or startup fails.
    #[expect(clippy::disallowed_methods, reason = "synchronous child startup polling")]
    fn wait_for_announced_port(
        &mut self,
        expected: Option<u16>,
        timeout: Duration,
    ) -> Result<u16, Box<dyn std::error::Error>> {
        let deadline = Instant::now() + timeout;
        loop {
            self.require_running()?;
            let output = std::fs::read_to_string(self.startup.path())?;
            let port = output
                .split_inclusive('\n')
                .filter(|line| line.ends_with('\n'))
                .find_map(|line| announced_forward_port(line.trim_end(), expected, self.target_port));
            let remaining = deadline.saturating_duration_since(Instant::now());
            if let Some(port) = port
                && !remaining.is_zero()
                && TcpStream::connect_timeout(
                    &std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)),
                    remaining.min(PORT_FORWARD_RETRY_DELAY),
                )
                .is_ok()
            {
                self.require_running()?;
                return Ok(port);
            }
            if Instant::now() >= deadline {
                return Err(
                    format!("kubectl did not confirm its own loopback listener within {timeout:?}: {output}").into(),
                );
            }
            std::thread::sleep(PORT_FORWARD_RETRY_DELAY.min(deadline.saturating_duration_since(Instant::now())));
        }
    }

    /// Check that the process which owns the announcement has not exited.
    fn require_running(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let child = self.child.as_mut().ok_or("port-forward process is no longer running")?;
        if let Some(status) = child.try_wait()? {
            self.child = None;
            return Err(format!("kubectl port-forward exited with {status} before readiness").into());
        }
        Ok(())
    }

    /// Kill the port-forward process.
    pub(crate) fn stop(&mut self) {
        if let Some(ref mut child) = self.child {
            let _kill = child.kill();
            let _wait = child.wait();
        }
        self.child = None;
    }
}

/// Parse only a child's IPv4 loopback forwarding announcement.
fn announced_forward_port(line: &str, expected: Option<u16>, target: Option<u16>) -> Option<u16> {
    let (local, remote) = line.strip_prefix("Forwarding from 127.0.0.1:")?.split_once(" -> ")?;
    let port = local.parse::<u16>().ok()?;
    let remote = remote.parse::<u16>().ok()?;
    (port > 0
        && remote > 0
        && expected.is_none_or(|expected| expected == port)
        && target.is_none_or(|target| target == remote))
    .then_some(port)
}

impl Drop for PortForwardGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Build the `kubectl port-forward` resource and mapping arguments.
///
/// Returns `("{resource_type}/{name}", "{local_port}:{target_port}")`.
fn port_forward_args(resource_type: &str, name: &str, local_port: u16, target_port: u16) -> (String, String) {
    let resource = format!("{resource_type}/{name}");
    let mapping = format!("{local_port}:{target_port}");
    (resource, mapping)
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------

/// Response from an HTTP request.
pub(crate) struct HttpResponse {
    /// HTTP status code.
    pub(crate) status: u16,
    /// Response body.
    pub(crate) body: String,
    /// Response headers (lowercase keys).
    pub(crate) headers: BTreeMap<String, String>,
}

/// Query `/v1/models` and return the list of model IDs.
fn query_models(port: u16) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let url = format!("http://127.0.0.1:{port}/v1/models");
    let resp = curl_get(&url)?;
    if resp.status != 200 {
        return Err(format!("/v1/models returned {}", resp.status).into());
    }
    parse_model_ids(&resp.body)
}

/// Send a Chat Completions request and return status + body.
fn send_chat_request(port: u16, model: &str) -> Result<HttpResponse, Box<dyn std::error::Error>> {
    let url = format!("http://127.0.0.1:{port}/v1/chat/completions");
    let body = format!(r#"{{"model":"{model}","messages":[{{"role":"user","content":"hello"}}],"max_tokens":1}}"#);
    curl_post(&url, &body)
}

/// HTTP GET via `curl`.
pub(crate) fn curl_get(url: &str) -> Result<HttpResponse, Box<dyn std::error::Error>> {
    let connect_timeout = CURL_CONNECT_TIMEOUT.to_string();
    let max_time = CURL_MAX_TIME.to_string();
    let output = Command::new("curl")
        .args([
            "-s",
            "-w",
            "\n%{http_code}",
            "--connect-timeout",
            &connect_timeout,
            "--max-time",
            &max_time,
            url,
        ])
        .output()?;
    parse_curl_output(&String::from_utf8(output.stdout)?)
}

/// HTTP POST via `curl`.
pub(crate) fn curl_post(url: &str, body: &str) -> Result<HttpResponse, Box<dyn std::error::Error>> {
    let connect_timeout = CURL_CONNECT_TIMEOUT.to_string();
    let max_time = CURL_MAX_TIME.to_string();
    let output = Command::new("curl")
        .args([
            "-s",
            "-w",
            "\n%{http_code}",
            "--connect-timeout",
            &connect_timeout,
            "--max-time",
            &max_time,
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            body,
            url,
        ])
        .output()?;
    parse_curl_output(&String::from_utf8(output.stdout)?)
}

/// Parse `curl` output where the last line is the HTTP status code.
pub(crate) fn parse_curl_output(raw: &str) -> Result<HttpResponse, Box<dyn std::error::Error>> {
    let trimmed = raw.trim_end();
    let (body, code_line) = trimmed.rsplit_once('\n').unwrap_or(("", trimmed));
    let status: u16 = code_line
        .trim()
        .parse()
        .map_err(|e| format!("failed to parse HTTP status: {e}"))?;
    Ok(HttpResponse {
        status,
        body: body.to_owned(),
        headers: BTreeMap::new(),
    })
}

/// Parse model IDs from an OpenAI-compatible `/v1/models` response.
fn parse_model_ids(body: &str) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let json: serde_json::Value = serde_json::from_str(body)?;
    let data = json.get("data").and_then(serde_json::Value::as_array);
    let Some(data) = data else {
        return Err("model list missing 'data' array".into());
    };
    let ids: Vec<String> = data
        .iter()
        .filter_map(|entry| entry.get("id").and_then(serde_json::Value::as_str).map(str::to_owned))
        .collect();
    Ok(ids)
}

/// Check whether a JSON value looks like a Chat Completions response.
///
/// Requires a `choices` array, the standard `OpenAI` success shape.
/// Rejects error-shaped JSON even if it has other fields.
fn is_chat_completions_shaped(json: &serde_json::Value) -> bool {
    json.get("error").is_none() && json.get("choices").is_some_and(serde_json::Value::is_array)
}

// ---------------------------------------------------------------------------
// Networking helpers
// ---------------------------------------------------------------------------

/// Find an available local TCP port.
pub(crate) fn find_free_port() -> Result<u16, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    drop(listener);
    Ok(port)
}

/// Wait for a local port to accept connections.
#[expect(
    clippy::disallowed_methods,
    reason = "xtask is synchronous; no async runtime available for tokio::time::sleep"
)]
pub(crate) fn wait_for_port(port: u16) -> bool {
    std::thread::sleep(PORT_FORWARD_SETTLE);

    for _ in 0..PORT_FORWARD_RETRIES {
        if TcpStream::connect(format!("127.0.0.1:{port}")).is_ok() {
            return true;
        }
        std::thread::sleep(PORT_FORWARD_RETRY_DELAY);
    }
    false
}

// ---------------------------------------------------------------------------
// Output helpers
// ---------------------------------------------------------------------------

/// Truncate a string for diagnostic output (UTF-8 safe).
pub(crate) fn safe_truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or(s)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarding_announcements_validate_local_owner_and_allow_service_remapping() {
        assert_eq!(
            announced_forward_port("Forwarding from 127.0.0.1:12345 -> 8000", None, Some(8000)),
            Some(12345)
        );
        assert_eq!(
            announced_forward_port("Forwarding from 127.0.0.1:12345 -> 8000", Some(12345), None),
            Some(12345)
        );
        for line in [
            "Forwarding from 0.0.0.0:12345 -> 8000",
            "Forwarding from 127.0.0.1:0 -> 8000",
            "error: address in use",
            "Forwarding from 127.0.0.1:12345 -> invalid",
        ] {
            assert_eq!(announced_forward_port(line, None, Some(8000)), None);
        }
        assert_eq!(
            announced_forward_port("Forwarding from 127.0.0.1:12345 -> 8000", Some(9), None),
            None
        );
        assert_eq!(
            announced_forward_port("Forwarding from 127.0.0.1:12345 -> 9000", None, Some(8000)),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn alien_listener_cannot_make_a_silent_child_ready_and_child_is_reaped() -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let port = listener.local_addr()?.port();
        let mut guard = PortForwardGuard {
            child: Some(Command::new("sleep").arg("30").spawn()?),
            startup: tempfile::NamedTempFile::new()?,
            target_port: Some(8000),
        };
        assert!(
            guard
                .wait_for_announced_port(Some(port), Duration::from_millis(20))
                .is_err(),
            "an unrelated listener cannot establish child readiness"
        );
        guard.stop();
        assert!(guard.child.is_none());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn owned_announcement_is_required_and_an_exited_child_cannot_reuse_it() -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let port = listener.local_addr()?.port();
        let mut capture = tempfile::NamedTempFile::new()?;
        std::io::Write::write_all(
            capture.as_file_mut(),
            format!("Forwarding from 127.0.0.1:{port} -> 8000\n").as_bytes(),
        )?;
        let mut guard = PortForwardGuard {
            child: Some(Command::new("sleep").arg("30").spawn()?),
            startup: capture,
            target_port: Some(8000),
        };
        assert_eq!(guard.wait_for_announced_port(Some(port), Duration::from_secs(1))?, port);
        guard.stop();
        guard.child = Some(Command::new("sh").args(["-c", "exit 0"]).spawn()?);
        guard.child.as_mut().ok_or("fixture child missing")?.wait()?;
        assert!(guard.wait_until_ready(port).is_err());
        Ok(())
    }

    #[test]
    fn find_free_port_returns_nonzero() {
        let port = find_free_port();
        assert!(port.is_ok(), "should find a free port");
        let port = port.unwrap_or_else(|_| std::process::abort());
        assert!(port > 0, "port should be nonzero");
    }

    #[test]
    fn port_forward_args_correct_syntax() {
        let (resource, mapping) = port_forward_args("svc", "inference-sim-llama-3-2-8b", 12345, 8000);
        assert_eq!(
            resource, "svc/inference-sim-llama-3-2-8b",
            "resource should be svc/ prefix only"
        );
        assert_eq!(mapping, "12345:8000", "mapping should be local:remote");
    }

    #[test]
    fn parse_curl_output_extracts_status_and_body() {
        let raw = "{\"choices\":[]}\n200";
        let resp = parse_curl_output(raw).unwrap_or_else(|_| std::process::abort());
        assert_eq!(resp.status, 200, "should parse status code");
        assert_eq!(resp.body, "{\"choices\":[]}", "should extract body");
    }

    #[test]
    fn parse_curl_output_no_body() {
        let raw = "404";
        let resp = parse_curl_output(raw).unwrap_or_else(|_| std::process::abort());
        assert_eq!(resp.status, 404, "should parse status-only output");
        assert!(resp.body.is_empty(), "body should be empty");
    }

    #[test]
    fn parse_model_ids_extracts_ids() {
        let body = r#"{"data":[{"id":"mistral-7b","object":"model"},{"id":"llama-3.2-8b","object":"model"}]}"#;
        let ids = parse_model_ids(body).unwrap_or_else(|_| std::process::abort());
        assert_eq!(ids, vec!["mistral-7b", "llama-3.2-8b"], "should extract model IDs");
    }

    #[test]
    fn parse_model_ids_empty_data() {
        let body = r#"{"data":[]}"#;
        let ids = parse_model_ids(body).unwrap_or_else(|_| std::process::abort());
        assert!(ids.is_empty(), "empty data should produce empty list");
    }

    #[test]
    fn parse_model_ids_missing_data() {
        let body = r#"{"error":"not found"}"#;
        let result = parse_model_ids(body);
        assert!(result.is_err(), "missing data array should fail");
    }

    #[test]
    fn is_chat_completions_shaped_with_choices() {
        let json: serde_json::Value = serde_json::from_str(r#"{"choices":[{"message":{"content":"hi"}}]}"#)
            .unwrap_or_else(|_| std::process::abort());
        assert!(is_chat_completions_shaped(&json), "should recognize choices array");
    }

    #[test]
    fn is_chat_completions_shaped_rejects_error() {
        let json: serde_json::Value = serde_json::from_str(r#"{"error":{"message":"fail"},"choices":[]}"#)
            .unwrap_or_else(|_| std::process::abort());
        assert!(
            !is_chat_completions_shaped(&json),
            "should reject error-shaped responses even with choices"
        );
    }

    #[test]
    fn is_chat_completions_shaped_rejects_no_choices() {
        let json: serde_json::Value =
            serde_json::from_str(r#"{"object":"chat.completion"}"#).unwrap_or_else(|_| std::process::abort());
        assert!(
            !is_chat_completions_shaped(&json),
            "should reject responses without choices array"
        );
    }

    #[test]
    fn backend_endpoint_for_inference_sim_uses_model_service() {
        let def = ClusterDef {
            models: vec!["model-a".to_owned()],
            role: ClusterRole::Provider,
            backend: ProviderBackend::InferenceSim,
        };

        let endpoint = backend_endpoint(&def, "model-a");

        assert_eq!(
            endpoint.deployment, "inference-sim-model-a",
            "deployment should be per-model"
        );
        assert_eq!(endpoint.service, "inference-sim-model-a", "service should be per-model");
        assert_eq!(endpoint.port, INFERENCE_SIM_PORT, "port should be inference-sim port");
        assert!(
            endpoint.requires_model_listing,
            "inference-sim should prove the configured model is listed"
        );
    }

    #[test]
    fn backend_endpoint_for_mock_openai_uses_shared_service() {
        let def = ClusterDef {
            models: vec!["model-a".to_owned()],
            role: ClusterRole::Provider,
            backend: ProviderBackend::MockOpenai,
        };

        let endpoint = backend_endpoint(&def, "model-a");

        assert_eq!(
            endpoint.deployment,
            kind::MOCK_OPENAI_SVC,
            "deployment should be shared mock-openai service"
        );
        assert_eq!(
            endpoint.service,
            kind::MOCK_OPENAI_SVC,
            "service should be shared mock-openai service"
        );
        assert_eq!(endpoint.port, kind::MOCK_OPENAI_PORT, "port should be mock-openai port");
        assert!(
            !endpoint.requires_model_listing,
            "mock-openai accepts arbitrary requested models"
        );
    }
}
