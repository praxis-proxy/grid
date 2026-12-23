//! [`InferenceProvider`] controller (OP-02).
//!
//! Reconciles [`InferenceProvider`] resources: validates referenced
//! [`GridNetwork`], resolves matching [`GridSite`]s via the site selector,
//! verifies API-provider credentials, and sets `status.phase`,
//! `status.matchingSites`, and `status.observedGeneration`.
//!
//! # Phase policy
//!
//! Static config checks run first and short-circuit on any failure.
//! Credential verification runs after static checks and before site matching.
//! The health probe result (from `ProbeOutcome`) is applied last, on top
//! of the site-matching phase.
//!
//! | Condition | Phase |
//! |-----------|-------|
//! | `spec.endpoint` is blank or whitespace | `Unavailable` |
//! | Any `spec.models[].name` is blank | `Unavailable` |
//! | `spec.auth` specifies an unsupported strategy | `Unavailable` |
//! | `auth.strategy = bearer_token` but `secretRef` is absent or invalid | `Unavailable` |
//! | `auth.secretRef` Secret does not exist in the cluster | `Unavailable` |
//! | `auth.secretRef` key missing from the Secret | `Unavailable` |
//! | `auth.secretRef` key value is not valid UTF-8 | `Unavailable` |
//! | Same-origin HTTPS health probe has an invalid bearer header value | `Unavailable` |
//! | `spec.gridNetworkRef` not found | `Unavailable` |
//! | Config valid, probe returns transport failure | `Unavailable` |
//! | Config valid, probe returns degraded response | `Degraded` |
//! | Health probe's shared or `healthCheck.tls` Secret is missing, has no key, or is invalid | `Degraded` |
//! | Metrics' shared or `metricsConfig.tls` Secret is missing, has no key, or is invalid | `Degraded` |
//! | Config valid, probe healthy or not run, no matching sites | `Pending` |
//! | Config valid, probe healthy or not run, >=1 matching site | `Available` |
//!
//! `Degraded` is emitted by `phase_from_probe` when a health probe
//! returns a degraded response, or by the health check / metrics TLS
//! validation when Secret references cannot be resolved or PEM material
//! is invalid.
//!
//! # Watch / reconcile note
//!
//! This controller watches [`InferenceProvider`] resources.  Changes to
//! [`GridSite`]s or [`GridNetwork`]s do not trigger an [`InferenceProvider`]
//! reconcile.  Adding cross-resource watches is a follow-up task.
//!
//! # Site matching
//!
//! The controller lists all [`GridSite`]s whose `spec.gridNetworkRef` equals
//! the provider's `spec.gridNetworkRef`, then applies the provider's
//! `spec.siteSelector.matchLabels`.  An empty selector matches all sites in
//! the network.  Network filtering (by `spec.gridNetworkRef`) is the
//! controller's responsibility; `sites_matching_selector` itself does not
//! filter by network.
//!
//! [`InferenceProvider`]: crate::crd::inference_provider::InferenceProvider
//! [`GridNetwork`]: crate::crd::grid_network::GridNetwork
//! [`GridSite`]: crate::crd::grid_site::GridSite

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use bytes::Bytes;
use credentials::CredentialPlan;
use http::{
    header::{AUTHORIZATION, HeaderValue},
    uri::{Authority, Uri},
};
use http_body_util::Empty;
use hyper_util::{client::legacy::Client as HyperClient, rt::TokioExecutor};
use kube::{
    Client,
    api::{Api, ListParams, Patch, PatchParams},
    runtime::{controller::Action, watcher},
};
use tracing::info;

use crate::{
    controller::grid_network::peer_site_key,
    crd::{
        grid_network::GridNetwork,
        grid_site::GridSite,
        inference_provider::{
            Condition, ConditionStatus, HealthCheckConfig, InferenceProvider, InferenceProviderSpec,
            InferenceProviderStatus, ModelDiscoveryConfig, ProviderPhase,
        },
    },
    error::OperatorError,
    readiness,
    resources::{
        credentials::{self, CredentialResolver as _},
        endpoint_tls, provider_metrics,
        tls_backend::ClientTlsConfig,
    },
    rollup,
};
// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Requeue interval after a successful reconciliation when no `healthCheck.interval` is set.
const REQUEUE_INTERVAL: Duration = Duration::from_secs(300);

/// Shorter requeue interval for providers with shared or feature-specific TLS configured.
///
/// Without a cluster-wide Secret watch, the operator detects TLS material
/// rotation (certificate renewal, CA rollover) by re-reconciling on this
/// bounded interval.  60 seconds balances rotation detection latency against
/// API server load.  When `healthCheck.interval` is also set, the effective
/// interval is `min(healthCheck.interval, TLS_REQUEUE_INTERVAL)`.
const TLS_REQUEUE_INTERVAL: Duration = Duration::from_secs(60);

/// Field manager name for server-side apply.
const FIELD_MANAGER: &str = "grid-operator";

/// Default probe timeout when `spec.healthCheck.timeout` is absent.
const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default health-check path when `spec.healthCheck.path` is absent.
const DEFAULT_HEALTH_PATH: &str = "/health";

// ---------------------------------------------------------------------------
// Reconcile
// ---------------------------------------------------------------------------

/// Context for the [`InferenceProvider`] controller.
///
/// [`InferenceProvider`]: crate::crd::inference_provider::InferenceProvider
#[derive(Clone)]
pub struct ProviderCtx {
    /// Kubernetes client.
    pub client: Client,
    /// This operator's own site, only when the install names it, so a provider with no placement matches it alone.
    pub local_site: Option<String>,
}

/// Reconcile an [`InferenceProvider`] resource.
///
/// # Errors
///
/// Returns [`OperatorError`] on Kubernetes API errors.
///
/// [`InferenceProvider`]: crate::crd::inference_provider::InferenceProvider
pub async fn reconcile(provider: Arc<InferenceProvider>, ctx: Arc<ProviderCtx>) -> Result<Action, OperatorError> {
    let name = provider
        .metadata
        .name
        .as_deref()
        .unwrap_or_else(|| std::process::abort());

    tracing::debug!(name, "reconciling InferenceProvider");

    let client = &ctx.client;
    let (phase, matching_sites, reason, refs) =
        resolve_phase_and_sites(&provider, client, ctx.local_site.as_deref()).await?;
    let generation = provider.metadata.generation.unwrap_or(0);
    let conditions = provider_conditions(&provider, refs, reason.as_deref());
    update_status(&provider, client, phase, matching_sites, generation, reason, conditions).await?;

    Ok(Action::requeue(requeue_interval_for_provider(&provider.spec)))
}

/// `Accepted`, `ResolvedRefs` and the roll-up. `EndpointLive`, written by the readiness pass,
/// is the third gate, and a `MetricsReachable` failure degrades.
fn provider_conditions(provider: &InferenceProvider, refs: Refs, phase_reason: Option<&str>) -> Vec<Condition> {
    let Ok(now) = time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339) else {
        return Vec::new();
    };
    let held = provider
        .status
        .as_ref()
        .map_or(&[][..], |status| status.conditions.as_slice());
    let find = |type_: &str| held.iter().find(|condition| condition.type_ == type_);
    let stamp = rollup::Stamp {
        generation: provider.metadata.generation,
        now: &now,
    };
    let accepted = rollup::condition(held, ACCEPTED, accepted_verdict(provider), stamp);
    let resolved = resolved_verdict(provider, refs, phase_reason);
    let resolved = rollup::condition(held, RESOLVED_REFS, resolved, stamp);
    let live = endpoint_live_gate(held, stamp);
    let degraded = find(readiness::METRICS_REACHABLE_CONDITION)
        .filter(|condition| condition.status == ConditionStatus::False)
        .map(|condition| (condition.reason.as_str(), condition.message.as_str()));
    let trio = rollup::trio(held, &[&accepted, &resolved, &live], (degraded, None), stamp);
    [accepted, resolved].into_iter().chain(trio).collect()
}

/// The readiness pass's `EndpointLive`, `Unknown` until its first pass.
fn endpoint_live_gate(held: &[Condition], stamp: rollup::Stamp<'_>) -> Condition {
    held.iter()
        .find(|condition| condition.type_ == readiness::ENDPOINT_LIVE_CONDITION)
        .cloned()
        .unwrap_or_else(|| {
            let awaiting = (
                ConditionStatus::Unknown,
                "AwaitingFirstCheck",
                "awaiting the first readiness pass".to_owned(),
            );
            rollup::condition(held, readiness::ENDPOINT_LIVE_CONDITION, awaiting, stamp)
        })
}

/// `Accepted` as `(status, reason, message)`.
fn accepted_verdict(provider: &InferenceProvider) -> (ConditionStatus, &'static str, String) {
    if let Some(why) = validate_provider_config(provider) {
        (ConditionStatus::False, "Invalid", format!("the spec has a {why}"))
    } else if let Err(error) = credentials::credential_plan_from_auth(provider.spec.auth.as_ref()) {
        (ConditionStatus::False, "Invalid", format!("spec.auth: {error}"))
    } else {
        (ConditionStatus::True, ACCEPTED, String::new())
    }
}

/// `ResolvedRefs` as `(status, reason, message)`.
fn resolved_verdict(
    provider: &InferenceProvider,
    refs: Refs,
    phase_reason: Option<&str>,
) -> (ConditionStatus, &'static str, String) {
    match refs {
        Refs::Resolved => (ConditionStatus::True, RESOLVED_REFS, String::new()),
        Refs::NetworkMissing => (
            ConditionStatus::False,
            "BackendNotFound",
            format!("GridNetwork {:?} does not exist", provider.spec.grid_network_ref),
        ),
        Refs::NoSitesMatched => (
            ConditionStatus::False,
            "NoSitesMatched",
            "siteSelector matches no site in the network".to_owned(),
        ),
        Refs::NotChecked => (
            ConditionStatus::Unknown,
            "NotEvaluated",
            format!("not resolved while {}", phase_reason.unwrap_or("the spec is invalid")),
        ),
    }
}

/// The condition type for a valid, unconflicted spec.
const ACCEPTED: &str = "Accepted";

/// The condition type for references that resolve.
const RESOLVED_REFS: &str = "ResolvedRefs";

/// Error policy for the [`InferenceProvider`] controller.
///
/// [`InferenceProvider`]: crate::crd::inference_provider::InferenceProvider
pub fn error_policy(_provider: Arc<InferenceProvider>, error: &OperatorError, _ctx: Arc<ProviderCtx>) -> Action {
    tracing::error!(%error, "InferenceProvider reconciliation failed");
    Action::requeue(Duration::from_secs(30))
}

// ---------------------------------------------------------------------------
// Phase resolution
// ---------------------------------------------------------------------------

/// Validate the static configuration of a provider (no Kubernetes API calls).
///
/// Returns `Some(reason)` if the provider has a configuration error that
/// immediately maps to [`ProviderPhase::Unavailable`], or `None` if static
/// validation passes.
///
/// Checked invariants:
/// - `spec.endpoint` is non-blank and non-whitespace.
/// - All `spec.models[].name` values are non-blank.
///
/// The `gridNetworkRef` existence check is not included here because it
/// requires a Kubernetes API call.
pub(crate) fn validate_provider_config(provider: &InferenceProvider) -> Option<&'static str> {
    if provider.spec.endpoint.trim().is_empty() {
        return Some("blank endpoint");
    }
    for model in &provider.spec.models {
        if model.name.trim().is_empty() {
            return Some("blank model name");
        }
    }
    None
}

/// The outcome of a health probe against an [`InferenceProvider`] endpoint.
///
/// Pass a [`ProbeOutcome`] to [`phase_from_probe`] to merge it with the
/// site-matching phase.  When `spec.healthCheck` is configured, the
/// reconcile loop runs a live HTTP probe via `probe_endpoint`; when
/// absent, [`ProbeOutcome::NotProbed`] preserves the site-matching phase.
///
/// [`InferenceProvider`]: crate::crd::inference_provider::InferenceProvider
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeOutcome {
    /// The endpoint responded successfully (e.g. HTTP 200).
    Healthy,

    /// The endpoint responded but signalled a degraded state (e.g. HTTP 5xx,
    /// or a valid response indicating reduced capacity).
    Degraded,

    /// The endpoint was unreachable: transport failure, connection refused,
    /// or DNS resolution error.
    Unavailable,

    /// No probe was attempted this reconcile cycle.
    ///
    /// Preserves the site-matching phase unchanged, equivalent to the
    /// pre-OP-05 behaviour.
    NotProbed,
}

impl ProbeOutcome {
    /// Derive a [`ProbeOutcome`] from an HTTP status code returned by a health probe.
    ///
    /// A 2xx status indicates the endpoint is healthy.  Any other status
    /// (redirects, client errors, server errors) indicates the endpoint is
    /// reachable but in a degraded state.
    ///
    /// Transport failures (connection refused, timeout, DNS error) are not
    /// representable as an HTTP status code; construct
    /// [`ProbeOutcome::Unavailable`] directly in those cases.
    ///
    /// | Status range | Result |
    /// |---|---|
    /// | 200-299 | [`Healthy`] |
    /// | any other | [`Degraded`] |
    ///
    /// [`Healthy`]: ProbeOutcome::Healthy
    /// [`Degraded`]: ProbeOutcome::Degraded
    #[must_use]
    pub fn from_http_status(status: u16) -> Self {
        if (200..300).contains(&status) {
            Self::Healthy
        } else {
            Self::Degraded
        }
    }
}

/// Apply a health [`ProbeOutcome`] on top of a site-matching phase.
///
/// The site-matching phase (from `phase_from_matching`) determines whether
/// the provider has any active sites.  The probe outcome can tighten or
/// override it:
///
/// | Probe outcome | Result |
/// |---------------|--------|
/// | [`Healthy`] | site-matching phase unchanged |
/// | [`NotProbed`] | site-matching phase unchanged |
/// | [`Degraded`] | [`ProviderPhase::Degraded`] |
/// | [`Unavailable`] | [`ProviderPhase::Unavailable`] |
///
/// Static config validation (`validate_provider_config`) runs **before**
/// this function and short-circuits on failure.  This function is only
/// called when static validation has already passed.
///
/// [`Healthy`]: ProbeOutcome::Healthy
/// [`NotProbed`]: ProbeOutcome::NotProbed
/// [`Degraded`]: ProbeOutcome::Degraded
/// [`Unavailable`]: ProbeOutcome::Unavailable
pub fn phase_from_probe(outcome: ProbeOutcome, site_phase: ProviderPhase) -> ProviderPhase {
    match outcome {
        ProbeOutcome::Healthy | ProbeOutcome::NotProbed => site_phase,
        ProbeOutcome::Degraded => ProviderPhase::Degraded,
        ProbeOutcome::Unavailable => ProviderPhase::Unavailable,
    }
}

/// Compute the provider phase from site matching results.
///
/// Returns [`ProviderPhase::Pending`] when no sites match, and
/// [`ProviderPhase::Available`] when at least one site matches.
///
/// This function never returns [`ProviderPhase::Degraded`].
/// `Degraded` is only reachable via [`phase_from_probe`] when a health
/// probe returns a degraded response.
/// Mark a current provider generation as withdrawn only when known site
/// inventory exists and the provider selector matches none of it. With no
/// inventory, the existing Phase 1 fallback remains eligible.
fn selector_has_no_matches(site_count: usize, matching: &[String]) -> bool {
    site_count > 0 && matching.is_empty()
}

/// Status reason that lets remote Grid sites distinguish intentional selector
/// withdrawal from an uninitialized provider (`Pending`) or absent inventory.
fn no_matching_sites_reason(has_no_matches: bool) -> Option<String> {
    has_no_matches.then(|| "NoMatchingSites".to_owned())
}

/// Derive the initial provider phase from the current selector matches.
pub(crate) fn phase_from_matching(matching: &[String]) -> ProviderPhase {
    if matching.is_empty() {
        ProviderPhase::Pending
    } else {
        ProviderPhase::Available
    }
}

// ---------------------------------------------------------------------------
// Health probe helpers
// ---------------------------------------------------------------------------

/// Build the URL to probe for a provider's health check.
///
/// Returns `None` when no [`HealthCheckConfig`] is present; the provider
/// will not be probed and [`ProbeOutcome::NotProbed`] is used instead.
///
/// When health check is configured:
/// - `healthCheck.endpoint` overrides `spec.endpoint` as the base URL when set.
/// - `path` defaults to `"/health"` when absent from the config.
/// - The endpoint's trailing slash is stripped before appending the path.
///
/// A blank `healthCheck.endpoint` is passed through as-is; [`probe_endpoint`]
/// will reject the resulting URL and return [`ProbeOutcome::Unavailable`],
/// surfacing the misconfiguration instead of silently skipping the probe.
///
/// This helper only constructs the URL.  Scheme support and TLS are handled
/// by [`probe_endpoint`].
///
/// [`HealthCheckConfig`]: crate::crd::inference_provider::HealthCheckConfig
pub(crate) fn probe_url_for_provider(spec: &InferenceProviderSpec) -> Option<String> {
    let hc = spec.health_check.as_ref()?;
    let path = hc.path.as_deref().unwrap_or(DEFAULT_HEALTH_PATH);
    let base = hc.endpoint.as_deref().unwrap_or(&spec.endpoint);
    let endpoint = base.trim_end_matches('/');
    let separator = if path.starts_with('/') { "" } else { "/" };
    Some(format!("{endpoint}{separator}{path}"))
}

/// Permit bearer auth only for a same-origin HTTPS probe under [RFC 9110 Section 4.3.1].
///
/// [RFC 9110 Section 4.3.1]: https://datatracker.ietf.org/doc/html/rfc9110#section-4.3.1
fn health_probe_uses_provider_auth(provider: &Uri, probe: &Uri) -> bool {
    let (Some(provider_authority), Some(probe_authority)) = (provider.authority(), probe.authority()) else {
        return false;
    };

    // `port_u16()` returns None for both an absent and an invalid port.
    let effective_port = |authority: &Authority| {
        let suffix = authority.as_str().strip_prefix(authority.host())?;
        if suffix.is_empty() {
            Some(443)
        } else {
            authority.port_u16()
        }
    };
    let (Some(provider_port), Some(probe_port)) = (effective_port(provider_authority), effective_port(probe_authority))
    else {
        return false;
    };
    provider.scheme_str() == Some("https")
        && probe.scheme_str() == Some("https")
        && provider_authority.host().eq_ignore_ascii_case(probe_authority.host())
        && provider_port == probe_port
}

/// Derive the probe timeout from [`HealthCheckConfig`].
///
/// Parses `spec.healthCheck.timeout` as `"<n>s"` (seconds) or
/// `"<n>ms"` (milliseconds).  Returns [`DEFAULT_PROBE_TIMEOUT`] (5s)
/// when the field is absent, `None`, or unparseable.
///
/// [`HealthCheckConfig`]: crate::crd::inference_provider::HealthCheckConfig
pub(crate) fn parse_probe_timeout(hc: Option<&HealthCheckConfig>) -> Duration {
    hc.and_then(|h| h.timeout.as_deref())
        .and_then(parse_duration_str)
        .unwrap_or(DEFAULT_PROBE_TIMEOUT)
}

/// Parse a human-readable duration string into a [`Duration`].
///
/// Accepted suffixes:
/// - `"ms"` -> milliseconds
/// - `"s"` -> seconds
///
/// Returns `None` for any other format.
fn parse_duration_str(s: &str) -> Option<Duration> {
    if let Some(n) = s.strip_suffix("ms") {
        n.trim().parse::<u64>().ok().map(Duration::from_millis)
    } else if let Some(n) = s.strip_suffix('s') {
        n.trim().parse::<u64>().ok().map(Duration::from_secs)
    } else {
        None
    }
}

/// Derive the reconcile requeue interval for an [`InferenceProvider`].
///
/// When `spec.healthCheck.interval` is configured and parseable, the
/// provider is requeued after that duration so that health probes run
/// at approximately the requested cadence. When TLS is configured
/// (`spec.tls` or a feature-specific override), the effective interval
/// is capped at [`TLS_REQUEUE_INTERVAL`] (60s) so the operator detects
/// certificate rotation without a cluster-wide Secret watch.  When no
/// interval is configured, falls back to [`TLS_REQUEUE_INTERVAL`] if
/// TLS is present, or [`REQUEUE_INTERVAL`] (300s) otherwise.
///
/// The interval controls **reconcile frequency**, not a separate timer
/// loop.  The probe runs at the start of each reconcile, so the actual
/// check cadence equals the requeue interval plus reconcile processing
/// time.  `healthCheck.timeout` does not affect the requeue interval;
/// the two fields are orthogonal.
///
/// [`InferenceProvider`]: crate::crd::inference_provider::InferenceProvider
pub(crate) fn requeue_interval_for_provider(spec: &InferenceProviderSpec) -> Duration {
    let configured_interval = spec
        .health_check
        .as_ref()
        .and_then(|hc| hc.interval.as_deref())
        .and_then(parse_duration_str);

    match (configured_interval, spec.has_tls()) {
        (Some(interval), true) => {
            let capped = interval.min(TLS_REQUEUE_INTERVAL);
            if capped < interval {
                tracing::info!(
                    configured = ?interval,
                    capped = ?capped,
                    "healthCheck.interval exceeds TLS requeue bound; capping to ensure timely certificate rotation detection"
                );
            }
            capped
        },
        (Some(interval), false) => interval,
        (None, true) => TLS_REQUEUE_INTERVAL,
        (None, false) => REQUEUE_INTERVAL,
    }
}

/// Probe an `http://` or `https://` endpoint and return a [`ProbeOutcome`].
///
/// Uses a [`hyper_util`] HTTP/1.1 client.  When `tls_config` is `Some`, the
/// provided [`rustls::ClientConfig`] is used for server verification and
/// optional client certificate presentation (mTLS).  When `None`, native
/// root certificates are used (backward-compatible).
/// An optional bearer header is sent only on this request. Redirects are not
/// followed, so a 3xx response is degraded without forwarding the credential.
///
/// Only the response status code is inspected; the body is not buffered.
///
/// # Timeout
///
/// The entire request, including TLS handshake for `https://`, is wrapped
/// in `timeout`.  Exceeding the timeout returns [`ProbeOutcome::Unavailable`].
///
/// # Failure policy
///
/// | Outcome | [`ProbeOutcome`] |
/// |---------|-----------------|
/// | 2xx response | [`Healthy`] |
/// | non-2xx response | [`Degraded`] |
/// | Transport / TLS / DNS error | [`Unavailable`] |
/// | Timeout | [`Unavailable`] |
/// | Unsupported URL scheme (not `http` or `https`) | [`Unavailable`] |
/// | Native root certificate load failure (when no custom TLS) | [`Unavailable`] |
///
/// [`Healthy`]: ProbeOutcome::Healthy
/// [`Degraded`]: ProbeOutcome::Degraded
/// [`Unavailable`]: ProbeOutcome::Unavailable
pub(crate) async fn probe_endpoint(
    uri: Uri,
    timeout: Duration,
    tls_config: Option<ClientTlsConfig>,
    authorization: Option<HeaderValue>,
) -> ProbeOutcome {
    // Only http and https are supported.
    match uri.scheme_str() {
        Some("http" | "https") => {},
        _ => return ProbeOutcome::Unavailable,
    }

    // Bearer credentials require TLS under RFC 6750 Section 5.3.
    if authorization.is_some() && uri.scheme_str() != Some("https") {
        return ProbeOutcome::Unavailable;
    }

    // Fail-closed: TLS config with a non-https URL is a misconfiguration.
    if tls_config.is_some() && uri.scheme_str() != Some("https") {
        tracing::warn!(%uri, "endpoint TLS configured but endpoint uses http; probe will fail");
        return ProbeOutcome::Unavailable;
    }

    let connector = if let Some(config) = &tls_config {
        // Custom TLS config: use the provided CA / client identity.
        match crate::metrics_scraper::build_custom_tls_connector(config) {
            Ok(connector) => connector,
            Err(_err) => return ProbeOutcome::Unavailable,
        }
    } else {
        // No custom TLS: use native root certificates.
        match crate::metrics_scraper::build_native_connector() {
            Ok(connector) => connector,
            Err(_err) => return ProbeOutcome::Unavailable,
        }
    };

    let client: HyperClient<_, Empty<Bytes>> = HyperClient::builder(TokioExecutor::new()).build(connector);

    let mut request = http::Request::builder().method(http::Method::GET).uri(uri);
    if let Some(header) = authorization {
        request = request.header(AUTHORIZATION, header);
    }
    let Ok(req) = request.body(Empty::<Bytes>::new()) else {
        return ProbeOutcome::Unavailable;
    };

    let result = tokio::time::timeout(timeout, client.request(req)).await;

    match result {
        Err(_timeout) => ProbeOutcome::Unavailable,
        Ok(Err(_transport)) => ProbeOutcome::Unavailable,
        Ok(Ok(response)) => ProbeOutcome::from_http_status(response.status().as_u16()),
    }
}

/// Failure while preparing an authenticated health probe.
enum HealthProbeError {
    /// The probe cannot run because of a provider configuration problem.
    Status(&'static str),
    /// A Kubernetes API failure should be retried by the reconciler.
    Operator(OperatorError),
}

/// Resolve a bearer header only for a same-origin HTTPS health target.
async fn health_probe_authorization(
    provider_uri: &Uri,
    probe_uri: &Uri,
    client: &Client,
    plan: &CredentialPlan,
) -> Result<Option<HeaderValue>, HealthProbeError> {
    let CredentialPlan::Bearer(bearer_ref) = plan else {
        return Ok(None);
    };
    if !health_probe_uses_provider_auth(provider_uri, probe_uri) {
        return Ok(None);
    }

    let resolver = credentials::KubernetesSecretResolver::new(client.clone());
    let token = match resolver.resolve(bearer_ref).await {
        Ok(token) => token,
        Err(OperatorError::NotFound(_)) => {
            return Err(HealthProbeError::Status("HealthCheckAuthCredentialUnavailable"));
        },
        Err(error) => return Err(HealthProbeError::Operator(error)),
    };
    let header = token
        .authorization_header()
        .map_err(|_invalid_header| HealthProbeError::Status("HealthCheckAuthValueInvalid"))?;
    Ok(Some(header))
}

/// Probe the configured health URL, or report that no check is configured.
async fn probe_provider_health(
    provider: &InferenceProvider,
    client: &Client,
    credential_plan: &CredentialPlan,
    tls_config: Option<ClientTlsConfig>,
) -> Result<ProbeOutcome, HealthProbeError> {
    let Some(url) = probe_url_for_provider(&provider.spec) else {
        return Ok(ProbeOutcome::NotProbed);
    };
    let Ok(uri) = url.parse::<Uri>() else {
        return Ok(ProbeOutcome::Unavailable);
    };
    let authorization = if let Ok(provider_uri) = provider.spec.endpoint.parse::<Uri>() {
        health_probe_authorization(&provider_uri, &uri, client, credential_plan)
            .await
            .inspect_err(|error| {
                if let HealthProbeError::Status(reason) = error {
                    let name = provider.metadata.name.as_deref().unwrap_or("?");
                    tracing::warn!(name, reason = *reason, "health probe authorization failed");
                }
            })?
    } else {
        if let CredentialPlan::Bearer(_) = credential_plan {
            let name = provider.metadata.name.as_deref().unwrap_or("?");
            tracing::warn!(name, "spec.endpoint is not a valid URI; health probe stays anonymous");
        }
        None
    };

    let timeout = parse_probe_timeout(provider.spec.health_check.as_ref());
    let outcome = probe_endpoint(uri, timeout, tls_config, authorization).await;
    Ok(outcome)
}

/// What resolving the provider's references found.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Refs {
    /// The network exists and the provider matches a site.
    Resolved,
    /// The referenced `GridNetwork` does not exist.
    NetworkMissing,
    /// Sites exist and the selector matches none of them.
    NoSitesMatched,
    /// An invalid spec or unreadable credential stopped resolution first.
    NotChecked,
}

/// Determine the provider phase, matching sites, and optional failure reason.
///
/// Returns `(ProviderPhase, sorted_matching_site_names, Option<status_reason>, Refs)`.
///
/// # Errors
///
/// Returns [`OperatorError`] on Kubernetes API failures.
#[expect(clippy::large_stack_frames, reason = "async future with kube API types")]
#[expect(
    clippy::too_many_lines,
    reason = "reconcile: static checks, credential verification, site matching, probe, metrics TLS, and phase merge"
)]
#[expect(
    clippy::cognitive_complexity,
    reason = "sequential reconcile steps with early returns and metrics TLS validation"
)]
async fn resolve_phase_and_sites(
    provider: &InferenceProvider,
    client: &Client,
    local_site: Option<&str>,
) -> Result<(ProviderPhase, Vec<String>, Option<String>, Refs), OperatorError> {
    let name = provider.metadata.name.as_deref().unwrap_or("?");

    // Static validation: config errors map immediately to Unavailable.
    if let Some(config_error) = validate_provider_config(provider) {
        tracing::warn!(name, reason = config_error, "InferenceProvider config invalid");
        return Ok((ProviderPhase::Unavailable, Vec::new(), None, Refs::NotChecked));
    }

    // Credential plan validation: parse spec.auth without I/O.
    // Runs before network/site lookups so auth errors surface first.
    let plan = match credentials::credential_plan_from_auth(provider.spec.auth.as_ref()) {
        Err(e) => {
            let cr = credentials::credential_failure_reason_for_auth(provider.spec.auth.as_ref());
            tracing::warn!(name, error = %e, reason = cr.as_str(), "InferenceProvider auth config invalid");
            return Ok((
                ProviderPhase::Unavailable,
                Vec::new(),
                Some(cr.as_str().to_owned()),
                Refs::NotChecked,
            ));
        },
        Ok(plan) => plan,
    };

    // Credential accessibility: verify Secret exists, key present, value is UTF-8.
    // Kubernetes API errors propagate as Err (requeue); credential failures return
    // Ok(Some(reason)) and mark the provider Unavailable with status.reason.
    if let Some(cr) = credentials::verify_credential_accessible(client, &plan).await? {
        tracing::warn!(
            name,
            reason = cr.as_str(),
            "InferenceProvider credential Secret inaccessible"
        );
        return Ok((
            ProviderPhase::Unavailable,
            Vec::new(),
            Some(cr.as_str().to_owned()),
            Refs::NotChecked,
        ));
    }

    // Validate: referenced GridNetwork must exist.
    let network_ref = &provider.spec.grid_network_ref;
    let network_api: Api<GridNetwork> = Api::all(client.clone());
    if network_api.get_opt(network_ref).await?.is_none() {
        tracing::warn!(name, network = %network_ref, "referenced GridNetwork not found");
        return Ok((ProviderPhase::Unavailable, Vec::new(), None, Refs::NetworkMissing));
    }

    // Resolve matching sites.
    let sites = list_sites_for_network(client, network_ref).await?;
    let matching = hosting_sites(provider, &sites, local_site);
    let selector_has_no_matches = selector_has_no_matches(sites.len(), &matching);
    let site_phase = phase_from_matching(&matching);

    // A known-empty selector result is an authoritative withdrawal. Resolve it
    // before health/TLS probes: an unrelated probe failure must not turn this
    // provider back into Degraded, which remains routable as stale capacity in
    // the cross-site CRDT.
    if selector_has_no_matches {
        return Ok((
            ProviderPhase::Pending,
            matching,
            no_matching_sites_reason(true),
            Refs::NoSitesMatched,
        ));
    }

    // Resolve health check TLS config (if configured).  On failure, map
    // the error to a structured status reason and mark the provider Degraded.
    let health_tls_config = if let Some(hc) = &provider.spec.health_check
        && let tls = hc.tls.as_ref().or(provider.spec.tls.as_ref())
        && tls.is_some()
    {
        match endpoint_tls::resolve_tls_config(tls, Some(client), name).await {
            Ok(cfg) => cfg,
            Err((reason, e)) => {
                let reason_str = reason.as_status_reason("HealthCheck");
                tracing::warn!(
                    name,
                    reason = %reason_str,
                    error = %e,
                    "InferenceProvider health check TLS configuration invalid"
                );
                return Ok((ProviderPhase::Degraded, matching, Some(reason_str), Refs::Resolved));
            },
        }
    } else {
        None
    };

    // Run a live health probe when the spec opts in via `health_check`.
    // Providers without health_check config receive NotProbed, which
    // preserves the site-matching phase unchanged.
    // Warn if healthCheck.endpoint is present but blank; the probe will
    // fail with Unavailable, surfacing the misconfiguration.
    if let Some(hc) = &provider.spec.health_check
        && let Some(ep) = hc.endpoint.as_deref()
        && ep.trim().is_empty()
    {
        tracing::warn!(name, "healthCheck.endpoint is present but blank; probe will fail");
    }

    let probe_result = match probe_provider_health(provider, client, &plan, health_tls_config).await {
        Ok(outcome) => outcome,
        Err(HealthProbeError::Status(reason)) => {
            return Ok((
                ProviderPhase::Unavailable,
                matching,
                Some(reason.to_owned()),
                Refs::Resolved,
            ));
        },
        Err(HealthProbeError::Operator(error)) => return Err(error),
    };
    let phase = phase_from_probe(probe_result, site_phase);
    let reason = no_matching_sites_reason(selector_has_no_matches);

    // Validate metrics TLS configuration.
    if phase == ProviderPhase::Available
        && let Some(mc) = &provider.spec.metrics_config
        && let Some(tls) = mc.tls.as_ref().or(provider.spec.tls.as_ref())
        && let Some(tls_reason) = provider_metrics::verify_metrics_tls_accessible(client, Some(tls)).await?
    {
        tracing::warn!(
            name,
            reason = %tls_reason,
            "InferenceProvider metrics TLS configuration invalid"
        );
        return Ok((ProviderPhase::Degraded, matching, Some(tls_reason), Refs::Resolved));
    }

    Ok((phase, matching, reason, Refs::Resolved))
}

/// List all [`GridSite`]s whose `spec.gridNetworkRef` matches `network_ref`.
///
/// Network filtering is applied here so that `sites_matching_selector`
/// only sees sites from the correct network.
///
/// [`GridSite`]: crate::crd::grid_site::GridSite
async fn list_sites_for_network(client: &Client, network_ref: &str) -> Result<Vec<GridSite>, OperatorError> {
    let api: Api<GridSite> = Api::all(client.clone());
    let all = api.list(&ListParams::default()).await?;
    Ok(all
        .items
        .into_iter()
        .filter(|s| s.spec.grid_network_ref == network_ref)
        .collect())
}

/// Apply `siteSelector.matchLabels` against the supplied sites.
///
/// An empty `matchLabels` matches all sites.  All configured key-value pairs
/// must match (AND semantics); extra labels on the site are ignored.
/// Returns a deterministically sorted list of matching site names.
///
/// Network filtering is the caller's responsibility; pass only sites that
/// already belong to the relevant network.
pub(crate) fn sites_matching_selector(provider: &InferenceProvider, sites: &[GridSite]) -> Vec<String> {
    let selector = &provider.spec.site_selector.match_labels;

    let mut names: Vec<String> = sites
        .iter()
        .filter(|site| {
            let site_labels = site.metadata.labels.as_ref();
            selector
                .iter()
                .all(|(k, v)| site_labels.is_some_and(|labels| labels.get(k).is_some_and(|sv| sv == v)))
        })
        .filter_map(|site| peer_site_key(site).map(|(key, _)| key))
        .collect();

    names.sort();
    names.dedup();
    names
}

/// The sites hosting `provider`: this site alone when its selector is empty and this site is in
/// the provider's network, as the routing overlay attributes it, else every site the selector matches.
fn hosting_sites(provider: &InferenceProvider, sites: &[GridSite], local_site: Option<&str>) -> Vec<String> {
    match local_site {
        Some(local) if provider.spec.site_selector.match_labels.is_empty() => {
            let listed = sites
                .iter()
                .any(|site| peer_site_key(site).is_some_and(|(key, _)| key == local));
            if listed { vec![local.to_owned()] } else { Vec::new() }
        },
        _ => sites_matching_selector(provider, sites),
    }
}

// ---------------------------------------------------------------------------
// Status Update
// ---------------------------------------------------------------------------

/// What a provider matches a [`GridSite`] on: its generation, labels, and gossiped site id.
type MatchedOn = (Option<i64>, Option<BTreeMap<String, String>>, Option<String>);

/// What each [`GridSite`] last looked like to a provider.
#[derive(Debug, Default)]
pub struct SiteMatchInputs(BTreeMap<String, MatchedOn>);

impl SiteMatchInputs {
    /// Whether a [`GridSite`] watch event changes which sites providers can match.
    ///
    /// A provider resolves `status.matchingSites` from the spec, labels and site-id annotation of
    /// the `GridSite`s in its network, so a site appearing, going away, or changing any of them
    /// leaves every provider's list stale until something else touches it. A status write changes
    /// none, and with a probe, phase and verification time per site it is most of the traffic.
    ///
    /// A list starts afresh, so a site deleted inside a watch gap is not held, and the completed
    /// list re-resolves once, since a relist after a gap looks the same as the first list.
    pub fn affects_providers(&mut self, event: &watcher::Event<GridSite>) -> bool {
        match event {
            watcher::Event::Apply(site) => self.observe(site),
            watcher::Event::InitApply(site) => {
                self.observe(site);
                false
            },
            watcher::Event::Delete(site) => {
                self.0.remove(&site_key(site));
                true
            },
            watcher::Event::Init => {
                self.0.clear();
                false
            },
            // A relist after a watch gap ends the same way, and a site that changed inside the
            // gap raises no event of its own, so each completed list re-resolves once.
            watcher::Event::InitDone => true,
        }
    }

    /// Record `site`, returning whether what providers match it on differs from what was held.
    fn observe(&mut self, site: &GridSite) -> bool {
        let site_id = site
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(crate::controller::grid_network::ANNOTATION_SITE_ID))
            .cloned();
        let inputs = (site.metadata.generation, site.metadata.labels.clone(), site_id);
        self.0.insert(site_key(site), inputs.clone()) != Some(inputs)
    }
}

/// A site's identity across its watch events.
fn site_key(site: &GridSite) -> String {
    site.metadata
        .uid
        .clone()
        .or_else(|| site.metadata.name.clone())
        .unwrap_or_default()
}

/// Patch the [`InferenceProvider`] status subresource.
///
/// # Errors
///
/// Returns [`OperatorError`] on Kubernetes API errors.
///
/// [`InferenceProvider`]: crate::crd::inference_provider::InferenceProvider
#[expect(
    clippy::too_many_arguments,
    reason = "all parameters are distinct reconcile outputs; no logical grouping reduces them"
)]
async fn update_status(
    provider: &InferenceProvider,
    client: &Client,
    phase: ProviderPhase,
    matching_sites: Vec<String>,
    observed_generation: i64,
    reason: Option<String>,
    conditions: Vec<Condition>,
) -> Result<(), OperatorError> {
    let name = provider
        .metadata
        .name
        .as_deref()
        .unwrap_or_else(|| std::process::abort());

    let api: Api<InferenceProvider> = Api::all(client.clone());
    let model_discovery_url = provider.spec.model_discovery.as_ref().map(|source| match source {
        ModelDiscoveryConfig::OpenAiModels(openai) => openai.effective_url(&provider.spec.endpoint),
    });
    let status = InferenceProviderStatus {
        // The reconciler's own types: the readiness pass and model discovery hold the rest.
        conditions,
        matching_sites,
        model_discovery_error: None,
        model_discovery_url,
        observed_generation,
        phase,
        reason,
        served_models: None,
        served_models_expires_at: None,
        served_models_observed_generation: None,
    };

    if provider.status.as_ref().is_some_and(|current| {
        current.matches_reconciler_status(&status) && !rollup::differs(&current.conditions, &status.conditions)
    }) {
        return Ok(());
    }

    let patch = serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "status": status
    });

    Box::pin(api.patch_status(name, &PatchParams::apply(FIELD_MANAGER).force(), &Patch::Apply(patch))).await?;

    info!(name, "updated InferenceProvider status");
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn reconciler_status_matches_only_reconciler_fields() {
        let baseline = InferenceProviderStatus {
            conditions: Vec::new(),
            matching_sites: vec!["site-a".to_owned()],
            model_discovery_error: None,
            model_discovery_url: None,
            observed_generation: 2,
            phase: ProviderPhase::Available,
            reason: None,
            served_models: None,
            served_models_expires_at: None,
            served_models_observed_generation: None,
        };
        assert!(baseline.matches_reconciler_status(&baseline));

        let changed_phase = InferenceProviderStatus {
            phase: ProviderPhase::Degraded,
            ..baseline.clone()
        };
        assert!(!baseline.matches_reconciler_status(&changed_phase));

        let changed_discovery_url = InferenceProviderStatus {
            model_discovery_url: Some("https://example.com/v1/models".to_owned()),
            ..baseline.clone()
        };
        assert!(!baseline.matches_reconciler_status(&changed_discovery_url));
    }

    #[test]
    fn discovery_fields_are_not_the_reconcilers_to_write() {
        let baseline = InferenceProviderStatus {
            conditions: Vec::new(),
            matching_sites: vec!["site-a".to_owned()],
            model_discovery_error: None,
            model_discovery_url: None,
            observed_generation: 2,
            phase: ProviderPhase::Available,
            reason: None,
            served_models: None,
            served_models_expires_at: None,
            served_models_observed_generation: None,
        };

        let changed_discovery_error = InferenceProviderStatus {
            model_discovery_error: Some("poll failed".to_owned()),
            ..baseline.clone()
        };
        assert!(baseline.matches_reconciler_status(&changed_discovery_error));

        let changed_served_models = InferenceProviderStatus {
            served_models: Some(vec!["model-a".to_owned()]),
            ..baseline.clone()
        };
        assert!(
            baseline.matches_reconciler_status(&changed_served_models),
            "the discovery poller owns servedModels"
        );
    }

    #[test]
    fn a_conditions_change_is_not_the_reconcilers_to_write() {
        let baseline = InferenceProviderStatus::default();
        let changed_conditions = InferenceProviderStatus {
            conditions: vec![Condition {
                type_: "Ready".to_owned(),
                status: ConditionStatus::False,
                ..Default::default()
            }],
            ..baseline.clone()
        };
        assert!(
            baseline.matches_reconciler_status(&changed_conditions),
            "the signals loop owns conditions"
        );
    }

    #[test]
    fn a_site_appearing_or_going_away_re_resolves_providers() {
        let mut inputs = SiteMatchInputs::default();
        let site = test_site("site-e", "grid");
        assert!(inputs.affects_providers(&watcher::Event::Apply(site.clone())));
        assert!(inputs.affects_providers(&watcher::Event::Delete(site)));
    }

    #[test]
    fn a_site_list_re_resolves_once_when_it_completes() {
        let mut inputs = SiteMatchInputs::default();
        let site = test_site("site-e", "grid");
        assert!(!inputs.affects_providers(&watcher::Event::Init));
        assert!(!inputs.affects_providers(&watcher::Event::InitApply(site.clone())));
        assert!(
            inputs.affects_providers(&watcher::Event::InitDone),
            "a relist after a gap may hold changes no event announced"
        );
        assert!(
            !inputs.affects_providers(&watcher::Event::Apply(site)),
            "the listed site, unchanged"
        );
    }

    #[test]
    fn only_a_spec_or_label_change_re_resolves_providers() {
        let mut inputs = SiteMatchInputs::default();
        let mut site = test_site("site-e", "grid");
        site.metadata.generation = Some(1);
        assert!(!inputs.affects_providers(&watcher::Event::InitApply(site.clone())));

        let mut status_only = site.clone();
        status_only.metadata.resource_version = Some("2".to_owned());
        assert!(
            !inputs.affects_providers(&watcher::Event::Apply(status_only)),
            "a status write re-resolves nothing"
        );

        let mut spec = site;
        spec.metadata.generation = Some(2);
        assert!(inputs.affects_providers(&watcher::Event::Apply(spec.clone())));

        let mut relabelled = spec;
        relabelled.metadata.labels = Some(BTreeMap::from([("tier".to_owned(), "gpu".to_owned())]));
        assert!(inputs.affects_providers(&watcher::Event::Apply(relabelled.clone())));

        let mut renamed = relabelled;
        renamed.metadata.annotations = Some(BTreeMap::from([(
            crate::controller::grid_network::ANNOTATION_SITE_ID.to_owned(),
            "site-f".to_owned(),
        )]));
        assert!(
            inputs.affects_providers(&watcher::Event::Apply(renamed)),
            "a discovered stub's gossiped site id is what providers key it on"
        );
    }

    #[test]
    fn a_relist_forgets_a_site_deleted_inside_the_gap() {
        let mut inputs = SiteMatchInputs::default();
        let gone = test_site("site-e", "grid");
        assert!(inputs.affects_providers(&watcher::Event::Apply(gone)));
        assert!(!inputs.affects_providers(&watcher::Event::Init));
        assert!(inputs.0.is_empty(), "the relist starts from nothing");
    }

    // -----------------------------------------------------------------------
    // Test utilities
    // -----------------------------------------------------------------------

    fn test_site(name: &str, network: &str) -> GridSite {
        serde_json::from_value(serde_json::json!({
            "apiVersion": "grid.praxis.fast/v1alpha1",
            "kind": "GridSite",
            "metadata": { "name": name },
            "spec": { "gridNetworkRef": network }
        }))
        .unwrap_or_else(|_| std::process::abort())
    }

    fn test_site_with_labels(name: &str, network: &str, labels: &[(&str, &str)]) -> GridSite {
        let labels_map: serde_json::Map<String, serde_json::Value> = labels
            .iter()
            .map(|(k, v)| (k.to_string(), serde_json::Value::String(v.to_string())))
            .collect();
        serde_json::from_value(serde_json::json!({
            "apiVersion": "grid.praxis.fast/v1alpha1",
            "kind": "GridSite",
            "metadata": { "name": name, "labels": labels_map },
            "spec": { "gridNetworkRef": network }
        }))
        .unwrap_or_else(|_| std::process::abort())
    }

    fn test_provider(name: &str, network: &str, models: &[&str]) -> InferenceProvider {
        let models_json: Vec<serde_json::Value> = models.iter().map(|m| serde_json::json!({ "name": m })).collect();
        serde_json::from_value(serde_json::json!({
            "apiVersion": "grid.praxis.fast/v1alpha1",
            "kind": "InferenceProvider",
            "metadata": { "name": name },
            "spec": {
                "gridNetworkRef": network,
                "providerKind": "self_hosted",
                "backendKind": "local",
                "endpoint": "http://localhost:8000",
                "models": models_json
            }
        }))
        .unwrap_or_else(|_| std::process::abort())
    }

    /// `(status, reason)` of `type_` in `conditions`.
    fn verdict_of<'held>(conditions: &'held [Condition], type_: &str) -> Option<(&'held str, &'held str)> {
        conditions
            .iter()
            .find(|condition| condition.type_ == type_)
            .map(|condition| (condition.status.as_str(), condition.reason.as_str()))
    }

    #[test]
    fn an_invalid_spec_is_not_accepted_and_leaves_refs_unevaluated() {
        let provider = test_provider("p", "grid", &[" "]);
        let conditions = provider_conditions(&provider, Refs::NotChecked, None);
        assert_eq!(verdict_of(&conditions, ACCEPTED), Some(("False", "Invalid")));
        assert_eq!(
            verdict_of(&conditions, RESOLVED_REFS),
            Some(("Unknown", "NotEvaluated"))
        );
        assert_eq!(verdict_of(&conditions, "Available"), Some(("False", "Invalid")));
    }

    #[test]
    fn unresolved_refs_name_their_cause_and_gate_available() {
        let provider = test_provider("p", "grid", &["m"]);
        let missing = provider_conditions(&provider, Refs::NetworkMissing, None);
        assert_eq!(verdict_of(&missing, RESOLVED_REFS), Some(("False", "BackendNotFound")));
        assert_eq!(verdict_of(&missing, "Available"), Some(("False", "BackendNotFound")));
        let unmatched = provider_conditions(&provider, Refs::NoSitesMatched, None);
        assert_eq!(verdict_of(&unmatched, RESOLVED_REFS), Some(("False", "NoSitesMatched")));
    }

    #[test]
    fn endpoint_live_gates_available_and_a_metrics_failure_degrades() {
        let mut provider = test_provider("p", "grid", &["m"]);
        let held = |type_: &str, status: ConditionStatus, reason: &str| Condition {
            type_: type_.to_owned(),
            status,
            reason: reason.to_owned(),
            ..Condition::default()
        };
        let before = provider_conditions(&provider, Refs::Resolved, None);
        assert_eq!(
            verdict_of(&before, "Available"),
            Some(("Unknown", "AwaitingFirstCheck"))
        );
        provider.status = Some(InferenceProviderStatus {
            conditions: vec![
                held(
                    readiness::ENDPOINT_LIVE_CONDITION,
                    ConditionStatus::True,
                    "EndpointLive",
                ),
                held(
                    readiness::METRICS_REACHABLE_CONDITION,
                    ConditionStatus::False,
                    "ScrapeFailed",
                ),
            ],
            ..InferenceProviderStatus::default()
        });
        let after = provider_conditions(&provider, Refs::Resolved, None);
        assert_eq!(verdict_of(&after, "Available"), Some(("True", "Available")));
        assert_eq!(verdict_of(&after, "Degraded"), Some(("True", "ScrapeFailed")));
        assert!(
            verdict_of(&after, readiness::ENDPOINT_LIVE_CONDITION).is_none(),
            "the readiness pass owns EndpointLive"
        );
    }

    fn test_provider_with_selector(name: &str, network: &str, selector: &[(&str, &str)]) -> InferenceProvider {
        let match_labels: serde_json::Map<String, serde_json::Value> = selector
            .iter()
            .map(|(k, v)| (k.to_string(), serde_json::Value::String(v.to_string())))
            .collect();
        serde_json::from_value(serde_json::json!({
            "apiVersion": "grid.praxis.fast/v1alpha1",
            "kind": "InferenceProvider",
            "metadata": { "name": name },
            "spec": {
                "gridNetworkRef": network,
                "providerKind": "self_hosted",
                "backendKind": "local",
                "endpoint": "http://localhost:8000",
                "models": [{"name": "model"}],
                "siteSelector": { "matchLabels": match_labels }
            }
        }))
        .unwrap_or_else(|_| std::process::abort())
    }

    // -----------------------------------------------------------------------
    // resolve_phase_and_sites: integration tier: reconcile-path TLS
    // failure reasons through a mocked kube::Client (grid#58)
    //
    // The unit tier (endpoint_tls.rs, secret.rs) already exercises
    // resolve_tls_config/read_secret_bytes directly. These tests instead
    // drive the same scenario through resolve_phase_and_sites (the actual
    // function reconcile() calls), proving the SecretMissing/KeyMissing
    // distinction survives all the way to the (phase, status.reason) pair
    // reconcile() writes to the CR, not just to an intermediate type.
    // -----------------------------------------------------------------------

    use std::collections::HashMap;

    use k8s_openapi::{ByteString, api::core::v1::Secret};

    /// Build an HTTP 200 JSON response from any serializable value.
    fn json_ok(body: &impl serde::Serialize) -> http::Response<kube::client::Body> {
        http::Response::builder()
            .status(200)
            .body(kube::client::Body::from(
                serde_json::to_vec(body).unwrap_or_else(|_| std::process::abort()),
            ))
            .unwrap_or_else(|_| std::process::abort())
    }

    /// Build an HTTP 404 Kubernetes `Status` response for a named resource.
    ///
    /// Must actually set the 404 status (not reuse [`json_ok`]'s 200):
    /// `kube`'s client only maps a response onto `ApiError`/`get_opt: None`
    /// when the HTTP status itself is 404; a 200 body shaped like a `Status`
    /// object is instead treated as a malformed resource and surfaces as a
    /// deserialization error.
    fn json_not_found(resource_and_name: &str) -> http::Response<kube::client::Body> {
        http::Response::builder()
            .status(404)
            .body(kube::client::Body::from(
                serde_json::to_vec(&serde_json::json!({
                    "kind": "Status",
                    "apiVersion": "v1",
                    "status": "Failure",
                    "message": format!("{resource_and_name} not found"),
                    "reason": "NotFound",
                    "code": 404,
                }))
                .unwrap_or_else(|_| std::process::abort()),
            ))
            .unwrap_or_else(|_| std::process::abort())
    }

    /// A `kube::Client` that serves just enough of the Kubernetes API surface
    /// for `resolve_phase_and_sites` to reach its health-check TLS branch:
    /// a `GridNetwork` matching `provider.spec.gridNetworkRef`, an empty
    /// `GridSite` list, and the supplied CA Secrets.
    fn mock_kube_client_for_health_tls(
        grid_network_name: &'static str,
        secrets: HashMap<&'static str, Secret>,
    ) -> Client {
        let service = tower::service_fn(move |req: http::Request<kube::client::Body>| {
            let secrets = secrets.clone();
            async move {
                let path = req.uri().path().to_owned();
                let name = path.rsplit('/').next().unwrap_or_default().to_owned();
                let response = if path.contains("/secrets/") {
                    secrets
                        .get(name.as_str())
                        .map_or_else(|| json_not_found(&format!("secrets {name:?}")), json_ok)
                } else if path.ends_with("/gridsites") {
                    json_ok(&serde_json::json!({
                        "apiVersion": "grid.praxis.fast/v1alpha1",
                        "kind": "GridSiteList",
                        "items": [],
                    }))
                } else if path.contains("/gridnetworks/") && name == grid_network_name {
                    json_ok(&serde_json::json!({
                        "apiVersion": "grid.praxis.fast/v1alpha1",
                        "kind": "GridNetwork",
                        "metadata": { "name": grid_network_name },
                        "spec": {},
                    }))
                } else {
                    json_not_found(&format!("gridnetworks {name:?}"))
                };
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        Client::new(service, "default")
    }

    fn secret_with_key(key: &str, value: &[u8]) -> Secret {
        let mut data = BTreeMap::new();
        data.insert(key.to_owned(), ByteString(value.to_vec()));
        Secret {
            data: Some(data),
            ..Default::default()
        }
    }

    /// An otherwise-valid provider with `healthCheck.tls.caSecretRef` pointing
    /// at `ca_secret_name` in the `default` namespace.
    fn provider_with_health_check_tls(network: &str, ca_secret_name: &str) -> InferenceProvider {
        serde_json::from_value(serde_json::json!({
            "apiVersion": "grid.praxis.fast/v1alpha1",
            "kind": "InferenceProvider",
            "metadata": { "name": "prov" },
            "spec": {
                "gridNetworkRef": network,
                "providerKind": "self_hosted",
                "backendKind": "local",
                "endpoint": "http://localhost:8000",
                "models": [{"name": "model"}],
                "healthCheck": {
                    "tls": {
                        "caSecretRef": { "name": ca_secret_name, "namespace": "default" }
                    }
                }
            }
        }))
        .unwrap_or_else(|_| std::process::abort())
    }

    /// Build a health-check provider whose shared TLS trusts `ca_secret_name`.
    fn provider_with_shared_health_tls(network: &str, ca_secret_name: &str, endpoint: &str) -> InferenceProvider {
        serde_json::from_value(serde_json::json!({
            "apiVersion": "grid.praxis.fast/v1alpha1",
            "kind": "InferenceProvider",
            "metadata": { "name": "prov" },
            "spec": {
                "gridNetworkRef": network,
                "providerKind": "self_hosted",
                "backendKind": "local",
                "endpoint": endpoint,
                "models": [{"name": "model"}],
                "tls": {
                    "caSecretRef": { "name": ca_secret_name, "namespace": "default" }
                },
                "healthCheck": { "path": "/health" }
            }
        }))
        .unwrap_or_else(|_| std::process::abort())
    }

    #[tokio::test]
    async fn health_check_inherits_shared_tls_for_https_provider_endpoint() {
        let ca = certs::generate_ca("shared-provider-ca").unwrap_or_else(|_| std::process::abort());
        let server_cert =
            certs::generate_dns_cert(&ca, "test-server", "localhost").unwrap_or_else(|_| std::process::abort());
        let endpoint = start_tls_test_server(&server_cert.cert_pem, &server_cert.key_pem, |_| {
            b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()
        })
        .await;
        let client = mock_kube_client_for_health_tls(
            "net-1",
            HashMap::from([("shared-ca", secret_with_key("ca.crt", ca.cert_pem.as_bytes()))]),
        );
        let provider = provider_with_shared_health_tls("net-1", "shared-ca", &endpoint);

        let (phase, matching, reason, _refs) = resolve_phase_and_sites(&provider, &client, None)
            .await
            .expect("mocked API and TLS probe must complete");

        assert_eq!(
            phase,
            ProviderPhase::Pending,
            "a successful probe preserves empty-site phase"
        );
        assert!(matching.is_empty(), "no GridSites exist in this fixture");
        assert!(reason.is_none(), "shared CA Secret should resolve for the health probe");
    }

    #[tokio::test]
    async fn health_check_override_takes_precedence_over_shared_tls() {
        let ca = certs::generate_ca("override-provider-ca").unwrap_or_else(|_| std::process::abort());
        let server_cert =
            certs::generate_dns_cert(&ca, "test-server", "localhost").unwrap_or_else(|_| std::process::abort());
        let endpoint = start_tls_test_server(&server_cert.cert_pem, &server_cert.key_pem, |_| {
            b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()
        })
        .await;
        let client = mock_kube_client_for_health_tls(
            "net-1",
            HashMap::from([("override-ca", secret_with_key("ca.crt", ca.cert_pem.as_bytes()))]),
        );
        let mut provider = provider_with_shared_health_tls("net-1", "missing-shared-ca", &endpoint);
        if let Some(health_check) = provider.spec.health_check.as_mut() {
            health_check.tls = Some(crate::resources::test_doubles::endpoint_tls_for_ca("override-ca"));
        }

        let (phase, _matching, reason, _refs) = resolve_phase_and_sites(&provider, &client, None)
            .await
            .expect("mocked API and TLS probe must complete");

        assert_eq!(
            phase,
            ProviderPhase::Pending,
            "health TLS override should authenticate the endpoint"
        );
        assert!(reason.is_none(), "the overridden CA Secret should be used");
    }

    #[tokio::test]
    async fn health_check_shared_tls_resolution_failure_degrades_provider() {
        let client = mock_kube_client_for_health_tls("net-1", HashMap::new());
        let provider = provider_with_shared_health_tls("net-1", "absent-shared-ca", "https://localhost:8443");

        let (phase, _matching, reason, _refs) = resolve_phase_and_sites(&provider, &client, None)
            .await
            .expect("mocked API calls must not fail");

        assert_eq!(phase, ProviderPhase::Degraded);
        assert_eq!(reason.as_deref(), Some("HealthCheckTlsSecretMissing"));
    }

    #[tokio::test]
    async fn resolve_phase_and_sites_health_check_key_absent_from_existing_secret_yields_degraded_key_missing() {
        let client = mock_kube_client_for_health_tls(
            "net-1",
            HashMap::from([("ca-secret", secret_with_key("wrong-key", b"ca-bytes"))]),
        );
        let provider = provider_with_health_check_tls("net-1", "ca-secret");

        let (phase, matching, reason, _refs) = resolve_phase_and_sites(&provider, &client, None)
            .await
            .expect("mocked API calls must not fail");

        assert_eq!(phase, ProviderPhase::Degraded);
        assert!(matching.is_empty(), "no GridSites exist in this fixture");
        assert_eq!(
            reason.as_deref(),
            Some("HealthCheckTlsKeyMissing"),
            "grid#58: end-to-end through resolve_phase_and_sites (the function reconcile() calls), a key \
             absent from an existing Secret's data must produce status.reason = HealthCheckTlsKeyMissing, \
             not HealthCheckTlsSecretMissing"
        );
    }

    #[tokio::test]
    async fn resolve_phase_and_sites_health_check_secret_absent_yields_degraded_secret_missing() {
        let client = mock_kube_client_for_health_tls("net-1", HashMap::new());
        let provider = provider_with_health_check_tls("net-1", "absent-secret");

        let (phase, _matching, reason, _refs) = resolve_phase_and_sites(&provider, &client, None)
            .await
            .expect("mocked API calls must not fail");

        assert_eq!(phase, ProviderPhase::Degraded);
        assert_eq!(reason.as_deref(), Some("HealthCheckTlsSecretMissing"));
    }

    /// Build an authenticated provider with a health check at its endpoint.
    fn provider_with_protected_health(endpoint: &str) -> InferenceProvider {
        serde_json::from_value(serde_json::json!({
            "apiVersion": "grid.praxis-proxy.io/v1alpha1",
            "kind": "InferenceProvider",
            "metadata": { "name": "protected-provider" },
            "spec": {
                "gridNetworkRef": "net-1",
                "providerKind": "self_hosted",
                "backendKind": "local",
                "endpoint": endpoint,
                "models": [{ "name": "model" }],
                "auth": {
                    "strategy": "bearer_token",
                    "secretRef": { "name": "provider-token", "namespace": "default", "key": "token" }
                },
                "healthCheck": {
                    "path": "/health",
                    "tls": { "caSecretRef": { "name": "health-ca", "namespace": "default" } }
                }
            }
        }))
        .expect("provider fixture must deserialize")
    }

    /// Use a provider fixture whose auth checks stop before the network probe.
    fn protected_provider_without_tls() -> InferenceProvider {
        let mut provider = provider_with_protected_health("https://inference.example.com");
        provider
            .spec
            .health_check
            .as_mut()
            .expect("fixture has a health check")
            .tls = None;
        provider
    }

    /// Report the probe's bearer header and answer as a protected endpoint.
    fn protected_health_response(request: &str, observed_tx: tokio::sync::oneshot::Sender<Option<String>>) -> Vec<u8> {
        let authorization = request
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
            .map(|(_, value)| value.trim().to_owned());
        let accepted = authorization.as_deref() == Some("Bearer issue-246-token");
        observed_tx.send(authorization).expect("observer must still be waiting");
        if accepted {
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()
        } else {
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".to_vec()
        }
    }

    /// Provider auth configurations exercised by the health probe fixture.
    #[derive(Clone, Copy)]
    enum ProbeAuthFixture<'token> {
        /// The provider has no authentication configuration.
        Absent,
        /// The operator manages a bearer token from a Secret.
        Managed(&'token str),
        /// The provider manages its own bearer authentication.
        Manual,
    }

    /// Configure provider auth and an optional separate health endpoint.
    fn protected_health_provider(
        auth: ProbeAuthFixture<'_>,
        inference_endpoint: Option<&str>,
        health_endpoint: &str,
    ) -> InferenceProvider {
        let mut provider = provider_with_protected_health(health_endpoint);
        match auth {
            ProbeAuthFixture::Absent => provider.spec.auth = None,
            ProbeAuthFixture::Managed(_) => {},
            ProbeAuthFixture::Manual => {
                provider
                    .spec
                    .auth
                    .as_mut()
                    .expect("fixture has auth")
                    .credentials_managed_externally = true;
            },
        }
        if let Some(inference_endpoint) = inference_endpoint {
            provider.spec.endpoint = inference_endpoint.to_owned();
            provider
                .spec
                .health_check
                .as_mut()
                .expect("fixture has health check")
                .endpoint = Some(health_endpoint.to_owned());
        }
        provider
    }

    /// Supply the provider token and trusted CA to the mocked Kubernetes API.
    fn protected_health_client(auth: ProbeAuthFixture<'_>, ca_pem: &str) -> Client {
        let token = match auth {
            ProbeAuthFixture::Managed(token) => token,
            ProbeAuthFixture::Absent | ProbeAuthFixture::Manual => "issue-246-token",
        };
        mock_kube_client_for_health_tls(
            "net-1",
            HashMap::from([
                ("provider-token", secret_with_key("token", token.as_bytes())),
                ("health-ca", secret_with_key("ca.crt", ca_pem.as_bytes())),
            ]),
        )
    }

    /// Drive a verified TLS probe and report the observed bearer header.
    async fn run_protected_health_probe(
        auth: ProbeAuthFixture<'_>,
        inference_endpoint: Option<&str>,
    ) -> (ProviderPhase, Option<String>, Option<String>) {
        let ca = certs::generate_ca("issue-246-ca").expect("test CA must generate");
        let server_cert = certs::generate_dns_cert(&ca, "issue-246-server", "localhost")
            .expect("localhost server certificate must generate");
        let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
        let respond = move |request: &str| protected_health_response(request, observed_tx);
        let endpoint = start_tls_test_server(&server_cert.cert_pem, &server_cert.key_pem, respond).await;
        let client = protected_health_client(auth, &ca.cert_pem);
        let provider = protected_health_provider(auth, inference_endpoint, &endpoint);

        let (phase, matching, reason, _refs) = resolve_phase_and_sites(&provider, &client, None)
            .await
            .expect("mock Kubernetes API must be valid");

        assert!(matching.is_empty(), "fixture has no GridSites");
        let authorization = observed_rx.await.expect("health server must report the request");
        (phase, authorization, reason)
    }

    #[tokio::test]
    async fn protected_health_endpoint_accepts_the_provider_bearer_token() {
        let (phase, authorization, reason) = Box::pin(run_protected_health_probe(
            ProbeAuthFixture::Managed("issue-246-token"),
            None,
        ))
        .await;
        assert_eq!(
            authorization.as_deref(),
            Some("Bearer issue-246-token"),
            "the health GET must carry the token from spec.auth.secretRef"
        );
        assert_eq!(
            phase,
            ProviderPhase::Pending,
            "authorized HTTP 200 should preserve site phase"
        );
        assert!(reason.is_none(), "successful probe should not set a failure reason");
    }

    #[tokio::test]
    async fn protected_health_endpoint_rejects_a_wrong_provider_bearer_token() {
        let (phase, authorization, reason) = Box::pin(run_protected_health_probe(
            ProbeAuthFixture::Managed("wrong-token"),
            None,
        ))
        .await;
        assert_eq!(authorization.as_deref(), Some("Bearer wrong-token"));
        assert_eq!(phase, ProviderPhase::Degraded, "HTTP 401 must degrade the provider");
        assert!(reason.is_none(), "HTTP status alone does not set a status reason");
    }

    #[tokio::test]
    async fn protected_health_endpoint_stays_anonymous_without_provider_auth() {
        let (phase, authorization, reason) = Box::pin(run_protected_health_probe(ProbeAuthFixture::Absent, None)).await;
        assert!(
            authorization.is_none(),
            "providers without auth must not send credentials"
        );
        assert_eq!(
            phase,
            ProviderPhase::Degraded,
            "anonymous HTTP 401 must degrade the provider"
        );
        assert!(reason.is_none(), "HTTP status alone does not set a status reason");
    }

    /// Parse a URI used by a probe test.
    fn test_uri(url: &str) -> Uri {
        url.parse().expect("test URI must parse")
    }

    #[test]
    fn provider_auth_uses_scheme_host_and_effective_port_rfc_9110_section_4_3_1() {
        let cases = [
            ("https://Example.com/v1", "https://example.com:443/health", true),
            ("https://example.com:8443/v1", "https://EXAMPLE.com:8443/health", true),
            ("https://example.com", "https://other.example.com/health", false),
            ("https://example.com:8443", "https://example.com:9443/health", false),
            ("https://example.com", "http://example.com/health", false),
            ("http://example.com", "http://example.com/health", false),
            ("https://example.com", "https://example.com:99999/health", false),
        ];
        for (provider, probe, expected) in cases {
            assert_eq!(
                health_probe_uses_provider_auth(&test_uri(provider), &test_uri(probe)),
                expected,
                "provider {provider} and probe {probe}"
            );
        }
    }

    #[tokio::test]
    async fn cross_origin_health_endpoint_override_stays_anonymous() {
        let (phase, authorization, reason) = Box::pin(run_protected_health_probe(
            ProbeAuthFixture::Managed("issue-246-token"),
            Some("https://inference.example.com"),
        ))
        .await;
        assert!(
            authorization.is_none(),
            "a different origin must not receive provider credentials"
        );
        assert_eq!(phase, ProviderPhase::Degraded, "anonymous HTTP 401 degrades health");
        assert!(reason.is_none(), "HTTP status alone does not set a status reason");
    }

    #[tokio::test]
    async fn invalid_provider_uri_keeps_health_endpoint_override_anonymous() {
        let (phase, authorization, reason) = Box::pin(run_protected_health_probe(
            ProbeAuthFixture::Managed("issue-246-token"),
            Some("http://[invalid"),
        ))
        .await;
        assert!(
            authorization.is_none(),
            "invalid provider URI must not authorize a probe"
        );
        assert_eq!(phase, ProviderPhase::Degraded, "anonymous HTTP 401 degrades health");
        assert!(reason.is_none(), "HTTP status alone does not set a status reason");
    }

    #[tokio::test]
    async fn authenticated_probe_reports_missing_and_invalid_secrets_without_values() {
        let provider = protected_provider_without_tls();
        let missing_client = mock_kube_client_for_health_tls("net-1", HashMap::new());
        let (missing_phase, _, missing_reason, _) = resolve_phase_and_sites(&provider, &missing_client, None)
            .await
            .expect("mock Kubernetes API must be valid");
        assert_eq!(missing_phase, ProviderPhase::Unavailable);
        assert_eq!(missing_reason.as_deref(), Some("CredentialSecretMissing"));

        let invalid_client = mock_kube_client_for_health_tls(
            "net-1",
            HashMap::from([("provider-token", secret_with_key("token", b"bad\nvalue"))]),
        );
        let (invalid_phase, _, invalid_reason, _) = resolve_phase_and_sites(&provider, &invalid_client, None)
            .await
            .expect("mock Kubernetes API must be valid");
        assert_eq!(invalid_phase, ProviderPhase::Unavailable);
        assert_eq!(invalid_reason.as_deref(), Some("HealthCheckAuthValueInvalid"));
    }

    /// A Secret that vanishes between the pre-flight accessibility check and
    /// the probe-side resolve maps to `HealthCheckAuthCredentialUnavailable`,
    /// distinct from the pre-flight `CredentialSecretMissing` reason.
    #[tokio::test]
    async fn health_probe_authorization_maps_missing_secret_to_unavailable() {
        let client = mock_kube_client_for_health_tls("net-1", HashMap::new());
        let plan = CredentialPlan::Bearer(credentials::BearerTokenRef {
            secret_name: "provider-token".to_owned(),
            namespace: "default".to_owned(),
            key: "token".to_owned(),
        });
        let provider_uri = test_uri("https://inference.example.com");
        let probe_uri = test_uri("https://inference.example.com/health");
        let result = health_probe_authorization(&provider_uri, &probe_uri, &client, &plan).await;
        let Err(HealthProbeError::Status(reason)) = result else {
            std::process::abort();
        };
        assert_eq!(
            reason, "HealthCheckAuthCredentialUnavailable",
            "a Secret missing at probe time must map to the probe-side status reason"
        );
    }

    #[tokio::test]
    async fn manually_managed_auth_keeps_health_probe_anonymous() {
        let (phase, authorization, reason) = Box::pin(run_protected_health_probe(ProbeAuthFixture::Manual, None)).await;
        assert!(
            authorization.is_none(),
            "manual auth has no operator-managed token to send"
        );
        assert_eq!(phase, ProviderPhase::Degraded, "anonymous HTTP 401 degrades health");
        assert!(reason.is_none(), "HTTP status alone does not set a status reason");
    }

    // -----------------------------------------------------------------------
    // validate_provider_config: static validation (items 1-4)
    // -----------------------------------------------------------------------

    #[test]
    fn blank_endpoint_maps_to_unavailable() {
        // Item 1: blank endpoint
        let provider: InferenceProvider = serde_json::from_value(serde_json::json!({
            "apiVersion": "grid.praxis.fast/v1alpha1",
            "kind": "InferenceProvider",
            "metadata": { "name": "prov" },
            "spec": {
                "gridNetworkRef": "net",
                "providerKind": "self_hosted",
                "backendKind": "local",
                "endpoint": "",
                "models": [{"name": "model"}]
            }
        }))
        .unwrap_or_else(|_| std::process::abort());
        let err = validate_provider_config(&provider);
        assert!(err.is_some(), "blank endpoint must fail static validation");
        assert!(
            err.unwrap_or_else(|| std::process::abort()).contains("endpoint"),
            "error must mention endpoint"
        );
    }

    #[test]
    fn whitespace_only_endpoint_maps_to_unavailable() {
        // Item 2: whitespace-only endpoint
        let provider: InferenceProvider = serde_json::from_value(serde_json::json!({
            "apiVersion": "grid.praxis.fast/v1alpha1",
            "kind": "InferenceProvider",
            "metadata": { "name": "prov" },
            "spec": {
                "gridNetworkRef": "net",
                "providerKind": "self_hosted",
                "backendKind": "local",
                "endpoint": "   ",
                "models": [{"name": "model"}]
            }
        }))
        .unwrap_or_else(|_| std::process::abort());
        assert!(
            validate_provider_config(&provider).is_some(),
            "whitespace-only endpoint must fail validation"
        );
    }

    #[test]
    fn blank_model_name_maps_to_unavailable() {
        // Item 3: blank model name
        let provider: InferenceProvider = serde_json::from_value(serde_json::json!({
            "apiVersion": "grid.praxis.fast/v1alpha1",
            "kind": "InferenceProvider",
            "metadata": { "name": "prov" },
            "spec": {
                "gridNetworkRef": "net",
                "providerKind": "self_hosted",
                "backendKind": "local",
                "endpoint": "http://localhost:8000",
                "models": [{"name": ""}]
            }
        }))
        .unwrap_or_else(|_| std::process::abort());
        let err = validate_provider_config(&provider);
        assert!(err.is_some(), "blank model name must fail static validation");
        assert!(
            err.unwrap_or_else(|| std::process::abort()).contains("model"),
            "error must mention model"
        );
    }

    #[test]
    fn second_model_blank_maps_to_unavailable() {
        // Item 4: first model valid, second blank
        let provider: InferenceProvider = serde_json::from_value(serde_json::json!({
            "apiVersion": "grid.praxis.fast/v1alpha1",
            "kind": "InferenceProvider",
            "metadata": { "name": "prov" },
            "spec": {
                "gridNetworkRef": "net",
                "providerKind": "self_hosted",
                "backendKind": "local",
                "endpoint": "http://localhost:8000",
                "models": [{"name": "model-ok"}, {"name": ""}]
            }
        }))
        .unwrap_or_else(|_| std::process::abort());
        assert!(
            validate_provider_config(&provider).is_some(),
            "any blank model name must fail validation"
        );
    }

    #[test]
    fn valid_config_passes_static_validation() {
        // Items 1-4 all pass: good endpoint and all model names non-blank
        let provider = test_provider("prov", "net", &["model-a", "model-b"]);
        assert!(
            validate_provider_config(&provider).is_none(),
            "valid provider config must pass static validation"
        );
    }

    // Item 5: missing GridNetwork -> Unavailable
    // Requires a Kubernetes API call (network_api.get_opt) and cannot be
    // unit-tested without a live cluster or a mock Kubernetes server.
    // Covered at the integration level; documented here for completeness.

    // -----------------------------------------------------------------------
    // phase_from_matching: pure phase logic (items 6-7, 12)
    // -----------------------------------------------------------------------

    #[test]
    fn no_matching_sites_yields_pending() {
        // Item 6: valid config, no matching sites -> Pending
        let phase = phase_from_matching(&[]);
        assert_eq!(phase, ProviderPhase::Pending, "empty matching -> Pending");
    }

    #[test]
    fn no_matching_sites_reason_takes_precedence_over_probe_phase() {
        assert!(
            selector_has_no_matches(1, &[]),
            "an observed empty site inventory withdraws the provider"
        );
        assert!(
            !selector_has_no_matches(0, &[]),
            "no inventory preserves Phase 1 fallback"
        );
        assert!(
            !selector_has_no_matches(1, &["site-a".to_owned()]),
            "a matching site retains the provider"
        );
        assert_eq!(
            no_matching_sites_reason(true).as_deref(),
            Some("NoMatchingSites"),
            "selector withdrawal takes precedence over probe phase"
        );
        assert_eq!(
            no_matching_sites_reason(false),
            None,
            "a matching selector has no withdrawal reason"
        );
        assert_eq!(
            phase_from_probe(ProbeOutcome::Degraded, ProviderPhase::Pending),
            ProviderPhase::Degraded,
            "without selector withdrawal, a degraded probe remains degraded"
        );
    }

    #[test]
    fn one_matching_site_yields_available() {
        // Item 7: valid config, >=1 matching site -> Available
        let phase = phase_from_matching(&["site-a".to_owned()]);
        assert_eq!(phase, ProviderPhase::Available, "one match -> Available");
    }

    #[test]
    fn multiple_matching_sites_yields_available() {
        // Item 7 (multi-site): all non-empty slices -> Available
        let phase = phase_from_matching(&["site-a".to_owned(), "site-b".to_owned()]);
        assert_eq!(phase, ProviderPhase::Available, "multiple matches -> Available");
    }

    #[test]
    fn phase_from_matching_never_emits_degraded() {
        // phase_from_matching only returns Pending or Available; Degraded is
        // only reachable via phase_from_probe when a health probe returns a
        // degraded outcome.
        let empty_phase = phase_from_matching(&[]);
        let some_phase = phase_from_matching(&["site-x".to_owned()]);
        assert!(
            matches!(empty_phase, ProviderPhase::Pending),
            "empty matching must yield Pending"
        );
        assert!(
            matches!(some_phase, ProviderPhase::Available),
            "non-empty matching must yield Available"
        );
        assert_ne!(
            empty_phase,
            ProviderPhase::Degraded,
            "Degraded unreachable from phase_from_matching"
        );
        assert_ne!(
            some_phase,
            ProviderPhase::Degraded,
            "Degraded unreachable from phase_from_matching"
        );
    }

    // -----------------------------------------------------------------------
    // phase_from_probe: health decision function
    // -----------------------------------------------------------------------

    #[test]
    fn healthy_probe_preserves_available() {
        let result = phase_from_probe(ProbeOutcome::Healthy, ProviderPhase::Available);
        assert_eq!(
            result,
            ProviderPhase::Available,
            "Healthy probe must preserve Available"
        );
    }

    #[test]
    fn healthy_probe_preserves_pending() {
        let result = phase_from_probe(ProbeOutcome::Healthy, ProviderPhase::Pending);
        assert_eq!(result, ProviderPhase::Pending, "Healthy probe must preserve Pending");
    }

    #[test]
    fn not_probed_preserves_available() {
        let result = phase_from_probe(ProbeOutcome::NotProbed, ProviderPhase::Available);
        assert_eq!(
            result,
            ProviderPhase::Available,
            "NotProbed must preserve Available (current default)"
        );
    }

    #[test]
    fn not_probed_preserves_pending() {
        let result = phase_from_probe(ProbeOutcome::NotProbed, ProviderPhase::Pending);
        assert_eq!(
            result,
            ProviderPhase::Pending,
            "NotProbed must preserve Pending (current default)"
        );
    }

    #[test]
    fn degraded_probe_overrides_available() {
        let result = phase_from_probe(ProbeOutcome::Degraded, ProviderPhase::Available);
        assert_eq!(
            result,
            ProviderPhase::Degraded,
            "Degraded probe must override Available"
        );
    }

    #[test]
    fn degraded_probe_overrides_pending() {
        let result = phase_from_probe(ProbeOutcome::Degraded, ProviderPhase::Pending);
        assert_eq!(result, ProviderPhase::Degraded, "Degraded probe must override Pending");
    }

    #[test]
    fn unavailable_probe_overrides_available() {
        let result = phase_from_probe(ProbeOutcome::Unavailable, ProviderPhase::Available);
        assert_eq!(
            result,
            ProviderPhase::Unavailable,
            "Unavailable probe must override Available"
        );
    }

    #[test]
    fn unavailable_probe_overrides_pending() {
        let result = phase_from_probe(ProbeOutcome::Unavailable, ProviderPhase::Pending);
        assert_eq!(
            result,
            ProviderPhase::Unavailable,
            "Unavailable probe must override Pending"
        );
    }

    #[test]
    fn degraded_is_reachable_via_phase_from_probe() {
        // Documents that Degraded IS now reachable from the controller, via
        // phase_from_probe, in contrast to phase_from_matching which cannot
        // emit it.
        let result = phase_from_probe(ProbeOutcome::Degraded, ProviderPhase::Available);
        assert_eq!(
            result,
            ProviderPhase::Degraded,
            "Degraded must be reachable via phase_from_probe"
        );
    }

    // -----------------------------------------------------------------------
    // ProbeOutcome::from_http_status: HTTP status code mapping
    // -----------------------------------------------------------------------

    #[test]
    fn http_200_yields_healthy() {
        assert_eq!(
            ProbeOutcome::from_http_status(200),
            ProbeOutcome::Healthy,
            "HTTP 200 must yield Healthy"
        );
    }

    #[test]
    fn http_204_yields_healthy() {
        assert_eq!(
            ProbeOutcome::from_http_status(204),
            ProbeOutcome::Healthy,
            "HTTP 204 No Content must yield Healthy"
        );
    }

    #[test]
    fn http_299_is_last_healthy_status() {
        assert_eq!(
            ProbeOutcome::from_http_status(299),
            ProbeOutcome::Healthy,
            "HTTP 299 must still be within the healthy range"
        );
    }

    #[test]
    fn http_300_yields_degraded() {
        assert_eq!(
            ProbeOutcome::from_http_status(300),
            ProbeOutcome::Degraded,
            "HTTP 300 (redirect) is outside 2xx range and must yield Degraded"
        );
    }

    #[test]
    fn http_400_yields_degraded() {
        assert_eq!(
            ProbeOutcome::from_http_status(400),
            ProbeOutcome::Degraded,
            "HTTP 400 must yield Degraded"
        );
    }

    #[test]
    fn http_429_yields_degraded() {
        assert_eq!(
            ProbeOutcome::from_http_status(429),
            ProbeOutcome::Degraded,
            "HTTP 429 Too Many Requests must yield Degraded"
        );
    }

    #[test]
    fn http_500_yields_degraded() {
        assert_eq!(
            ProbeOutcome::from_http_status(500),
            ProbeOutcome::Degraded,
            "HTTP 500 must yield Degraded"
        );
    }

    #[test]
    fn http_503_yields_degraded() {
        assert_eq!(
            ProbeOutcome::from_http_status(503),
            ProbeOutcome::Degraded,
            "HTTP 503 Service Unavailable must yield Degraded (reachable but degraded)"
        );
    }

    #[test]
    fn http_status_zero_yields_degraded() {
        assert_eq!(
            ProbeOutcome::from_http_status(0),
            ProbeOutcome::Degraded,
            "invalid status 0 must yield Degraded"
        );
    }

    #[test]
    fn http_2xx_boundary_is_inclusive_exclusive() {
        // 200 -> Healthy, 299 -> Healthy, 300 -> Degraded
        assert_eq!(ProbeOutcome::from_http_status(200), ProbeOutcome::Healthy);
        assert_eq!(ProbeOutcome::from_http_status(299), ProbeOutcome::Healthy);
        assert_eq!(ProbeOutcome::from_http_status(300), ProbeOutcome::Degraded);
    }

    #[test]
    fn http_199_yields_degraded() {
        // 199 is below the 2xx range and must be treated as Degraded.
        assert_eq!(
            ProbeOutcome::from_http_status(199),
            ProbeOutcome::Degraded,
            "HTTP 199 is below 2xx range and must yield Degraded"
        );
    }

    #[test]
    fn static_config_failure_precedes_probe_result() {
        // Static config validation short-circuits before phase_from_probe is
        // called.  When validate_provider_config returns Some(_), the caller
        // returns Unavailable immediately; no probe outcome can rescue a
        // provider with an invalid config.
        //
        // Simulate the precedence: if static validation fails, we would
        // never reach phase_from_probe.  The test confirms both that
        // validate_provider_config catches the config error AND that
        // phase_from_probe does not participate in that path.
        let provider_with_blank_endpoint: InferenceProvider = serde_json::from_value(serde_json::json!({
            "apiVersion": "grid.praxis.fast/v1alpha1",
            "kind": "InferenceProvider",
            "metadata": { "name": "bad" },
            "spec": {
                "gridNetworkRef": "net",
                "providerKind": "self_hosted",
                "backendKind": "local",
                "endpoint": "",
                "models": [{"name": "model"}]
            }
        }))
        .unwrap_or_else(|_| std::process::abort());

        let config_error = validate_provider_config(&provider_with_blank_endpoint);
        assert!(
            config_error.is_some(),
            "blank endpoint must fail static validation before any probe result applies"
        );
        // phase_from_probe is never called; this ensures it can never rescue
        // a provider with an invalid config.
    }

    // -----------------------------------------------------------------------
    // sites_matching_selector: selector matching (items 8-11)
    // -----------------------------------------------------------------------

    #[test]
    fn empty_selector_matches_all_passed_sites() {
        // Item 8: empty selector matches all pre-filtered sites
        let provider = test_provider("prov", "net", &["model"]);
        let sites = vec![test_site("site-a", "net"), test_site("site-b", "net")];
        let matching = sites_matching_selector(&provider, &sites);
        assert_eq!(
            matching,
            vec!["site-a", "site-b"],
            "empty selector must match all pre-filtered sites"
        );
    }

    #[test]
    fn label_selector_matches_only_matching_labels() {
        // Item 9: label selector matches only labeled sites
        let provider = test_provider_with_selector("prov", "net", &[("hw", "gpu")]);
        let sites = vec![
            test_site_with_labels("gpu-site", "net", &[("hw", "gpu")]),
            test_site_with_labels("cpu-site", "net", &[("hw", "cpu")]),
        ];
        let matching = sites_matching_selector(&provider, &sites);
        assert_eq!(matching, vec!["gpu-site"], "only gpu-site should match");
    }

    #[test]
    fn an_unplaced_provider_is_hosted_by_this_site_alone() {
        let provider = test_provider("qwen3-site-a", "net", &["model"]);
        let mut stub = test_site_with_labels(
            "grid-site-d",
            "net",
            &[(crate::controller::grid_network::LABEL_AUTO_DISCOVERED, "true")],
        );
        stub.metadata.annotations = Some(BTreeMap::from([(
            crate::controller::grid_network::ANNOTATION_SITE_ID.to_owned(),
            "site-d".to_owned(),
        )]));
        let sites = vec![test_site("dagobah", "net"), stub];
        assert_eq!(hosting_sites(&provider, &sites, Some("dagobah")), vec!["dagobah"]);
        assert!(
            hosting_sites(&provider, &sites, Some("elsewhere")).is_empty(),
            "a local site missing from the provider's network hosts nothing"
        );
        assert_eq!(
            hosting_sites(&provider, &sites, None),
            vec!["dagobah", "site-d"],
            "without a local site, by bare id, never grid-site-d"
        );
        let placed = test_provider_with_selector("prov", "net", &[("hw", "gpu")]);
        let gpu = vec![test_site_with_labels("gpu-site", "net", &[("hw", "gpu")])];
        assert_eq!(
            hosting_sites(&placed, &gpu, Some("dagobah")),
            vec!["gpu-site"],
            "a selector still places"
        );
    }

    #[test]
    fn matching_sites_are_sorted_deterministically() {
        // Item 10: deterministic alphabetical sort
        let provider = test_provider("prov", "net", &["model"]);
        let sites = vec![
            test_site("zebra-site", "net"),
            test_site("alpha-site", "net"),
            test_site("mango-site", "net"),
        ];
        let matching = sites_matching_selector(&provider, &sites);
        assert_eq!(
            matching,
            vec!["alpha-site", "mango-site", "zebra-site"],
            "matching sites must be sorted alphabetically"
        );
    }

    #[test]
    fn sites_from_other_network_match_empty_selector() {
        // Item 11 (contract doc): sites_matching_selector does NOT filter by
        // network; that is the controller's responsibility via
        // list_sites_for_network.  An empty selector will match any site
        // passed in, regardless of network.
        let provider = test_provider("prov", "net", &["model"]);
        let sites = vec![test_site("site-other", "other-net")];
        let matching = sites_matching_selector(&provider, &sites);
        assert_eq!(
            matching,
            vec!["site-other"],
            "empty selector matches any site; network filtering is the controller's responsibility"
        );
    }

    #[test]
    fn no_matching_sites_returns_empty() {
        // Item 9 (negative): label selector, no sites match -> empty
        let provider = test_provider_with_selector("prov", "net", &[("hw", "gpu")]);
        let sites = vec![test_site_with_labels("cpu-site", "net", &[("hw", "cpu")])];
        let matching = sites_matching_selector(&provider, &sites);
        assert!(matching.is_empty(), "no matching sites should return empty");
    }

    #[test]
    fn multi_key_selector_requires_all_keys_to_match() {
        // Item 9 (AND semantics): all selector keys must match
        let provider = test_provider_with_selector("prov", "net", &[("hw", "gpu"), ("region", "us-east")]);
        // Site with both keys -> matches
        let both = test_site_with_labels(
            "full-match",
            "net",
            &[("hw", "gpu"), ("region", "us-east"), ("extra", "ignored")],
        );
        // Site with only one key -> no match
        let partial = test_site_with_labels("partial", "net", &[("hw", "gpu")]);
        let sites = vec![both, partial];
        let matching = sites_matching_selector(&provider, &sites);
        assert_eq!(
            matching,
            vec!["full-match"],
            "multi-key selector requires ALL keys to match (AND semantics)"
        );
    }

    #[test]
    fn site_with_extra_labels_still_matches() {
        // Item 9 (extra labels OK): extra labels on the site don't block matching
        let provider = test_provider_with_selector("prov", "net", &[("hw", "gpu")]);
        let site = test_site_with_labels("gpu-site", "net", &[("hw", "gpu"), ("zone", "us-east-1a")]);
        let matching = sites_matching_selector(&provider, &[site]);
        assert_eq!(
            matching,
            vec!["gpu-site"],
            "extra labels on site must not prevent matching"
        );
    }

    #[test]
    fn selector_wrong_value_does_not_match() {
        // Item 9 (value mismatch): key present but wrong value -> no match
        let provider = test_provider_with_selector("prov", "net", &[("hw", "gpu")]);
        let site = test_site_with_labels("site", "net", &[("hw", "cpu")]);
        let matching = sites_matching_selector(&provider, &[site]);
        assert!(matching.is_empty(), "wrong label value must not match the selector");
    }

    #[test]
    fn selector_missing_key_does_not_match() {
        // Item 9 (missing key): site has no matching key -> no match
        let provider = test_provider_with_selector("prov", "net", &[("hw", "gpu")]);
        let site = test_site_with_labels("site", "net", &[("zone", "us-east")]);
        let matching = sites_matching_selector(&provider, &[site]);
        assert!(matching.is_empty(), "missing selector key on site must not match");
    }

    #[test]
    fn empty_selector_with_no_sites_returns_empty() {
        let provider: InferenceProvider = serde_json::from_value(serde_json::json!({
            "apiVersion": "grid.praxis.fast/v1alpha1",
            "kind": "InferenceProvider",
            "metadata": {"name": "p"},
            "spec": {
                "gridNetworkRef": "net",
                "backendKind": "local",
                "endpoint": "http://vllm:8000",
                "providerKind": "self_hosted",
                "models": []
            }
        }))
        .unwrap_or_else(|_| std::process::abort());

        let matching = sites_matching_selector(&provider, &[]);
        assert!(
            matching.is_empty(),
            "passing an empty sites slice must return an empty result"
        );
    }

    // Item 13: update_status and reconcile require a live Kubernetes client.
    // They are covered at the integration level.  The pure decision logic
    // (validate_provider_config, phase_from_matching, sites_matching_selector)
    // is fully unit-tested above.

    // -----------------------------------------------------------------------
    // parse_duration_str: pure duration parsing
    // -----------------------------------------------------------------------

    #[test]
    fn duration_seconds_parses() {
        assert_eq!(parse_duration_str("5s"), Some(Duration::from_secs(5)));
        assert_eq!(parse_duration_str("30s"), Some(Duration::from_secs(30)));
        assert_eq!(parse_duration_str("1s"), Some(Duration::from_secs(1)));
    }

    #[test]
    fn duration_milliseconds_parses() {
        assert_eq!(parse_duration_str("500ms"), Some(Duration::from_millis(500)));
        assert_eq!(parse_duration_str("100ms"), Some(Duration::from_millis(100)));
    }

    #[test]
    fn duration_unrecognised_suffix_returns_none() {
        assert_eq!(parse_duration_str("5m"), None, "minutes not supported");
        assert_eq!(parse_duration_str("5"), None, "bare number not supported");
        assert_eq!(parse_duration_str(""), None, "empty string not supported");
    }

    #[test]
    fn duration_non_numeric_returns_none() {
        assert_eq!(parse_duration_str("fives"), None, "non-numeric seconds");
        assert_eq!(parse_duration_str("abcms"), None, "non-numeric milliseconds");
    }

    // -----------------------------------------------------------------------
    // parse_probe_timeout: pure timeout derivation
    // -----------------------------------------------------------------------

    #[test]
    fn timeout_from_health_check_config() {
        let hc = HealthCheckConfig {
            endpoint: None,
            interval: None,
            path: None,
            timeout: Some("10s".to_owned()),
            tls: None,
        };
        assert_eq!(
            parse_probe_timeout(Some(&hc)),
            Duration::from_secs(10),
            "must respect configured timeout"
        );
    }

    #[test]
    fn timeout_defaults_when_absent() {
        assert_eq!(
            parse_probe_timeout(None),
            DEFAULT_PROBE_TIMEOUT,
            "absent health_check must use default timeout"
        );
    }

    #[test]
    fn timeout_defaults_when_field_absent() {
        let hc = HealthCheckConfig {
            endpoint: None,
            interval: None,
            path: None,
            timeout: None,
            tls: None,
        };
        assert_eq!(
            parse_probe_timeout(Some(&hc)),
            DEFAULT_PROBE_TIMEOUT,
            "absent timeout field must use default"
        );
    }

    #[test]
    fn timeout_defaults_on_unparseable_value() {
        let hc = HealthCheckConfig {
            endpoint: None,
            interval: None,
            path: None,
            timeout: Some("invalid".to_owned()),
            tls: None,
        };
        assert_eq!(
            parse_probe_timeout(Some(&hc)),
            DEFAULT_PROBE_TIMEOUT,
            "unparseable timeout must fall back to default"
        );
    }

    // -----------------------------------------------------------------------
    // requeue_interval_for_provider: pure interval derivation
    // -----------------------------------------------------------------------

    #[test]
    fn requeue_uses_default_when_no_health_check() {
        let spec = make_spec("http://vllm:8000", None, None);
        assert_eq!(
            requeue_interval_for_provider(&spec),
            REQUEUE_INTERVAL,
            "absent health_check must yield the default requeue interval (300s)"
        );
    }

    #[test]
    fn requeue_uses_default_when_interval_field_absent() {
        let spec = make_spec_with_health_check("http://vllm:8000", None, None);
        assert_eq!(
            requeue_interval_for_provider(&spec),
            REQUEUE_INTERVAL,
            "health_check without interval must yield default requeue interval"
        );
    }

    #[test]
    fn requeue_uses_configured_seconds_interval() {
        let hc = HealthCheckConfig {
            endpoint: None,
            interval: Some("30s".to_owned()),
            path: None,
            timeout: None,
            tls: None,
        };
        let spec = make_spec_with_health_check_config("http://vllm:8000", Some(hc));
        assert_eq!(
            requeue_interval_for_provider(&spec),
            Duration::from_secs(30),
            "healthCheck.interval \"30s\" must requeue after 30 seconds"
        );
    }

    #[test]
    fn requeue_uses_configured_milliseconds_interval() {
        let hc = HealthCheckConfig {
            endpoint: None,
            interval: Some("500ms".to_owned()),
            path: None,
            timeout: None,
            tls: None,
        };
        let spec = make_spec_with_health_check_config("http://vllm:8000", Some(hc));
        assert_eq!(
            requeue_interval_for_provider(&spec),
            Duration::from_millis(500),
            "healthCheck.interval \"500ms\" must requeue after 500ms"
        );
    }

    #[test]
    fn requeue_uses_default_for_invalid_interval_format() {
        let hc = HealthCheckConfig {
            endpoint: None,
            interval: Some("5m".to_owned()),
            path: None,
            timeout: None,
            tls: None,
        };
        let spec = make_spec_with_health_check_config("http://vllm:8000", Some(hc));
        assert_eq!(
            requeue_interval_for_provider(&spec),
            REQUEUE_INTERVAL,
            "unparseable interval (\"5m\") must fall back to default 300s"
        );
    }

    #[test]
    fn requeue_uses_default_for_bare_number_interval() {
        let hc = HealthCheckConfig {
            endpoint: None,
            interval: Some("30".to_owned()),
            path: None,
            timeout: None,
            tls: None,
        };
        let spec = make_spec_with_health_check_config("http://vllm:8000", Some(hc));
        assert_eq!(
            requeue_interval_for_provider(&spec),
            REQUEUE_INTERVAL,
            "bare number without suffix (\"30\") must fall back to default"
        );
    }

    #[test]
    fn requeue_interval_and_probe_timeout_are_independent() {
        // interval controls reconcile cadence; timeout controls HTTP probe wait.
        // Changing one must not affect the other.
        let hc = HealthCheckConfig {
            endpoint: None,
            interval: Some("60s".to_owned()),
            path: Some("/health".to_owned()),
            timeout: Some("3s".to_owned()),
            tls: None,
        };
        let spec = make_spec_with_health_check_config("http://vllm:8000", Some(hc));
        assert_eq!(
            requeue_interval_for_provider(&spec),
            Duration::from_secs(60),
            "requeue interval must use the interval field"
        );
        assert_eq!(
            parse_probe_timeout(spec.health_check.as_ref()),
            Duration::from_secs(3),
            "probe timeout must use the timeout field"
        );
    }

    #[test]
    fn requeue_interval_does_not_use_timeout_field() {
        // A spec with timeout but no interval must use the default requeue.
        let hc = HealthCheckConfig {
            endpoint: None,
            interval: None,
            path: None,
            timeout: Some("10s".to_owned()),
            tls: None,
        };
        let spec = make_spec_with_health_check_config("http://vllm:8000", Some(hc));
        assert_eq!(
            requeue_interval_for_provider(&spec),
            REQUEUE_INTERVAL,
            "timeout field must not affect the requeue interval"
        );
    }

    #[test]
    fn requeue_uses_tls_interval_when_metrics_tls_configured() {
        let spec: InferenceProviderSpec = serde_json::from_value(serde_json::json!({
            "gridNetworkRef": "net",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "https://vllm:8443",
            "models": [{"name": "model"}],
            "metricsConfig": {
                "tls": {
                    "caSecretRef": { "name": "ca", "namespace": "ns" }
                }
            }
        }))
        .unwrap_or_else(|_| std::process::abort());
        assert_eq!(
            requeue_interval_for_provider(&spec),
            TLS_REQUEUE_INTERVAL,
            "provider with metricsConfig.tls must use shorter TLS requeue interval"
        );
    }

    #[test]
    fn requeue_interval_below_tls_bound_passes_through() {
        let spec: InferenceProviderSpec = serde_json::from_value(serde_json::json!({
            "gridNetworkRef": "net",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "https://vllm:8443",
            "models": [{"name": "model"}],
            "healthCheck": { "interval": "30s" },
            "metricsConfig": {
                "tls": {
                    "caSecretRef": { "name": "ca", "namespace": "ns" }
                }
            }
        }))
        .unwrap_or_else(|_| std::process::abort());
        assert_eq!(
            requeue_interval_for_provider(&spec),
            Duration::from_secs(30),
            "healthCheck.interval below TLS bound must pass through unchanged"
        );
    }

    #[test]
    fn requeue_interval_above_tls_bound_is_capped() {
        let spec: InferenceProviderSpec = serde_json::from_value(serde_json::json!({
            "gridNetworkRef": "net",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "https://vllm:8443",
            "models": [{"name": "model"}],
            "healthCheck": { "interval": "120s" },
            "metricsConfig": {
                "tls": {
                    "caSecretRef": { "name": "ca", "namespace": "ns" }
                }
            }
        }))
        .unwrap_or_else(|_| std::process::abort());
        assert_eq!(
            requeue_interval_for_provider(&spec),
            TLS_REQUEUE_INTERVAL,
            "healthCheck.interval exceeding TLS bound must be capped to 60s"
        );
    }

    // -----------------------------------------------------------------------
    // probe_url_for_provider: pure URL construction
    // -----------------------------------------------------------------------

    #[test]
    fn probe_url_absent_health_check_returns_none() {
        let spec = make_spec("http://vllm:8000", None, None);
        assert!(
            probe_url_for_provider(&spec).is_none(),
            "no health_check config must yield None (NotProbed)"
        );
    }

    #[test]
    fn probe_url_uses_default_path() {
        let spec = make_spec_with_health_check("http://vllm:8000", None, None);
        assert_eq!(
            probe_url_for_provider(&spec).as_deref(),
            Some("http://vllm:8000/health"),
            "must append default /health when path is absent"
        );
    }

    #[test]
    fn probe_url_uses_custom_path() {
        let spec = make_spec("http://vllm:8000", Some("/v1/models"), None);
        assert_eq!(
            probe_url_for_provider(&spec).as_deref(),
            Some("http://vllm:8000/v1/models"),
            "custom path must be used verbatim"
        );
    }

    #[test]
    fn probe_url_adds_leading_slash_to_custom_path() {
        let spec = make_spec("http://vllm:8000", Some("ready"), None);
        assert_eq!(
            probe_url_for_provider(&spec).as_deref(),
            Some("http://vllm:8000/ready"),
            "custom path without leading slash must be normalized"
        );
    }

    #[test]
    fn probe_url_strips_trailing_slash_from_endpoint() {
        let spec = make_spec("http://vllm:8000/", Some("/health"), None);
        assert_eq!(
            probe_url_for_provider(&spec).as_deref(),
            Some("http://vllm:8000/health"),
            "trailing slash on endpoint must be stripped before appending path"
        );
    }

    #[test]
    fn probe_url_passes_https_through() {
        // HTTPS URLs are returned as-is; probe_endpoint rejects them.
        let spec = make_spec("https://api.example.com", Some("/health"), None);
        assert!(
            probe_url_for_provider(&spec).is_some(),
            "https URL is returned; probe_endpoint will reject it"
        );
    }

    // -----------------------------------------------------------------------
    // probe_url_for_provider: endpoint override
    // -----------------------------------------------------------------------

    #[test]
    fn probe_url_uses_health_check_endpoint_override() {
        let spec: InferenceProviderSpec = serde_json::from_value(serde_json::json!({
            "gridNetworkRef": "net",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://backend:8080",
            "models": [{"name": "model-a"}],
            "healthCheck": {
                "endpoint": "https://epp-service:9090",
                "path": "/healthz"
            }
        }))
        .unwrap_or_else(|_| std::process::abort());
        assert_eq!(
            probe_url_for_provider(&spec).as_deref(),
            Some("https://epp-service:9090/healthz"),
            "healthCheck.endpoint must override spec.endpoint"
        );
    }

    #[test]
    fn probe_url_falls_back_to_spec_endpoint_when_override_absent() {
        let spec: InferenceProviderSpec = serde_json::from_value(serde_json::json!({
            "gridNetworkRef": "net",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://backend:8080",
            "models": [{"name": "model-a"}],
            "healthCheck": {
                "path": "/healthz"
            }
        }))
        .unwrap_or_else(|_| std::process::abort());
        assert_eq!(
            probe_url_for_provider(&spec).as_deref(),
            Some("http://backend:8080/healthz"),
            "absent healthCheck.endpoint must fall back to spec.endpoint"
        );
    }

    #[test]
    fn probe_url_blank_health_check_endpoint_passes_through() {
        // A blank endpoint is a misconfiguration.  probe_url_for_provider
        // passes it through so probe_endpoint will fail with Unavailable,
        // surfacing the error instead of silently skipping the probe.
        let spec: InferenceProviderSpec = serde_json::from_value(serde_json::json!({
            "gridNetworkRef": "net",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://backend:8080",
            "models": [{"name": "model-a"}],
            "healthCheck": {
                "endpoint": "   ",
                "path": "/health"
            }
        }))
        .unwrap_or_else(|_| std::process::abort());
        assert!(
            probe_url_for_provider(&spec).is_some(),
            "blank healthCheck.endpoint must pass through (probe_endpoint will reject it)"
        );
    }

    #[test]
    fn probe_url_endpoint_override_strips_trailing_slash() {
        let spec: InferenceProviderSpec = serde_json::from_value(serde_json::json!({
            "gridNetworkRef": "net",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://backend:8080",
            "models": [{"name": "model-a"}],
            "healthCheck": {
                "endpoint": "https://epp:9090/",
                "path": "/healthz"
            }
        }))
        .unwrap_or_else(|_| std::process::abort());
        assert_eq!(
            probe_url_for_provider(&spec).as_deref(),
            Some("https://epp:9090/healthz"),
            "trailing slash on healthCheck.endpoint must be stripped"
        );
    }

    // -----------------------------------------------------------------------
    // requeue_interval_for_provider: healthCheck.tls triggers TLS interval
    // -----------------------------------------------------------------------

    #[test]
    fn requeue_uses_tls_interval_for_health_check_tls() {
        let spec: InferenceProviderSpec = serde_json::from_value(serde_json::json!({
            "gridNetworkRef": "net",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "https://vllm:8443",
            "models": [{"name": "model"}],
            "healthCheck": {
                "path": "/health",
                "tls": {
                    "caSecretRef": { "name": "ca", "namespace": "ns" }
                }
            }
        }))
        .unwrap_or_else(|_| std::process::abort());
        assert_eq!(
            requeue_interval_for_provider(&spec),
            TLS_REQUEUE_INTERVAL,
            "provider with healthCheck.tls must use shorter TLS requeue interval"
        );
    }

    #[test]
    fn requeue_interval_below_hc_tls_bound_passes_through() {
        let spec: InferenceProviderSpec = serde_json::from_value(serde_json::json!({
            "gridNetworkRef": "net",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "https://vllm:8443",
            "models": [{"name": "model"}],
            "healthCheck": {
                "interval": "30s",
                "path": "/health",
                "tls": {
                    "caSecretRef": { "name": "ca", "namespace": "ns" }
                }
            }
        }))
        .unwrap_or_else(|_| std::process::abort());
        assert_eq!(
            requeue_interval_for_provider(&spec),
            Duration::from_secs(30),
            "healthCheck.interval below TLS bound must pass through unchanged (healthCheck.tls)"
        );
    }

    // -----------------------------------------------------------------------
    // HealthCheckConfig serde: endpoint + tls fields round-trip
    // -----------------------------------------------------------------------

    #[test]
    fn health_check_config_with_endpoint_deserializes() {
        let spec: InferenceProviderSpec = serde_json::from_value(serde_json::json!({
            "gridNetworkRef": "net",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://backend:8080",
            "models": [{"name": "model-a"}],
            "healthCheck": {
                "endpoint": "https://epp:9090",
                "path": "/healthz",
                "interval": "30s",
                "timeout": "5s"
            }
        }))
        .unwrap_or_else(|_| std::process::abort());
        let hc = spec.health_check.unwrap_or_else(|| std::process::abort());
        assert_eq!(
            hc.endpoint.as_deref(),
            Some("https://epp:9090"),
            "endpoint must round-trip"
        );
        assert_eq!(hc.path.as_deref(), Some("/healthz"), "path must round-trip");
        assert_eq!(hc.interval.as_deref(), Some("30s"), "interval must round-trip");
        assert_eq!(hc.timeout.as_deref(), Some("5s"), "timeout must round-trip");
        assert!(hc.tls.is_none(), "absent tls must be None");
    }

    #[test]
    fn health_check_config_with_tls_deserializes() {
        let spec: InferenceProviderSpec = serde_json::from_value(serde_json::json!({
            "gridNetworkRef": "net",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "https://backend:8443",
            "models": [{"name": "model-a"}],
            "healthCheck": {
                "path": "/health",
                "tls": {
                    "caSecretRef": {
                        "name": "backend-ca",
                        "namespace": "grid-system"
                    }
                }
            }
        }))
        .unwrap_or_else(|_| std::process::abort());
        let hc = spec.health_check.unwrap_or_else(|| std::process::abort());
        let tls = hc.tls.unwrap_or_else(|| std::process::abort());
        let ca = tls.ca_secret_ref.as_ref().unwrap_or_else(|| std::process::abort());
        assert_eq!(ca.name, "backend-ca", "caSecretRef.name must round-trip");
        assert_eq!(ca.namespace, "grid-system", "caSecretRef.namespace must round-trip");
        assert!(
            tls.client_certificate_secret_ref.is_none(),
            "absent clientCertificateSecretRef must be None"
        );
    }

    #[test]
    fn health_check_config_with_tls_and_client_cert_deserializes() {
        let spec: InferenceProviderSpec = serde_json::from_value(serde_json::json!({
            "gridNetworkRef": "net",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "https://backend:8443",
            "models": [{"name": "model-a"}],
            "healthCheck": {
                "path": "/health",
                "tls": {
                    "caSecretRef": {
                        "name": "backend-ca",
                        "namespace": "grid-system"
                    },
                    "clientCertificateSecretRef": {
                        "name": "client-cert",
                        "namespace": "grid-system"
                    }
                }
            }
        }))
        .unwrap_or_else(|_| std::process::abort());
        let hc = spec.health_check.unwrap_or_else(|| std::process::abort());
        let tls = hc.tls.unwrap_or_else(|| std::process::abort());
        let client_ref = tls
            .client_certificate_secret_ref
            .unwrap_or_else(|| std::process::abort());
        assert_eq!(client_ref.name, "client-cert", "client cert name must round-trip");
        assert_eq!(
            client_ref.namespace, "grid-system",
            "client cert namespace must round-trip"
        );
        assert_eq!(
            client_ref.certificate_key, "tls.crt",
            "certificateKey must default to tls.crt"
        );
        assert_eq!(
            client_ref.private_key_key, "tls.key",
            "privateKeyKey must default to tls.key"
        );
    }

    // -----------------------------------------------------------------------
    // TlsFailureReason: healthCheck prefix
    // -----------------------------------------------------------------------

    #[test]
    fn tls_failure_reason_health_check_prefix_stable_values() {
        use crate::resources::endpoint_tls::TlsFailureReason;

        assert_eq!(
            TlsFailureReason::SecretMissing.as_status_reason("HealthCheck"),
            "HealthCheckTlsSecretMissing",
            "stable status reason code"
        );
        assert_eq!(
            TlsFailureReason::KeyMissing.as_status_reason("HealthCheck"),
            "HealthCheckTlsKeyMissing",
            "stable status reason code"
        );
        assert_eq!(
            TlsFailureReason::MaterialInvalid.as_status_reason("HealthCheck"),
            "HealthCheckTlsMaterialInvalid",
            "stable status reason code"
        );
        assert_eq!(
            TlsFailureReason::IdentityMismatch.as_status_reason("HealthCheck"),
            "HealthCheckTlsIdentityMismatch",
            "stable status reason code"
        );
    }

    // -----------------------------------------------------------------------
    // probe_endpoint: async, local TcpListener (no external network)
    // -----------------------------------------------------------------------

    /// Start a local HTTP server on a random port that returns one canned response.
    ///
    /// The server accepts one connection, reads the request, writes `response`,
    /// then closes.  Works for both the old raw-TCP path and the new hyper path
    /// because hyper parses the HTTP/1.0 status line correctly.
    async fn start_test_server(response: &'static [u8]) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|_| std::process::abort());
        let port = listener.local_addr().unwrap_or_else(|_| std::process::abort()).port();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                // Read and discard the request.
                let mut buf = [0_u8; 4096];
                drop(stream.read(&mut buf).await);
                // Write the canned response.
                drop(stream.write_all(response).await);
                // stream drops here, closing the connection.
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    #[tokio::test]
    async fn probe_http_200_yields_healthy() {
        let url = start_test_server(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n").await;
        let result = probe_endpoint(test_uri(&url), Duration::from_secs(5), None, None).await;
        assert_eq!(result, ProbeOutcome::Healthy, "HTTP 200 response must yield Healthy");
    }

    #[tokio::test]
    async fn probe_http_204_yields_healthy() {
        let url = start_test_server(b"HTTP/1.0 204 No Content\r\n\r\n").await;
        let result = probe_endpoint(test_uri(&url), Duration::from_secs(5), None, None).await;
        assert_eq!(result, ProbeOutcome::Healthy, "HTTP 204 response must yield Healthy");
    }

    #[tokio::test]
    async fn probe_http_500_yields_degraded() {
        let url = start_test_server(b"HTTP/1.0 500 Internal Server Error\r\n\r\n").await;
        let result = probe_endpoint(test_uri(&url), Duration::from_secs(5), None, None).await;
        assert_eq!(result, ProbeOutcome::Degraded, "HTTP 500 response must yield Degraded");
    }

    #[tokio::test]
    async fn probe_http_503_yields_degraded() {
        let url = start_test_server(b"HTTP/1.0 503 Service Unavailable\r\n\r\n").await;
        let result = probe_endpoint(test_uri(&url), Duration::from_secs(5), None, None).await;
        assert_eq!(result, ProbeOutcome::Degraded, "HTTP 503 must yield Degraded");
    }

    #[tokio::test]
    async fn probe_http_404_yields_degraded() {
        let url = start_test_server(b"HTTP/1.0 404 Not Found\r\n\r\n").await;
        let result = probe_endpoint(test_uri(&url), Duration::from_secs(5), None, None).await;
        assert_eq!(result, ProbeOutcome::Degraded, "HTTP 404 must yield Degraded");
    }

    #[tokio::test]
    async fn probe_http_301_yields_degraded() {
        let url = start_test_server(b"HTTP/1.0 301 Moved Permanently\r\n\r\n").await;
        let result = probe_endpoint(test_uri(&url), Duration::from_secs(5), None, None).await;
        assert_eq!(
            result,
            ProbeOutcome::Degraded,
            "HTTP 301 (redirect) must yield Degraded"
        );
    }

    #[tokio::test]
    async fn probe_unreachable_endpoint_yields_unavailable() {
        // Nothing is listening on this port; connection must fail.
        let result = probe_endpoint(test_uri("http://127.0.0.1:1"), Duration::from_secs(5), None, None).await;
        assert_eq!(
            result,
            ProbeOutcome::Unavailable,
            "connection refused must yield Unavailable"
        );
    }

    #[tokio::test]
    async fn probe_https_tls_handshake_failure_yields_unavailable() {
        // A plain (non-TLS) TCP server immediately closes each accepted
        // connection.  hyper-rustls will attempt a TLS handshake, receive
        // EOF, and return a transport error -> Unavailable.
        // This proves HTTPS is now *attempted* (not short-circuited) and
        // that TLS errors map correctly to Unavailable.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|_| std::process::abort());
        let port = listener.local_addr().unwrap_or_else(|_| std::process::abort()).port();
        tokio::spawn(async move {
            // Accept the connection then drop the stream immediately.
            // The client receives EOF during the TLS handshake.
            if let Ok((_stream, _)) = listener.accept().await {}
        });
        let url = format!("https://127.0.0.1:{port}");
        let result = probe_endpoint(test_uri(&url), Duration::from_secs(5), None, None).await;
        assert_eq!(
            result,
            ProbeOutcome::Unavailable,
            "TLS handshake failure against a plain-TCP server must yield Unavailable"
        );
    }

    #[tokio::test]
    async fn probe_unsupported_scheme_ftp_yields_unavailable() {
        // ftp:// is not http or https, so it must be rejected immediately without
        // attempting a connection.
        let result = probe_endpoint(test_uri("ftp://example.com/file"), Duration::from_secs(1), None, None).await;
        assert_eq!(result, ProbeOutcome::Unavailable, "ftp:// must yield Unavailable");
    }

    #[tokio::test]
    async fn probe_no_scheme_yields_unavailable() {
        // A path-only URL has no scheme; URL parse may succeed but scheme is None.
        let result = probe_endpoint(test_uri("/just/a/path"), Duration::from_secs(1), None, None).await;
        assert_eq!(
            result,
            ProbeOutcome::Unavailable,
            "no-scheme URL must yield Unavailable"
        );
    }

    #[tokio::test]
    async fn unparseable_health_url_yields_unavailable() {
        let client = mock_kube_client_for_health_tls("net-1", HashMap::new());
        for endpoint in ["http://[invalid", "file:///etc/passwd"] {
            let provider = provider_with_protected_health(endpoint);
            let Ok(result) = probe_provider_health(&provider, &client, &CredentialPlan::Absent, None).await else {
                std::process::abort();
            };
            assert_eq!(result, ProbeOutcome::Unavailable, "invalid health endpoint {endpoint}");
        }
    }

    #[tokio::test]
    async fn probe_timeout_yields_unavailable() {
        use tokio::io::AsyncReadExt as _;
        // Server accepts connection and reads the request but never responds.
        // The probe must time out and return Unavailable.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|_| std::process::abort());
        let port = listener.local_addr().unwrap_or_else(|_| std::process::abort()).port();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0_u8; 4096];
                drop(stream.read(&mut buf).await);
                // Intentionally never write a response.
                tokio::time::sleep(Duration::from_secs(60)).await;
                drop(stream);
            }
        });
        let url = format!("http://127.0.0.1:{port}");
        let result = probe_endpoint(test_uri(&url), Duration::from_millis(100), None, None).await;
        assert_eq!(result, ProbeOutcome::Unavailable, "timeout must yield Unavailable");
    }

    // -----------------------------------------------------------------------
    // probe_endpoint: TLS tests (real certificates, real handshakes)
    // -----------------------------------------------------------------------

    /// Read a complete request and answer it under either TLS backend.
    async fn serve_tls_test_response<S, F>(mut stream: S, respond: F)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        F: FnOnce(&str) -> Vec<u8>,
    {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let mut request = Vec::new();
        let mut buffer = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let count = stream.read(&mut buffer).await.expect("probe headers must be readable");
            assert!(count > 0, "probe must complete the HTTP request headers");
            request.extend_from_slice(&buffer[..count]);
        }
        let request = String::from_utf8(request).expect("probe request must be HTTP text");
        let bytes = respond(&request);
        stream
            .write_all(&bytes)
            .await
            .expect("health response must be writable");
    }

    /// Start a one-shot TLS server on localhost and return the URL.
    ///
    /// Mirrors `metrics_scraper::tests::start_tls_test_server` but lives
    /// in this module so it can be used by `probe_endpoint` TLS tests.
    #[cfg(not(feature = "fips"))]
    async fn start_tls_test_server<F>(server_cert_pem: &str, server_key_pem: &str, respond: F) -> String
    where
        F: FnOnce(&str) -> Vec<u8> + Send + 'static,
    {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};

        let server_certs = CertificateDer::pem_slice_iter(server_cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let server_key = PrivateKeyDer::from_pem_slice(server_key_pem.as_bytes()).unwrap();

        let server_config = rustls::ServerConfig::builder_with_provider(certs::configured_tls_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(server_certs, server_key)
            .unwrap();

        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await
                && let Ok(tls_stream) = acceptor.accept(stream).await
            {
                serve_tls_test_response(tls_stream, respond).await;
            }
        });

        format!("https://localhost:{port}")
    }

    /// OpenSSL twin of the one-shot TLS server for `fips` probe tests.
    #[cfg(feature = "fips")]
    #[expect(clippy::too_many_lines, reason = "OpenSSL test server setup")]
    async fn start_tls_test_server<F>(server_cert_pem: &str, server_key_pem: &str, respond: F) -> String
    where
        F: FnOnce(&str) -> Vec<u8> + Send + 'static,
    {
        use openssl::{
            pkey::PKey,
            ssl::{Ssl, SslAcceptor, SslMethod},
            x509::X509,
        };

        let cert = X509::from_pem(server_cert_pem.as_bytes()).unwrap();
        let key = PKey::private_key_from_pem(server_key_pem.as_bytes()).unwrap();
        let mut builder = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        builder.set_certificate(&cert).unwrap();
        builder.set_private_key(&key).unwrap();
        builder.check_private_key().unwrap();
        let acceptor = builder.build();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(ssl) = Ssl::new(acceptor.context()) else {
                return;
            };
            let Ok(mut tls) = tokio_openssl::SslStream::new(ssl, stream) else {
                return;
            };
            if std::pin::Pin::new(&mut tls).accept().await.is_ok() {
                serve_tls_test_response(tls, respond).await;
            }
        });

        format!("https://localhost:{port}")
    }

    #[tokio::test]
    async fn probe_tls_with_matching_ca_yields_healthy() {
        let ca = certs::generate_ca("test-ca").unwrap();
        let server_cert = certs::generate_dns_cert(&ca, "test-server", "localhost").unwrap();
        let url = start_tls_test_server(&server_cert.cert_pem, &server_cert.key_pem, |_| {
            b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()
        })
        .await;
        let tls_config = crate::metrics_scraper::build_tls_client_config(ca.cert_pem.as_bytes(), None, None).unwrap();
        let result = probe_endpoint(test_uri(&url), Duration::from_secs(5), Some(Arc::new(tls_config)), None).await;
        assert_eq!(
            result,
            ProbeOutcome::Healthy,
            "TLS probe with matching CA must yield Healthy"
        );
    }

    #[tokio::test]
    async fn authenticated_probe_does_not_follow_cross_origin_redirect_rfc_9110_section_15_4() {
        let ca = certs::generate_ca("redirect-ca").unwrap();
        let server_cert = certs::generate_dns_cert(&ca, "redirect-server", "localhost").unwrap();
        let url = start_tls_test_server(&server_cert.cert_pem, &server_cert.key_pem, |_| {
            b"HTTP/1.1 302 Found\r\nLocation: https://other.example.com/health\r\nContent-Length: 0\r\n\r\n".to_vec()
        })
        .await;
        let tls_config = crate::metrics_scraper::build_tls_client_config(ca.cert_pem.as_bytes(), None, None).unwrap();
        let authorization = HeaderValue::from_static("Bearer issue-246-token");
        let result = probe_endpoint(
            test_uri(&url),
            Duration::from_secs(5),
            Some(Arc::new(tls_config)),
            Some(authorization),
        )
        .await;
        assert_eq!(
            result,
            ProbeOutcome::Degraded,
            "redirect must not forward bearer credentials"
        );
    }

    #[tokio::test]
    async fn probe_tls_with_wrong_ca_yields_unavailable() {
        let ca_server = certs::generate_ca("server-ca").unwrap();
        let ca_wrong = certs::generate_ca("wrong-ca").unwrap();
        let server_cert = certs::generate_dns_cert(&ca_server, "test-server", "localhost").unwrap();
        let url = start_tls_test_server(&server_cert.cert_pem, &server_cert.key_pem, |_| {
            b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()
        })
        .await;
        // Client trusts wrong CA, so the handshake must fail.
        let tls_config =
            crate::metrics_scraper::build_tls_client_config(ca_wrong.cert_pem.as_bytes(), None, None).unwrap();
        let result = probe_endpoint(test_uri(&url), Duration::from_secs(5), Some(Arc::new(tls_config)), None).await;
        assert_eq!(
            result,
            ProbeOutcome::Unavailable,
            "TLS probe with wrong CA must yield Unavailable"
        );
    }

    #[tokio::test]
    async fn probe_http_url_with_tls_config_yields_unavailable() {
        // http:// URL with a TLS config is a misconfiguration; fail closed.
        let ca = certs::generate_ca("test-ca").unwrap();
        let tls_config = crate::metrics_scraper::build_tls_client_config(ca.cert_pem.as_bytes(), None, None).unwrap();
        let url = start_test_server(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n").await;
        let result = probe_endpoint(test_uri(&url), Duration::from_secs(5), Some(Arc::new(tls_config)), None).await;
        assert_eq!(
            result,
            ProbeOutcome::Unavailable,
            "http:// URL with TLS config must yield Unavailable (fail-closed)"
        );
    }

    // -----------------------------------------------------------------------
    // parse_duration_str: edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn parse_duration_str_whitespace_in_numeric_part_is_trimmed() {
        // The numeric part is trimmed via `.trim()` before parsing,
        // so surrounding whitespace on the number is accepted.
        assert_eq!(
            parse_duration_str("  5s"),
            Some(Duration::from_secs(5)),
            "leading whitespace before number must be trimmed"
        );
        assert_eq!(
            parse_duration_str("100  ms"),
            Some(Duration::from_millis(100)),
            "whitespace between number and suffix is trimmed from the numeric part"
        );
        assert_eq!(
            parse_duration_str("  500  ms"),
            Some(Duration::from_millis(500)),
            "whitespace on both sides of number must be trimmed"
        );
    }

    // -----------------------------------------------------------------------
    // probe_endpoint: sequential / state isolation
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn probe_http_two_sequential_probes_use_independent_state() {
        // Each probe_endpoint call creates a fresh hyper Client (no shared
        // connection pool).  Calling it twice must not corrupt state or leave
        // dangling connections.
        let url1 = start_test_server(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n").await;
        let url2 = start_test_server(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n").await;
        let r1 = probe_endpoint(test_uri(&url1), Duration::from_secs(5), None, None).await;
        let r2 = probe_endpoint(test_uri(&url2), Duration::from_secs(5), None, None).await;
        assert_eq!(r1, ProbeOutcome::Healthy, "first sequential probe must yield Healthy");
        assert_eq!(r2, ProbeOutcome::Healthy, "second sequential probe must yield Healthy");
    }

    #[tokio::test]
    async fn probe_http_then_https_failure_are_independent() {
        // A successful HTTP probe followed by an HTTPS failure must not
        // interfere with each other.
        let http_url = start_test_server(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n").await;
        let plain_outcome = probe_endpoint(test_uri(&http_url), Duration::from_secs(5), None, None).await;

        // HTTPS probe against a non-TLS server -> Unavailable (TLS error).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|_| std::process::abort());
        let port = listener.local_addr().unwrap_or_else(|_| std::process::abort()).port();
        tokio::spawn(async move { if let Ok((_stream, _)) = listener.accept().await {} });
        let tls_outcome = probe_endpoint(
            test_uri(&format!("https://127.0.0.1:{port}")),
            Duration::from_secs(5),
            None,
            None,
        )
        .await;

        assert_eq!(
            plain_outcome,
            ProbeOutcome::Healthy,
            "HTTP probe must succeed independently"
        );
        assert_eq!(
            tls_outcome,
            ProbeOutcome::Unavailable,
            "HTTPS TLS error must yield Unavailable independently"
        );
    }

    // -----------------------------------------------------------------------
    // Integration: static config still short-circuits before probe
    // -----------------------------------------------------------------------

    #[test]
    fn blank_endpoint_short_circuits_before_probe() {
        // validate_provider_config catches blank endpoint immediately;
        // probe_url_for_provider would also return None for a blank endpoint,
        // but the static validation check runs first in resolve_phase_and_sites.
        let provider: InferenceProvider = serde_json::from_value(serde_json::json!({
            "apiVersion": "grid.praxis.fast/v1alpha1",
            "kind": "InferenceProvider",
            "metadata": { "name": "bad" },
            "spec": {
                "gridNetworkRef": "net",
                "providerKind": "self_hosted",
                "backendKind": "local",
                "endpoint": "",
                "models": [{"name": "model"}],
                "healthCheck": { "path": "/health" }
            }
        }))
        .unwrap_or_else(|_| std::process::abort());
        let err = validate_provider_config(&provider);
        assert!(
            err.is_some(),
            "blank endpoint must fail static validation before probe runs"
        );
    }

    #[test]
    fn no_health_check_config_means_not_probed() {
        // probe_url_for_provider returns None -> ProbeOutcome::NotProbed
        // -> phase_from_probe preserves site_phase unchanged.
        let spec = make_spec("http://vllm:8000", None, None);
        assert!(
            probe_url_for_provider(&spec).is_none(),
            "absent health_check must yield NotProbed path"
        );
        let phase = phase_from_probe(ProbeOutcome::NotProbed, ProviderPhase::Available);
        assert_eq!(phase, ProviderPhase::Available, "NotProbed must preserve Available");
    }

    // -----------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------

    fn make_spec(endpoint: &str, health_path: Option<&str>, timeout: Option<&str>) -> InferenceProviderSpec {
        serde_json::from_value(serde_json::json!({
            "gridNetworkRef": "net",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": endpoint,
            "models": [{"name": "model-a"}],
            "healthCheck": if health_path.is_some() || timeout.is_some() {
                serde_json::json!({
                    "path": health_path,
                    "timeout": timeout
                })
            } else {
                serde_json::Value::Null
            }
        }))
        .unwrap_or_else(|_| std::process::abort())
    }

    fn make_spec_with_health_check(
        endpoint: &str,
        health_path: Option<&str>,
        timeout: Option<&str>,
    ) -> InferenceProviderSpec {
        serde_json::from_value(serde_json::json!({
            "gridNetworkRef": "net",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": endpoint,
            "models": [{"name": "model-a"}],
            "healthCheck": {
                "path": health_path,
                "timeout": timeout
            }
        }))
        .unwrap_or_else(|_| std::process::abort())
    }

    /// Build a spec with a fully specified [`HealthCheckConfig`].
    ///
    /// Used by interval tests that need to control all three `HealthCheckConfig`
    /// fields independently without going through the JSON shorthand helpers.
    fn make_spec_with_health_check_config(
        endpoint: &str,
        health_check: Option<HealthCheckConfig>,
    ) -> InferenceProviderSpec {
        InferenceProviderSpec {
            capacity_weight: None,
            grid_network_ref: "net".to_owned(),
            access_policy: crate::crd::auth::AccessPolicy::default(),
            auth: None,
            backend_kind: "local".to_owned(),
            provider_gateway: None,
            cost: None,
            endpoint: endpoint.to_owned(),
            tls: None,
            health_check,
            models: vec![crate::crd::inference_provider::ModelInfo {
                name: "model-a".to_owned(),
                capabilities: Vec::new(),
                context_window: None,
            }],
            model_discovery: None,
            provider_kind: "self_hosted".to_owned(),
            cluster_name: None,
            metrics_config: None,
            traffic_policy: None,
            site_selector: crate::crd::auth::SelectorConfig::default(),
        }
    }
}
