//! [`InferenceProvider`] custom resource definition.
//!
//! Represents an inference backend available over the grid.
//! Three backend categories: self-hosted clusters (llm-d),
//! cloud-managed services (Bedrock, Vertex), and third-party
//! APIs (OpenAI, Anthropic).

#![expect(
    clippy::large_stack_frames,
    reason = "the derived schema builder runs once at startup"
)]

use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{
    auth::{AccessPolicy, AuthConfig},
    grid_network::SecretRef,
};

// ---------------------------------------------------------------------------
// Spec
// ---------------------------------------------------------------------------

/// Add deprecated `InferenceProvider` field names to the generated schema.
fn add_inference_provider_legacy_fields(schema: &mut schemars::Schema) {
    crate::crd::add_legacy_field_aliases(
        schema,
        &[("gatewayRef", "providerGateway"), ("routingClusterRef", "clusterName")],
    );
}

/// Add the deprecated metrics endpoint field to the generated schema.
fn add_metrics_config_legacy_fields(schema: &mut schemars::Schema) {
    crate::crd::add_legacy_field_aliases(schema, &[("metricsEndpoint", "endpoint")]);
}

/// Specification for an [`InferenceProvider`].
#[derive(Clone, CustomResource, Debug, Deserialize, JsonSchema, Serialize)]
#[kube(
    group = "grid.praxis.fast",
    version = "v1alpha1",
    kind = "InferenceProvider",
    plural = "inferenceproviders",
    shortname = "infpvd",
    status = "InferenceProviderStatus",
    namespaced = false,
    printcolumn = r#"{"name":"Provider","type":"string","jsonPath":".spec.providerKind"}"#,
    printcolumn = r#"{"name":"Available","type":"string","jsonPath":".status.conditions[?(@.type==\"Available\")].status"}"#,
    printcolumn = r#"{"name":"Progressing","type":"string","jsonPath":".status.conditions[?(@.type==\"Progressing\")].status"}"#,
    printcolumn = r#"{"name":"Degraded","type":"string","jsonPath":".status.conditions[?(@.type==\"Degraded\")].status"}"#,
    printcolumn = r#"{"name":"Since","type":"date","jsonPath":".status.conditions[?(@.type==\"Available\")].lastTransitionTime"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#,
    printcolumn = r#"{"name":"Message","type":"string","jsonPath":".status.conditions[?(@.type==\"Available\")].message","priority":1}"#,
    printcolumn = r#"{"name":"Ready","type":"string","jsonPath":".status.conditions[?(@.type==\"Ready\")].status","priority":1}"#,
    printcolumn = r#"{"name":"Phase","type":"string","jsonPath":".status.phase","priority":1}"#
)]
#[serde(rename_all = "camelCase")]
#[schemars(transform = add_inference_provider_legacy_fields)]
pub struct InferenceProviderSpec {
    /// Name of the [`GridNetwork`] this provider belongs to.
    ///
    /// [`GridNetwork`]: crate::crd::grid_network::GridNetwork
    pub grid_network_ref: String,

    /// Which sites can consume this provider.
    #[serde(default)]
    pub access_policy: AccessPolicy,

    /// Authentication configuration.
    pub auth: Option<AuthConfig>,

    /// Backend deployment category.
    pub backend_kind: String,

    /// Stable provider-gateway identity used by administrative operations.
    ///
    /// Providers with the same value are drained together by the gateway-wide
    /// operation. It is an explicit control-plane relationship; the operator
    /// never infers it from endpoint URLs.
    #[schemars(length(min = 1))]
    #[serde(default, alias = "gatewayRef", skip_serializing_if = "Option::is_none")]
    pub provider_gateway: Option<String>,

    /// Relative provider capacity. `intelligent_route` uses it as static
    /// `traffic_weight` when the `GridNetwork` opts into weighted placement;
    /// `grid_site_route` also carries it as a candidate weight for its own
    /// capacity fallback, independently of that selection policy.
    #[schemars(range(min = 1, max = 1000))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity_weight: Option<u32>,

    /// Cost information.
    pub cost: Option<CostConfig>,

    /// HTTP endpoint URL.
    pub endpoint: String,

    /// Shared TLS configuration for provider health checks, metrics scraping,
    /// and model discovery.
    ///
    /// A feature-specific `tls` setting overrides this value when it needs a
    /// different CA bundle or client identity. When neither is set, the
    /// request uses system root certificates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<EndpointTlsConfig>,

    /// Health check configuration.
    pub health_check: Option<HealthCheckConfig>,

    /// Models served by this provider.
    #[serde(default)]
    pub models: Vec<ModelInfo>,

    /// Where to discover the models this provider serves.
    ///
    /// When set, the operator polls the backend on a fixed cadence and holds
    /// the served-model set in memory, expiring it when polls stop succeeding.
    /// Discovered names may be routed locally to gateways that declare
    /// model-discovery contract `v1`. They are withheld from provider records,
    /// whose current wire format cannot carry expiry, and never fall back to
    /// `spec.models`.
    /// When absent, no discovery runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_discovery: Option<ModelDiscoveryConfig>,

    /// Inference provider type.
    pub provider_kind: String,

    /// Optional routing identity used in overlay candidate `site` and `cluster` fields.
    ///
    /// When set, routing overlay candidates produced for this provider use this value
    /// instead of `metadata.name`:
    ///
    /// - In Phase 1 (no [`GridSite`] inventory), both `candidate.site` and `candidate.cluster` are set to this value.
    /// - When [`GridSite`] resources are present, only `candidate.cluster` is overridden; `candidate.site` is derived
    ///   from the matched `GridSite`.
    ///
    /// Use this to align the provider's routing identity with an upstream cluster
    /// name already configured in the consumer gateway, such as a Praxis
    /// `load_balancer` cluster entry.  When absent, `metadata.name` is used.
    ///
    /// [`GridSite`]: crate::crd::grid_site::GridSite
    #[serde(alias = "routingClusterRef")]
    pub cluster_name: Option<String>,

    /// Which sites host this provider.
    #[serde(default)]
    pub site_selector: super::auth::SelectorConfig,

    /// Prometheus metrics scraping configuration.
    ///
    /// When set, the Grid operator scrapes the provider's metrics endpoint during
    /// each [`GridNetwork`] reconcile and incorporates the parsed signals into the
    /// routing overlay scoring pass.  When absent, the provider uses locality and
    /// cost as the only scoring signals (static ordering).
    ///
    /// [`GridNetwork`]: crate::crd::grid_network::GridNetwork
    pub metrics_config: Option<MetricsConfig>,

    /// Optional administrative traffic policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_policy: Option<TrafficPolicy>,
}

impl InferenceProviderSpec {
    /// Whether shared provider TLS or a health-check or metrics TLS override is configured.
    pub(crate) fn has_tls(&self) -> bool {
        self.tls.is_some()
            || self.metrics_config.as_ref().is_some_and(|mc| mc.tls.is_some())
            || self.health_check.as_ref().is_some_and(|hc| hc.tls.is_some())
    }
}

/// Administrative policy for provider traffic.
#[derive(Clone, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "camelCase")]
pub struct TrafficPolicy {
    /// Stop new sessions while preserving existing affinity sessions.
    #[serde(default)]
    pub drain: bool,
}

/// Prometheus metrics scraping configuration for an `InferenceProvider`.
///
/// The operator scrapes `{spec.endpoint}{path}` (or `{endpoint}{path}`
/// when set) and parses the Prometheus text using the `signal_names` mapping.
/// Signals without a configured name receive the neutral default (`0.5`) in
/// scoring. Plaintext scrape failures retain neutral-scoring compatibility
/// behavior. When TLS is configured, a failed scrape uses a successful cached
/// sample only within `stale_metrics_seconds`; after that the provider is
/// marked unhealthy and excluded from routing.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema, Serialize)]
#[schemars(transform = add_metrics_config_legacy_fields)]
#[serde(rename_all = "camelCase")]
pub struct MetricsConfig {
    /// Base URL for the metrics endpoint, independent of `spec.endpoint`.
    ///
    /// When set, the scrape URL is `{endpoint}{path}` instead of
    /// `{spec.endpoint}{path}`.  This allows scraping metrics from a separate
    /// service (such as an llm-d EPP) while the provider inference endpoint
    /// points at the pool's request path.
    ///
    /// When absent, the scrape URL uses `spec.endpoint` as before.
    #[schemars(length(min = 1))]
    #[serde(default, alias = "metricsEndpoint", skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,

    /// HTTP path for the Prometheus metrics endpoint.
    ///
    /// Appended to `endpoint` (when set) or `spec.endpoint`.
    /// Defaults to `"/metrics"` when absent.
    #[serde(default = "default_metrics_path")]
    pub path: String,

    /// Per-request scrape timeout (e.g. `"2s"`, `"500ms"`).
    ///
    /// Defaults to `"2s"`.  Only `s` and `ms` suffixes are recognised; unrecognised
    /// values fall back to the default.
    #[serde(default = "default_metrics_timeout")]
    pub timeout: String,

    /// Mapping from scoring signal names to Prometheus metric names.
    ///
    /// Signals without a configured name are skipped during parsing and receive the
    /// neutral default value (`0.5`) in scoring.
    #[serde(default)]
    pub signal_names: MetricSignalNames,

    /// Expected Prometheus `name` label value for pool-level metric selection.
    ///
    /// When set, the parser only matches metric samples whose `name` label
    /// equals this value.  This is required when scraping an endpoint that
    /// exposes metrics for multiple pools (such as an llm-d EPP), ensuring
    /// the configured pool is selected deterministically.
    ///
    /// The parser rejects the scrape when the expected pool series is absent
    /// or when a metric sample has no `name` label and this field is set.
    ///
    /// When absent, labels are stripped before matching as in v1 (backward
    /// compatible).
    #[schemars(length(min = 1))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_name: Option<String>,

    /// Maximum queue slot count for normalising a raw queue-size metric to
    /// the 0.0 to 1.0 range.
    ///
    /// When set, the `queue_depth` signal value is divided by this capacity
    /// and clamped to `[0.0, 1.0]` before scoring.  This allows consuming raw
    /// average queue-size metrics (such as `llm_d_epp_average_queue_size`)
    /// without requiring the exporter to pre-normalise.
    ///
    /// When absent, the `queue_depth` signal must already be normalised to
    /// the 0.0 to 1.0 range by the exporter (backward compatible).
    #[schemars(range(min = 1))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_capacity: Option<u32>,

    /// Maximum age in seconds for which a previously-scraped metric sample may be
    /// used when the current scrape fails.
    ///
    /// When a Prometheus scrape fails (connection refused, timeout, HTTP error),
    /// setting this field enables a grace period: if the last *successful* scrape
    /// is no older than `stale_metrics_seconds`, that cached sample is reused.
    ///
    /// For plaintext metrics, after the grace period expires or before any
    /// successful scrape, metrics fall back to neutral scoring. When TLS is
    /// configured, the same condition marks the provider unhealthy and excludes
    /// it from routing.
    ///
    /// **Default (absent):** no grace period. Plaintext scrape failures immediately
    /// produce neutral scoring; TLS-configured failures without a cached sample
    /// fail closed.
    ///
    /// **Minimum value:** `1` second.  The schema rejects `0`; the operator also
    /// treats zero defensively as absent.
    #[schemars(range(min = 1))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_metrics_seconds: Option<u32>,

    /// Optional TLS override for the metrics endpoint.
    ///
    /// When absent, `InferenceProvider.spec.tls` is used when configured;
    /// otherwise, the scraper uses system root certificates. Set this only
    /// when the metrics endpoint requires different trust material or a
    /// different client identity.
    ///
    /// **Fail-closed:** when configured but the referenced Secrets cannot be
    /// resolved or contain invalid material, the scrape is skipped entirely.
    /// The scraper never falls back to system roots or plain HTTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<EndpointTlsConfig>,

    /// How the scraper authenticates to the metrics endpoint. Absent sends no
    /// credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<MetricsAuth>,
}

/// Credential the scraper presents on each metrics request.
#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MetricsAuth {
    /// The credential to send.
    #[serde(rename = "type")]
    pub kind: MetricsAuthType,

    /// Send the credential over plain `http://`. Off by default, because a
    /// bearer token on an unencrypted connection can be read off the network.
    /// For a lab only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_plaintext: bool,
}

/// A metrics scrape credential.
#[derive(Clone, Copy, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum MetricsAuthType {
    /// A short-lived token for the metrics scraper `ServiceAccount`, which may
    /// only `get` the nonResourceURL `/metrics`, sent as `Authorization: Bearer`.
    /// The operator mints it with `TokenRequest` and never sends its own token.
    /// An llm-d EPP authorizes it with `TokenReview` and `SubjectAccessReview`.
    ServiceAccountToken,
}

/// TLS configuration for endpoint scraping or health probes.
///
/// Controls how the operator verifies the remote server's identity and,
/// optionally, authenticates itself to the server via a client certificate
/// (mutual TLS / mTLS). Used by `InferenceProvider.spec.tls` and optional
/// feature-specific TLS overrides.
///
/// Secret references include explicit `namespace` and `name` fields.
/// The operator reads referenced Secrets during reconciliation;
/// bounded requeue (60 s for TLS-configured providers) detects
/// certificate rotation without a cluster-wide Secret watch.
///
/// # Secret key conventions
///
/// | Secret ref                       | Default keys                | Override field(s)                        |
/// |----------------------------------|-----------------------------|------------------------------------------|
/// | `ca_secret_ref`                  | `ca.crt`                    | `key`                                    |
/// | `client_certificate_secret_ref`  | `tls.crt` / `tls.key`       | `certificate_key` / `private_key_key`    |
///
/// # Security invariant
///
/// Private key bytes from `client_certificate_secret_ref` are loaded into a
/// [`rustls::ClientConfig`] and **never** written to logs, events, status
/// fields, or Prometheus labels.
///
/// [`rustls::ClientConfig`]: rustls::ClientConfig
#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[schemars(extend("x-kubernetes-validations" = [{
    "rule": "has(self.caSecretRef) != has(self.caConfigMapRef)",
    "message": "set exactly one of caSecretRef and caConfigMapRef"
}]))]
#[serde(rename_all = "camelCase")]
#[expect(clippy::struct_field_names, reason = "the field names are the CRD API")]
pub struct EndpointTlsConfig {
    /// Reference to a Secret containing the CA certificate PEM for server
    /// verification.
    ///
    /// The Secret must contain the PEM-encoded CA certificate under the key
    /// `ca.crt` (or the key specified by `key`).  When this CA is
    /// set, the scraper trusts **only** this CA; system root certificates
    /// are not consulted. Exactly one of this and `ca_config_map_ref` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_secret_ref: Option<SecretRef>,

    /// Reference to a `ConfigMap` holding the CA certificate PEM, such as the
    /// platform service CA (`openshift-service-ca.crt`, key `service-ca.crt`).
    ///
    /// A CA bundle is public, so it may live in a `ConfigMap`. Like
    /// `ca_secret_ref`, it is the only trust consulted when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_config_map_ref: Option<ConfigMapKeyRef>,

    /// Reference to a Secret containing the client certificate and private
    /// key for mutual TLS.
    ///
    /// When set, the scraper presents this identity during the TLS handshake.
    /// The Secret must contain `tls.crt` (or `certificate_key`) and
    /// `tls.key` (or `private_key_key`) in PEM format.
    ///
    /// When absent, the scraper performs one-way TLS only (server verification
    /// with the CA from `ca_secret_ref`, no client certificate).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_certificate_secret_ref: Option<ClientCertificateSecretRef>,
}

/// A key in a namespaced `ConfigMap`.
#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ConfigMapKeyRef {
    /// `ConfigMap` name.
    pub name: String,
    /// `ConfigMap` namespace.
    pub namespace: String,
    /// Key within the `ConfigMap`'s `data`. Defaults to `ca.crt`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

/// Where an [`EndpointTlsConfig`] reads its CA from.
#[derive(Clone, Copy, Debug)]
pub(crate) enum CaSource<'tls> {
    /// A Secret key.
    Secret(&'tls SecretRef),
    /// A `ConfigMap` key.
    ConfigMap(&'tls ConfigMapKeyRef),
}

impl EndpointTlsConfig {
    /// The one configured CA source, `None` when neither or both are set.
    pub(crate) fn ca_source(&self) -> Option<CaSource<'_>> {
        match (&self.ca_secret_ref, &self.ca_config_map_ref) {
            (Some(secret), None) => Some(CaSource::Secret(secret)),
            (None, Some(config_map)) => Some(CaSource::ConfigMap(config_map)),
            (None, None) | (Some(_), Some(_)) => None,
        }
    }
}

/// Reference to a Kubernetes Secret containing a client certificate and
/// private key for mutual TLS.
///
/// Both `name` and `namespace` are required because [`InferenceProvider`] is
/// cluster-scoped.
///
/// The key fields default to the standard Kubernetes TLS Secret convention
/// (`tls.crt` / `tls.key`) but can be overridden for non-standard Secrets.
#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientCertificateSecretRef {
    /// Secret name.
    #[schemars(length(min = 1))]
    pub name: String,

    /// Secret namespace.
    #[schemars(length(min = 1))]
    pub namespace: String,

    /// Key within `Secret.data` holding the PEM-encoded client certificate.
    #[schemars(length(min = 1))]
    #[serde(default = "default_certificate_key")]
    pub certificate_key: String,

    /// Key within `Secret.data` holding the PEM-encoded private key.
    #[schemars(length(min = 1))]
    #[serde(default = "default_private_key_key")]
    pub private_key_key: String,
}

/// Default key for the client certificate PEM in a Secret.
fn default_certificate_key() -> String {
    "tls.crt".to_owned()
}

/// Default key for the private key PEM in a Secret.
fn default_private_key_key() -> String {
    "tls.key".to_owned()
}

/// Mapping from scoring signal names to Prometheus metric names.
///
/// Every field is optional.  A signal left as `None` is not extracted from the
/// Prometheus text output and receives the neutral default (`0.5`) in scoring.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricSignalNames {
    /// Metric name for normalised queue depth (0.0 to 1.0).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue_depth: Option<String>,

    /// Metric name for KV-cache utilisation (0.0 to 1.0).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kv_cache_utilization: Option<String>,

    /// Metric name for P99 request latency in milliseconds (pre-computed gauge).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_p99_ms: Option<String>,

    /// Metric name for prefix-cache hit ratio (0.0 to 1.0).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix_cache_hit_ratio: Option<String>,

    /// Metric name for normalised error rate (0.0 to 1.0).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_rate: Option<String>,

    /// Metric name for a health gauge (any positive value = healthy).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub healthy: Option<String>,

    /// Metric name counting the pool's ready endpoints, read for the `Ready` condition.
    ///
    /// Defaults to `llm_d_epp_ready_endpoints`, then `inference_pool_ready_pods`.
    /// Filtered by `poolName` when set. Zero marks the provider not ready.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ready_endpoints: Option<String>,
}

/// Returns the default metrics scrape path.
fn default_metrics_path() -> String {
    "/metrics".to_owned()
}

/// Returns the default metrics scrape timeout.
fn default_metrics_timeout() -> String {
    "2s".to_owned()
}

/// Cost information for an inference provider.
#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CostConfig {
    /// Cost per million input tokens (USD).
    #[serde(default)]
    pub per_million_input_tokens: f64,

    /// Cost per million output tokens (USD).
    #[serde(default)]
    pub per_million_output_tokens: f64,
}

/// Model metadata for an inference provider.
#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelInfo {
    /// Model name.
    pub name: String,

    /// Supported capabilities.
    #[serde(default)]
    pub capabilities: Vec<String>,

    /// Maximum context window size.
    pub context_window: Option<u32>,
}

/// Health check configuration.
///
/// The probe URL is `{endpoint}{path}` when `endpoint` is set, or
/// `{spec.endpoint}{path}` when absent.  This allows pointing health
/// probes at a different service (e.g. an llm-d EPP health endpoint)
/// while `spec.endpoint` points at the inference backend.
#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthCheckConfig {
    /// Base URL for health probes, independent of `spec.endpoint`.
    ///
    /// When set, the probe URL is `{endpoint}{path}` instead of
    /// `{spec.endpoint}{path}`.  This allows probing a separate service
    /// (such as an llm-d EPP) while the provider inference endpoint
    /// points at the pool's request path.
    ///
    /// When absent, the probe URL uses `spec.endpoint` as before.
    #[schemars(length(min = 1))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,

    /// Check interval (e.g. "30s").
    pub interval: Option<String>,

    /// HTTP path for health probes.
    pub path: Option<String>,

    /// Timeout per check (e.g. "5s").
    pub timeout: Option<String>,

    /// Optional TLS override for the health probe endpoint.
    ///
    /// When absent, `InferenceProvider.spec.tls` is used when configured;
    /// otherwise, the probe uses system root certificates. Set this only when
    /// the health endpoint requires different trust material or a different
    /// client identity.
    ///
    /// **Fail-closed:** when configured but the referenced Secrets cannot be
    /// resolved or contain invalid material, the probe is skipped entirely.
    /// The operator never falls back to system roots or plain HTTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<EndpointTlsConfig>,
}

// ---------------------------------------------------------------------------
// Model Discovery
// ---------------------------------------------------------------------------

/// Served-model discovery source. Exactly one variant must be set.
#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ModelDiscoveryConfig {
    /// OpenAI-compatible `GET /v1/models` (vLLM, `KServe`, `OpenAI`).
    ///
    /// Reads `data[].id` from the response. The response is rejected as a
    /// whole when it is not valid JSON, has a blank, overlong, or duplicate
    /// id, or lists more models than the operator's cap. A rejected response
    /// never clears the previously discovered set.
    OpenAiModels(OpenAiModelsSource),
}

/// OpenAI-compatible model-listing source.
///
/// Uses `spec.auth` for the bearer token. With `auth.credentialsManagedExternally`, requests are
/// sent without credentials.
#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenAiModelsSource {
    /// Base URL; defaults to `spec.endpoint`.
    #[schemars(length(min = 1))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,

    /// Path appended to the base URL.
    #[schemars(length(min = 1))]
    #[serde(default = "default_models_path")]
    pub path: String,

    /// Optional TLS override for the model-listing endpoint.
    ///
    /// When absent, `InferenceProvider.spec.tls` is used when configured;
    /// otherwise, system root certificates are used. Set this only when the
    /// model-listing endpoint requires different trust material or a different
    /// client identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<EndpointTlsConfig>,
}

impl OpenAiModelsSource {
    /// Full model-listing URL after applying the endpoint and path defaults.
    pub(crate) fn effective_url(&self, provider_endpoint: &str) -> String {
        let base = self.endpoint.as_deref().unwrap_or(provider_endpoint);
        format!("{}/{}", base.trim_end_matches('/'), self.path.trim_start_matches('/'))
    }
}

/// Default OpenAI-compatible model-listing path.
fn default_models_path() -> String {
    "/v1/models".to_owned()
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

/// Observed status of an [`InferenceProvider`].
#[derive(Clone, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InferenceProviderStatus {
    /// Observed conditions. `Ready` says whether the provider can currently serve a request.
    ///
    /// Written by the operator's signals loop, never by provider reconciliation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(extend("x-kubernetes-list-type" = "map", "x-kubernetes-list-map-keys" = ["type"]))]
    pub conditions: Vec<Condition>,

    /// Sites matched by the site selector.
    #[serde(default)]
    pub matching_sites: Vec<String>,

    /// Bounded reason for the latest model-discovery failure, absent after a successful poll.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_discovery_error: Option<String>,

    /// Models the discovery loop last observed this provider serving.
    ///
    /// Present for a successful held set. Cleared when the set is unknown,
    /// expired, or discovery is disabled, though clearing may lag after expiry.
    /// Readers must require `servedModelsExpiresAt` to be in the future. An
    /// empty set means the backend serves no models. Bounded by the discovery
    /// caps (256 models, 256-byte names); order carries no meaning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-kubernetes-list-type" = "atomic"))]
    pub served_models: Option<Vec<String>>,

    /// RFC 3339 UTC deadline for the corresponding `servedModels` set.
    ///
    /// Readers must reject the set at or after this time, even if the status
    /// field has not yet been cleared by the next discovery round.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("format" = "date-time"))]
    pub served_models_expires_at: Option<String>,

    /// Provider generation that produced the corresponding `servedModels` set.
    ///
    /// Readers must require this value to equal `metadata.generation`; a spec
    /// change invalidates the inventory until discovery succeeds again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub served_models_observed_generation: Option<i64>,

    /// Effective model-listing URL when discovery is configured.
    ///
    /// This is the requested URL, not an indication that polling succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_discovery_url: Option<String>,

    /// Last observed generation.
    #[serde(default)]
    pub observed_generation: i64,

    /// Current phase.
    #[serde(default)]
    pub phase: ProviderPhase,

    /// Machine-readable reason for the current phase when not `Available`.
    ///
    /// Set when the provider cannot reach `Available` due to a configuration,
    /// credential, or metrics/health-check collection error.  `None` when the
    /// provider is `Available`, `Pending`, or the reason is unknown.
    ///
    /// Stable reason values:
    /// - `UnsupportedAuthStrategy`, `CredentialSecretRefInvalid`, `CredentialSecretMissing`,
    ///   `CredentialSecretKeyMissing`, `CredentialSecretValueInvalid`
    /// - `MetricsTlsSecretMissing`, `MetricsTlsKeyMissing`, `MetricsTlsMaterialInvalid`, `MetricsTlsIdentityMismatch`
    /// - `HealthCheckTlsSecretMissing`, `HealthCheckTlsKeyMissing`, `HealthCheckTlsMaterialInvalid`,
    ///   `HealthCheckTlsIdentityMismatch`
    /// - `HealthCheckAuthCredentialUnavailable`, `HealthCheckAuthValueInvalid`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl InferenceProviderStatus {
    /// Compare the fields written by provider reconciliation, excluding the
    /// discovery poller's fields (error, served models, expiry, and observed
    /// generation) and the signals loop's conditions.
    pub(crate) fn matches_reconciler_status(&self, desired: &Self) -> bool {
        self.matching_sites == desired.matching_sites
            && self.model_discovery_url == desired.model_discovery_url
            && self.observed_generation == desired.observed_generation
            && self.phase == desired.phase
            && self.reason == desired.reason
    }
}

/// Status of a [`Condition`], matching `metav1.ConditionStatus`.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, JsonSchema, PartialEq, Serialize)]
pub enum ConditionStatus {
    /// The condition holds.
    True,

    /// The condition does not hold.
    False,

    /// The operator cannot tell whether the condition holds.
    #[default]
    Unknown,
}

impl ConditionStatus {
    /// The status as written to the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::True => "True",
            Self::False => "False",
            Self::Unknown => "Unknown",
        }
    }
}

impl std::fmt::Display for ConditionStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One observed condition, shaped like `metav1.Condition`.
#[derive(Clone, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Condition {
    /// Condition type, such as `Ready`.
    #[serde(rename = "type")]
    pub type_: String,
    /// `True`, `False`, or `Unknown`.
    pub status: ConditionStatus,
    /// CamelCase reason for the status.
    pub reason: String,
    /// Human-readable detail.
    #[serde(default)]
    pub message: String,
    /// When `status` last changed, RFC 3339.
    #[schemars(extend("format" = "date-time"))]
    pub last_transition_time: String,
    /// The `metadata.generation` this was computed against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
}

/// Lifecycle phase of a provider resource.
#[derive(Clone, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
pub enum ProviderPhase {
    /// Waiting for validation.
    #[default]
    Pending,

    /// Provider is healthy and available for routing.
    Available,

    /// Provider is partially degraded.
    Degraded,

    /// Provider is not reachable.
    Unavailable,
}

impl ProviderPhase {
    /// Bounded label for this phase in metrics.
    #[must_use]
    pub(crate) const fn as_metric_label(&self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Available => "Available",
            Self::Degraded => "Degraded",
            Self::Unavailable => "Unavailable",
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
    use kube::CustomResourceExt as _;

    #[test]
    fn omitted_signal_names_serialize_as_omitted() {
        let none = serde_json::to_value(MetricSignalNames::default()).unwrap_or_else(|_| std::process::abort());
        assert_eq!(none, serde_json::json!({}), "no null keys for unset signals");
        let one = MetricSignalNames {
            queue_depth: Some("q".to_owned()),
            ..MetricSignalNames::default()
        };
        assert_eq!(
            serde_json::to_value(one).unwrap_or_else(|_| std::process::abort()),
            serde_json::json!({"queueDepth": "q"}),
            "only the set signal appears"
        );
    }

    use super::*;

    fn crd_json() -> serde_json::Value {
        serde_json::to_value(InferenceProvider::crd()).unwrap_or_else(|_| std::process::abort())
    }

    #[test]
    fn model_discovery_defaults() {
        let json = serde_json::json!({ "openAiModels": {} });

        let config: ModelDiscoveryConfig = serde_json::from_value(json).unwrap_or_else(|_| std::process::abort());

        let ModelDiscoveryConfig::OpenAiModels(source) = &config;
        assert_eq!(source.path, "/v1/models", "default path");
        assert!(source.endpoint.is_none(), "endpoint defaults to spec.endpoint");
    }

    #[test]
    fn condition_status_keeps_its_wire_values() {
        for (status, wire) in [
            (ConditionStatus::True, "True"),
            (ConditionStatus::False, "False"),
            (ConditionStatus::Unknown, "Unknown"),
        ] {
            assert_eq!(
                serde_json::to_value(status).ok(),
                Some(serde_json::json!(wire)),
                "{status:?} serialises to its wire string"
            );
            assert_eq!(
                serde_json::from_value(serde_json::json!(wire)).ok(),
                Some(status),
                "{wire:?} deserialises back to the variant"
            );
            assert_eq!(
                (status.as_str(), status.to_string()),
                (wire, wire.to_owned()),
                "{status:?} as_str and Display match the wire value"
            );
        }
        assert_eq!(
            ConditionStatus::default(),
            ConditionStatus::Unknown,
            "Unknown is the default"
        );
    }

    #[test]
    fn condition_status_rejects_values_outside_the_enum() {
        for wire in ["true", "TRUE", "", "Maybe"] {
            assert!(
                serde_json::from_value::<ConditionStatus>(serde_json::json!(wire)).is_err(),
                "{wire:?} is not a condition status"
            );
        }
    }

    #[test]
    fn a_condition_round_trips_with_its_status() {
        let wire = serde_json::json!({
            "type": "Ready",
            "status": "False",
            "reason": "NoEndpointsReady",
            "message": "0 ready endpoints",
            "lastTransitionTime": "2026-10-28T12:00:00Z",
        });
        let condition: Condition = serde_json::from_value(wire.clone()).unwrap_or_else(|_| std::process::abort());
        assert_eq!(
            condition.status,
            ConditionStatus::False,
            "status field deserialises to the enum variant"
        );
        assert_eq!(
            serde_json::to_value(&condition).ok(),
            Some(wire),
            "condition round-trips through JSON unchanged"
        );
    }

    #[test]
    fn every_crd_constrains_condition_status_to_the_enum() {
        use crate::crd::{grid_network::GridNetwork, grid_site::GridSite};
        let pointer =
            "/spec/versions/0/schema/openAPIV3Schema/properties/status/properties/conditions/items/properties/status";
        for crd in [InferenceProvider::crd(), GridSite::crd(), GridNetwork::crd()] {
            let crd = serde_json::to_value(crd).unwrap_or_else(|_| std::process::abort());
            let status = crd.pointer(pointer).unwrap_or_else(|| std::process::abort());
            assert_eq!(
                status.get("type"),
                Some(&serde_json::json!("string")),
                "status field schema type is string"
            );
            assert_eq!(
                status.get("enum"),
                Some(&serde_json::json!(["True", "False", "Unknown"])),
                "{}",
                crd.pointer("/spec/names/kind").unwrap_or(&serde_json::Value::Null)
            );
        }
    }

    #[test]
    fn default_phase() {
        let phase = ProviderPhase::default();
        assert_eq!(phase, ProviderPhase::Pending, "should default to Pending");
    }

    #[test]
    fn spec_serde() {
        let json = serde_json::json!({
            "gridNetworkRef": "production",
            "providerKind": "anthropic",
            "backendKind": "api_provider",
            "endpoint": "https://api.anthropic.com",
            "models": [{"name": "claude-sonnet-4"}]
        });
        let spec: InferenceProviderSpec = serde_json::from_value(json).unwrap_or_else(|_| std::process::abort());
        assert_eq!(spec.provider_kind, "anthropic", "provider kind");
        assert_eq!(spec.models.len(), 1, "model count");
    }

    #[test]
    fn legacy_field_aliases_deserialize() {
        let json = serde_json::json!({
            "gridNetworkRef": "production",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://backend:8080",
            "gatewayRef": "legacy-gateway",
            "routingClusterRef": "legacy-cluster",
            "metricsConfig": {"metricsEndpoint": "http://metrics:9090"},
            "auth": {"manual": true, "strategy": "bearer_token"}
        });
        let spec: InferenceProviderSpec = serde_json::from_value(json).unwrap_or_else(|_| std::process::abort());
        assert_eq!(spec.provider_gateway.as_deref(), Some("legacy-gateway"));
        assert_eq!(spec.cluster_name.as_deref(), Some("legacy-cluster"));
        assert_eq!(
            spec.metrics_config
                .as_ref()
                .and_then(|metrics| metrics.endpoint.as_deref()),
            Some("http://metrics:9090")
        );
        assert!(
            spec.auth
                .as_ref()
                .is_some_and(|auth| auth.credentials_managed_externally)
        );
    }

    #[test]
    fn legacy_and_current_provider_field_names_are_rejected_together() {
        let gateway_json = serde_json::json!({
            "gridNetworkRef": "production",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://backend:8080",
            "gatewayRef": "legacy-gateway",
            "providerGateway": "current-gateway"
        });
        let Err(_gateway_error) = serde_json::from_value::<InferenceProviderSpec>(gateway_json) else {
            std::process::abort();
        };

        let cluster_json = serde_json::json!({
            "gridNetworkRef": "production",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://backend:8080",
            "routingClusterRef": "legacy-cluster",
            "clusterName": "current-cluster"
        });
        let Err(_cluster_error) = serde_json::from_value::<InferenceProviderSpec>(cluster_json) else {
            std::process::abort();
        };

        let metrics_json = serde_json::json!({
            "gridNetworkRef": "production",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://backend:8080",
            "metricsConfig": {"metricsEndpoint": "http://legacy:9090", "endpoint": "http://current:9090"}
        });
        let Err(_metrics_error) = serde_json::from_value::<InferenceProviderSpec>(metrics_json) else {
            std::process::abort();
        };

        let auth_json = serde_json::json!({
            "gridNetworkRef": "production",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://backend:8080",
            "auth": {
                "manual": true,
                "credentialsManagedExternally": false,
                "strategy": "bearer_token"
            }
        });
        let Err(_auth_error) = serde_json::from_value::<InferenceProviderSpec>(auth_json) else {
            std::process::abort();
        };
    }

    #[test]
    fn administrative_policy_round_trips_and_is_omitted_by_default() {
        let base = serde_json::json!({
            "gridNetworkRef": "production", "providerKind": "self_hosted",
            "backendKind": "local", "endpoint": "http://backend:8080"
        });
        let spec: InferenceProviderSpec = serde_json::from_value(base).unwrap_or_else(|_| std::process::abort());
        let serialized = serde_json::to_value(&spec).unwrap_or_else(|_| std::process::abort());
        assert!(serialized.get("providerGateway").is_none());
        assert!(serialized.get("trafficPolicy").is_none());

        let drained: InferenceProviderSpec = serde_json::from_value(serde_json::json!({
            "gridNetworkRef": "production", "providerKind": "self_hosted",
            "backendKind": "local", "endpoint": "http://backend:8080",
            "providerGateway": "provider-gateway-a", "trafficPolicy": {"drain": true}
        }))
        .unwrap_or_else(|_| std::process::abort());
        assert_eq!(drained.provider_gateway.as_deref(), Some("provider-gateway-a"));
        assert!(drained.traffic_policy.as_ref().is_some_and(|p| p.drain));
    }

    #[test]
    fn crd_contains_administrative_provider_fields() {
        let crd = crd_json();
        let properties = crd
            .pointer("/spec/versions/0/schema/openAPIV3Schema/properties/spec/properties")
            .and_then(serde_json::Value::as_object)
            .unwrap_or_else(|| std::process::abort());
        assert!(properties.contains_key("providerGateway"));
        assert!(properties.contains_key("trafficPolicy"));
    }

    #[test]
    fn inference_provider_crd_has_correct_group_and_plural() {
        let crd = crd_json();
        assert_eq!(
            crd.get("spec")
                .and_then(|spec| spec.get("group"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or_else(|| std::process::abort()),
            "grid.praxis.fast",
            "wrong CRD group"
        );
        assert_eq!(
            crd.get("spec")
                .and_then(|spec| spec.get("names"))
                .and_then(|names| names.get("plural"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or_else(|| std::process::abort()),
            "inferenceproviders",
            "wrong plural name"
        );
        assert_eq!(
            crd.get("spec")
                .and_then(|spec| spec.get("names"))
                .and_then(|names| names.get("kind"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or_else(|| std::process::abort()),
            "InferenceProvider",
            "wrong kind name"
        );
    }

    #[test]
    fn inference_provider_crd_has_short_name() {
        let crd = crd_json();
        assert_eq!(
            crd.pointer("/spec/names/shortNames"),
            Some(&serde_json::json!(["infpvd"])),
            "kubectl get infpvd needs this short name"
        );
    }

    #[test]
    fn deploy_crd_manifest_has_generated_short_names() {
        let manifest: CustomResourceDefinition =
            serde_yaml::from_str(include_str!("../../../../deploy/crds/inferenceprovider.yaml"))
                .unwrap_or_else(|_| std::process::abort());
        assert_eq!(
            manifest.spec.names.short_names,
            InferenceProvider::crd().spec.names.short_names,
            "chart CRD manifest and Rust definition must have the same short names"
        );
    }

    #[test]
    fn inference_provider_crd_has_status_subresource() {
        let crd = crd_json();
        assert!(
            crd.pointer("/spec/versions/0/subresources/status").is_some(),
            "CRD must declare a status subresource"
        );
    }

    #[test]
    fn inference_provider_crd_has_site_selector_field() {
        let crd = crd_json();
        let spec_properties = crd
            .pointer("/spec/versions/0/schema/openAPIV3Schema/properties/spec/properties")
            .and_then(serde_json::Value::as_object)
            .unwrap_or_else(|| std::process::abort());
        assert!(
            spec_properties.contains_key("siteSelector"),
            "CRD schema must include siteSelector field"
        );
    }

    #[test]
    fn inference_provider_crd_has_metrics_config_field() {
        let crd = crd_json();
        let spec_properties = crd
            .pointer("/spec/versions/0/schema/openAPIV3Schema/properties/spec/properties")
            .and_then(serde_json::Value::as_object)
            .unwrap_or_else(|| std::process::abort());
        assert!(
            spec_properties.contains_key("metricsConfig"),
            "CRD schema must include metricsConfig field"
        );
    }

    #[test]
    fn inference_provider_crd_health_check_has_endpoint_and_tls_fields() {
        let crd = crd_json();
        let hc_properties = crd
            .pointer("/spec/versions/0/schema/openAPIV3Schema/properties/spec/properties/healthCheck/properties")
            .and_then(serde_json::Value::as_object)
            .unwrap_or_else(|| std::process::abort());
        assert!(
            hc_properties.contains_key("endpoint"),
            "healthCheck must include endpoint field"
        );
        assert!(hc_properties.contains_key("tls"), "healthCheck must include tls field");
        assert!(
            !hc_properties.contains_key("useProviderAuth"),
            "healthCheck must not require a second provider auth setting"
        );
        assert!(
            hc_properties.contains_key("path"),
            "healthCheck must include path field"
        );
        assert!(
            hc_properties.contains_key("interval"),
            "healthCheck must include interval field"
        );
        assert!(
            hc_properties.contains_key("timeout"),
            "healthCheck must include timeout field"
        );
    }

    #[test]
    fn metrics_config_absent_deserializes() {
        let json = serde_json::json!({
            "gridNetworkRef": "production",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://backend:8080",
            "models": [{"name": "model-a"}]
        });
        let spec: InferenceProviderSpec = serde_json::from_value(json).unwrap_or_else(|_| std::process::abort());
        assert!(
            spec.metrics_config.is_none(),
            "metricsConfig must be absent when not set"
        );
    }

    #[test]
    fn metrics_config_with_path_and_signal_names_deserializes() {
        let json = serde_json::json!({
            "gridNetworkRef": "production",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://backend:8080",
            "models": [{"name": "model-a"}],
            "metricsConfig": {
                "path": "/custom/metrics",
                "timeout": "500ms",
                "signalNames": {
                    "queueDepth": "provider_queue_depth",
                    "kvCacheUtilization": "provider_kv_cache"
                }
            }
        });
        let spec: InferenceProviderSpec = serde_json::from_value(json).unwrap_or_else(|_| std::process::abort());
        let mc = spec.metrics_config.unwrap_or_else(|| std::process::abort());
        assert_eq!(mc.path, "/custom/metrics", "path must round-trip");
        assert_eq!(mc.timeout, "500ms", "timeout must round-trip");
        assert_eq!(
            mc.signal_names.queue_depth.as_deref(),
            Some("provider_queue_depth"),
            "queueDepth must round-trip"
        );
        assert_eq!(
            mc.signal_names.kv_cache_utilization.as_deref(),
            Some("provider_kv_cache"),
            "kvCacheUtilization must round-trip"
        );
        assert!(
            mc.signal_names.latency_p99_ms.is_none(),
            "unconfigured signal must be None"
        );
    }

    #[test]
    fn metrics_config_defaults_apply_when_fields_absent() {
        let json = serde_json::json!({
            "gridNetworkRef": "net",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://backend:8080",
            "models": [{"name": "model-a"}],
            "metricsConfig": {}
        });
        let spec: InferenceProviderSpec = serde_json::from_value(json).unwrap_or_else(|_| std::process::abort());
        let mc = spec.metrics_config.unwrap_or_else(|| std::process::abort());
        assert_eq!(mc.path, "/metrics", "path must default to /metrics");
        assert_eq!(mc.timeout, "2s", "timeout must default to 2s");
        assert!(
            mc.signal_names.queue_depth.is_none(),
            "signal_names must default to all-None"
        );
    }

    #[test]
    fn stale_metrics_seconds_defaults_to_none_when_absent() {
        let json = serde_json::json!({
            "gridNetworkRef": "net",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://backend:8080",
            "models": [{"name": "model-a"}],
            "metricsConfig": {}
        });
        let spec: InferenceProviderSpec = serde_json::from_value(json).unwrap_or_else(|_| std::process::abort());
        let mc = spec.metrics_config.unwrap_or_else(|| std::process::abort());
        assert!(
            mc.stale_metrics_seconds.is_none(),
            "absent staleMetricsSeconds must default to None (no grace period)"
        );
    }

    #[test]
    fn stale_metrics_seconds_round_trips() {
        let json = serde_json::json!({
            "gridNetworkRef": "net",
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://backend:8080",
            "models": [{"name": "model-a"}],
            "metricsConfig": {"staleMetricsSeconds": 30}
        });
        let spec: InferenceProviderSpec = serde_json::from_value(json).unwrap_or_else(|_| std::process::abort());
        let mc = spec.metrics_config.unwrap_or_else(|| std::process::abort());
        assert_eq!(
            mc.stale_metrics_seconds,
            Some(30),
            "staleMetricsSeconds must round-trip through serde"
        );
    }

    #[test]
    fn stale_metrics_seconds_absent_from_serialised_output_when_none() {
        let mc = MetricsConfig {
            path: "/metrics".to_owned(),
            timeout: "2s".to_owned(),
            signal_names: MetricSignalNames::default(),
            stale_metrics_seconds: None,
            endpoint: None,
            pool_name: None,
            queue_capacity: None,
            tls: None,
            auth: None,
        };
        let serialised = serde_json::to_value(&mc).unwrap_or_else(|_| std::process::abort());
        assert!(
            serialised.get("staleMetricsSeconds").is_none(),
            "absent staleMetricsSeconds must not appear in serialised output"
        );
    }

    // -----------------------------------------------------------------------
    // CRD schema: minLength validation on Secret reference fields
    // -----------------------------------------------------------------------

    #[test]
    fn crd_schema_enforces_min_length_on_tls_secret_fields() {
        let crd = crd_json();
        let tls_props = crd
            .pointer(
                "/spec/versions/0/schema/openAPIV3Schema/properties/spec/properties/metricsConfig/properties/tls/properties",
            )
            .and_then(serde_json::Value::as_object)
            .unwrap_or_else(|| std::process::abort());

        let ca_ref_props = tls_props
            .get("caSecretRef")
            .and_then(|v| v.pointer("/properties"))
            .and_then(serde_json::Value::as_object)
            .unwrap_or_else(|| std::process::abort());

        assert_eq!(
            ca_ref_props
                .get("name")
                .and_then(|v| v.get("minLength"))
                .and_then(serde_json::Value::as_u64),
            Some(1),
            "caSecretRef.name must have minLength: 1"
        );
        assert_eq!(
            ca_ref_props
                .get("namespace")
                .and_then(|v| v.get("minLength"))
                .and_then(serde_json::Value::as_u64),
            Some(1),
            "caSecretRef.namespace must have minLength: 1"
        );

        let client_ref_props = tls_props
            .get("clientCertificateSecretRef")
            .and_then(|v| v.pointer("/properties"))
            .and_then(serde_json::Value::as_object)
            .unwrap_or_else(|| std::process::abort());

        assert_eq!(
            client_ref_props
                .get("name")
                .and_then(|v| v.get("minLength"))
                .and_then(serde_json::Value::as_u64),
            Some(1),
            "clientCertificateSecretRef.name must have minLength: 1"
        );
        assert_eq!(
            client_ref_props
                .get("namespace")
                .and_then(|v| v.get("minLength"))
                .and_then(serde_json::Value::as_u64),
            Some(1),
            "clientCertificateSecretRef.namespace must have minLength: 1"
        );
        assert_eq!(
            client_ref_props
                .get("certificateKey")
                .and_then(|v| v.get("minLength"))
                .and_then(serde_json::Value::as_u64),
            Some(1),
            "clientCertificateSecretRef.certificateKey must have minLength: 1"
        );
        assert_eq!(
            client_ref_props
                .get("privateKeyKey")
                .and_then(|v| v.get("minLength"))
                .and_then(serde_json::Value::as_u64),
            Some(1),
            "clientCertificateSecretRef.privateKeyKey must have minLength: 1"
        );
    }
}
