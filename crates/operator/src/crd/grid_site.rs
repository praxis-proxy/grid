//! [`GridSite`] custom resource definition.
//!
//! Represents a site in the grid. A peer is created manually for
//! seed peers or automatically by SWIM discovery, and its status
//! tracks the site lifecycle from discovery through mTLS
//! establishment to active connectivity. Status is membership only,
//! each cluster's view of one site, this cluster's own site included:
//! its enrollment and identity conditions live on the `GridNetwork`.

use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::crd::{grid_network::SignalMode, inference_provider::Condition};

// ---------------------------------------------------------------------------
// Spec
// ---------------------------------------------------------------------------

/// Add the deprecated `GridSite` endpoint field to the generated schema.
fn add_grid_site_spec_legacy_fields(schema: &mut schemars::Schema) {
    crate::crd::add_legacy_field_aliases(schema, &[("egress", "gatewayEndpoint")]);
}

/// Specification for a [`GridSite`].
///
/// Describes a remote site's egress endpoint, region, and
/// grid membership.
#[derive(Clone, CustomResource, Debug, Deserialize, JsonSchema, Serialize)]
#[kube(
    group = "grid.praxis.fast",
    version = "v1alpha1",
    kind = "GridSite",
    plural = "gridsites",
    shortname = "gs",
    status = "GridSiteStatus",
    namespaced = false,
    printcolumn = r#"{"name":"Network","type":"string","jsonPath":".spec.gridNetworkRef"}"#,
    printcolumn = r#"{"name":"Available","type":"string","jsonPath":".status.conditions[?(@.type==\"Available\")].status"}"#,
    printcolumn = r#"{"name":"Progressing","type":"string","jsonPath":".status.conditions[?(@.type==\"Progressing\")].status"}"#,
    printcolumn = r#"{"name":"Degraded","type":"string","jsonPath":".status.conditions[?(@.type==\"Degraded\")].status"}"#,
    printcolumn = r#"{"name":"Since","type":"date","jsonPath":".status.conditions[?(@.type==\"Available\")].lastTransitionTime"}"#,
    printcolumn = r#"{"name":"Message","type":"string","jsonPath":".status.conditions[?(@.type==\"Available\")].message","priority":1}"#,
    printcolumn = r#"{"name":"Phase","type":"string","jsonPath":".status.phase","priority":1}"#
)]
#[serde(rename_all = "camelCase")]
#[schemars(transform = add_grid_site_spec_legacy_fields)]
pub struct GridSiteSpec {
    /// Name of the [`GridNetwork`] this site belongs to.
    ///
    /// [`GridNetwork`]: crate::crd::grid_network::GridNetwork
    pub grid_network_ref: String,

    /// Gateway endpoint for data-plane connectivity.
    #[serde(alias = "egress")]
    pub gateway_endpoint: Option<EgressConfig>,

    /// Deployment region.
    pub region: Option<String>,

    /// Sovereignty zone for data residency constraints, matched case-insensitively by a
    /// `grid_site_route` fence. Every provider on the site is in it.
    #[schemars(regex(pattern = "^[A-Za-z0-9._-]{1,63}$"))]
    pub sovereignty_zone: Option<String>,

    /// Availability zone.
    pub zone: Option<String>,

    /// Trust policy for this site.
    ///
    /// When configured, the operator verifies the received public certificate against
    /// this policy before promoting the site to `Active`. If absent, the site remains
    /// `Connecting` with reason `TrustMaterialMissing` regardless of certificate
    /// material.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<GridSiteTrustPolicy>,

    /// Where this site serves its signals, where its gateway endpoint does not say.
    ///
    /// Absent, signals are polled at the gateway endpoint's host under the server name
    /// `<site>-signals.grid.internal`, at the operator's signals port setting or the gateway's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signals_endpoint: Option<GridSiteSignalsEndpoint>,
}

/// Where a site serves its signals. Each field left out falls back to the derived endpoint.
#[derive(Clone, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GridSiteSignalsEndpoint {
    /// `host:port` of the signals listener: a DNS name, an IPv4 address, or a bracketed IPv6
    /// address. Absent, the gateway endpoint's host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        length(min = 3, max = 263),
        regex(pattern = r"^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):[0-9]{1,5}$")
    )]
    pub address: Option<String>,

    /// TLS server name sent to the signals listener, which a router in front selects on.
    /// Absent, `<site>-signals.grid.internal`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        length(min = 1, max = 253),
        regex(pattern = r"^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$")
    )]
    pub server_name: Option<String>,
}

/// Trust policy controlling when a [`GridSite`] can advance to `Active`.
///
/// Supports both legacy PEM-based fingerprinting (`certFingerprint`) and
/// canonical DER-based fingerprinting (`canonicalFingerprints`).  New
/// deployments should use `canonicalFingerprints`; the legacy field remains
/// readable so the operator can reject it with a clear migration diagnostic.
///
/// # Security
///
/// Fingerprint values must be verified out-of-band before configuration.
/// The operator performs X.509 chain, validity, and identity verification
/// via the TLS handshake; the fingerprint provides additional pin-based
/// binding to a specific leaf certificate.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GridSiteTrustPolicy {
    /// Legacy SHA-256 fingerprint of the remote site's public certificate PEM.
    ///
    /// Format: colon-separated lowercase hex bytes, e.g. `"ab:cd:ef:..."`.
    /// Computed as `sha256(pem_bytes)` where `pem_bytes` are the UTF-8 bytes of
    /// `status.publicCertPem`.
    ///
    /// **Deprecated:** use `canonicalFingerprints` for new deployments.
    /// The two fields must not both be set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_fingerprint: Option<String>,

    /// Canonical DER-certificate SHA-256 fingerprint pins.
    ///
    /// Each entry is a 64-character lowercase hex string computed as
    /// `hex(sha256(der_bytes))` where `der_bytes` are the raw DER encoding
    /// of the leaf certificate.
    ///
    /// At most two entries are allowed: the current pin and an optional
    /// next pin for bounded rotation overlap.  The probe succeeds if the
    /// peer leaf certificate matches **any** entry in this list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 2), inner(regex(pattern = "^[0-9a-f]{64}$")))]
    pub canonical_fingerprints: Option<Vec<String>>,
}

/// Egress endpoint configuration for a site.
#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EgressConfig {
    /// Address of the egress gateway (host:port).
    pub address: String,

    /// TLS mode for the connection.
    #[serde(default)]
    pub tls: EgressTls,
}

impl GridSite {
    /// Where this site serves signals: `spec.signalsEndpoint` where it says, else the gateway
    /// endpoint's host, at `port` (the operator's signals port setting) when set, else at the
    /// gateway's own port behind the same router. `None` when that is not dialable.
    #[must_use]
    pub fn signals_endpoint(&self, port: Option<u16>) -> Option<crate::signals::SignalsEndpoint> {
        let declared = self.spec.signals_endpoint.as_ref();
        let address = declared
            .and_then(|declared| declared.address.as_deref())
            .map(str::trim)
            .filter(|address| !address.is_empty());
        let endpoint = if let Some(address) = address {
            crate::signals::SignalsEndpoint::parse(address)?
        } else {
            let base = crate::signals::SignalsEndpoint::parse(self.spec.gateway_endpoint.as_ref()?.address.trim())?;
            match port {
                Some(port) => base.with_port(port),
                None => base,
            }
        };
        Some(endpoint).filter(crate::signals::SignalsEndpoint::is_dialable)
    }

    /// The TLS server name this site's signals are polled under: `spec.signalsEndpoint.serverName`
    /// where set, else `<name>-signals.grid.internal`.
    #[must_use]
    pub fn signals_server_name(&self, name: &str) -> String {
        self.spec
            .signals_endpoint
            .as_ref()
            .and_then(|declared| declared.server_name.as_deref())
            .map(str::trim)
            .filter(|server_name| !server_name.is_empty())
            .map_or_else(|| crate::signals::signals_server_name(name), str::to_ascii_lowercase)
    }
}

/// TLS configuration for site egress.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EgressTls {
    /// TLS transport mode.
    #[serde(default)]
    pub mode: EgressTlsMode,

    /// Expected DNS identity for TLS verification.
    ///
    /// Used as both the TLS SNI value and for certificate SAN
    /// verification.  Required when `mode` is [`EgressTlsMode::Mutual`];
    /// must be absent for [`EgressTlsMode::Plaintext`].
    ///
    /// Must be a valid DNS name (not an IP address), at most 253
    /// characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 253))]
    pub server_name: Option<String>,
}

/// TLS transport mode for egress connections.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, JsonSchema, PartialEq, Serialize)]
pub enum EgressTlsMode {
    /// Mutual TLS with certificate-based client authentication.
    #[default]
    Mutual,

    /// Explicit plaintext for reachability diagnostics only.
    ///
    /// A TCP-only endpoint cannot become `Active`; identity-verified TLS is
    /// required for routing eligibility.
    Plaintext,
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

/// Observed status of a [`GridSite`].
#[derive(Clone, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GridSiteStatus {
    /// When gossip stopped vouching for this auto-discovered site; cleared when it returns.
    ///
    /// Auto discovery deletes the site once this is older than 24 hours. Never set on a
    /// declared site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub absent_since: Option<String>,

    /// Capabilities offered by this site.
    #[serde(default)]
    pub capabilities: SiteCapabilities,

    /// Observed conditions: `Connected`, and the `Available`, `Progressing` and `Degraded`
    /// roll-up, on every site, this cluster's own included. Its `Accepted`, `ResolvedRefs`,
    /// `Enrolled`, `IdentityValid` and `RotationOnSchedule` live on the `GridNetwork`. Under
    /// Local membership, a peer's also carries this site's `SignalsReachable` and
    /// `CatalogAccepted` view of it. The phase stays, kept for v1alpha1 readers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(extend("x-kubernetes-list-type" = "map", "x-kubernetes-list-map-keys" = ["type"]))]
    pub conditions: Vec<Condition>,

    /// Timestamp of the last probe whose resulting status was persisted.
    ///
    /// This is not a liveness heartbeat; it may remain unchanged when a probe
    /// produces no status changes.
    pub last_probe_time: Option<String>,

    /// Timestamp of the last phase transition.
    pub last_transition_time: Option<String>,

    /// Human-readable diagnostic for the current phase.
    ///
    /// Never contains credential token bytes.  Populated on every reconcile;
    /// empty when the operator has no additional context.
    #[serde(default)]
    pub message: String,

    /// Last observed generation.
    #[serde(default)]
    pub observed_generation: i64,

    /// Current lifecycle phase.
    #[serde(default)]
    pub phase: GridSitePhase,

    /// Remote site's public certificate PEM (received
    /// via SWIM state broadcast from the remote operator).
    pub public_cert_pem: Option<String>,

    /// Machine-readable reason for the current phase.
    ///
    /// Examples: `"AwaitingDiscovery"`, `"GatewayAddressKnown"`,
    /// `"TlsVerified"`, and `"IdentityVerificationRequired"`.
    #[serde(default)]
    pub reason: String,
}

/// Capabilities a site advertises over the grid.
#[derive(Clone, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[expect(clippy::struct_excessive_bools, reason = "capability flags are boolean by nature")]
#[serde(rename_all = "camelCase")]
pub struct SiteCapabilities {
    /// Site offers A2A agent access.
    #[serde(default)]
    pub agent_to_agent: bool,

    /// Site offers MCP tool access.
    #[serde(default)]
    pub agent_tools: bool,

    /// Site offers inference access.
    #[serde(default)]
    pub inference: bool,
}

impl SiteCapabilities {
    /// Returns true if the site offers any capability.
    pub fn has_any(&self) -> bool {
        self.agent_to_agent || self.agent_tools || self.inference
    }
}

/// Lifecycle phase of a [`GridSite`].
///
/// ```text
/// Pending -> Discovered -> Connecting -> Active
///                                       v
///                                  Unreachable -> Left
/// ```
#[derive(Clone, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
pub enum GridSitePhase {
    /// Site record created but not yet seen via SWIM.
    #[default]
    Pending,

    /// SWIM has discovered this site.
    Discovered,

    /// Gateway address known; trust and data-plane readiness being established.
    Connecting,

    /// Fully connected according to the deployment workflow.
    Active,

    /// Previously active but SWIM probes failing.
    Unreachable,

    /// Site has left the grid (graceful or timeout).
    Left,
}

impl GridSitePhase {
    /// Bounded label for this phase in metrics.
    #[must_use]
    pub(crate) const fn as_metric_label(&self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Discovered => "Discovered",
            Self::Connecting => "Connecting",
            Self::Active => "Active",
            Self::Unreachable => "Unreachable",
            Self::Left => "Left",
        }
    }

    /// Whether this site's providers stay candidates. Under poll the gateway drops a silent
    /// site on signal staleness, so a verified site that loses its connection stays.
    #[must_use]
    pub fn routes(&self, signal: SignalMode) -> bool {
        match self {
            Self::Active => true,
            Self::Unreachable => signal == SignalMode::Poll,
            Self::Pending | Self::Discovered | Self::Connecting | Self::Left => false,
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use kube::CustomResourceExt as _;

    use super::*;

    #[test]
    fn only_poll_keeps_an_unreachable_site_routable() {
        for (phase, gossip, poll) in [
            (GridSitePhase::Active, true, true),
            (GridSitePhase::Unreachable, false, true),
            (GridSitePhase::Pending, false, false),
            (GridSitePhase::Discovered, false, false),
            (GridSitePhase::Connecting, false, false),
            (GridSitePhase::Left, false, false),
        ] {
            assert_eq!(phase.routes(SignalMode::Gossip), gossip, "{phase:?} under gossip");
            assert_eq!(phase.routes(SignalMode::Poll), poll, "{phase:?} under poll");
        }
    }

    fn crd_json() -> serde_json::Value {
        serde_json::to_value(GridSite::crd()).unwrap_or_else(|_| std::process::abort())
    }

    #[test]
    fn default_site_phase() {
        let phase = GridSitePhase::default();
        assert_eq!(phase, GridSitePhase::Pending, "should default to Pending");
    }

    #[test]
    fn capabilities_has_any() {
        let empty = SiteCapabilities::default();
        assert!(!empty.has_any(), "empty capabilities");

        let with_inference = SiteCapabilities {
            inference: true,
            ..Default::default()
        };
        assert!(with_inference.has_any(), "inference capability");
    }

    #[test]
    fn spec_serde_round_trip() {
        let json = serde_json::json!({
            "gridNetworkRef": "production",
            "gatewayEndpoint": {
                "address": "egress.cluster-b:8443",
                "tls": {"mode": "Mutual"}
            },
            "region": "us-east-1"
        });
        let spec: GridSiteSpec = serde_json::from_value(json).unwrap_or_else(|_| std::process::abort());
        assert_eq!(spec.grid_network_ref, "production", "network ref");
        assert_eq!(spec.region.as_deref(), Some("us-east-1"), "region");
    }

    #[test]
    fn status_defaults() {
        let status = GridSiteStatus::default();
        assert_eq!(status.phase, GridSitePhase::Pending, "default phase");
        assert!(!status.capabilities.has_any(), "no default capabilities");
    }

    #[test]
    fn grid_site_crd_has_correct_group_and_plural() {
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
            "gridsites",
            "wrong plural name"
        );
        assert_eq!(
            crd.get("spec")
                .and_then(|spec| spec.get("names"))
                .and_then(|names| names.get("kind"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or_else(|| std::process::abort()),
            "GridSite",
            "wrong kind name"
        );
    }

    #[test]
    fn grid_site_crd_has_grid_network_ref() {
        let crd = crd_json();
        let spec_properties = crd
            .pointer("/spec/versions/0/schema/openAPIV3Schema/properties/spec/properties")
            .and_then(serde_json::Value::as_object)
            .unwrap_or_else(|| std::process::abort());
        assert!(
            spec_properties.contains_key("gridNetworkRef"),
            "CRD schema must include gridNetworkRef field"
        );
    }

    #[test]
    fn egress_tls_mode_defaults_to_mutual() {
        assert_eq!(
            EgressTlsMode::default(),
            EgressTlsMode::Mutual,
            "default TLS mode must be Mutual"
        );
    }

    #[test]
    fn egress_tls_mode_serde_round_trip() {
        let mutual_json = serde_json::json!("Mutual");
        let mutual: EgressTlsMode = serde_json::from_value(mutual_json).unwrap_or_else(|_| std::process::abort());
        assert_eq!(mutual, EgressTlsMode::Mutual, "Mutual must round-trip");

        let plaintext_json = serde_json::json!("Plaintext");
        let pt: EgressTlsMode = serde_json::from_value(plaintext_json).unwrap_or_else(|_| std::process::abort());
        assert_eq!(pt, EgressTlsMode::Plaintext, "Plaintext must round-trip");
    }

    #[test]
    fn unknown_tls_mode_rejected() {
        let unknown = serde_json::json!("Passthrough");
        let result: Result<EgressTlsMode, _> = serde_json::from_value(unknown);
        assert!(result.is_err(), "unknown TLS mode must fail closed");
    }

    #[test]
    fn egress_tls_with_server_name() {
        let json = serde_json::json!({
            "mode": "Mutual",
            "serverName": "east-provider.grid.internal"
        });
        let tls: EgressTls = serde_json::from_value(json).unwrap_or_else(|_| std::process::abort());
        assert_eq!(tls.mode, EgressTlsMode::Mutual, "mode");
        assert_eq!(
            tls.server_name.as_deref(),
            Some("east-provider.grid.internal"),
            "serverName"
        );
    }

    #[test]
    fn egress_tls_without_server_name() {
        let json = serde_json::json!({"mode": "Plaintext"});
        let tls: EgressTls = serde_json::from_value(json).unwrap_or_else(|_| std::process::abort());
        assert_eq!(tls.mode, EgressTlsMode::Plaintext, "mode");
        assert!(tls.server_name.is_none(), "serverName must be absent for Plaintext");
    }

    #[test]
    fn trust_policy_with_canonical_fingerprints() {
        let json = serde_json::json!({
            "canonicalFingerprints": [
                "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
            ]
        });
        let policy: GridSiteTrustPolicy = serde_json::from_value(json).unwrap_or_else(|_| std::process::abort());
        assert!(policy.cert_fingerprint.is_none(), "legacy fingerprint must be absent");
        let pins = policy.canonical_fingerprints.unwrap_or_else(|| std::process::abort());
        assert_eq!(pins.len(), 2, "must have 2 canonical pins");
    }

    #[test]
    fn trust_policy_legacy_only() {
        let json = serde_json::json!({
            "certFingerprint": "ab:cd:ef"
        });
        let policy: GridSiteTrustPolicy = serde_json::from_value(json).unwrap_or_else(|_| std::process::abort());
        assert!(policy.cert_fingerprint.is_some(), "legacy fingerprint must be present");
        assert!(policy.canonical_fingerprints.is_none(), "canonical must be absent");
    }

    #[test]
    fn legacy_egress_deserializes_into_gateway_endpoint() {
        let json = serde_json::json!({
            "gridNetworkRef": "production",
            "egress": {
                "address": "egress.cluster-b:8443",
                "tls": {"mode": "Mutual"}
            }
        });
        let spec: GridSiteSpec = serde_json::from_value(json).unwrap_or_else(|_| std::process::abort());
        let endpoint = spec.gateway_endpoint.unwrap_or_else(|| std::process::abort());
        assert_eq!(endpoint.address, "egress.cluster-b:8443");
        assert_eq!(endpoint.tls.mode, EgressTlsMode::Mutual);
    }

    #[test]
    fn legacy_and_current_gateway_endpoint_names_are_rejected_together() {
        let endpoint = serde_json::json!({
            "address": "egress.cluster-b:8443",
            "tls": {"mode": "Mutual"}
        });
        let json = serde_json::json!({
            "gridNetworkRef": "production",
            "egress": {
                "address": "egress.cluster-b:8443",
                "tls": {"mode": "Mutual"}
            },
            "gatewayEndpoint": endpoint
        });
        let result: Result<GridSiteSpec, _> = serde_json::from_value(json);
        assert!(result.is_err(), "both endpoint names must be rejected");
    }

    #[test]
    fn backward_compatible_spec_without_new_fields() {
        let json = serde_json::json!({
            "gridNetworkRef": "production",
            "gatewayEndpoint": {
                "address": "egress.cluster-b:8443",
                "tls": {"mode": "Mutual"}
            },
            "trust": {
                "certFingerprint": "ab:cd:ef"
            }
        });
        let spec: GridSiteSpec = serde_json::from_value(json).unwrap_or_else(|_| std::process::abort());
        assert_eq!(spec.grid_network_ref, "production", "network ref");
        let egress = spec.gateway_endpoint.unwrap_or_else(|| std::process::abort());
        assert_eq!(egress.tls.mode, EgressTlsMode::Mutual, "mode");
        assert!(egress.tls.server_name.is_none(), "no server_name in legacy spec");
        let trust = spec.trust.unwrap_or_else(|| std::process::abort());
        assert_eq!(
            trust.cert_fingerprint.as_deref(),
            Some("ab:cd:ef"),
            "legacy fingerprint"
        );
        assert!(trust.canonical_fingerprints.is_none(), "no canonical in legacy spec");
    }

    #[test]
    fn grid_site_crd_bounds_identity_fields() {
        let crd = crd_json();
        let pins = crd
            .pointer(
                "/spec/versions/0/schema/openAPIV3Schema/properties/spec/properties/trust/properties/canonicalFingerprints",
            )
            .unwrap_or_else(|| std::process::abort());
        assert_eq!(pins.get("minItems").and_then(serde_json::Value::as_u64), Some(1));
        assert_eq!(pins.get("maxItems").and_then(serde_json::Value::as_u64), Some(2));
        assert_eq!(
            pins.pointer("/items/pattern").and_then(serde_json::Value::as_str),
            Some("^[0-9a-f]{64}$")
        );

        let server_name = crd
            .pointer(
                "/spec/versions/0/schema/openAPIV3Schema/properties/spec/properties/gatewayEndpoint/properties/tls/properties/serverName",
            )
            .unwrap_or_else(|| std::process::abort());
        assert_eq!(
            server_name.get("minLength").and_then(serde_json::Value::as_u64),
            Some(1)
        );
        assert_eq!(
            server_name.get("maxLength").and_then(serde_json::Value::as_u64),
            Some(253)
        );

        let spec = crd
            .pointer("/spec/versions/0/schema/openAPIV3Schema/properties/spec")
            .unwrap_or_else(|| std::process::abort());
        assert!(
            spec.pointer("/properties/egress").is_some(),
            "CRD must preserve legacy egress"
        );
        let validations = spec
            .get("x-kubernetes-validations")
            .and_then(serde_json::Value::as_array)
            .unwrap_or_else(|| std::process::abort());
        assert!(
            validations.iter().any(|validation| {
                validation.get("rule").and_then(serde_json::Value::as_str)
                    == Some("!(has(self.egress) && has(self.gatewayEndpoint))")
            }),
            "CRD must reject both endpoint names"
        );
    }

    #[test]
    fn the_own_site_carries_no_local_config() {
        let crd = crd_json();
        assert!(
            crd.pointer("/spec/versions/0/schema/openAPIV3Schema/properties/spec/properties/local")
                .is_none(),
            "this site's own config lives in the operator ConfigMap"
        );
    }

    fn site_at(address: &str) -> GridSite {
        let mut site = GridSite::new(
            "peer",
            GridSiteSpec {
                grid_network_ref: "net".to_owned(),
                gateway_endpoint: Some(EgressConfig {
                    address: address.to_owned(),
                    tls: EgressTls::default(),
                }),
                region: None,
                sovereignty_zone: None,
                zone: None,
                trust: None,
                signals_endpoint: None,
            },
        );
        site.status = None;
        site
    }

    #[test]
    fn the_signals_endpoint_is_the_gateway_host_at_the_signals_port_or_the_gateway_port() {
        for (address, port, authority) in [
            ("peer.example.com:443", None, "peer.example.com:443"),
            ("Peer.Example.com:443", None, "peer.example.com:443"),
            ("203.0.113.7:8443", Some(9091), "203.0.113.7:9091"),
            ("[2001:db8::2]:8443", Some(9091), "[2001:db8::2]:9091"),
        ] {
            let endpoint = site_at(address).signals_endpoint(port);
            assert_eq!(endpoint.map(|e| e.authority()).as_deref(), Some(authority), "{address}");
        }
    }

    #[test]
    fn no_signals_endpoint_is_derived_from_an_undialable_gateway_endpoint() {
        for address in [
            "",
            "peer",
            "peer:0",
            "https://peer:443",
            "127.0.0.1:443",
            "169.254.169.254:80",
            "[::1]:443",
        ] {
            assert!(
                site_at(address).signals_endpoint(None).is_none(),
                "{address:?} must not be dialled"
            );
        }
        let mut site = site_at("peer:443");
        site.spec.gateway_endpoint = None;
        assert!(site.signals_endpoint(None).is_none(), "no gateway endpoint");
    }

    fn declared(address: Option<&str>, server_name: Option<&str>) -> GridSiteSignalsEndpoint {
        GridSiteSignalsEndpoint {
            address: address.map(str::to_owned),
            server_name: server_name.map(str::to_owned),
        }
    }

    #[test]
    fn a_declared_signals_endpoint_overrides_the_derived_one_field_by_field() {
        for (signals, flag, authority) in [
            (
                declared(Some("signals.example.com:9443"), None),
                Some(9091),
                "signals.example.com:9443",
            ),
            (
                declared(None, Some("east-signals.example.com")),
                Some(9091),
                "peer.example.com:9091",
            ),
            (declared(None, None), None, "peer.example.com:443"),
        ] {
            let mut site = site_at("peer.example.com:443");
            site.spec.signals_endpoint = Some(signals.clone());
            let endpoint = site.signals_endpoint(flag);
            assert_eq!(
                endpoint.map(|e| e.authority()).as_deref(),
                Some(authority),
                "{signals:?}"
            );
        }
    }

    #[test]
    fn a_declared_address_needs_no_gateway_endpoint_and_must_be_dialable() {
        let mut site = site_at("peer:443");
        site.spec.gateway_endpoint = None;
        site.spec.signals_endpoint = Some(declared(Some("signals.example.com:9443"), None));
        assert!(site.signals_endpoint(None).is_some());
        site.spec.signals_endpoint = Some(declared(Some("127.0.0.1:9443"), None));
        assert!(
            site.signals_endpoint(None).is_none(),
            "a loopback address is not dialled"
        );
    }

    #[test]
    fn the_signals_server_name_is_declared_or_derived_from_the_site() {
        let mut site = site_at("peer:443");
        assert_eq!(site.signals_server_name("east"), "east-signals.grid.internal");
        site.spec.signals_endpoint = Some(declared(None, Some("East-Signals.Example.com")));
        assert_eq!(site.signals_server_name("east"), "east-signals.example.com");
    }

    #[test]
    fn the_declared_signals_endpoint_is_optional_in_the_schema() {
        let crd = crd_json();
        let spec = crd
            .pointer("/spec/versions/0/schema/openAPIV3Schema/properties/spec")
            .cloned()
            .unwrap_or_default();
        assert!(spec.pointer("/properties/signalsEndpoint/properties/address").is_some());
        assert!(
            spec.pointer("/properties/signalsEndpoint/properties/serverName")
                .is_some()
        );
        assert!(
            spec.pointer("/properties/signalsEndpoint/properties/port").is_none(),
            "the address carries the port"
        );
        let required = spec
            .get("required")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        assert!(!required.iter().any(|field| field == "signalsEndpoint"));
    }
}
