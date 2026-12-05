//! Static site/capability descriptor model for gateway-to-gateway routing.
//!
//! Defines the local routing records the `grid_site_route` filter consumes.
//! Records are validated at parse time and read immutably during a request.
//! Data model only. Selection and ordering live in the `route` and `snapshot`
//! siblings.

use std::{
    collections::{BTreeSet, HashSet},
    sync::Arc,
};

use praxis_filter::FilterError;
use serde::Deserialize;

use crate::{
    dial::Dialed,
    metadata::{CandidateCredential, STRATEGY_BEARER_TOKEN},
};

/// Maximum number of route candidates.
pub(crate) const MAX_CANDIDATES: usize = 1024;

/// Highest accepted operator-assigned selection group.
///
/// A valid serving revision contains at most [`MAX_CANDIDATES`] candidates,
/// so it never needs more distinct ordered groups than this bound.
const MAX_SELECTION_GROUP: u32 = 1023;

/// Maximum length for identifier strings.
const MAX_NAME_LEN: usize = 256;

/// Header prefixes reserved for internal gateway/protocol metadata.
pub(crate) const RESERVED_HEADER_PREFIXES: &[&str] = &["x-praxis-", "x-mcp-"];

/// Capability kind for descriptor matching.
///
/// Categorises what a route candidate offers. `InferenceModel` is matched by
/// the model request header. `McpTool` is matched by MCP metadata, which takes
/// precedence over the model header.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityKind {
    /// OpenAI-compatible inference model.
    InferenceModel,

    /// MCP tool, matched by `mcp.method`=`tools/call` + `mcp.name` metadata.
    McpTool,
}

impl CapabilityKind {
    /// Short string for diagnostics and route metadata.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InferenceModel => "inference_model",
            Self::McpTool => "mcp_tool",
        }
    }
}

/// Grid-operator-assigned admission state for a routing candidate.
///
/// Controls whether a candidate accepts new sessions, existing sessions only,
/// or is excluded from routing entirely.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionState {
    /// Accepts both new and existing sessions.
    #[default]
    NewAndExisting,

    /// Accepts only existing sessions (bound via session affinity).
    ExistingOnly,

    /// Excluded from routing entirely. `none` on the wire, as the operator writes it.
    #[serde(rename = "none")]
    Excluded,
}

impl AdmissionState {
    /// Short string for metadata output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NewAndExisting => "new_and_existing",
            Self::ExistingOnly => "existing_only",
            Self::Excluded => "none",
        }
    }
}

/// A single route candidate as written in YAML config.
///
/// ```yaml
/// candidates:
///   - kind: inference_model
///     name: llama-3.1-8b
///     site: site-b
///     cluster: grid-site-b
/// ```
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CandidateConfig {
    /// Unix-millisecond deadline for a discovered model; absent for static candidates.
    #[serde(default)]
    pub expires_at_ms: Option<u64>,

    /// Whether it takes new requests, as the operator resolved it. Absent means it does.
    #[serde(default)]
    pub admission: AdmissionState,

    /// Cluster name to select when this candidate is chosen.
    pub cluster: String,

    /// Optional final-hop credential reference.
    #[serde(default)]
    pub credential: Option<CandidateCredential>,

    /// Whether this candidate is fresh (default: `true`).
    #[serde(default = "default_fresh")]
    pub fresh: bool,

    /// Capability kind.
    pub kind: CapabilityKind,

    /// Capability name (model name, tool name, or agent name).
    pub name: String,

    /// Whether its site publishes load for it, so a candidate never heard from is silent rather
    /// than unmeasured. Absent means it does.
    #[serde(default = "default_fresh")]
    pub publishes_load: bool,

    /// Grid-assigned priority boundary for new-session selection.
    ///
    /// Absent defaults to `0` for older serving configurations. A higher
    /// group is considered only after no lower group can admit new work.
    #[serde(default)]
    pub selection_group: u32,

    /// Site that owns this capability.
    pub site: String,

    /// Stable Grid overlay identity, used by authenticated provider-hop
    /// gateways. Older/static configs may omit it and retain the derived ID.
    #[serde(default)]
    pub stable_id: Option<String>,

    /// Declared capacity weight from the provider's `capacityWeight` CRD field.
    #[serde(default)]
    pub weight: Option<u32>,
}

/// Default freshness state for candidates.
fn default_fresh() -> bool {
    true
}

/// A validated route candidate ready for runtime matching.
///
/// Created by `validate_candidates` from raw config entries. All string
/// fields are bounded and non-blank. The Grid-owned fields (`admission_state`,
/// `rank`, `selection_tier`, `selection_group`) are populated from the serving
/// revision or live signals after validation.
///
/// `Clone` is cheap: every owned field is reference counted. The refresh step clones
/// the base set each poll cycle to re-order it by live load.
#[derive(Clone, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is an independent fact the operator or the snapshot resolves"
)]
pub struct RouteCandidate {
    /// Unix-millisecond deadline for a discovered model; absent for static candidates.
    pub expires_at_ms: Option<u64>,

    /// Grid-operator admission state.
    pub admission_state: AdmissionState,

    /// Requests this candidate runs at once without engine queueing, as its operator publishes
    /// it; `None` when unpublished, which leaves its load unknown.
    pub capacity: Option<f64>,

    /// Saturation from learned capacity or the site's own pressure reading. `None` when
    /// unmeasured or stale. Resolved when the snapshot is built, never per request.
    pub rho: Option<f64>,

    /// Whether the site as a whole has work waiting: its average queue at `availability.queue_full`
    /// or any work held before scheduling. `None` without a queue reading or positive
    /// held-work evidence. Unknown backlog cannot establish fullness.
    pub backlog: Option<bool>,

    /// Whether the site has been at its ceiling with work waiting for `full_after_ms`.
    /// `None` when unmeasured. Resolved with `rho`.
    pub full: Option<bool>,

    /// Whether the site has room again: its queue emptied, or it has been below its ceiling
    /// for `room_after_ms`. `None` when unmeasured. Resolved with `rho`.
    pub relieved: Option<bool>,

    /// Whether the site published and then said nothing within the freshness window.
    /// Resolved with `rho`.
    pub silent: bool,

    /// Cluster name to select.
    pub cluster: Arc<str>,

    /// Optional final-hop credential reference.
    pub credential: Option<CandidateCredential>,

    /// Whether this candidate is fresh. Preserved from config, but Grid owns
    /// freshness ordering.
    pub fresh: bool,

    /// Capability kind.
    pub kind: CapabilityKind,

    /// Capability name.
    pub name: Arc<str>,

    /// Whether its site publishes load for it.
    pub publishes_load: bool,

    /// Grid-operator rank within the snapshot (lower is better).
    pub rank: Option<u32>,

    /// Grid-operator locality tier (e.g. `"same_region"`).
    pub selection_tier: Option<Arc<str>>,

    /// Grid-operator priority boundary for new-session selection.
    pub selection_group: u32,

    /// Site that owns this capability.
    pub site: Arc<str>,

    /// The owning site's sovereignty zone, from the serving config's `sovereignty_zones`. `None` never passes a fence.
    pub sovereignty_zone: Option<Arc<str>>,

    /// Deterministic identifier for session affinity binding.
    pub stable_id: Arc<str>,

    /// The upstream the gateway built for this cluster from the serving config, sent to
    /// directly instead of a `load_balancer` cluster.
    pub dial: Option<Arc<Dialed>>,

    /// Declared capacity weight from the provider CRD, defaulting to 1.
    pub weight: u32,
}

impl RouteCandidate {
    /// Whether this candidate is past its deadline after applying the mesh clock-skew margin.
    pub(crate) fn expired_at(&self, now_ms: i64) -> bool {
        self.expires_at_ms.is_some_and(|deadline| {
            i128::from(now_ms).saturating_add(i128::from(grid_signals::CANDIDATE_EXPIRY_SKEW_MARGIN_MS))
                >= i128::from(deadline)
        })
    }
}

/// Build a deterministic stable ID from candidate identity fields.
pub(crate) fn default_stable_id(kind: CapabilityKind, name: &str, site: &str, cluster: &str) -> Arc<str> {
    Arc::from(format!("{}/{name}/{site}/{cluster}", kind.as_str()))
}

/// Validate and build the candidate list from raw config entries.
///
/// # Errors
///
/// An empty list is a valid authoritative no-route snapshot. Returns
/// [`FilterError`] if the list exceeds [`MAX_CANDIDATES`], any
/// name/site/cluster field is blank or oversized, or a duplicate
/// (kind, name, site, cluster) tuple exists.
#[cfg(test)]
pub(crate) fn validate_candidates(raw: Vec<CandidateConfig>) -> Result<Vec<RouteCandidate>, FilterError> {
    validate_candidates_with_empty(raw, false)
}

/// Validate candidates rendered from the operator's versioned serving
/// snapshot, where an empty list is an authoritative no-route revision.
pub(crate) fn validate_serving_candidates(raw: Vec<CandidateConfig>) -> Result<Vec<RouteCandidate>, FilterError> {
    validate_candidates_with_empty(raw, true)
}

/// Validate candidate fields while allowing emptiness only for versioned
/// serving snapshots.
fn validate_candidates_with_empty(
    raw: Vec<CandidateConfig>,
    allow_empty: bool,
) -> Result<Vec<RouteCandidate>, FilterError> {
    if raw.is_empty() && !allow_empty {
        return Err("grid: candidates must not be empty outside a versioned serving config".into());
    }
    if raw.len() > MAX_CANDIDATES {
        return Err(format!("grid: candidates exceeds maximum of {MAX_CANDIDATES}").into());
    }

    let mut candidates = Vec::with_capacity(raw.len());
    let mut seen: HashSet<(CapabilityKind, String, String, String)> = HashSet::with_capacity(raw.len());

    for (index, cand) in raw.into_iter().enumerate() {
        validate_name(&format!("candidates[{index}].name"), &cand.name)?;
        validate_site(&format!("candidates[{index}].site"), &cand.site)?;
        validate_name(&format!("candidates[{index}].cluster"), &cand.cluster)?;
        validate_header_value(&format!("candidates[{index}].cluster"), &cand.cluster)?;
        validate_credential(index, cand.credential.as_ref())?;
        if cand.selection_group > MAX_SELECTION_GROUP {
            return Err(
                format!("grid: candidates[{index}].selection_group exceeds maximum of {MAX_SELECTION_GROUP}").into(),
            );
        }
        if cand.weight == Some(0) {
            return Err(format!("grid: candidates[{index}].weight must not be zero").into());
        }

        if !seen.insert((cand.kind, cand.name.clone(), cand.site.clone(), cand.cluster.clone())) {
            return Err(format!(
                "grid: duplicate candidate '{}/{}/{}/{}'",
                cand.kind.as_str(),
                cand.name,
                cand.site,
                cand.cluster
            )
            .into());
        }

        if let Some(stable_id) = cand.stable_id.as_deref() {
            validate_stable_id(index, stable_id)?;
        }
        let stable_id = cand.stable_id.as_deref().map_or_else(
            || default_stable_id(cand.kind, &cand.name, &cand.site, &cand.cluster),
            Arc::from,
        );
        candidates.push(RouteCandidate {
            expires_at_ms: cand.expires_at_ms,
            admission_state: cand.admission,
            capacity: None,
            rho: None,
            backlog: None,
            full: None,
            relieved: None,
            silent: false,
            cluster: Arc::from(cand.cluster.as_str()),
            credential: cand.credential,
            fresh: cand.fresh,
            kind: cand.kind,
            name: Arc::from(cand.name.as_str()),
            publishes_load: cand.publishes_load,
            rank: None,
            selection_tier: None,
            selection_group: cand.selection_group,
            site: Arc::from(cand.site.as_str()),
            sovereignty_zone: None,
            stable_id,
            dial: None,
            weight: cand.weight.unwrap_or(1),
        });
    }

    Ok(candidates)
}

/// Validate the explicit provider-gateway hop allowlist in a serving snapshot.
pub(crate) fn validate_provider_hop_clusters(raw: Vec<String>) -> Result<BTreeSet<String>, FilterError> {
    let mut clusters = BTreeSet::new();
    for (index, cluster) in raw.into_iter().enumerate() {
        validate_name(&format!("provider_hop_clusters[{index}]"), &cluster)?;
        if !clusters.insert(cluster) {
            return Err("grid: duplicate provider_hop_clusters entry".into());
        }
    }
    Ok(clusters)
}

/// Validate an overlay identity before it can be sent as an internal header.
fn validate_stable_id(index: usize, stable_id: &str) -> Result<(), FilterError> {
    if stable_id.trim().is_empty() || stable_id.len() > MAX_NAME_LEN {
        return Err(format!("grid: candidates[{index}].stable_id must be 1-{MAX_NAME_LEN} non-blank bytes").into());
    }
    http::header::HeaderValue::from_str(stable_id)
        .map(|_| ())
        .map_err(|error| format!("grid: candidates[{index}].stable_id is not a valid header value: {error}").into())
}

/// Validate credential reference fields on a candidate entry.
fn validate_credential(index: usize, credential: Option<&CandidateCredential>) -> Result<(), FilterError> {
    let Some(credential) = credential else {
        return Ok(());
    };
    if credential.strategy != STRATEGY_BEARER_TOKEN {
        return Err(format!("grid: candidates[{index}].credential.strategy is unsupported").into());
    }
    validate_name(
        &format!("candidates[{index}].credential.secretRef.name"),
        &credential.secret_ref.name,
    )?;
    validate_name(
        &format!("candidates[{index}].credential.secretRef.namespace"),
        &credential.secret_ref.namespace,
    )?;
    validate_name(
        &format!("candidates[{index}].credential.secretRef.key"),
        &credential.secret_ref.key,
    )
}

/// Validate the promoted model header name.
///
/// Rejects blank, unparseable, or reserved-prefix header names.
///
/// # Errors
///
/// Returns [`FilterError`] for a blank, unparseable, or reserved-prefix name.
pub(crate) fn validate_model_header(raw: &str) -> Result<http::header::HeaderName, FilterError> {
    if raw.trim().is_empty() {
        return Err("grid: model_header must not be empty".into());
    }
    let header: http::header::HeaderName = raw
        .parse()
        .map_err(|err| -> FilterError { format!("grid: invalid model_header: {err}").into() })?;
    if RESERVED_HEADER_PREFIXES
        .iter()
        .any(|prefix| header.as_str().starts_with(prefix))
    {
        return Err("grid: model_header must not use a reserved internal header prefix".into());
    }
    Ok(header)
}

/// Validate a local site identifier.
///
/// # Errors
///
/// Returns [`FilterError`] if blank or oversized.
pub(crate) fn validate_local_site(value: &str) -> Result<(), FilterError> {
    validate_site("local_site", value)
}

/// Validate a site name as a DNS-1123 label, as the operator names sites.
///
/// Site names go into stored-state ids and request paths, so a `.`, `/`, quote
/// or backslash in one would break them.
pub(crate) fn validate_site(field: &str, value: &str) -> Result<(), FilterError> {
    let bytes = value.as_bytes();
    let edge = |byte: Option<&u8>| byte.is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    let label = (1..=63).contains(&bytes.len())
        && edge(bytes.first())
        && edge(bytes.last())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-');
    if !label {
        return Err(format!(
            "grid: {field} must be a DNS-1123 label (lowercase letters, digits and '-', at most 63), got {value:?}"
        )
        .into());
    }
    Ok(())
}

/// Validate a bounded, non-blank identifier.
fn validate_name(field: &str, value: &str) -> Result<(), FilterError> {
    if value.trim().is_empty() || value.len() > MAX_NAME_LEN {
        return Err(format!("grid: {field} must be 1-{MAX_NAME_LEN} non-blank characters").into());
    }
    Ok(())
}

/// Validate a value that will be emitted as an HTTP response header.
fn validate_header_value(field: &str, value: &str) -> Result<(), FilterError> {
    http::HeaderValue::from_str(value).map_err(|error| -> FilterError {
        format!("grid: {field} must be a valid HTTP header value: {error}").into()
    })?;
    Ok(())
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::min_ident_chars,
    reason = "tests"
)]
mod tests {
    use time::{OffsetDateTime, format_description::well_known::Rfc3339};

    use super::*;

    fn candidate(kind_str: &str, name: &str, site: &str, cluster: &str) -> CandidateConfig {
        let kind: CapabilityKind = serde_yaml::from_str(&format!("\"{kind_str}\"")).unwrap();
        CandidateConfig {
            expires_at_ms: None,
            admission: AdmissionState::default(),
            cluster: cluster.to_owned(),
            credential: None,
            fresh: true,
            kind,
            name: name.to_owned(),
            publishes_load: true,
            selection_group: 0,
            site: site.to_owned(),
            stable_id: None,
            weight: None,
        }
    }

    #[test]
    fn inventory_expiry_is_enforced_at_the_clock_lag_boundary() {
        let deadline = OffsetDateTime::parse("2030-01-01T00:01:00Z", &Rfc3339).unwrap();
        let deadline_ms = u64::try_from(deadline.unix_timestamp_nanos().div_euclid(1_000_000)).unwrap();
        let deadline_ms_i64 = i64::try_from(deadline_ms).unwrap();
        let margin_ms = i64::try_from(grid_signals::CANDIDATE_EXPIRY_SKEW_MARGIN_MS).unwrap();
        let mut raw = candidate("inference_model", "m", "site-a", "pool-a");
        raw.expires_at_ms = Some(deadline_ms);
        let candidates = validate_serving_candidates(vec![raw]).unwrap();
        let candidate = candidates.first().unwrap();
        assert!(
            !candidate.expired_at(deadline_ms_i64.saturating_sub(margin_ms).saturating_sub(1)),
            "route remains usable before the safety margin"
        );
        assert!(
            candidate.expired_at(deadline_ms_i64.saturating_sub(margin_ms)),
            "route expires exactly at the safety margin"
        );
        assert!(
            candidate.expired_at(deadline_ms_i64),
            "deadline never receives a grace period"
        );
    }

    #[test]
    fn valid_minimal_inference_candidate() {
        let candidates =
            validate_candidates(vec![candidate("inference_model", "llama", "site-a", "gateway-a")]).unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].kind, CapabilityKind::InferenceModel);
        assert_eq!(&*candidates[0].name, "llama");
        assert_eq!(&*candidates[0].site, "site-a");
        assert_eq!(&*candidates[0].cluster, "gateway-a");
        assert!(candidates[0].fresh);
    }

    #[test]
    fn stale_candidate_preserved() {
        let mut c = candidate("inference_model", "m", "s", "c");
        c.fresh = false;
        let candidates = validate_candidates(vec![c]).unwrap();
        assert!(!candidates[0].fresh);
    }

    #[test]
    fn serving_expiry_is_parsed_and_applies_the_mesh_clock_skew_margin() {
        let config: CandidateConfig = serde_yaml::from_str(
            "admission: new_and_existing\ncluster: c\nexpires_at_ms: 100000\nfresh: true\nkind: inference_model\nname: m\npublishes_load: true\nsite: s\nstable_id: null\n",
        )
        .unwrap();
        let candidates = validate_candidates(vec![config]).unwrap();
        let parsed = candidates.first().unwrap();

        assert_eq!(parsed.expires_at_ms, Some(100_000));
        assert!(!parsed.expired_at(69_999));
        assert!(parsed.expired_at(70_000));
    }

    #[test]
    fn a_bad_serving_deadline_fails_closed_instead_of_loading_without_one() {
        for deadline in [
            "expires_at_ms: not-a-number",
            "expires_at_ms: -1",
            "expires_at: 2030-01-01T00:00:00Z",
        ] {
            let yaml = format!(
                "admission: new_and_existing\ncluster: c\n{deadline}\nfresh: true\nkind: inference_model\nname: m\npublishes_load: true\nsite: s\nstable_id: null\n"
            );
            assert!(
                serde_yaml::from_str::<CandidateConfig>(&yaml).is_err(),
                "{deadline} must be refused, never loaded as a candidate without a deadline"
            );
        }
    }

    #[test]
    fn empty_candidates_are_an_authoritative_no_route_snapshot() {
        let candidates = validate_serving_candidates(vec![]).expect("versioned serving can withdraw every candidate");
        assert!(candidates.is_empty(), "the empty serving revision is authoritative");
    }

    #[test]
    fn blank_name_rejected() {
        let err = validate_candidates(vec![candidate("inference_model", "", "s", "c")]).expect_err("should fail");
        assert!(err.to_string().contains("name must be"), "{err}");
    }

    #[test]
    fn oversized_name_rejected() {
        let long = "a".repeat(MAX_NAME_LEN + 1);
        let err = validate_candidates(vec![candidate("inference_model", &long, "s", "c")]).expect_err("should fail");
        assert!(err.to_string().contains("name must be"), "{err}");
    }

    /// RFC 9110 §5.5 excludes CR, LF, and NUL from HTTP field values.
    #[test]
    fn candidate_cluster_rejects_http_header_control_characters() {
        let error = validate_candidates(vec![candidate("inference_model", "llama", "site-a", "gateway\n-a")])
            .expect_err("cluster values become response headers and must reject control characters");

        assert!(
            error
                .to_string()
                .contains("candidates[0].cluster must be a valid HTTP header value"),
            "invalid cluster header value should be rejected during candidate validation: {error}"
        );
    }

    #[test]
    fn duplicate_candidate_rejected() {
        let err = validate_candidates(vec![
            candidate("inference_model", "llama", "site-a", "c1"),
            candidate("inference_model", "llama", "site-a", "c1"),
        ])
        .expect_err("should fail");
        assert!(err.to_string().contains("duplicate candidate"), "{err}");
    }

    #[test]
    fn explicit_stable_id_is_preserved_and_header_safe() {
        let mut candidate = candidate("inference_model", "llama", "site-a", "gateway-a");
        candidate.stable_id = Some("257a9450".to_owned());
        let validated = validate_candidates(vec![candidate.clone()]).expect("valid stable ID");
        assert_eq!(&*validated[0].stable_id, "257a9450");

        candidate.stable_id = Some("\nspoof".to_owned());
        validate_candidates(vec![candidate.clone()]).expect_err("newline stable ID is rejected");
        candidate.stable_id = Some(" ".to_owned());
        validate_candidates(vec![candidate]).expect_err("blank stable ID is rejected");
    }

    #[test]
    fn same_model_different_site_not_duplicate() {
        validate_candidates(vec![
            candidate("inference_model", "llama", "site-a", "c1"),
            candidate("inference_model", "llama", "site-b", "c2"),
        ])
        .expect("same model on different sites is not a duplicate");
    }

    #[test]
    fn deny_unknown_fields_on_candidate() {
        let yaml = "- kind: inference_model\n  name: x\n  site: s\n  cluster: c\n  extra: bad";
        let err: Result<Vec<CandidateConfig>, _> = serde_yaml::from_str(yaml);
        assert!(err.is_err(), "unknown fields should be rejected");
    }

    #[test]
    fn valid_model_header() {
        validate_model_header("X-Model").expect("X-Model is a valid model header");
    }

    #[test]
    fn reserved_prefix_model_header_rejected() {
        let err = validate_model_header("x-praxis-model").expect_err("should fail");
        assert!(err.to_string().contains("reserved"), "{err}");
    }

    #[test]
    fn a_site_must_be_a_dns_label() {
        for good in ["hub", "site-a", "a1", "x"] {
            assert!(validate_site("site", good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "site.a",
            "site/a",
            "Site",
            "-a",
            "a-",
            "si\"te",
            "a\\b",
            &"a".repeat(64),
        ] {
            assert!(validate_site("site", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn blank_local_site_rejected() {
        let err = validate_local_site("").expect_err("should fail");
        assert!(err.to_string().contains("local_site must be"), "{err}");
    }

    #[test]
    fn admission_parses_as_the_operator_writes_it_and_defaults_to_admitted() {
        let parse = |json: &str| serde_yaml::from_str::<CandidateConfig>(json).map(|c| c.admission);
        let base = r#""kind":"inference_model","name":"m","site":"s","cluster":"c""#;
        assert_eq!(parse(&format!("{{{base}}}")).unwrap(), AdmissionState::NewAndExisting);
        assert_eq!(
            parse(&format!(r#"{{{base},"admission":"none"}}"#)).unwrap(),
            AdmissionState::Excluded
        );
        assert_eq!(
            parse(&format!(r#"{{{base},"admission":"existing_only"}}"#)).unwrap(),
            AdmissionState::ExistingOnly
        );
        parse(&format!(r#"{{{base},"admission":"maybe"}}"#)).expect_err("an unknown admission is refused");
    }

    #[test]
    fn publishes_load_parses_as_the_operator_writes_it_and_defaults_to_true() {
        let parse = |json: &str| serde_yaml::from_str::<CandidateConfig>(json).map(|c| c.publishes_load);
        let base = r#""kind":"inference_model","name":"m","site":"s","cluster":"c""#;
        assert!(parse(&format!("{{{base}}}")).unwrap());
        assert!(!parse(&format!(r#"{{{base},"publishes_load":false}}"#)).unwrap());
    }

    #[test]
    fn selection_group_defaults_for_older_configs_and_preserves_operator_priority() {
        let parse = |json: &str| serde_yaml::from_str::<CandidateConfig>(json);
        let base = r#""kind":"inference_model","name":"m","site":"s","cluster":"c""#;

        assert_eq!(parse(&format!("{{{base}}}")).unwrap().selection_group, 0);
        let configured = parse(&format!(r#"{{{base},"selection_group":2}}"#)).unwrap();
        assert_eq!(
            validate_candidates(vec![configured]).unwrap()[0].selection_group,
            2,
            "the route selector must receive the operator's regional boundary"
        );
    }

    #[test]
    fn selection_group_is_bounded() {
        let mut candidate = candidate("inference_model", "m", "s", "c");
        candidate.selection_group = MAX_SELECTION_GROUP.saturating_add(1);

        let error = validate_candidates(vec![candidate]).expect_err("out-of-range selection group is rejected");
        assert!(error.to_string().contains("selection_group exceeds maximum"), "{error}");
    }

    #[test]
    fn zero_weight_is_rejected() {
        let raw = vec![CandidateConfig {
            weight: Some(0),
            ..candidate("inference_model", "m", "s", "c")
        }];
        let err = validate_candidates(raw).expect_err("zero weight must be rejected");
        assert!(
            err.to_string().contains("weight must not be zero"),
            "unexpected error: {err}"
        );
    }
}
