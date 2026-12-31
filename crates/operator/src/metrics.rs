//! Prometheus metrics for gateway probe observability.
//!
//! All label values are bounded enum variants: no site names,
//! addresses, fingerprints, or PEM content.

use std::{sync::LazyLock, time::Duration};

use grid_client::RequestOutcome;
use prometheus::{
    Encoder as _, Histogram, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec, Opts,
    Registry, TextEncoder, proto::MetricFamily,
};

use crate::{
    crd::{grid_network::RegionalPolicyMode, grid_site::GridSitePhase, inference_provider::ProviderPhase},
    readiness::ScrapeClass,
    resources::{
        gateway_probe::GatewayProbeOutcome,
        mcp_probe::{McpProbeOutcome, mcp_probe_outcome_label},
        regional_policy::RegionalPolicyDecision,
    },
    served_models::ModelDiscoveryFailureReason,
    signals::PeerSignalRefusal,
    unelected::WaitingReason,
};

// ---------------------------------------------------------------------------
// Metric label values
// ---------------------------------------------------------------------------

/// Closed outcome set for `grid_peer_catalog_total`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerCatalogOutcome {
    /// A source-ranked catalog was staged pending its matching signal digest.
    Staged,
    /// A catalog replaced the previously held one.
    Replaced,
    /// A source-ranked catalog was promoted after matching signals arrived.
    RankedPromoted,
    /// The catalog was unchanged.
    Unchanged,
    /// Reading the peer's catalog failed.
    Failed,
}

impl PeerCatalogOutcome {
    /// Prometheus label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Staged => "staged",
            Self::Replaced => "replaced",
            Self::RankedPromoted => "ranked_promoted",
            Self::Unchanged => "unchanged",
            Self::Failed => "failed",
        }
    }
}

/// Closed limit set for `grid_signals_connections_shed_total`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignalsShedLimit {
    /// The listener's total connection slots are full.
    Total,
    /// The listener's concurrent TLS handshake slots are full.
    Handshake,
    /// The per-source connection slots are full.
    Source,
    /// The peer's connection slots are full.
    Peer,
    /// The source sent no bytes before the silent-connection deadline.
    Silent,
}

impl SignalsShedLimit {
    /// Prometheus label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Total => "total",
            Self::Handshake => "handshake",
            Self::Source => "source",
            Self::Peer => "peer",
            Self::Silent => "silent",
        }
    }
}

/// Closed TLS-mode label set for `grid_gateway_probe_total`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeTlsMode {
    /// Mutual TLS using the Grid identity.
    Mutual,
    /// Plaintext transport.
    Plaintext,
    /// Legacy test/configuration spelling for mutual TLS.
    Mtls,
}

impl ProbeTlsMode {
    /// Prometheus label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mutual => "Mutual",
            Self::Plaintext => "Plaintext",
            Self::Mtls => "mtls",
        }
    }
}

/// Closed result set for `grid_provider_scrapes_total`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderScrapeResult {
    /// The scrape produced the expected ready-endpoint series.
    Success,
    /// The scrape answered but lacked the expected series.
    NoSeries,
    /// The scrape failed with this bounded class.
    Failure(ScrapeClass),
}

impl ProviderScrapeResult {
    /// Prometheus label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::NoSeries => "no_series",
            Self::Failure(class) => class.as_str(),
        }
    }
}

impl From<ScrapeClass> for ProviderScrapeResult {
    fn from(class: ScrapeClass) -> Self {
        Self::Failure(class)
    }
}

/// Closed store set for relay truncation metrics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayStore {
    /// This site's own signal store.
    Site,
    /// Signals collected from peers.
    Peers,
}

impl RelayStore {
    /// Prometheus label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Site => "site",
            Self::Peers => "peers",
        }
    }
}

/// Closed result set for `grid_site_identity_rotations_total`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SiteIdentityRenewalResult {
    /// The identity was rotated.
    Rotated,
    /// The identity expired before it could be renewed.
    Expired,
    /// The signer refused the renewal.
    Refused,
    /// The renewal failed.
    Failed,
}

impl SiteIdentityRenewalResult {
    /// Prometheus label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rotated => "rotated",
            Self::Expired => "expired",
            Self::Refused => "refused",
            Self::Failed => "failed",
        }
    }
}

// ---------------------------------------------------------------------------
// Metrics
// ---------------------------------------------------------------------------

/// Global registry for operator metrics.
static REGISTRY: LazyLock<Registry> = LazyLock::new(|| {
    let r = Registry::new();
    r.register(Box::new(PROBE_TOTAL.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(SITE_IDENTITY_EXPIRY.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(SWIM_UNAVAILABLE.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(SITE_IDENTITY_RENEWALS.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(PROBE_DURATION.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(PHASE_TRANSITIONS.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(SITE_PHASE.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(AGENT_TOOL_PROVIDER_PHASE_TRANSITIONS.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(AGENT_TOOL_PROVIDER_TOOLS_CUT.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(MCP_PROBE_TOTAL.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(MCP_PROBE_DURATION.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(PEER_POLL_TOTAL.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(PEER_POLL_RETRIES.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(PEER_SIGNALS_REFUSED.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(GATEWAY_FEEDBACK_EVENTS.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(PROVIDER_SCRAPES.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(PROVIDER_LAST_SCRAPE_SUCCESS.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(PEER_POLL_DURATION.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(PEER_POLL_SLOW.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(PEER_RESPONSE_BYTES.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(PEER_COLLECTION_UP.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(PEER_LAST_SUCCESS.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(PEER_POLLS_IN_FLIGHT.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(SWIM_KEY_PENDING.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(OPERATOR_CONFIG_IGNORED.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(LEASE_HELD.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(ROUTED.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(LEASE_WAITING.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(SWIM_PENDING_DROPS.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(SIGNALS_SHED.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(SIGNALS_CONNECTION_CAP.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(SIGNALS_RELAY_TRUNCATED.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(SIGNALS_RELAY_PROVIDER_BATCHES_OMITTED.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(MODEL_DISCOVERY_TOTAL.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(PEER_CATALOG_TOTAL.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(PEER_MODEL_CATALOG_REJECTED.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(PEER_CATALOG_REFUSED.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(PEER_CATALOG_CUT.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(PEER_SIGNALS_REACHABLE.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(SIGNALS_CA_LOADED.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(SIGNALS_CA_EXPIRY.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(SIGNALS_CA_ANCHORS.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(SignalsAdmission::gauges()))
        .unwrap_or_else(|_| std::process::abort());
    r.register(Box::new(REGIONAL_POLICY_CANDIDATES.clone()))
        .unwrap_or_else(|_| std::process::abort());
    r
});

/// Candidate decisions made by the regional-policy eligibility gate.
///
/// All labels are closed sets: `mode` is `affinity` or `locked`; `outcome`
/// is `permitted` or `excluded`; and `reason` is a policy enum label. Region
/// names, sovereignty-zone values, gateway names, and request identifiers are
/// deliberately never labels.
static REGIONAL_POLICY_CANDIDATES: LazyLock<IntCounterVec> = LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new(
            "grid_regional_policy_candidates_total",
            "Routing candidates evaluated by regional policy mode, outcome, and bounded reason",
        ),
        &["mode", "outcome", "reason"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// Peer catalog reads by peer and outcome: `staged`, `replaced`, `ranked_promoted`, `unchanged`, or `failed`.
static PEER_CATALOG_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new("grid_peer_catalog_total", "Peer catalog reads by outcome"),
        &["peer", "outcome"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// Peer provider records refused for invalid model catalogs, by bounded reason.
static PEER_MODEL_CATALOG_REJECTED: LazyLock<IntCounterVec> = LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new(
            "grid_peer_model_catalog_rejected_total",
            "Peer provider model catalogs rejected during state conversion",
        ),
        &["reason"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// 1 while a peer's last admission refused its catalog, which its `CatalogAccepted` reads False.
static PEER_CATALOG_REFUSED: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    IntGaugeVec::new(
        Opts::new(
            "grid_peer_catalog_refused",
            "1 while the peer's catalog is refused, 0 while it is accepted",
        ),
        &["peer"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// 1 while a peer's catalog is cut to what it may contribute of the overlay's ceiling.
static PEER_CATALOG_CUT: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    IntGaugeVec::new(
        Opts::new(
            "grid_peer_catalog_cut",
            "1 while part of the peer's catalog waits past this site's share of the overlay ceiling",
        ),
        &["peer"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// 1 while a peer's `SignalsReachable` condition is True.
///
/// Distinct from [`PEER_COLLECTION_UP`], which follows the last poll: the condition holds
/// through three unanswered rounds, so an alert on it sees what the status sees.
static PEER_SIGNALS_REACHABLE: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    IntGaugeVec::new(
        Opts::new(
            "grid_peer_signals_reachable",
            "1 while the peer's SignalsReachable condition is True",
        ),
        &["peer"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// When the signals listener last loaded its CA bundle, Unix seconds.
static SIGNALS_CA_LOADED: LazyLock<IntGauge> = LazyLock::new(|| {
    IntGauge::new(
        "grid_signals_ca_loaded_timestamp_seconds",
        "Unix time the signals CA bundle was last loaded",
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// The earliest expiry among the loaded CA anchors, Unix seconds.
static SIGNALS_CA_EXPIRY: LazyLock<IntGauge> = LazyLock::new(|| {
    IntGauge::new(
        "grid_signals_ca_expiry_timestamp_seconds",
        "Unix time the earliest loaded signals CA anchor expires; 0 while none is loaded",
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// How many anchors the loaded CA bundle holds.
static SIGNALS_CA_ANCHORS: LazyLock<IntGauge> = LazyLock::new(|| {
    IntGauge::new(
        "grid_signals_ca_anchors",
        "Certificates in the loaded signals CA bundle",
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// What the signals listener's admission holds, read at each scrape.
#[derive(Clone)]
pub struct AdmissionHandles {
    /// Connection slots, one per open connection, grown with the cap.
    pub slots: std::sync::Arc<tokio::sync::Semaphore>,
    /// Handshake turns, one per handshake in flight.
    pub handshakes: std::sync::Arc<tokio::sync::Semaphore>,
    /// Handshake turns in all.
    pub max_handshakes: usize,
    /// Handshakes in flight by source key: an address, or a global IPv6 /64 and its /48.
    pub sources: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>>,
    /// Handshakes one source key may hold.
    pub source_cap: usize,
}

impl AdmissionHandles {
    /// Handshakes in flight from the busiest source key.
    fn busiest_source(&self) -> usize {
        self.sources
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .copied()
            .max()
            .unwrap_or(0)
    }
}

/// The current listener's admission, replaced each time the listener restarts.
static SIGNALS_ADMISSION: std::sync::Mutex<Option<AdmissionHandles>> = std::sync::Mutex::new(None);

/// What the signals listener holds, read from its admission at scrape time so a release is
/// never missed.
struct SignalsAdmission {
    /// Each gauge, in exposition order: connections open, handshakes in flight, handshake cap,
    /// per-source handshake cap, handshakes from the busiest source.
    gauges: [IntGauge; 5],
}

impl SignalsAdmission {
    /// The collector, with its gauges.
    fn gauges() -> Self {
        let gauge = |name, help| IntGauge::new(name, help).unwrap_or_else(|_| std::process::abort());
        Self {
            gauges: [
                gauge(
                    "grid_signals_connections_open",
                    "Signals connections the listener holds open",
                ),
                gauge("grid_signals_handshakes_in_flight", "Signals handshakes in progress"),
                gauge(
                    "grid_signals_handshake_cap",
                    "Signals handshakes the listener admits at once",
                ),
                gauge(
                    "grid_signals_handshake_source_cap",
                    "Signals handshakes one source may hold at once",
                ),
                gauge(
                    "grid_signals_handshakes_busiest_source",
                    "Signals handshakes in progress from the busiest single source",
                ),
            ],
        }
    }

    /// The values to export, from `admission`; all 0 while no listener serves.
    fn values(admission: Option<&AdmissionHandles>) -> [usize; 5] {
        let Some(admission) = admission else {
            return [0; 5];
        };
        let held = |all: usize, semaphore: &tokio::sync::Semaphore| all.saturating_sub(semaphore.available_permits());
        let cap = usize::try_from(SIGNALS_CONNECTION_CAP.get()).unwrap_or(0);
        [
            held(cap, &admission.slots),
            held(admission.max_handshakes, &admission.handshakes),
            admission.max_handshakes,
            admission.source_cap,
            admission.busiest_source(),
        ]
    }
}

impl prometheus::core::Collector for SignalsAdmission {
    fn desc(&self) -> Vec<&prometheus::core::Desc> {
        self.gauges.iter().flat_map(IntGauge::desc).collect()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let handles = SIGNALS_ADMISSION
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        for (gauge, value) in self.gauges.iter().zip(Self::values(handles.as_ref())) {
            gauge.set(i64::try_from(value).unwrap_or(i64::MAX));
        }
        self.gauges.iter().flat_map(IntGauge::collect).collect()
    }
}

/// The two-label peer series, so a peer's label pairs can be remembered and removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PeerSeries {
    /// [`PEER_POLL_TOTAL`], by outcome.
    Poll,
    /// [`PEER_POLL_RETRIES`], by reason.
    Retry,
    /// [`PEER_SIGNALS_REFUSED`], by reason.
    Refused,
    /// [`PEER_CATALOG_TOTAL`], by outcome.
    Catalog,
}

impl PeerSeries {
    /// The counter this names.
    fn counter(self) -> &'static IntCounterVec {
        match self {
            Self::Poll => &PEER_POLL_TOTAL,
            Self::Retry => &PEER_POLL_RETRIES,
            Self::Refused => &PEER_SIGNALS_REFUSED,
            Self::Catalog => &PEER_CATALOG_TOTAL,
        }
    }
}

/// The second label values recorded on a peer's two-label counters.
type PeerLabels = std::collections::BTreeSet<(PeerSeries, String)>;

/// Each peer with series, and the label values recorded on its two-label counters.
static PEER_LABELS: LazyLock<std::sync::Mutex<std::collections::HashMap<String, PeerLabels>>> =
    LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// Remember that `peer` has series, and `value` on `series` when given.
fn note_peer(peer: &str, series: Option<(PeerSeries, &str)>) {
    let mut labels = PEER_LABELS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let recorded = labels.entry(peer.to_owned()).or_default();
    if let Some((series, value)) = series {
        recorded.insert((series, value.to_owned()));
    }
    drop(labels);
}

/// Count a refused peer provider record without labeling peer-supplied model names.
pub(crate) fn record_peer_model_catalog_rejection(
    error: &crate::resources::model_discovery::ServedModelsError,
) -> &'static str {
    count_peer_model_catalog_rejection(&PEER_MODEL_CATALOG_REJECTED, error)
}

/// Count a rejection on `counter`, returning the same bounded reason for diagnostics.
pub(crate) fn count_peer_model_catalog_rejection(
    counter: &IntCounterVec,
    error: &crate::resources::model_discovery::ServedModelsError,
) -> &'static str {
    use crate::resources::model_discovery::ServedModelsError;

    let reason = match error {
        ServedModelsError::Blank => "blank",
        ServedModelsError::TooLong => "too_long",
        ServedModelsError::ControlChar(_) => "control_char",
        ServedModelsError::Duplicate(_) => "duplicate",
        ServedModelsError::TooMany => "too_many",
    };
    counter.with_label_values(&[reason]).inc();
    reason
}

/// Count one read of `peer`'s catalog by its closed outcome.
pub fn record_peer_catalog(peer: &str, outcome: PeerCatalogOutcome) {
    let outcome = outcome.as_str();
    note_peer(peer, Some((PeerSeries::Catalog, outcome)));
    PEER_CATALOG_TOTAL.with_label_values(&[peer, outcome]).inc();
}

/// Set whether `peer`'s last admission refused its catalog.
pub fn set_peer_catalog_refused(peer: &str, refused: bool) {
    note_peer(peer, None);
    PEER_CATALOG_REFUSED.with_label_values(&[peer]).set(i64::from(refused));
}

/// Set whether `peer`'s catalog is cut to its share of the overlay ceiling.
pub fn set_peer_catalog_cut(peer: &str, cut: bool) {
    note_peer(peer, None);
    PEER_CATALOG_CUT.with_label_values(&[peer]).set(i64::from(cut));
}

/// Set whether `peer`'s `SignalsReachable` condition is True.
pub fn set_peer_signals_reachable(peer: &str, reachable: bool) {
    note_peer(peer, None);
    PEER_SIGNALS_REACHABLE
        .with_label_values(&[peer])
        .set(i64::from(reachable));
}

/// Drop every series of `peer` once it has left the roster, so they do not outlive it.
pub fn forget_peer(peer: &str) {
    let recorded = PEER_LABELS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(peer);
    for (series, value) in recorded.unwrap_or_default() {
        let _absent = series.counter().remove_label_values(&[peer, &value]);
    }
    let _absent_duration = PEER_POLL_DURATION.remove_label_values(&[peer]);
    for gauge in [
        &PEER_COLLECTION_UP,
        &PEER_LAST_SUCCESS,
        &PEER_SIGNALS_REACHABLE,
        &PEER_CATALOG_REFUSED,
        &PEER_CATALOG_CUT,
    ] {
        let _absent = gauge.remove_label_values(&[peer]);
    }
    for counter in [&PEER_POLL_SLOW, &PEER_RESPONSE_BYTES] {
        let _absent = counter.remove_label_values(&[peer]);
    }
}

/// Forget every peer with series that `keep` does not.
pub fn retain_peers<Keep: Fn(&str) -> bool>(keep: Keep) {
    let gone: Vec<String> = PEER_LABELS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .keys()
        .filter(|peer| !keep(peer))
        .cloned()
        .collect();
    for peer in gone {
        forget_peer(&peer);
    }
}

/// Record the signals listener's admission, read at each scrape until replaced.
pub fn set_signals_admission(handles: AdmissionHandles) {
    *SIGNALS_ADMISSION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(handles);
}

/// Record the CA bundle the signals listener loaded at `at`: how many anchors it holds, and
/// when the earliest of them expires. Material that is not a certificate is not counted.
pub fn set_signals_ca(bundle_pem: &[u8], at: std::time::SystemTime) {
    SIGNALS_CA_LOADED.set(unix_seconds(at));
    let bundle = String::from_utf8_lossy(bundle_pem);
    let expiries: Vec<i64> = pem_certificates(&bundle)
        .filter_map(|cert| certs::cert_validity(cert).ok())
        .map(|(_, not_after)| not_after.unix_timestamp())
        .collect();
    SIGNALS_CA_ANCHORS.set(i64::try_from(expiries.len()).unwrap_or(i64::MAX));
    SIGNALS_CA_EXPIRY.set(expiries.into_iter().min().unwrap_or(0));
}

/// Each `CERTIFICATE` block of `bundle`, markers included.
fn pem_certificates(bundle: &str) -> impl Iterator<Item = &str> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    bundle.match_indices(BEGIN).filter_map(move |(start, _)| {
        let end = bundle.get(start..)?.find(END)?;
        bundle.get(start..start + end + END.len())
    })
}

/// `at` as Unix seconds, saturating.
fn unix_seconds(at: std::time::SystemTime) -> i64 {
    let secs = at
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    i64::try_from(secs).unwrap_or(i64::MAX)
}

/// The signals listener's connection cap.
static SIGNALS_CONNECTION_CAP: LazyLock<IntGauge> = LazyLock::new(|| {
    IntGauge::new(
        "grid_signals_connection_cap",
        "Concurrent signals connections the listener admits, sized for the declared members",
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// Signals connections shed at accept, by the limit that shed them.
static SIGNALS_SHED: LazyLock<IntCounterVec> = LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new(
            "grid_signals_connections_shed_total",
            "Signals connections shed at accept",
        ),
        &["limit"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// Gateway status feedback events, without reporter-controlled labels.
static GATEWAY_FEEDBACK_EVENTS: LazyLock<IntCounterVec> = LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new("grid_gateway_feedback_events_total", "Gateway status feedback events"),
        &["event"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// Bounded failure and contention classes for gateway status feedback.
#[derive(Clone, Copy)]
pub(crate) enum GatewayFeedbackEvent {
    /// A resource version race that can be retried.
    Conflict,
    /// All resource version retries were consumed.
    ConflictExhausted,
    /// Durable reporter capacity refused an additional identity.
    Overflow,
    /// A caller's certificate does not identify the local gateway.
    Unauthorized,
    /// A Kubernetes write failed without a retriable resource version race.
    WriteFailure,
}

impl GatewayFeedbackEvent {
    /// Stable metric label, independent of request headers or error messages.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Conflict => "conflict",
            Self::ConflictExhausted => "conflict_exhausted",
            Self::Overflow => "overflow",
            Self::Unauthorized => "unauthorized",
            Self::WriteFailure => "write_failure",
        }
    }
}

/// Count a bounded gateway status feedback event.
pub(crate) fn record_gateway_feedback(event: GatewayFeedbackEvent) {
    GATEWAY_FEEDBACK_EVENTS.with_label_values(&[event.as_str()]).inc();
}

/// Count one candidate decision from the regional-policy eligibility gate.
///
/// Callers must pass only the stable labels exposed by
/// `resources::regional_policy`; this API intentionally receives no inventory
/// identifiers or policy values.
pub(crate) fn record_regional_policy_candidate(mode: RegionalPolicyMode, decision: RegionalPolicyDecision) {
    let (outcome, reason) = match decision {
        RegionalPolicyDecision::Permitted { group } => ("permitted", group.as_label()),
        RegionalPolicyDecision::Excluded { reason } => ("excluded", reason.as_metric_label()),
    };
    REGIONAL_POLICY_CANDIDATES
        .with_label_values(&[mode.as_metric_label(), outcome, reason])
        .inc();
}

/// What a bounded relay render left out, by store and by what was cut.
static SIGNALS_RELAY_TRUNCATED: LazyLock<IntCounterVec> = LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new(
            "grid_signals_relay_truncated_total",
            "Targets dropped and lines cut from the local-gateway signals relay",
        ),
        &["store", "cut"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// Provider batches omitted by bounded local-gateway rendering, split by fixed cause.
static SIGNALS_RELAY_PROVIDER_BATCHES_OMITTED: LazyLock<IntCounterVec> = LazyLock::new(|| {
    let metric = IntCounterVec::new(
        Opts::new(
            "grid_signals_relay_provider_batches_omitted_total",
            "Provider batches omitted by the local-gateway signals relay",
        ),
        &["store", "reason"],
    )
    .unwrap_or_else(|_| std::process::abort());
    for store in ["site", "peers"] {
        for reason in ["rows", "bytes", "invalid"] {
            let _counter = metric.with_label_values(&[store, reason]);
        }
    }
    metric
});

/// Count what `rendered` left out of the relay for `store` (`site` or `peers`).
pub fn record_relay_truncated(store: RelayStore, rendered: &crate::signals::Rendered) {
    let store = store.as_str();
    if rendered.targets_dropped > 0 {
        SIGNALS_RELAY_TRUNCATED
            .with_label_values(&[store, "target"])
            .inc_by(u64::try_from(rendered.targets_dropped).unwrap_or(u64::MAX));
    }
    if rendered.lines_cut > 0 {
        SIGNALS_RELAY_TRUNCATED
            .with_label_values(&[store, "line"])
            .inc_by(u64::try_from(rendered.lines_cut).unwrap_or(u64::MAX));
    }
    for (reason, count) in [
        ("rows", rendered.providers_omitted_by_rows),
        ("bytes", rendered.providers_omitted_by_bytes),
        ("invalid", rendered.invalid_batches),
    ] {
        if count > 0 {
            SIGNALS_RELAY_PROVIDER_BATCHES_OMITTED
                .with_label_values(&[store, reason])
                .inc_by(u64::try_from(count).unwrap_or(u64::MAX));
        }
    }
}

/// Count poll-round metadata rows omitted from the bounded local-gateway relay.
pub fn record_relay_poll_rounds_omitted(rows: usize) {
    if rows > 0 {
        SIGNALS_RELAY_TRUNCATED
            .with_label_values(&["rounds", "line"])
            .inc_by(u64::try_from(rows).unwrap_or(u64::MAX));
    }
}

/// One while SWIM is configured but not running, zero otherwise.
static SWIM_UNAVAILABLE: LazyLock<IntGauge> = LazyLock::new(|| {
    IntGauge::new(
        "grid_swim_unavailable",
        "Whether SWIM is configured on this site but not running",
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// The site identity's `notAfter`, Unix seconds; zero when the identity cannot be read.
static SITE_IDENTITY_EXPIRY: LazyLock<IntGauge> = LazyLock::new(|| {
    IntGauge::new(
        "grid_site_identity_expiry_timestamp_seconds",
        "When the site identity certificate expires",
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// Site identity rotation attempts, by result.
static SITE_IDENTITY_RENEWALS: LazyLock<IntCounterVec> = LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new("grid_site_identity_rotations_total", "Site identity rotation attempts"),
        &["result"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// 1 while SWIM holds traffic for a key that has not loaded.
static SWIM_KEY_PENDING: LazyLock<IntGauge> = LazyLock::new(|| {
    IntGauge::new("grid_swim_key_pending", "1 while SWIM holds traffic for its key")
        .unwrap_or_else(|_| std::process::abort())
});

/// Top-level sections of the operator config this operator does not read.
static OPERATOR_CONFIG_IGNORED: LazyLock<IntGauge> = LazyLock::new(|| {
    IntGauge::new(
        "grid_operator_config_ignored_sections",
        "Top-level sections of the operator config this operator does not read and ignored",
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// 1 while this replica holds the operator lease.
static LEASE_HELD: LazyLock<IntGauge> = LazyLock::new(|| {
    IntGauge::new(
        "grid_operator_lease_held",
        "1 while this replica holds the operator lease",
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// 1 while this replica's address is the endpoint of the Services peers reach the holder on.
static ROUTED: LazyLock<IntGauge> = LazyLock::new(|| {
    IntGauge::new(
        "grid_operator_routed",
        "1 while the holder-only Services route to this replica",
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// 1 for the reason a candidate is not contending for the lease, while it is not.
static LEASE_WAITING: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    IntGaugeVec::new(
        Opts::new(
            "grid_operator_lease_waiting",
            "1 for the reason this replica is not contending for the operator lease",
        ),
        &["reason"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// Inbound SWIM packets dropped while the key is pending.
static SWIM_PENDING_DROPS: LazyLock<IntCounter> = LazyLock::new(|| {
    IntCounter::new(
        "grid_swim_key_pending_dropped_total",
        "Inbound SWIM packets dropped while the key is pending",
    )
    .unwrap_or_else(|_| std::process::abort())
});

// ---------------------------------------------------------------------------
// Peer polling
//
// Outcome is a label, not a success flag: a refusal means the peer is down, a
// TLS failure means retrying will not help, a 403 means it declined. Collapsing
// them into "error" leaves "why is this peer not scored" unanswerable.
// ---------------------------------------------------------------------------

/// Peer polls by peer and outcome.
static PEER_POLL_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new("grid_peer_poll_total", "Peer signal polls by outcome"),
        &["peer", "outcome"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// Provider metrics scrapes by provider and result: `success`, `no_series`, or a failure class
/// (`timeout`, `unauthorized`, `tls`, `dns`, `connect`, `http`, `body_cap`, `parse`, `config`).
static PROVIDER_SCRAPES: LazyLock<IntCounterVec> = LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new("grid_provider_scrape_total", "Provider metrics scrapes by result"),
        &["grid_provider", "result"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// When each provider's metrics last scraped with its ready-endpoint series, Unix seconds.
static PROVIDER_LAST_SCRAPE_SUCCESS: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    IntGaugeVec::new(
        Opts::new(
            "grid_provider_last_scrape_success_timestamp_seconds",
            "Unix time of the provider's last scrape with its ready-endpoint series",
        ),
        &["grid_provider"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// Peer observations refused at ingest, by peer and reason.
static PEER_SIGNALS_REFUSED: LazyLock<IntCounterVec> = LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new("grid_peer_signals_refused_total", "Peer observations refused at ingest"),
        &["peer", "reason"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// Retried attempts by peer and the outcome that prompted the retry.
///
/// Separate from the poll counter because a poll that succeeded on its third
/// attempt is a success, and counting it as two failures would misreport
/// availability. The retries are the cost of that success, not failures of it.
static PEER_POLL_RETRIES: LazyLock<IntCounterVec> = LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new("grid_peer_poll_retries_total", "Retried peer poll attempts"),
        &["peer", "reason"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// Time to complete a poll, including retries.
///
/// Buckets run to ten seconds because a cross-region poll is not a local call
/// and the interesting tail is well past the default buckets.
static PEER_POLL_DURATION: LazyLock<HistogramVec> = LazyLock::new(|| {
    HistogramVec::new(
        HistogramOpts::new(
            "grid_peer_poll_duration_seconds",
            "Peer poll duration including retries",
        )
        .buckets(vec![0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0]),
        &["peer"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// Polls that took longer than the configured threshold.
///
/// A histogram already carries this, but a slow poll is worth alerting on and a
/// counter is what an alert can be written against without picking a quantile.
static PEER_POLL_SLOW: LazyLock<IntCounterVec> = LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new("grid_peer_poll_slow_total", "Peer polls exceeding the slow threshold"),
        &["peer"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// Bytes read from peers, which is what the scale argument turns on.
static PEER_RESPONSE_BYTES: LazyLock<IntCounterVec> = LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new(
            "grid_peer_response_bytes_total",
            "Bytes read from peer signal endpoints",
        ),
        &["peer"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// Whether this site can currently collect from each peer.
///
/// Without it, a peer with nothing to report and a peer this site cannot reach
/// look identical in the exposition, and a routing decision made in that
/// ambiguity cannot be explained afterward.
static PEER_COLLECTION_UP: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    IntGaugeVec::new(
        Opts::new("grid_collection_up", "Whether the last poll of this peer succeeded"),
        &["peer"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// When each peer was last collected from, as seconds since the epoch.
///
/// A gauge of the moment rather than of the elapsed time, so a reader computes
/// the age against its own clock and the value does not have to be rewritten on
/// every scrape to stay true.
static PEER_LAST_SUCCESS: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    IntGaugeVec::new(
        Opts::new(
            "grid_peer_last_success_timestamp_seconds",
            "Unix time of the last successful poll of this peer",
        ),
        &["peer"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// Polls in flight, which is how close the worker pool is to saturated.
static PEER_POLLS_IN_FLIGHT: LazyLock<IntGauge> = LazyLock::new(|| {
    IntGauge::new("grid_peer_polls_in_flight", "Peer polls currently in flight")
        .unwrap_or_else(|_| std::process::abort())
});

/// Total gateway probe attempts by outcome and TLS mode.
static PROBE_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new("grid_gateway_probe_total", "Total gateway probe attempts"),
        &["outcome", "tls_mode"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// Gateway probe duration in seconds.
static PROBE_DURATION: LazyLock<Histogram> = LazyLock::new(|| {
    Histogram::with_opts(HistogramOpts::new(
        "grid_gateway_probe_duration_seconds",
        "Gateway probe duration",
    ))
    .unwrap_or_else(|_| std::process::abort())
});

/// `GridSite` phase transitions by source phase, target phase, and reason.
static PHASE_TRANSITIONS: LazyLock<IntCounterVec> = LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new("grid_site_phase_transition_total", "GridSite phase transitions"),
        &["from_phase", "to_phase", "reason"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// Each `GridSite`'s phase as a state set, shaped like `kube_pod_status_phase`: 1 for the
/// current phase and 0 for the other five.
static SITE_PHASE: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    IntGaugeVec::new(
        Opts::new(
            "grid_site_phase",
            "GridSite phase: 1 for the current phase, 0 for the others",
        ),
        &["site", "phase"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// Every `GridSite` phase, the `phase` label values of [`SITE_PHASE`].
pub(crate) const SITE_PHASES: [&str; 6] = ["Pending", "Discovered", "Connecting", "Active", "Unreachable", "Left"];

/// Sites with [`SITE_PHASE`] series, so a deleted site's series can be removed.
static SITE_PHASE_SITES: LazyLock<std::sync::Mutex<std::collections::BTreeSet<String>>> =
    LazyLock::new(Default::default);

/// When a reconcile last refreshed [`SITE_PHASE`].
static SITE_PHASE_REFRESHED: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

/// Age past which [`SITE_PHASE`] is cleared: three `GridNetwork` requeues, so the series
/// do not outlive the last `GridNetwork` or a run of failed site lists.
const SITE_PHASE_MAX_AGE: Duration = Duration::from_secs(900);

/// `AgentToolProvider` phase transitions by source phase, target phase, and reason.
///
/// Kept as a distinct metric (rather than reusing [`PHASE_TRANSITIONS`]) so
/// dashboards can alert on each CRD's convergence independently; see grid#9.
static AGENT_TOOL_PROVIDER_PHASE_TRANSITIONS: LazyLock<IntCounterVec> = LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new(
            "grid_agent_tool_provider_phase_transition_total",
            "AgentToolProvider phase transitions",
        ),
        &["from_phase", "to_phase", "reason"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// Discovered tools left out of routing by the per-provider cap, by provider.
///
/// Status keeps the larger discovered list, so without this the cut shows only in a log.
static AGENT_TOOL_PROVIDER_TOOLS_CUT: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    IntGaugeVec::new(
        Opts::new(
            "grid_agent_tool_provider_tools_cut",
            "Discovered tools the per-provider cap leaves out of routing",
        ),
        &["namespace", "provider"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// Total `AgentToolProvider` MCP `tools/list` probe attempts by outcome.
///
/// The `outcome` label comes from
/// [`mcp_probe::mcp_probe_outcome_label`](crate::resources::mcp_probe::mcp_probe_outcome_label),
/// which is deliberately bounded to the fixed `McpProbeOutcome` variant set
/// (never the free-form reason string `TlsConfigInvalid` carries), so this
/// metric's cardinality stays fixed regardless of how many distinct Secret
/// misconfigurations occur in the cluster.
static MCP_PROBE_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new(
            "grid_mcp_probe_total",
            "Total AgentToolProvider MCP tools/list probe attempts",
        ),
        &["outcome"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

/// `AgentToolProvider` MCP `tools/list` probe duration in seconds.
static MCP_PROBE_DURATION: LazyLock<Histogram> = LazyLock::new(|| {
    Histogram::with_opts(HistogramOpts::new(
        "grid_mcp_probe_duration_seconds",
        "AgentToolProvider MCP tools/list probe duration",
    ))
    .unwrap_or_else(|_| std::process::abort())
});

/// Served-model discovery polls by provider and outcome.
static MODEL_DISCOVERY_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new("grid_model_discovery_total", "Served-model discovery polls by outcome"),
        &["provider", "outcome"],
    )
    .unwrap_or_else(|_| std::process::abort())
});

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Record a completed gateway probe.
pub(crate) fn record_probe(outcome: &GatewayProbeOutcome, tls_mode: ProbeTlsMode, duration: Duration) {
    PROBE_TOTAL
        .with_label_values(&[outcome.as_reason(), tls_mode.as_str()])
        .inc();
    PROBE_DURATION.observe(duration.as_secs_f64());
}

/// Set each site's phase series and remove the series of sites no longer present.
pub(crate) fn set_site_phases<S: AsRef<str>>(phases: impl IntoIterator<Item = (S, GridSitePhase)>) {
    let mut tracked = SITE_PHASE_SITES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut present = std::collections::BTreeSet::new();
    for (site, current) in phases {
        let site = site.as_ref();
        for phase in SITE_PHASES {
            SITE_PHASE
                .with_label_values(&[site, phase])
                .set(i64::from(phase == current.as_metric_label()));
        }
        present.insert(site.to_owned());
    }
    for gone in tracked.difference(&present) {
        for phase in SITE_PHASES {
            let _absent = SITE_PHASE.remove_label_values(&[gone.as_str(), phase]);
        }
    }
    *tracked = present;
    drop(tracked);
    *SITE_PHASE_REFRESHED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(std::time::Instant::now());
}

/// Remove every site phase series, for when the sites cannot be listed.
pub(crate) fn clear_site_phases() {
    set_site_phases(std::iter::empty::<(&str, GridSitePhase)>());
}

/// Whether series refreshed at `refreshed` are too old to report at `now`.
fn site_phases_expired(refreshed: Option<std::time::Instant>, now: std::time::Instant) -> bool {
    refreshed.is_some_and(|at| now.saturating_duration_since(at) > SITE_PHASE_MAX_AGE)
}

/// Clear site phase series no reconcile has refreshed within [`SITE_PHASE_MAX_AGE`].
fn expire_site_phases() {
    let refreshed = *SITE_PHASE_REFRESHED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if site_phases_expired(refreshed, std::time::Instant::now()) {
        clear_site_phases();
        *SITE_PHASE_REFRESHED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }
}

/// Record a `GridSite` phase transition.
pub(crate) fn record_phase_transition(from: Option<&GridSitePhase>, to: &GridSitePhase, reason: &str) {
    PHASE_TRANSITIONS
        .with_label_values(&[
            from.map_or("None", GridSitePhase::as_metric_label),
            to.as_metric_label(),
            reason,
        ])
        .inc();
}

/// Record an `AgentToolProvider` phase transition.
pub(crate) fn record_agent_tool_provider_phase_transition(
    from: Option<&ProviderPhase>,
    to: &ProviderPhase,
    reason: &str,
) {
    AGENT_TOOL_PROVIDER_PHASE_TRANSITIONS
        .with_label_values(&[
            from.map_or("None", ProviderPhase::as_metric_label),
            to.as_metric_label(),
            reason,
        ])
        .inc();
}

/// Providers with a tools-cut series, so a deleted provider's series can be removed.
static AGENT_TOOL_PROVIDER_TOOLS_CUT_TRACKED: LazyLock<std::sync::Mutex<std::collections::BTreeSet<(String, String)>>> =
    LazyLock::new(Default::default);

/// Set how many of each listed provider's tools the per-provider cap leaves out of routing.
///
/// `cuts` is every provider, so one absent from it, or no longer cut, loses its series.
pub(crate) fn set_agent_tool_provider_tools_cut(cuts: impl IntoIterator<Item = (String, String, usize)>) {
    let mut tracked = AGENT_TOOL_PROVIDER_TOOLS_CUT_TRACKED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    sweep_tools_cut(&AGENT_TOOL_PROVIDER_TOOLS_CUT, &mut tracked, cuts);
}

/// Set each cut provider's series and remove the rest of `tracked`.
fn sweep_tools_cut(
    gauge: &IntGaugeVec,
    tracked: &mut std::collections::BTreeSet<(String, String)>,
    cuts: impl IntoIterator<Item = (String, String, usize)>,
) {
    let mut present = std::collections::BTreeSet::new();
    for (namespace, provider, cut) in cuts {
        if cut > 0 {
            gauge
                .with_label_values(&[namespace.as_str(), provider.as_str()])
                .set(i64::try_from(cut).unwrap_or(i64::MAX));
            present.insert((namespace, provider));
        }
    }
    for (namespace, provider) in tracked.difference(&present) {
        let _absent = gauge.remove_label_values(&[namespace.as_str(), provider.as_str()]);
    }
    *tracked = present;
}

/// Record a completed `AgentToolProvider` MCP `tools/list` probe attempt.
pub(crate) fn record_mcp_probe(outcome: &McpProbeOutcome, duration: Duration) {
    MCP_PROBE_TOTAL
        .with_label_values(&[mcp_probe_outcome_label(outcome)])
        .inc();
    MCP_PROBE_DURATION.observe(duration.as_secs_f64());
}

/// Record a successful served-model discovery poll.
pub(crate) fn record_model_discovery_success(provider: &str) {
    MODEL_DISCOVERY_TOTAL.with_label_values(&[provider, "ok"]).inc();
}

/// Record a failed served-model discovery poll; `reason` must be bounded.
pub(crate) fn record_model_discovery_failure(provider: &str, reason: ModelDiscoveryFailureReason) {
    MODEL_DISCOVERY_TOTAL
        .with_label_values(&[provider, reason.as_str()])
        .inc();
}

/// Record a finished peer poll, retries included.
///
/// `outcome` is the outcome of the last attempt, so a poll that succeeded after
/// two retries records one success here and two retries in
/// [`record_peer_retry`]. Availability and cost are separate questions.
pub(crate) fn record_peer_poll(
    peer: &str,
    outcome: RequestOutcome,
    duration: Duration,
    bytes: usize,
    slow_after: Duration,
) {
    let outcome = outcome.as_str();
    note_peer(peer, Some((PeerSeries::Poll, outcome)));
    PEER_POLL_TOTAL.with_label_values(&[peer, outcome]).inc();
    PEER_POLL_DURATION
        .with_label_values(&[peer])
        .observe(duration.as_secs_f64());
    if duration >= slow_after {
        PEER_POLL_SLOW.with_label_values(&[peer]).inc();
    }
    if bytes > 0 {
        PEER_RESPONSE_BYTES
            .with_label_values(&[peer])
            .inc_by(bytes.try_into().unwrap_or(u64::MAX));
    }
}

/// Count one scrape of `provider` with `result`.
pub(crate) fn record_provider_scrape(provider: &str, result: ProviderScrapeResult) {
    PROVIDER_SCRAPES.with_label_values(&[provider, result.as_str()]).inc();
}

/// Record that `provider` last scraped with its ready-endpoint series at `at`.
pub(crate) fn set_provider_last_scrape_success(provider: &str, at: std::time::SystemTime) {
    let secs = at.duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
    PROVIDER_LAST_SCRAPE_SUCCESS
        .with_label_values(&[provider])
        .set(secs.try_into().unwrap_or(i64::MAX));
}

/// Drop `provider`'s scrape series once it is gone, so they do not outlive it.
pub(crate) fn forget_provider_scrapes(provider: &str) {
    let _absent = PROVIDER_LAST_SCRAPE_SUCCESS.remove_label_values(&[provider]);
    for result in [
        "success",
        "no_series",
        "timeout",
        "unauthorized",
        "tls",
        "dns",
        "connect",
        "http",
        "body_cap",
        "parse",
        "config",
    ] {
        let _absent_result = PROVIDER_SCRAPES.remove_label_values(&[provider, result]);
    }
}

/// Count a peer observation this hub refused: `relayed_site`, `skew`, `name`, `provider`, `value`, or
/// `provider_cap`.
pub(crate) fn record_peer_signal_refused(peer: &str, reason: PeerSignalRefusal) {
    let reason = reason.as_str();
    note_peer(peer, Some((PeerSeries::Refused, reason)));
    PEER_SIGNALS_REFUSED.with_label_values(&[peer, reason]).inc();
}

/// Record an attempt that failed and will be tried again.
pub(crate) fn record_peer_retry(peer: &str, outcome: RequestOutcome) {
    let outcome = outcome.as_str();
    note_peer(peer, Some((PeerSeries::Retry, outcome)));
    PEER_POLL_RETRIES.with_label_values(&[peer, outcome]).inc();
}

/// Record whether this site can currently collect from a peer.
///
/// Called on every poll, including the ones that succeed, so the gauge tracks
/// the current state rather than latching on the first failure.
pub(crate) fn set_peer_collection_up(peer: &str, up: bool, at: std::time::SystemTime) {
    note_peer(peer, None);
    PEER_COLLECTION_UP.with_label_values(&[peer]).set(i64::from(up));
    if up {
        let secs = at.duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
        PEER_LAST_SUCCESS
            .with_label_values(&[peer])
            .set(secs.try_into().unwrap_or(i64::MAX));
    }
}

/// Move the in-flight count, so the worker pool's saturation is visible.
pub(crate) fn peer_polls_in_flight(delta: i64) {
    PEER_POLLS_IN_FLIGHT.add(delta);
}

/// Set whether this replica holds the operator lease.
pub(crate) fn set_lease_held(held: bool) {
    LEASE_HELD.set(i64::from(held));
}

/// Report why this replica is not contending for the lease, or that it is.
pub(crate) fn set_lease_waiting(reason: Option<WaitingReason>) {
    for known in [WaitingReason::UnelectedReplica, WaitingReason::ReplicasUnreadable] {
        LEASE_WAITING
            .with_label_values(&[known.as_str()])
            .set(i64::from(reason == Some(known)));
    }
}

/// Set whether the holder-only Services route to this replica.
pub(crate) fn set_routed(routed: bool) {
    ROUTED.set(i64::from(routed));
}

/// Set whether SWIM is holding traffic for its key.
pub(crate) fn set_swim_key_pending(pending: bool) {
    SWIM_KEY_PENDING.set(i64::from(pending));
}

/// Count an inbound SWIM packet dropped while the key is pending.
pub(crate) fn record_swim_pending_drop() {
    SWIM_PENDING_DROPS.inc();
}

/// Count a signals connection shed by `limit`.
pub fn record_signals_shed(limit: SignalsShedLimit) {
    SIGNALS_SHED.with_label_values(&[limit.as_str()]).inc();
}

/// Set how many top-level sections of the operator config were ignored.
pub fn set_operator_config_ignored_sections(count: usize) {
    OPERATOR_CONFIG_IGNORED.set(i64::try_from(count).unwrap_or(i64::MAX));
}

/// How many top-level sections of the operator config were ignored, as last set.
#[cfg(test)]
pub(crate) fn operator_config_ignored_sections() -> i64 {
    OPERATOR_CONFIG_IGNORED.get()
}

/// Record the signals listener's connection cap, sized for the declared members.
pub fn set_signals_connection_cap(cap: usize) {
    SIGNALS_CONNECTION_CAP.set(i64::try_from(cap).unwrap_or(i64::MAX));
}

/// Record whether SWIM is configured but not running.
pub fn set_swim_unavailable(unavailable: bool) {
    SWIM_UNAVAILABLE.set(i64::from(unavailable));
}

/// Set when the site identity expires, Unix seconds.
pub fn set_site_identity_expiry(not_after: i64) {
    SITE_IDENTITY_EXPIRY.set(not_after);
}

/// Count a renewal attempt by its closed result.
pub fn record_site_identity_renewal(result: SiteIdentityRenewalResult) {
    SITE_IDENTITY_RENEWALS.with_label_values(&[result.as_str()]).inc();
}

/// Provider series exported on `/metrics`, as each site's operator resolves them.
const PROVIDER_SIGNALS: [(&str, &str); 8] = [
    ("grid_provider_ready", "1 when the provider can serve, 0 when not."),
    (
        "grid_provider_ready_endpoints",
        "Endpoints behind the provider answering with fresh metrics.",
    ),
    (
        "grid_provider_in_flight_requests",
        "Requests the provider holds, running, engine-queued, and held by flow control.",
    ),
    (
        "grid_provider_kv_cache_utilization",
        "Normalized KV-cache utilization reported by the provider.",
    ),
    (
        "grid_provider_ttft_p50_seconds",
        "Median streaming time to first token over the last 30s.",
    ),
    (
        "grid_provider_ttft_p90_seconds",
        "90th percentile streaming time to first token over the last 30s.",
    ),
    (
        "grid_provider_tpot_seconds",
        "Mean streaming time per output token over the last 30s.",
    ),
    (
        "grid_provider_error_ratio",
        "Failed requests over received requests in the last 30s, reported client errors other than 429 left out.",
    ),
];

/// Labels on each exported provider series: both bounded by the grid's sites and providers.
const PROVIDER_LABELS: [&str; 2] = ["grid_site", "grid_provider"];

/// Exports the provider series held in `stores` at each scrape, this site's own and those
/// polled from peers. A series this site does not hold is absent, not 0.
struct ProviderSignals {
    /// The local and peer signal stores.
    stores: Vec<crate::signals::SignalStore>,
    /// One gauge per exported series, paired with its metric name so a failed constructor
    /// drops only its own series.
    gauges: Vec<(&'static str, prometheus::GaugeVec)>,
    /// Serializes a scrape's reset and refill of the shared gauges.
    collecting: std::sync::Mutex<()>,
}

impl prometheus::core::Collector for ProviderSignals {
    fn desc(&self) -> Vec<&prometheus::core::Desc> {
        self.gauges.iter().flat_map(|(_, gauge)| gauge.desc()).collect()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let _collecting = self
            .collecting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (_, gauge) in &self.gauges {
            gauge.reset();
        }
        let mut seen = std::collections::BTreeSet::new();
        for store in &self.stores {
            // Borrowed under the store's read lock: only an exported series is copied, never
            // the samples dropped here.
            store.for_each_current(|sample| {
                let Some((name, gauge)) = self.gauges.iter().find(|(name, _)| *name == sample.metric) else {
                    return;
                };
                let (Some(site), Some(provider)) = (sample.labels.get("grid_site"), sample.labels.get("grid_provider"))
                else {
                    return;
                };
                // The first store holding a series wins: this site's own before a peer's.
                if seen.insert((*name, site.clone(), provider.clone())) {
                    gauge
                        .with_label_values(&[site.as_str(), provider.as_str()])
                        .set(sample.value);
                }
            });
        }
        self.gauges
            .iter()
            .flat_map(|(_, gauge)| prometheus::core::Collector::collect(gauge))
            .collect()
    }
}

/// Export the provider series held in `stores` on `/metrics`. Call once, with this site's
/// store first.
pub fn register_provider_signals(stores: Vec<crate::signals::SignalStore>) {
    if let Err(error) = REGISTRY.register(Box::new(provider_signals(stores))) {
        tracing::warn!(%error, "metrics: provider signals already registered");
    }
}

/// The collector over `stores`.
fn provider_signals(stores: Vec<crate::signals::SignalStore>) -> ProviderSignals {
    let gauges = PROVIDER_SIGNALS
        .iter()
        .filter_map(|(name, help)| {
            prometheus::GaugeVec::new(Opts::new(*name, *help), &PROVIDER_LABELS)
                .ok()
                .map(|gauge| (*name, gauge))
        })
        .collect();
    ProviderSignals {
        stores,
        gauges,
        collecting: std::sync::Mutex::new(()),
    }
}

/// Gather all registered metrics for serialization.
pub(crate) fn gather_metrics() -> Vec<MetricFamily> {
    expire_site_phases();
    REGISTRY.gather()
}

/// Encode all metrics as Prometheus text format.
pub fn encode_metrics() -> Vec<u8> {
    let encoder = TextEncoder::new();
    let families = gather_metrics();
    let mut buffer = Vec::new();
    encoder
        .encode(&families, &mut buffer)
        .unwrap_or_else(|_| std::process::abort());
    buffer
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::regional_policy::{RegionalPolicyExclusionReason, RegionalPolicyGroup};

    /// The scrape as text.
    fn scrape() -> String {
        String::from_utf8_lossy(&encode_metrics()).into_owned()
    }

    /// Every peer series, set once for `peer`.
    fn record_every_peer_series(peer: &str) {
        record_peer_poll(
            peer,
            RequestOutcome::Ok,
            Duration::from_millis(1),
            10,
            Duration::from_secs(1),
        );
        record_peer_retry(peer, RequestOutcome::Timeout);
        record_peer_signal_refused(peer, PeerSignalRefusal::Skew);
        record_peer_catalog(peer, PeerCatalogOutcome::Replaced);
        set_peer_collection_up(peer, true, std::time::SystemTime::now());
        set_peer_signals_reachable(peer, true);
        set_peer_catalog_refused(peer, false);
        set_peer_catalog_cut(peer, true);
    }

    #[test]
    fn closed_metric_labels_keep_their_wire_values() {
        for (actual, expected) in [
            (PeerCatalogOutcome::Staged.as_str(), "staged"),
            (PeerCatalogOutcome::Replaced.as_str(), "replaced"),
            (PeerCatalogOutcome::RankedPromoted.as_str(), "ranked_promoted"),
            (PeerCatalogOutcome::Unchanged.as_str(), "unchanged"),
            (PeerCatalogOutcome::Failed.as_str(), "failed"),
            (SignalsShedLimit::Total.as_str(), "total"),
            (SignalsShedLimit::Handshake.as_str(), "handshake"),
            (SignalsShedLimit::Source.as_str(), "source"),
            (SignalsShedLimit::Peer.as_str(), "peer"),
            (SignalsShedLimit::Silent.as_str(), "silent"),
            (SiteIdentityRenewalResult::Rotated.as_str(), "rotated"),
            (SiteIdentityRenewalResult::Expired.as_str(), "expired"),
            (SiteIdentityRenewalResult::Refused.as_str(), "refused"),
            (SiteIdentityRenewalResult::Failed.as_str(), "failed"),
            (ProbeTlsMode::Mutual.as_str(), "Mutual"),
            (ProbeTlsMode::Plaintext.as_str(), "Plaintext"),
            (ProbeTlsMode::Mtls.as_str(), "mtls"),
            (ProviderScrapeResult::Success.as_str(), "success"),
            (ProviderScrapeResult::NoSeries.as_str(), "no_series"),
            (ProviderScrapeResult::Failure(ScrapeClass::Tls).as_str(), "tls"),
            (RelayStore::Site.as_str(), "site"),
            (RelayStore::Peers.as_str(), "peers"),
            (PeerSignalRefusal::ProviderCap.as_str(), "provider_cap"),
            (PeerSignalRefusal::Name.as_str(), "name"),
            (PeerSignalRefusal::Provider.as_str(), "provider"),
            (PeerSignalRefusal::Value.as_str(), "value"),
            (PeerSignalRefusal::RelayedSite.as_str(), "relayed_site"),
            (PeerSignalRefusal::Skew.as_str(), "skew"),
            (ModelDiscoveryFailureReason::HttpStatus.as_str(), "http_status"),
            (
                ModelDiscoveryFailureReason::InvalidResponse.as_str(),
                "invalid_response",
            ),
            (WaitingReason::UnelectedReplica.as_str(), "unelected_replica"),
            (WaitingReason::ReplicasUnreadable.as_str(), "replicas_unreadable"),
        ] {
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn tools_cut_series_goes_when_its_provider_leaves_the_list_or_fits_the_cap() {
        let gauge = IntGaugeVec::new(Opts::new("tools_cut_sweep_test", "test"), &["namespace", "provider"])
            .unwrap_or_else(|_| std::process::abort());
        let mut tracked = std::collections::BTreeSet::new();
        let entry = |ns: &str, name: &str, cut: usize| (ns.to_owned(), name.to_owned(), cut);

        sweep_tools_cut(
            &gauge,
            &mut tracked,
            [entry("a", "kept", 2), entry("a", "deleted", 5), entry("a", "fits", 1)],
        );
        assert_eq!(gauge.with_label_values(&["a", "deleted"]).get(), 5);

        sweep_tools_cut(&gauge, &mut tracked, [entry("a", "kept", 3), entry("a", "fits", 0)]);
        assert_eq!(gauge.with_label_values(&["a", "kept"]).get(), 3);
        assert!(
            gauge.remove_label_values(&["a", "deleted"]).is_err(),
            "a deleted provider keeps no series"
        );
        assert!(
            gauge.remove_label_values(&["a", "fits"]).is_err(),
            "a provider within the cap keeps no series"
        );
        assert_eq!(tracked.len(), 1);
    }

    #[test]
    fn a_forgotten_peer_leaves_no_series_behind() {
        record_every_peer_series("forget-gone");
        record_every_peer_series("forget-kept");
        let (gone, kept) = ("peer=\"forget-gone\"", "peer=\"forget-kept\"");
        let before = scrape();
        let series = before.matches(gone).count();
        assert!(series > 0 && before.matches(kept).count() == series, "{before}");
        forget_peer("forget-gone");
        let after = scrape();
        assert!(!after.contains(gone), "{after}");
        assert_eq!(after.matches(kept).count(), series, "another peer keeps its series");
        forget_peer("forget-kept");
    }

    #[test]
    fn retaining_peers_forgets_the_rest() {
        record_every_peer_series("retain-a");
        record_every_peer_series("retain-b");
        retain_peers(|peer| peer != "retain-b");
        let after = scrape();
        assert!(
            after.contains("peer=\"retain-a\"") && !after.contains("peer=\"retain-b\""),
            "{after}"
        );
        forget_peer("retain-a");
    }

    #[test]
    fn the_signals_ca_signal_counts_anchors_and_names_the_earliest_expiry() {
        let (Ok(first), Ok(second)) = (certs::generate_ca("first"), certs::generate_ca("second")) else {
            std::process::abort()
        };
        let earliest = [&first.cert_pem, &second.cert_pem]
            .into_iter()
            .filter_map(|pem| certs::cert_validity(pem).ok())
            .map(|(_, not_after)| not_after.unix_timestamp())
            .min()
            .unwrap_or_default();
        let bundle = format!("{}\n# a comment\n{}", first.cert_pem, second.cert_pem);
        let at = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        set_signals_ca(bundle.as_bytes(), at);
        assert_eq!(
            (
                SIGNALS_CA_ANCHORS.get(),
                SIGNALS_CA_EXPIRY.get(),
                SIGNALS_CA_LOADED.get()
            ),
            (2, earliest, 1_700_000_000)
        );
        set_signals_ca(b"not a bundle", at);
        assert_eq!(
            (SIGNALS_CA_ANCHORS.get(), SIGNALS_CA_EXPIRY.get()),
            (0, 0),
            "nothing parsed"
        );
    }

    /// An admission holding two of four slots, one of three handshakes, three from one source.
    fn admission(
        slots: &std::sync::Arc<tokio::sync::Semaphore>,
        handshakes: &std::sync::Arc<tokio::sync::Semaphore>,
    ) -> AdmissionHandles {
        let source = |last: u8| std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, last));
        AdmissionHandles {
            slots: std::sync::Arc::clone(slots),
            handshakes: std::sync::Arc::clone(handshakes),
            max_handshakes: 3,
            sources: std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::from([
                (source(1), 3),
                (source(2), 1),
            ]))),
            source_cap: 8,
        }
    }

    #[test]
    fn the_admission_gauges_read_what_the_listener_holds() {
        let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
        let handshakes = std::sync::Arc::new(tokio::sync::Semaphore::new(3));
        let held_slots = [slots.try_acquire(), slots.try_acquire()];
        let held_turn = handshakes.try_acquire();
        set_signals_connection_cap(4);
        set_signals_admission(admission(&slots, &handshakes));
        let text = scrape();
        for expected in [
            "grid_signals_connections_open 2\n",
            "grid_signals_handshakes_in_flight 1\n",
            "grid_signals_handshake_cap 3\n",
            "grid_signals_handshake_source_cap 8\n",
            "grid_signals_handshakes_busiest_source 3\n",
        ] {
            assert!(text.contains(expected), "{expected}: {text}");
        }
        drop((held_slots, held_turn));
        assert!(
            scrape().contains("grid_signals_connections_open 0\n"),
            "a release is read at the next scrape"
        );
    }

    /// Every bounded event used by the feedback counter.
    const FEEDBACK_EVENTS: [GatewayFeedbackEvent; 5] = [
        GatewayFeedbackEvent::Conflict,
        GatewayFeedbackEvent::ConflictExhausted,
        GatewayFeedbackEvent::Overflow,
        GatewayFeedbackEvent::Unauthorized,
        GatewayFeedbackEvent::WriteFailure,
    ];

    #[test]
    fn site_phases_expire_three_requeues_after_the_last_refresh() {
        let now = std::time::Instant::now();
        assert!(!site_phases_expired(None, now), "never set");
        assert!(
            !site_phases_expired(Some(now), now + SITE_PHASE_MAX_AGE),
            "at the limit"
        );
        assert!(
            site_phases_expired(Some(now), now + SITE_PHASE_MAX_AGE + Duration::from_secs(1)),
            "past it"
        );
    }

    #[test]
    fn gateway_feedback_events_are_counted_and_exported() {
        for event in FEEDBACK_EVENTS {
            let counter = GATEWAY_FEEDBACK_EVENTS.with_label_values(&[event.as_str()]);
            let before = counter.get();
            record_gateway_feedback(event);
            assert!(counter.get() > before, "every feedback event is counted");
        }
        let text = String::from_utf8(encode_metrics()).unwrap_or_else(|_| std::process::abort());
        assert!(
            text.contains("grid_gateway_feedback_events_total"),
            "the operator exports the feedback events"
        );
    }

    #[test]
    fn relay_omissions_use_only_fixed_labels() {
        drop(scrape());
        let rounds = SIGNALS_RELAY_TRUNCATED.with_label_values(&["rounds", "line"]);
        let rows = SIGNALS_RELAY_PROVIDER_BATCHES_OMITTED.with_label_values(&["peers", "rows"]);
        let bytes = SIGNALS_RELAY_PROVIDER_BATCHES_OMITTED.with_label_values(&["peers", "bytes"]);
        let invalid = SIGNALS_RELAY_PROVIDER_BATCHES_OMITTED.with_label_values(&["peers", "invalid"]);
        let rounds_before = rounds.get();
        let rows_before = rows.get();
        let bytes_before = bytes.get();
        let invalid_before = invalid.get();
        record_relay_truncated(
            RelayStore::Peers,
            &crate::signals::Rendered {
                providers_omitted_by_rows: 2,
                providers_omitted_by_bytes: 3,
                invalid_batches: 4,
                ..crate::signals::Rendered::default()
            },
        );
        record_relay_poll_rounds_omitted(5);
        assert_eq!(rounds.get(), rounds_before + 5);
        assert_eq!(rows.get(), rows_before + 2);
        assert_eq!(bytes.get(), bytes_before + 3);
        assert_eq!(invalid.get(), invalid_before + 4);
        let text = scrape();
        assert!(text.contains("grid_signals_relay_provider_batches_omitted_total"));
        assert!(text.contains("reason=\"bytes\",store=\"peers\""));
        assert!(text.contains("grid_signals_relay_truncated_total{cut=\"line\",store=\"rounds\"}"));
    }

    #[test]
    fn regional_policy_candidate_decisions_are_counted_with_bounded_labels() {
        let permitted = REGIONAL_POLICY_CANDIDATES.with_label_values(&["affinity", "permitted", "preferred"]);
        let excluded = REGIONAL_POLICY_CANDIDATES.with_label_values(&["locked", "excluded", "region_not_allowed"]);
        let permitted_before = permitted.get();
        let excluded_before = excluded.get();

        record_regional_policy_candidate(
            RegionalPolicyMode::Affinity,
            RegionalPolicyDecision::Permitted {
                group: RegionalPolicyGroup::Preferred,
            },
        );
        record_regional_policy_candidate(
            RegionalPolicyMode::Locked,
            RegionalPolicyDecision::Excluded {
                reason: RegionalPolicyExclusionReason::RegionNotAllowed,
            },
        );

        assert_eq!(permitted.get(), permitted_before + 1);
        assert_eq!(excluded.get(), excluded_before + 1);
        let text = String::from_utf8(encode_metrics()).unwrap_or_else(|_| std::process::abort());
        assert!(text.contains("grid_regional_policy_candidates_total"));
        assert!(text.contains("mode=\"affinity\""));
        assert!(text.contains("reason=\"region_not_allowed\""));
    }

    #[test]
    fn gateway_feedback_labels_have_no_reporter_dimension() {
        use prometheus::core::Collector as _;
        for event in FEEDBACK_EVENTS {
            record_gateway_feedback(event);
        }
        let families = GATEWAY_FEEDBACK_EVENTS.collect();
        let labels: Vec<_> = families
            .iter()
            .flat_map(MetricFamily::get_metric)
            .flat_map(prometheus::proto::Metric::get_label)
            .map(|label| (label.name(), label.value()))
            .collect();
        assert_eq!(labels.len(), 5, "only five bounded series are possible");
        assert!(
            labels.iter().all(|(name, _)| *name == "event"),
            "no reporter identity label"
        );
    }

    #[test]
    fn record_probe_increments_counter() {
        record_probe(
            &GatewayProbeOutcome::Verified,
            ProbeTlsMode::Mtls,
            Duration::from_millis(42),
        );
        let val = PROBE_TOTAL.with_label_values(&["Verified", "mtls"]).get();
        assert!(val >= 1, "probe counter should be >= 1, got {val}");
    }

    /// The series `grid_site_phase` holds for `site`, as phase and value.
    fn site_phase_series(site: &str) -> Vec<(String, i64)> {
        use prometheus::core::Collector as _;
        let mut series: Vec<(String, i64)> = SITE_PHASE
            .collect()
            .iter()
            .flat_map(|family| family.get_metric().iter())
            .filter(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|l| l.name() == "site" && l.value() == site)
            })
            .filter_map(|metric| {
                let phase = metric
                    .get_label()
                    .iter()
                    .find(|l| l.name() == "phase")?
                    .value()
                    .to_owned();
                #[expect(clippy::cast_possible_truncation, reason = "the gauge holds 0 or 1")]
                Some((phase, metric.get_gauge().value() as i64))
            })
            .collect();
        series.sort();
        series
    }

    /// The only test that sets `grid_site_phase`, since each call replaces every site's series.
    #[test]
    fn a_site_phase_is_one_state_set_that_follows_transitions_and_goes_with_its_site() {
        let (hub, east) = ("site-phase-test-hub", "site-phase-test-east");
        set_site_phases([(hub, GridSitePhase::Discovered), (east, GridSitePhase::Pending)]);
        let ones = |site| {
            site_phase_series(site)
                .into_iter()
                .filter(|(_, value)| *value == 1)
                .map(|(phase, _)| phase)
                .collect::<Vec<_>>()
        };
        assert_eq!(site_phase_series(hub).len(), SITE_PHASES.len(), "one series per phase");
        assert_eq!(ones(hub), ["Discovered"]);

        set_site_phases([(hub, GridSitePhase::Active), (east, GridSitePhase::Pending)]);
        assert_eq!(ones(hub), ["Active"], "the transition moves the 1");

        set_site_phases([(hub, GridSitePhase::Active)]);
        assert!(site_phase_series(east).is_empty(), "a deleted site's series go with it");
        assert_eq!(ones(hub), ["Active"]);
        set_site_phases(std::iter::empty::<(&str, GridSitePhase)>());
        assert!(site_phase_series(hub).is_empty());
    }

    #[test]
    fn record_phase_transition_increments_counter() {
        record_phase_transition(Some(&GridSitePhase::Connecting), &GridSitePhase::Active, "TlsVerified");
        let val = PHASE_TRANSITIONS
            .with_label_values(&["Connecting", "Active", "TlsVerified"])
            .get();
        assert!(val >= 1, "transition counter should be >= 1, got {val}");
    }

    #[test]
    fn record_agent_tool_provider_phase_transition_increments_counter() {
        record_agent_tool_provider_phase_transition(
            Some(&ProviderPhase::Pending),
            &ProviderPhase::Available,
            "SitesMatched",
        );
        let val = AGENT_TOOL_PROVIDER_PHASE_TRANSITIONS
            .with_label_values(&["Pending", "Available", "SitesMatched"])
            .get();
        assert!(
            val >= 1,
            "agent tool provider transition counter should be >= 1, got {val}"
        );
    }

    #[test]
    fn probe_duration_records_observation() {
        record_probe(
            &GatewayProbeOutcome::ConnectTimeout,
            ProbeTlsMode::Mtls,
            Duration::from_millis(100),
        );
        let count = PROBE_DURATION.get_sample_count();
        assert!(count >= 1, "histogram should have at least 1 observation");
    }

    #[test]
    fn record_mcp_probe_increments_counter_by_outcome() {
        record_mcp_probe(&McpProbeOutcome::Success(Vec::new()), Duration::from_millis(12));
        let val = MCP_PROBE_TOTAL.with_label_values(&["Success"]).get();
        assert!(val >= 1, "mcp probe counter should be >= 1, got {val}");
    }

    #[test]
    fn record_mcp_probe_records_duration_observation() {
        record_mcp_probe(&McpProbeOutcome::Unreachable, Duration::from_millis(250));
        let count = MCP_PROBE_DURATION.get_sample_count();
        assert!(
            count >= 1,
            "mcp probe duration histogram should have at least 1 observation"
        );
    }

    #[test]
    fn encode_metrics_includes_mcp_probe_metrics() {
        record_mcp_probe(&McpProbeOutcome::AuthRejected, Duration::from_millis(5));
        let buf = encode_metrics();
        let text = String::from_utf8(buf).unwrap_or_else(|_| std::process::abort());
        assert!(
            text.contains("grid_mcp_probe_total"),
            "output should contain mcp probe counter"
        );
        assert!(
            text.contains("grid_mcp_probe_duration_seconds"),
            "output should contain mcp probe duration histogram"
        );
    }

    #[test]
    fn encode_metrics_produces_prometheus_text() {
        record_probe(
            &GatewayProbeOutcome::ConnectionFailed,
            ProbeTlsMode::Mtls,
            Duration::from_millis(1),
        );
        let buf = encode_metrics();
        let text = String::from_utf8(buf).unwrap_or_else(|_| std::process::abort());
        assert!(
            text.contains("grid_gateway_probe_total"),
            "output should contain probe counter"
        );
        assert!(
            text.contains("grid_gateway_probe_duration_seconds"),
            "output should contain duration histogram"
        );
    }

    #[test]
    fn provider_scrapes_are_counted_by_result_and_forgotten_with_the_provider() {
        let provider = "scrape-count-test";
        record_provider_scrape(provider, ProviderScrapeResult::Success);
        record_provider_scrape(provider, ProviderScrapeResult::NoSeries);
        record_provider_scrape(provider, ProviderScrapeResult::NoSeries);
        set_provider_last_scrape_success(provider, std::time::UNIX_EPOCH + Duration::from_secs(42));
        assert_eq!(PROVIDER_SCRAPES.with_label_values(&[provider, "success"]).get(), 1);
        assert_eq!(PROVIDER_SCRAPES.with_label_values(&[provider, "no_series"]).get(), 2);
        assert_eq!(PROVIDER_LAST_SCRAPE_SUCCESS.with_label_values(&[provider]).get(), 42);
        forget_provider_scrapes(provider);
        assert!(
            PROVIDER_SCRAPES.remove_label_values(&[provider, "success"]).is_err(),
            "forgotten with the provider"
        );
        assert!(PROVIDER_LAST_SCRAPE_SUCCESS.remove_label_values(&[provider]).is_err());
    }

    #[test]
    fn provider_signals_drop_a_series_the_store_no_longer_holds() {
        use prometheus::core::Collector as _;
        let ready = crate::signals::Observation {
            metric: "grid_provider_ready".to_owned(),
            labels: [("grid_site", "hq"), ("grid_provider", "pool")]
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            value: 1.0,
            timestamp_ms: None,
            age: Duration::ZERO,
        };
        let store = crate::signals::SignalStore::new();
        let collector = provider_signals(vec![store.clone()]);
        let count = |families: &[MetricFamily]| -> usize {
            families
                .iter()
                .filter(|family| family.name() == "grid_provider_ready")
                .map(|family| family.get_metric().len())
                .sum()
        };
        store.refresh(
            std::collections::BTreeMap::from([("pool".to_owned(), vec![ready])]),
            Duration::from_secs(60),
        );
        assert_eq!(count(&collector.collect()), 1, "a held series is exported");
        store.refresh(
            std::collections::BTreeMap::from([("pool".to_owned(), Vec::new())]),
            Duration::from_secs(60),
        );
        assert_eq!(
            count(&collector.collect()),
            0,
            "a dropped series is not exported from the last scrape"
        );
        assert_eq!(
            collector.desc().len(),
            PROVIDER_SIGNALS.len(),
            "one desc per exported series"
        );
    }

    #[test]
    fn provider_signals_export_this_site_and_its_peers_and_omit_what_is_not_held() {
        use prometheus::core::Collector as _;
        let held = |site: &str, metric: &str, value: f64| crate::signals::Observation {
            metric: metric.to_owned(),
            labels: [("grid_site", site), ("grid_provider", "pool")]
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            value,
            timestamp_ms: None,
            age: Duration::ZERO,
        };
        let local = crate::signals::SignalStore::new();
        local.refresh(
            std::collections::BTreeMap::from([(
                "pool".to_owned(),
                vec![
                    held("hq", "grid_provider_in_flight_requests", 0.5),
                    held("hq", "grid_provider_ttft_p50_seconds", 0.2),
                    held("hq", "llm_d_epp_average_queue_size", 3.0),
                ],
            )]),
            Duration::from_secs(60),
        );
        let peers = crate::signals::SignalStore::new();
        peers.refresh(
            std::collections::BTreeMap::from([(
                "retail".to_owned(),
                vec![
                    held("retail", "grid_provider_in_flight_requests", 0.9),
                    held("hq", "grid_provider_in_flight_requests", 7.0),
                ],
            )]),
            Duration::from_secs(60),
        );
        let families = provider_signals(vec![local, peers]).collect();
        let series = |name: &str| -> Vec<(String, f64)> {
            families
                .iter()
                .filter(|family| family.name() == name)
                .flat_map(|family| family.get_metric().iter())
                .map(|metric| {
                    let site = metric
                        .get_label()
                        .iter()
                        .find(|label| label.name() == "grid_site")
                        .map(|label| label.value().to_owned())
                        .unwrap_or_default();
                    (site, metric.get_gauge().value())
                })
                .collect()
        };
        let mut in_flight = series("grid_provider_in_flight_requests");
        in_flight.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            in_flight,
            [("hq".to_owned(), 0.5), ("retail".to_owned(), 0.9)],
            "this site's value wins"
        );
        assert_eq!(series("grid_provider_ttft_p50_seconds"), [("hq".to_owned(), 0.2)]);
        assert!(series("grid_provider_tpot_seconds").is_empty(), "not held, not 0");
        assert!(
            families
                .iter()
                .all(|family| family.name() != "llm_d_epp_average_queue_size"),
            "only provider series"
        );
    }

    #[test]
    fn provider_signals_over_large_stores_export_what_a_cloning_scrape_would() {
        use prometheus::core::Collector as _;
        let observation = |metric: &str, site: &str, provider: Option<&str>, value: f64| crate::signals::Observation {
            metric: metric.to_owned(),
            labels: std::iter::once(("grid_site", site))
                .chain(provider.map(|p| ("grid_provider", p)))
                .chain(std::iter::once(("inference_pool", "pool")))
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            value,
            timestamp_ms: None,
            age: Duration::ZERO,
        };
        let samples = |site: &str, value: f64| -> Vec<crate::signals::Observation> {
            (0..40_u32)
                .flat_map(|index| {
                    let provider = format!("p{index}");
                    let exported = PROVIDER_SIGNALS
                        .iter()
                        .map(|(name, _)| observation(name, site, Some(&provider), value + f64::from(index)))
                        .collect::<Vec<_>>();
                    let unrelated = (0..25_u32)
                        .map(|gauge| observation(&format!("llm_d_epp_gauge_{gauge}"), site, Some(&provider), 1.0))
                        .collect::<Vec<_>>();
                    let unlabelled = observation(PROVIDER_SIGNALS[0].0, site, None, 1.0);
                    exported.into_iter().chain(unrelated).chain(std::iter::once(unlabelled))
                })
                .collect()
        };
        let local = crate::signals::SignalStore::new();
        local.refresh(
            std::collections::BTreeMap::from([("pool".to_owned(), samples("hq", 100.0))]),
            Duration::from_secs(60),
        );
        let peers = crate::signals::SignalStore::new();
        peers.refresh(
            ["hq", "s0", "s1", "s2", "s3", "s4"]
                .iter()
                .map(|site| ((*site).to_owned(), samples(site, -100.0)))
                .collect(),
            Duration::from_secs(60),
        );
        let mut expected = std::collections::BTreeMap::new();
        for sample in [&local, &peers].iter().flat_map(|store| store.current()) {
            let (Some(site), Some(provider)) = (sample.labels.get("grid_site"), sample.labels.get("grid_provider"))
            else {
                continue;
            };
            if PROVIDER_SIGNALS.iter().any(|(name, _)| *name == sample.metric) {
                expected
                    .entry((sample.metric.clone(), site.clone(), provider.clone()))
                    .or_insert(sample.value);
            }
        }
        let label = |metric: &prometheus::proto::Metric, name: &str| -> String {
            metric
                .get_label()
                .iter()
                .find(|label| label.name() == name)
                .map(|label| label.value().to_owned())
                .unwrap_or_default()
        };
        let exported: std::collections::BTreeMap<_, _> = provider_signals(vec![local, peers])
            .collect()
            .iter()
            .flat_map(|family| {
                family.get_metric().iter().map(|metric| {
                    (
                        (
                            family.name().to_owned(),
                            label(metric, "grid_site"),
                            label(metric, "grid_provider"),
                        ),
                        metric.get_gauge().value(),
                    )
                })
            })
            .collect();
        assert_eq!(
            exported.len(),
            6 * 40 * PROVIDER_SIGNALS.len(),
            "every site's provider series"
        );
        assert_eq!(exported, expected, "the same series and values as cloning every sample");
        assert!(
            exported
                .iter()
                .filter(|((_, site, _), _)| site == "hq")
                .all(|(_, value)| *value >= 100.0),
            "this site's own values win over a peer's"
        );
    }
}
