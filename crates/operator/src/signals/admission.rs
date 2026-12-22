//! Source-ranked catalog validation and peer projection.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{Arc, Mutex, PoisonError},
};

use super::{
    PROVIDER_LABEL, SITE_LABEL,
    parse::{Observation, invalidation, retain_complete_batches, retain_complete_batches_checked},
};

/// `peer`'s providers from `body`, `None` for an unsupported contract or a body the reader refuses.
pub(super) fn read_catalog(
    peer: &str,
    body: &str,
    contract: Option<&str>,
    admission_contract: Option<&str>,
    version: Option<&str>,
) -> Option<Vec<crate::site_providers::WireProvider>> {
    if !crate::site_providers::reads_contract(contract) {
        tracing::warn!(
            peer,
            ?contract,
            "peer providers contract unsupported; keeping what is held"
        );
        return None;
    }
    let providers = crate::site_providers::parse(body);
    if providers.is_none() {
        tracing::warn!(peer, bytes = body.len(), "peer providers body refused");
    }
    if !admission_contract_supported(peer, admission_contract) {
        return None;
    }
    if !source_ranked_catalog_valid(peer, admission_contract, providers.as_deref()) {
        return None;
    }
    if !catalog_version_valid(peer, body, admission_contract, version) {
        return None;
    }
    providers
}

/// Whether `peer` advertises an admission contract this reader understands.
fn admission_contract_supported(peer: &str, contract: Option<&str>) -> bool {
    if contract.is_none_or(|value| value.parse::<u32>().ok() == Some(crate::site_providers::ADMISSION_CONTRACT_VERSION))
    {
        return true;
    }
    tracing::warn!(peer, ?contract, "peer provider-admission contract unsupported");
    false
}

/// Source-ranked catalogs require complete, valid identity and signal generations.
fn source_ranked_catalog_valid(
    peer: &str,
    contract: Option<&str>,
    providers: Option<&[crate::site_providers::WireProvider]>,
) -> bool {
    let invalid = contract.is_some()
        && providers.is_some_and(|records| {
            records.iter().any(|provider| {
                provider
                    .admission_rank
                    .as_ref()
                    .is_none_or(|rank| rank.uid.trim().is_empty() || rank.created_at_ns < 0)
                    || provider
                        .spec_generation
                        .is_none_or(|generation| generation == 0 || generation > grid_signals::revision::MAX_GENERATION)
            })
        });
    if invalid {
        tracing::warn!(
            peer,
            "peer source-ranked catalog has a missing or invalid identity or spec generation"
        );
    }
    !invalid
}

/// A supplied body version must match; source-ranked catalogs cannot omit the version.
fn catalog_version_valid(peer: &str, body: &str, contract: Option<&str>, version: Option<&str>) -> bool {
    match version {
        Some(version) if version != crate::site_providers::body_version(body.as_bytes()) => {
            tracing::warn!(peer, "peer provider catalog version does not match its body");
            false
        },
        None if contract.is_some() => {
            tracing::warn!(peer, "peer source-ranked catalog has no body version");
            false
        },
        Some(_) | None => true,
    }
}

/// Names a hub keeps from a peer: the cross-site contract, plus the EPP pool averages and
/// ready counts the gateway routes on until it routes on saturation. A peer's custom
/// `signalNames` are dropped here.
pub(super) const PEER_SIGNAL_NAMES: [&str; 22] = [
    grid_signals::revision::METRIC,
    crate::readiness::READY_SIGNAL,
    crate::readiness::READY_ENDPOINTS_SIGNAL,
    crate::readiness::IN_FLIGHT_SIGNAL,
    crate::readiness::KV_CACHE_SIGNAL,
    crate::latency::TTFT_P50_SIGNAL,
    crate::latency::TTFT_P90_SIGNAL,
    crate::latency::TPOT_SIGNAL,
    crate::latency::ERROR_RATIO_SIGNAL,
    grid_signals::llm_d::INFERENCE_POOL_QUEUE,
    grid_signals::llm_d::LLM_D_QUEUE,
    grid_signals::llm_d::INFERENCE_POOL_RUNNING,
    grid_signals::llm_d::LLM_D_RUNNING,
    grid_signals::llm_d::INFERENCE_POOL_KV_CACHE,
    grid_signals::llm_d::LLM_D_KV_CACHE,
    // The deviation across a pool's units, which a gateway reads beside the mean. Without it
    // a remote site is routed from the mean alone and one hot unit stays hidden behind it.
    grid_signals::llm_d::LLM_D_KV_CACHE_SPREAD,
    grid_signals::llm_d::LLM_D_READY_ENDPOINTS,
    grid_signals::llm_d::INFERENCE_POOL_READY_PODS,
    // What a gateway reads as a backlog beside the averages, and the per-unit series whose
    // disappearance tells a drained pool from one whose gauges froze.
    grid_signals::llm_d::LLM_D_FLOW_CONTROL_QUEUE,
    grid_signals::llm_d::INFERENCE_POOL_PER_POD_QUEUE,
    grid_signals::llm_d::LLM_D_PER_ENDPOINT_QUEUE,
    // The EPP's own detector reading, published only with flow control on, preferred by the
    // gateway over its own approximation. Not a share: it reads above one when oversubscribed.
    grid_signals::llm_d::LLM_D_POOL_SATURATION,
];

/// Most providers a hub keeps from one peer, so a peer cannot grow the hub's series without
/// bound: as many as a site may advertise and a gateway holds for one site, or a provider a
/// site advertises could never be routed to. A provider keeps the slot it holds; free slots go
/// to the first in name order.
pub const MAX_PEER_PROVIDERS: usize = crate::site_providers::MAX_PROVIDERS;

/// Answers in a row a peer may give with no load for a provider before its slot is released:
/// enough that missed samples do not hand the slot to another, few enough that a removed provider
/// frees it. Counted in answers, so a peer that cannot be reached loses nothing.
pub(super) const SLOT_MISSES: u32 = 12;

/// The provider slots each peer holds, held across rounds and collector rebuilds.
///
/// Without it the cap keeps the first names in order every round, so a new provider that sorts
/// early pushes out one that is serving.
#[derive(Clone, Debug, Default)]
pub struct PeerSlots(
    Arc<Mutex<HashMap<String, Slots>>>,
    Arc<Mutex<HashMap<String, RankedFenceHistory>>>,
);

impl PeerSlots {
    /// Apply legacy receiver-local slot retention to one peer's rows.
    pub fn bound_legacy(&self, peer: &str, observations: Vec<Observation>) -> Vec<Observation> {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        bound_peer(observations, peer, held.entry(peer.to_owned()).or_default())
    }

    /// Keep only rows for the source-authoritative provider labels in a matched catalog view.
    pub fn bound_source_ranked(
        &self,
        peer: &str,
        observations: Vec<Observation>,
        admitted: &BTreeMap<String, BTreeMap<String, u64>>,
    ) -> Vec<Observation> {
        self.bound_source_ranked_with_status(peer, observations, admitted)
            .observations
    }

    /// Filter a response and report any same-UID spec-generation mismatch.
    pub fn bound_source_ranked_with_status(
        &self,
        peer: &str,
        observations: Vec<Observation>,
        admitted: &BTreeMap<String, BTreeMap<String, u64>>,
    ) -> SourceRankedResult {
        let (projected, mut malformed_batch) = retain_complete_batches_checked(project_peer(observations, peer));
        let mut batches = BTreeMap::<String, Vec<Observation>>::new();
        for observation in projected {
            if let Some(provider) = observation.labels.get(PROVIDER_LABEL) {
                batches.entry(provider.clone()).or_default().push(observation);
            }
        }
        let mut histories = self.1.lock().unwrap_or_else(PoisonError::into_inner);
        let history = histories.entry(peer.to_owned()).or_default();
        let mut kept = Vec::new();
        let mut accepted_payloads = Vec::new();
        let mut spec_generation_mismatch = false;
        for (provider, batch) in batches {
            let Some(metadata) = batch.iter().find(|row| row.metric == grid_signals::revision::METRIC) else {
                // Legacy parsing permits unversioned gauges; ranked providers require metadata.
                malformed_batch |= admitted.contains_key(&provider);
                continue;
            };
            let Some(uids) = admitted.get(&provider) else {
                if metadata
                    .labels
                    .get(grid_signals::revision::SAMPLES_LABEL)
                    .map(String::as_str)
                    == Some("0")
                    && metadata
                        .labels
                        .get(grid_signals::revision::UID_LABEL)
                        .is_some_and(|uid| history.identities.contains_key(&(provider, uid.clone())))
                {
                    kept.push(metadata.clone());
                }
                continue;
            };
            let uid_matches = metadata
                .labels
                .get(grid_signals::revision::UID_LABEL)
                .is_some_and(|uid| uids.contains_key(uid));
            let expected_generation = metadata
                .labels
                .get(grid_signals::revision::UID_LABEL)
                .and_then(|uid| uids.get(uid));
            let generation_matches =
                expected_generation.is_some_and(|generation| source_spec_generation(metadata) == Some(*generation));
            if uid_matches && !generation_matches {
                spec_generation_mismatch = true;
            }
            let samples = metadata
                .labels
                .get(grid_signals::revision::SAMPLES_LABEL)
                .and_then(|value| value.parse::<usize>().ok());
            if samples == Some(0) {
                let known_uid = metadata
                    .labels
                    .get(grid_signals::revision::UID_LABEL)
                    .is_some_and(|uid| history.identities.contains_key(&(provider, uid.clone())));
                if uid_matches || known_uid {
                    kept.push(metadata.clone());
                }
            } else if uid_matches && generation_matches {
                if let Some(uid) = metadata.labels.get(grid_signals::revision::UID_LABEL) {
                    accepted_payloads.push((provider, uid.clone()));
                }
                kept.extend(batch);
            } else {
                // A complete batch from a replaced object must clear its previously learned rows.
                kept.push(invalidation(metadata));
            }
        }
        let accepted = !spec_generation_mismatch && !malformed_batch;
        if accepted {
            history.accept(admitted, accepted_payloads);
        }
        drop(histories);
        if accepted {
            self.0.lock().unwrap_or_else(PoisonError::into_inner).remove(peer);
        }
        SourceRankedResult {
            observations: kept,
            spec_generation_mismatch,
            malformed_batch,
        }
    }

    /// Forget every site `keep` no longer names.
    pub fn retain_sites<Keep: Fn(&str) -> bool>(&self, keep: Keep) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|site, _| keep(site));
        self.1
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|site, _| keep(site));
    }
}

/// Ordering-fence authority for identities whose payloads this receiver accepted.
///
/// At most twice the provider cap is retained. Identities outside the current catalog
/// expire after twelve accepted ranked answers, independently of fence traffic; if
/// churn reaches the cap sooner, the oldest retired identity is evicted first, with
/// provider/UID order breaking ties. Rejected answers do not age or add authority.
#[derive(Debug, Default)]
pub(super) struct RankedFenceHistory {
    /// Previously accepted provider/UID identities and accepted answers since retirement.
    identities: BTreeMap<(String, String), u32>,
}

impl RankedFenceHistory {
    /// Commit authority only after the entire response passes ranked admission.
    fn accept(&mut self, admitted: &BTreeMap<String, BTreeMap<String, u64>>, accepted_payloads: Vec<(String, String)>) {
        let current =
            |(provider, uid): &(String, String)| admitted.get(provider).is_some_and(|uids| uids.contains_key(uid));
        self.identities.retain(|identity, misses| {
            *misses = if current(identity) { 0 } else { misses.saturating_add(1) };
            *misses < SLOT_MISSES
        });
        for identity in accepted_payloads {
            self.identities.insert(identity, 0);
        }
        while self.identities.len() > MAX_PEER_PROVIDERS.saturating_mul(2) {
            let oldest = self
                .identities
                .iter()
                .filter(|(identity, _)| !current(identity))
                .max_by_key(|(identity, misses)| (**misses, *identity))
                .map(|(identity, _)| identity.clone());
            let Some(oldest) = oldest else { break };
            self.identities.remove(&oldest);
        }
    }
}

/// Result of filtering one response against its source-ranked provider catalog.
#[derive(Debug)]
pub struct SourceRankedResult {
    /// Complete metric batches authorized by the supplied catalog.
    pub observations: Vec<Observation>,
    /// Whether any batch for a catalog UID had a different spec generation.
    pub spec_generation_mismatch: bool,
    /// Whether corrupt or incomplete ranked payload remained after deliberate projection.
    pub malformed_batch: bool,
}

/// The positive spec generation encoded in a complete source publication's metadata value.
pub(super) fn source_spec_generation(metadata: &Observation) -> Option<u64> {
    let generation = metadata.value.to_string().parse::<u64>().ok()?;
    (generation > 0 && generation <= grid_signals::revision::MAX_GENERATION).then_some(generation)
}

/// One peer's provider slots.
#[derive(Debug, Default)]
pub(super) struct Slots {
    /// Answers in a row with no load from each provider that holds a slot.
    held: BTreeMap<String, u32>,
    /// Providers refused for want of a slot at the last answer, so a change is logged once.
    waiting: BTreeSet<String>,
}

/// Signals that are shares, which a peer may not report above one.
pub(super) const UNIT_SIGNALS: [&str; 6] = [
    crate::readiness::READY_SIGNAL,
    crate::latency::ERROR_RATIO_SIGNAL,
    crate::readiness::KV_CACHE_SIGNAL,
    // KV utilization is a fraction, and a provider publishing a percentage would otherwise
    // read as a hundred times saturated.
    grid_signals::llm_d::LLM_D_KV_CACHE,
    grid_signals::llm_d::INFERENCE_POOL_KV_CACHE,
    grid_signals::llm_d::LLM_D_KV_CACHE_SPREAD,
];

/// Whether a hub accepts the value: finite, non-negative, and at most one for a share.
pub(super) fn in_range(observation: &Observation) -> bool {
    observation.value.is_finite()
        && observation.value >= 0.0
        && (observation.value <= 1.0 || !UNIT_SIGNALS.contains(&observation.metric.as_str()))
}

/// Whether every recognized peer signal in `observations` passes the receiver's value rules.
pub(crate) fn peer_signal_values_in_range(observations: &[Observation]) -> bool {
    observations
        .iter()
        .all(|observation| !PEER_SIGNAL_NAMES.contains(&observation.metric.as_str()) || in_range(observation))
}

/// Most bytes in a `grid_provider` label a hub keeps, as a routing cluster name is bounded.
pub(super) const MAX_PROVIDER_LABEL_LEN: usize = 253;

/// Whether `provider` names a routing cluster a hub can key on: non-blank, bounded, and free
/// of the store's `/` separator and control characters. Cluster names such as `pool.v1` are
/// valid, so this is wider than a site name.
pub(super) fn valid_provider(provider: &str) -> bool {
    !provider.trim().is_empty()
        && provider != grid_signals::poller::PROVIDER
        && provider.len() <= MAX_PROVIDER_LABEL_LEN
        && !provider.chars().any(|ch| ch.is_control() || ch == '/')
}

/// Why a hub refuses `observation` from a peer, `None` when it accepts it.
/// Closed reason set for `grid_peer_signals_refused_total`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PeerSignalRefusal {
    /// The peer exceeded its provider-slot cap.
    ProviderCap,
    /// The metric name is outside the relay allowlist.
    Name,
    /// The `grid_provider` label is missing or invalid.
    Provider,
    /// The sample value is outside the accepted range.
    Value,
    /// The sample names a different originating site.
    RelayedSite,
    /// The sample timestamp is outside the accepted clock-skew bounds.
    Skew,
}

impl PeerSignalRefusal {
    /// Prometheus label value.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::ProviderCap => "provider_cap",
            Self::Name => "name",
            Self::Provider => "provider",
            Self::Value => "value",
            Self::RelayedSite => "relayed_site",
            Self::Skew => "skew",
        }
    }
}

/// Why a peer sample is refused, when it is.
pub(super) fn refusal(observation: &Observation) -> Option<PeerSignalRefusal> {
    if !PEER_SIGNAL_NAMES.contains(&observation.metric.as_str()) {
        Some(PeerSignalRefusal::Name)
    } else if observation
        .labels
        .get(PROVIDER_LABEL)
        .is_none_or(|provider| !valid_provider(provider))
    {
        Some(PeerSignalRefusal::Provider)
    } else if !in_range(observation) {
        Some(PeerSignalRefusal::Value)
    } else {
        None
    }
}

/// Keep what a hub accepts from `peer`: an allowed name, a `grid_provider` that names a
/// routing cluster, a value in range, and at most [`MAX_PEER_PROVIDERS`] providers. A provider
/// keeps the slot it holds in `slots` until [`SLOT_MISSES`] answers carry no load for it. Each
/// refusal is counted by reason.
pub(super) fn bound_peer(observations: Vec<Observation>, peer: &str, slots: &mut Slots) -> Vec<Observation> {
    // Whole batches first: a provider whose rows were refused holds no slot with what is left.
    let mut kept = retain_complete_batches(project_peer(observations, peer));
    let payload: BTreeSet<&str> = kept
        .iter()
        .filter(|observation| observation.metric != grid_signals::revision::METRIC)
        .filter_map(|observation| observation.labels.get(PROVIDER_LABEL).map(String::as_str))
        .collect();
    let providers: BTreeSet<&str> = kept
        .iter()
        .filter_map(|observation| observation.labels.get(PROVIDER_LABEL).map(String::as_str))
        .collect();
    // An answer with no load at all says nothing about any one provider, and counting it would
    // release every slot at once.
    if !payload.is_empty() {
        slots.held.retain(|provider, misses| {
            *misses = if payload.contains(provider.as_str()) {
                0
            } else {
                misses.saturating_add(1)
            };
            *misses < SLOT_MISSES
        });
    }
    // A held slot counts whether or not its provider is in this batch, so a missed sample
    // cannot give it away.
    let free = MAX_PEER_PROVIDERS.saturating_sub(slots.held.len());
    let accepted: BTreeSet<_> = providers
        .iter()
        .copied()
        .filter(|provider| slots.held.contains_key(*provider))
        .chain(
            payload
                .iter()
                .copied()
                .chain(providers.difference(&payload).copied())
                .filter(|provider| !slots.held.contains_key(*provider))
                .take(free),
        )
        .map(str::to_owned)
        .collect();
    // Only load holds a slot: metadata alone cannot keep a serving provider out.
    for provider in payload.iter().filter(|provider| accepted.contains(**provider)) {
        slots.held.entry((*provider).to_owned()).or_insert(0);
    }
    let waiting: BTreeSet<String> = providers
        .iter()
        .filter(|provider| !accepted.contains(**provider))
        .map(|provider| (*provider).to_owned())
        .collect();
    if waiting != slots.waiting {
        if !waiting.is_empty() {
            tracing::info!(peer, ?waiting, "peer providers past the cap wait for a free slot");
        }
        slots.waiting = waiting;
    }
    let before = kept.len();
    kept.retain(|observation| {
        observation
            .labels
            .get(PROVIDER_LABEL)
            .is_some_and(|provider| accepted.contains(provider))
    });
    for _ in kept.len()..before {
        crate::metrics::record_peer_signal_refused(peer, PeerSignalRefusal::ProviderCap);
    }
    kept
}

/// Apply the deliberate metric projection without hiding rejected payload rows.
pub(super) fn project_peer(observations: Vec<Observation>, peer: &str) -> Vec<Observation> {
    let mut kept = Vec::with_capacity(observations.len());
    let mut projected = BTreeMap::<String, usize>::new();
    for observation in observations {
        match refusal(&observation) {
            Some(PeerSignalRefusal::Name) => {
                if let Some(provider) = observation.labels.get(PROVIDER_LABEL) {
                    let removed = projected.entry(provider.clone()).or_default();
                    *removed = removed.saturating_add(1);
                }
                crate::metrics::record_peer_signal_refused(peer, PeerSignalRefusal::Name);
            },
            Some(reason) => crate::metrics::record_peer_signal_refused(peer, reason),
            None => kept.push(observation),
        }
    }
    recount_projection(&mut kept, &projected);
    kept
}

/// Adjust metadata only for deliberate name filtering, never for corrupt payload.
pub(super) fn recount_projection(kept: &mut [Observation], projected: &BTreeMap<String, usize>) {
    for observation in kept {
        if observation.metric == grid_signals::revision::METRIC
            && let Some(removed) = observation
                .labels
                .get(PROVIDER_LABEL)
                .and_then(|provider| projected.get(provider))
            && let Some(count) = observation
                .labels
                .get(grid_signals::revision::SAMPLES_LABEL)
                .and_then(|count| count.parse::<usize>().ok())
                .and_then(|count| count.checked_sub(*removed))
        {
            observation
                .labels
                .insert(grid_signals::revision::SAMPLES_LABEL.to_owned(), count.to_string());
        }
    }
}

/// Attribute every observation to the peer this site dialed, refusing one that
/// names a different site.
///
/// Ownership comes from the verified identity on the connection, never from the
/// body, so a peer cannot name another site and a peer need not label its own
/// output at all. A row that does name a different site is a peer serving data
/// on someone else's behalf, which the grid does not allow: it is refused and
/// counted rather than silently re-attributed, so a misconfigured peer shows up
/// as a refusal instead of as inflated numbers of its own.
pub(super) fn stamp_origin(observations: Vec<Observation>, peer: &str) -> Vec<Observation> {
    let mut kept = Vec::with_capacity(observations.len());
    for mut observation in observations {
        match observation.labels.get(SITE_LABEL) {
            Some(site) if site != peer => {
                crate::metrics::record_peer_signal_refused(peer, PeerSignalRefusal::RelayedSite);
            },
            _ => {
                observation.labels.insert(SITE_LABEL.to_owned(), peer.to_owned());
                kept.push(observation);
            },
        }
    }
    kept
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet as ProviderSet;

    use super::*;
    use crate::signals::test_support::*;

    #[test]
    fn a_row_naming_another_site_is_refused_not_re_attributed() {
        // A peer serving data on another site's behalf is the chaining the grid
        // does not allow. Re-attributing it to the dialed peer would turn a
        // misconfigured peer into numbers of its own that are in range, so it is
        // refused and counted instead.
        let mut claims_elsewhere = peer_sample(crate::readiness::READY_SIGNAL, "pool", 1.0);
        claims_elsewhere
            .labels
            .insert(SITE_LABEL.to_owned(), "factory".to_owned());

        let kept = stamp_origin(vec![claims_elsewhere], "retail");

        assert!(
            kept.is_empty(),
            "a row naming another site must not reach this site's view"
        );
    }

    #[test]
    fn a_row_this_peer_labelled_correctly_is_kept() {
        let own = peer_sample(crate::readiness::READY_SIGNAL, "pool", 1.0);

        let kept = stamp_origin(vec![own], "retail");

        assert_eq!(
            kept.first().and_then(|o| o.labels.get(SITE_LABEL)).map(String::as_str),
            Some("retail"),
            "a correctly labelled row survives and keeps its site"
        );
    }

    #[test]
    fn source_ranked_catalogs_require_every_provider_identity_to_be_complete() {
        let provider = |admission_rank, spec_generation| crate::site_providers::WireProvider {
            network_id: "net".to_owned(),
            provider_id: "provider".to_owned(),
            routing_cluster: "pool".to_owned(),
            models: vec!["model".to_owned()],
            tools: Vec::new(),
            backend_kind: "local".to_owned(),
            capacity_weight: 1,
            phase: crdt::ProviderPhase::Available,
            match_labels: BTreeMap::new(),
            revision: 1,
            spec_generation,
            admission_rank,
        };
        let ranked = serde_json::json!({
            "providers": [provider(
                Some(crate::site_providers::AdmissionRank {
                    created_at_ns: 1,
                    uid: "provider-uid".to_owned(),
                }),
                Some(1),
            )],
            "truncated": false
        })
        .to_string();
        let unranked = serde_json::json!({ "providers": [provider(None, None)], "truncated": false }).to_string();
        let ranked_version = crate::site_providers::body_version(ranked.as_bytes());
        let unranked_version = crate::site_providers::body_version(unranked.as_bytes());

        assert!(
            read_catalog("east", &ranked, Some("1"), Some("1"), Some(&ranked_version)).is_some(),
            "a complete source-ranked view is accepted"
        );
        assert!(
            read_catalog("east", &unranked, Some("1"), Some("1"), Some(&unranked_version)).is_none(),
            "a partial ranked view cannot be used to select some providers"
        );
        assert!(
            read_catalog("east", &unranked, Some("1"), None, Some(&unranked_version)).is_some(),
            "a legacy catalog remains readable"
        );
        assert!(
            read_catalog("east", &ranked, Some("1"), Some("2"), Some(&ranked_version)).is_none(),
            "an unsupported extension is refused"
        );
        assert!(
            read_catalog("east", &ranked, Some("1"), Some("1"), None).is_none(),
            "a ranked catalog without a version cannot be paired safely"
        );
        assert!(
            read_catalog("east", &ranked, Some("1"), Some("1"), Some("0000000000000000")).is_none(),
            "a catalog whose version does not name its body is refused"
        );
    }

    #[test]
    fn a_source_ranked_catalog_without_spec_generation_is_not_authoritative() {
        let body = r#"{"providers":[{"networkId":"net","providerId":"provider","routingCluster":"pool","models":["model"],"tools":[],"backendKind":"local","capacityWeight":1,"phase":"Available","matchLabels":{},"revision":1,"admissionRank":{"createdAtNs":1,"uid":"provider-uid"}}],"truncated":false}"#;
        let version = crate::site_providers::body_version(body.as_bytes());

        assert!(
            read_catalog("east", body, Some("1"), Some("1"), Some(&version)).is_none(),
            "a catalog without the provider spec generation cannot authorize cached prior-generation samples"
        );
    }

    #[test]
    fn a_sample_with_no_site_is_attributed_to_the_peer() {
        // Previously such a sample was dropped, because attribution read the
        // body. Attribution now comes from the connection, so the peer does not
        // have to label its own output for this site to use it.
        let mut unlabelled = peer_sample(crate::readiness::READY_SIGNAL, "pool", 1.0);
        unlabelled.labels.remove(SITE_LABEL);

        let stamped = stamp_origin(vec![unlabelled], "retail");

        assert_eq!(
            stamped
                .first()
                .and_then(|o| o.labels.get(SITE_LABEL))
                .map(String::as_str),
            Some("retail"),
            "an unlabelled sample should be attributed, not dropped"
        );
    }

    #[test]
    fn stamping_keeps_every_sample_and_leaves_other_labels_alone() {
        let samples = vec![
            peer_sample(crate::readiness::READY_SIGNAL, "pool-a", 1.0),
            peer_sample(crate::readiness::READY_SIGNAL, "pool-b", 2.0),
        ];

        let stamped = stamp_origin(samples, "retail");

        assert_eq!(stamped.len(), 2, "rows the peer owns are all kept");
        assert_eq!(
            stamped
                .iter()
                .filter_map(|o| o.labels.get(PROVIDER_LABEL).map(String::as_str))
                .collect::<Vec<_>>(),
            ["pool-a", "pool-b"],
            "only the site label is rewritten"
        );
    }

    #[test]
    fn a_hub_refuses_peer_names_providers_and_values_outside_the_contract() {
        let cases = [
            (
                "contract name",
                peer_sample(crate::readiness::IN_FLIGHT_SIGNAL, "pool", 0.5),
                true,
            ),
            (
                "gateway load name",
                peer_sample("inference_pool_average_queue_size", "pool", 3.0),
                true,
            ),
            ("custom name", peer_sample("my_custom_queue", "pool", 3.0), false),
            (
                "provider with a dot, a valid cluster name",
                peer_sample(crate::readiness::IN_FLIGHT_SIGNAL, "pool.v1", 3.0),
                true,
            ),
            (
                "provider with the store separator",
                peer_sample(crate::readiness::IN_FLIGHT_SIGNAL, "pool/v1", 3.0),
                false,
            ),
            (
                "blank provider",
                peer_sample(crate::readiness::IN_FLIGHT_SIGNAL, "  ", 3.0),
                false,
            ),
            (
                "not finite",
                peer_sample(crate::readiness::IN_FLIGHT_SIGNAL, "pool", f64::NAN),
                false,
            ),
            (
                "infinite",
                peer_sample(crate::readiness::IN_FLIGHT_SIGNAL, "pool", f64::INFINITY),
                false,
            ),
            (
                "negative",
                peer_sample(crate::readiness::IN_FLIGHT_SIGNAL, "pool", -1.0),
                false,
            ),
            (
                "share above one",
                peer_sample(crate::latency::ERROR_RATIO_SIGNAL, "pool", 1.5),
                false,
            ),
            (
                "saturation above one",
                peer_sample(crate::readiness::IN_FLIGHT_SIGNAL, "pool", 1.5),
                true,
            ),
        ];
        for (label, observation, kept) in cases {
            assert_eq!(
                bound_fresh(vec![observation], "retail").len(),
                usize::from(kept),
                "{label}"
            );
        }
    }

    #[test]
    fn a_provider_that_sorts_earlier_does_not_take_a_slot_in_use() {
        let mut slots = Slots::default();
        let first = bound_peer(ready(serving()), "retail", &mut slots);
        assert_eq!(named(&first).len(), MAX_PEER_PROVIDERS, "the cap is full");
        let second = bound_peer(ready(serving().chain(["a000".to_owned()])), "retail", &mut slots);
        assert!(!named(&second).contains("a000"), "the newcomer waits for a free slot");
        assert_eq!(named(&second), named(&first), "every provider in use keeps its slot");
        assert!(
            slots.held.len() <= MAX_PEER_PROVIDERS,
            "and no more slots are held than the cap"
        );
    }

    #[test]
    fn legacy_receivers_with_different_histories_keep_different_sets_for_the_same_answer() {
        let mut first_history = Slots {
            held: serving()
                .take(MAX_PEER_PROVIDERS)
                .map(|provider| (provider, 0))
                .collect(),
            ..Slots::default()
        };
        let mut second_history = Slots {
            held: serving()
                .skip(1)
                .take(MAX_PEER_PROVIDERS)
                .map(|provider| (provider, 0))
                .collect(),
            ..Slots::default()
        };
        let answer = ready(serving().chain(["a000".to_owned()]));

        let first = bound_peer(answer.clone(), "retail", &mut first_history);
        let second = bound_peer(answer, "retail", &mut second_history);

        assert_ne!(
            named(&first),
            named(&second),
            "legacy admission is history-dependent and reproduces the issue"
        );
    }

    #[test]
    fn source_ranked_admission_converges_and_discards_legacy_slot_history() {
        let history = |providers: Vec<String>| Slots {
            held: providers.into_iter().map(|provider| (provider, 0)).collect(),
            waiting: BTreeSet::default(),
        };
        let first = PeerSlots::default();
        first
            .0
            .lock()
            .expect("slot lock")
            .insert("retail".to_owned(), history(serving().collect()));
        let second = PeerSlots::default();
        second.0.lock().expect("slot lock").insert(
            "retail".to_owned(),
            history((1..=MAX_PEER_PROVIDERS).map(|index| format!("p{index:03}")).collect()),
        );
        let admitted: BTreeMap<String, BTreeMap<String, u64>> = (0..MAX_PEER_PROVIDERS)
            .map(|index| {
                let provider = format!("p{index:03}");
                (provider.clone(), BTreeMap::from([(format!("uid-{provider}"), 7)]))
            })
            .collect();
        let answer: Vec<Observation> = (0..=MAX_PEER_PROVIDERS)
            .map(|index| {
                let provider = format!("p{index:03}");
                source_batch(&provider, &format!("uid-{provider}"), 1, 1.0)
            })
            .chain([source_batch("a000", "uid-a000", 1, 1.0)])
            .flatten()
            .collect();

        let first_rows = first.bound_source_ranked("retail", answer.clone(), &admitted);
        let second_rows = second.bound_source_ranked("retail", answer, &admitted);

        assert_eq!(
            named(&first_rows),
            named(&second_rows),
            "source rank replaces receiver history"
        );
        assert_eq!(
            named(&first_rows).len(),
            MAX_PEER_PROVIDERS,
            "the source limit is retained"
        );
        assert!(
            !named(&first_rows).contains("a000"),
            "a later-ranked early name cannot displace incumbents"
        );
        assert!(
            !first.0.lock().expect("slot lock").contains_key("retail"),
            "ranked admission discards legacy history"
        );
        assert!(
            !second.0.lock().expect("slot lock").contains_key("retail"),
            "ranked admission discards every local history"
        );
    }

    #[test]
    fn rendered_source_catalog_converges_receivers_with_different_slot_histories() {
        let wire_provider = |id: String, created_at_ns: i128| crate::site_providers::WireProvider {
            network_id: "net".to_owned(),
            provider_id: id.clone(),
            routing_cluster: id.clone(),
            models: vec!["model".to_owned()],
            tools: Vec::new(),
            backend_kind: "local".to_owned(),
            capacity_weight: 1,
            phase: crdt::ProviderPhase::Available,
            match_labels: BTreeMap::new(),
            revision: 1,
            spec_generation: Some(7),
            admission_rank: Some(crate::site_providers::AdmissionRank {
                created_at_ns,
                uid: format!("uid-{id}"),
            }),
        };
        let mut records: Vec<_> = (0..MAX_PEER_PROVIDERS)
            .map(|index| wire_provider(format!("p{index:03}"), i128::try_from(index).expect("source rank fits")))
            .collect();
        records.push(wire_provider(
            "a000".to_owned(),
            i128::try_from(MAX_PEER_PROVIDERS).expect("source rank fits"),
        ));
        let source = crate::site_providers::LocalProviders::default();
        source.replace("net", records);
        let rendered = source
            .rendered(crate::site_providers::Reader::Local)
            .expect("source catalog is published");
        assert_eq!(
            rendered.admission_contract,
            Some(crate::site_providers::ADMISSION_CONTRACT_VERSION),
            "the complete immutable source ranks opt into deterministic admission"
        );
        let catalog_providers =
            crate::site_providers::parse(std::str::from_utf8(&rendered.body).expect("catalog is UTF-8"))
                .expect("source catalog parses");
        let admitted: BTreeMap<_, BTreeMap<_, _>> = catalog_providers
            .into_iter()
            .filter_map(|provider_record| {
                Some((
                    provider_record.routing_cluster,
                    provider_record.admission_rank?.uid,
                    provider_record.spec_generation?,
                ))
            })
            .fold(BTreeMap::new(), |mut by_cluster, (cluster, uid, generation)| {
                by_cluster
                    .entry(cluster)
                    .or_insert_with(BTreeMap::new)
                    .insert(uid, generation);
                by_cluster
            });
        assert_eq!(admitted.len(), MAX_PEER_PROVIDERS, "the source provider cap is honored");
        assert!(
            !admitted.contains_key("a000"),
            "the newer early name waits for the next source slot"
        );

        let history = |held_providers: Vec<String>| Slots {
            held: held_providers.into_iter().map(|provider_id| (provider_id, 0)).collect(),
            waiting: BTreeSet::default(),
        };
        let first = PeerSlots::default();
        first
            .0
            .lock()
            .expect("first slot lock")
            .insert("east".to_owned(), history(serving().collect()));
        let second = PeerSlots::default();
        second.0.lock().expect("second slot lock").insert(
            "east".to_owned(),
            history(
                (1..MAX_PEER_PROVIDERS)
                    .map(|index| format!("p{index:03}"))
                    .chain(["a000".to_owned()])
                    .collect(),
            ),
        );
        let answer: Vec<Observation> = serving()
            .map(|provider_id| source_batch(&provider_id, &format!("uid-{provider_id}"), 1, 1.0))
            .chain([source_batch("a000", "uid-a000", 1, 1.0)])
            .flatten()
            .collect();

        let first_rows = first.bound_source_ranked("east", answer.clone(), &admitted);
        let second_rows = second.bound_source_ranked("east", answer, &admitted);

        assert_eq!(
            named(&first_rows),
            named(&second_rows),
            "the actual source-ranked catalog makes different receiver histories converge"
        );
        let admitted_labels = admitted.keys().map(String::as_str).collect();
        assert_eq!(
            named(&first_rows),
            admitted_labels,
            "receivers accept exactly the catalog's routed labels"
        );
    }

    #[test]
    fn recreated_provider_rejects_old_uid_and_stale_invalidation_cannot_clear_new_uid() {
        let receiver = grid_signals::LoadStore::new(Duration::from_secs(60)).with_revision_guard(30_000);

        // The old provider is admitted while its catalog entry is current.
        let old_allowed = source_uids("pool", "old-uid");
        let old = source_batch("pool", "old-uid", 1, 1.0);
        let admitted_old = PeerSlots::default().bound_source_ranked("retail", old, &old_allowed);
        ingest_relay(&receiver, &admitted_old);
        assert_eq!(
            receiver
                .latest("retail/pool", "llm_d_epp_average_queue_size")
                .map(|sample| sample.value),
            Some(1.0),
            "the current provider's complete signal batch is initially usable"
        );

        // The catalog now names a replacement object. A newer old-UID batch is
        // converted to an ordered invalidation, so its stale payload is not kept.
        let replacement_allowed = source_uids("pool", "new-uid");
        let stale_old = source_batch("pool", "old-uid", 2, 2.0);
        let invalidated = PeerSlots::default().bound_source_ranked("retail", stale_old, &replacement_allowed);
        assert_eq!(invalidated.len(), 1, "only the trusted revision fence survives");
        assert_eq!(
            invalidated
                .first()
                .expect("the invalidation fence is present")
                .labels
                .get(grid_signals::revision::SAMPLES_LABEL)
                .map(String::as_str),
            Some("0"),
            "a complete batch for the replaced UID becomes an invalidation"
        );
        ingest_relay(&receiver, &invalidated);
        assert!(
            receiver.latest("retail/pool", "llm_d_epp_average_queue_size").is_none(),
            "the invalidation retires the old provider's metrics"
        );

        // A current-UID publication restores data. A delayed old-UID
        // invalidation has a lower source sequence and must not erase it.
        let current = source_batch("pool", "new-uid", 3, 3.0);
        let admitted_current = PeerSlots::default().bound_source_ranked("retail", current, &replacement_allowed);
        ingest_relay(&receiver, &admitted_current);
        assert_eq!(
            receiver
                .latest("retail/pool", "llm_d_epp_average_queue_size")
                .map(|sample| sample.value),
            Some(3.0),
            "the replacement provider is admitted"
        );

        let delayed_old = source_batch("pool", "old-uid", 2, 99.0);
        let stale_invalidation = PeerSlots::default().bound_source_ranked("retail", delayed_old, &replacement_allowed);
        assert_eq!(stale_invalidation.len(), 1);
        assert_eq!(
            stale_invalidation
                .first()
                .expect("the stale invalidation fence is present")
                .labels
                .get(grid_signals::revision::SAMPLES_LABEL)
                .map(String::as_str),
            Some("0")
        );
        ingest_relay(&receiver, &stale_invalidation);
        assert_eq!(
            receiver
                .latest("retail/pool", "llm_d_epp_average_queue_size")
                .map(|sample| sample.value),
            Some(3.0),
            "LoadStore ordering rejects an older UID's invalidation after newer data"
        );
    }

    #[test]
    fn corrupt_ranked_payload_is_distinct_from_deliberate_metric_projection() {
        let slots = PeerSlots::default();
        let admitted = source_uids("pool", "uid");
        let corrupt = slots.bound_source_ranked_with_status("retail", source_batch("pool", "uid", 1, -1.0), &admitted);
        assert!(
            corrupt.malformed_batch,
            "refusing a corrupt payload must not silently promote its fence"
        );
        let mut projected = source_batch("pool", "uid", 2, 1.0);
        for row in &mut projected {
            if row.metric != grid_signals::revision::METRIC {
                row.metric = "custom_pressure".to_owned();
            }
        }
        let projected = slots.bound_source_ranked_with_status("retail", projected, &admitted);
        assert!(
            !projected.malformed_batch,
            "deliberate name projection adjusts the batch count"
        );
        assert_eq!(projected.observations.len(), 1);
        assert_eq!(
            projected
                .observations
                .first()
                .and_then(|row| row.labels.get(grid_signals::revision::SAMPLES_LABEL))
                .map(String::as_str),
            Some("0")
        );
    }

    #[test]
    fn unversioned_ranked_payload_rejects_the_answer_without_aging_fence_authority() {
        let slots = PeerSlots::default();
        let old = source_uids("pool", "old-uid");
        drop(slots.bound_source_ranked("retail", source_batch("pool", "old-uid", 1, 1.0), &old));
        let replacement = source_uids("other", "other-uid");
        let unversioned = || {
            source_batch("other", "other-uid", 2, 1.0)
                .into_iter()
                .filter(|row| row.metric != grid_signals::revision::METRIC)
                .collect()
        };
        for _ in 0..SLOT_MISSES {
            let rejected = slots.bound_source_ranked_with_status("retail", unversioned(), &replacement);
            assert!(rejected.malformed_batch);
        }
        assert_eq!(
            slots
                .bound_source_ranked("retail", source_fence("pool", "old-uid", 3), &replacement)
                .len(),
            1,
            "malformed ranked payload does not age accepted fence authority"
        );
        let unknown = slots.bound_source_ranked_with_status("retail", unversioned(), &BTreeMap::new());
        assert!(
            !unknown.malformed_batch,
            "out-of-catalog payload remains intentional projection"
        );
    }

    #[test]
    fn retired_provider_fences_survive_promotion_without_admitting_payload_or_unknown_uids() {
        let slots = PeerSlots::default();
        let allowed = source_uids("pool", "old-uid");
        let receiver = grid_signals::LoadStore::new(Duration::from_secs(60)).with_revision_guard(30_000);
        let accepted = slots.bound_source_ranked("retail", source_batch("pool", "old-uid", 1, 3.0), &allowed);
        ingest_relay(&receiver, &accepted);
        let replacement = source_uids("other", "other-uid");
        assert!(slots.bound_source_ranked("retail", Vec::new(), &replacement).is_empty());
        let cloned = slots.clone();
        assert!(
            cloned
                .bound_source_ranked("retail", source_batch("pool", "old-uid", 2, 9.0), &replacement)
                .is_empty(),
            "a retired provider's payload cannot re-enter through fence authority"
        );
        assert!(
            cloned
                .bound_source_ranked("retail", source_fence("pool", "forged-uid", 3), &replacement)
                .is_empty(),
            "a provider name alone does not authorize a never-admitted identity"
        );
        assert!(
            cloned
                .bound_source_ranked("retail", source_fence("unknown", "old-uid", 3), &replacement)
                .is_empty(),
            "a UID alone does not authorize a different provider"
        );
        let same_name_replacement = source_uids("pool", "new-uid");
        assert!(
            cloned
                .bound_source_ranked("retail", source_fence("pool", "forged-uid", 3), &same_name_replacement)
                .is_empty(),
            "a current provider name does not authorize an unknown UID"
        );
        let fence = cloned.bound_source_ranked("retail", source_fence("pool", "old-uid", 4), &replacement);
        assert_eq!(
            fence.len(),
            1,
            "the retired identity's explicit fence survives after promotion"
        );
        ingest_relay(&receiver, &fence);
        assert!(receiver.latest("retail/pool", "llm_d_epp_average_queue_size").is_none());
        assert_eq!(
            cloned
                .bound_source_ranked("retail", source_fence("pool", "old-uid", 5), &replacement)
                .len(),
            1,
            "a later response retains authority independently of the immediately prior catalog"
        );
        slots.retain_sites(|_| false);
        assert!(
            cloned
                .bound_source_ranked("retail", source_fence("pool", "old-uid", 6), &replacement)
                .is_empty()
        );
    }

    #[test]
    fn retired_provider_fence_authority_expires_and_rejected_responses_do_not_age_it() {
        let slots = PeerSlots::default();
        let allowed = source_uids("pool", "old-uid");
        drop(slots.bound_source_ranked("retail", source_batch("pool", "old-uid", 1, 1.0), &allowed));
        let replacement = source_uids("other", "other-uid");
        for sequence in 2..=u64::from(SLOT_MISSES).saturating_add(2) {
            let rejected = slots.bound_source_ranked_with_status(
                "retail",
                source_batch_generation("other", "other-uid", 6, sequence, 1.0),
                &replacement,
            );
            assert!(rejected.spec_generation_mismatch);
        }
        assert_eq!(
            slots
                .bound_source_ranked("retail", source_fence("pool", "old-uid", 20), &replacement)
                .len(),
            1,
            "rejected answers neither consume the retention window nor replace its identities"
        );
        for sequence in 1..SLOT_MISSES {
            assert_eq!(
                slots
                    .bound_source_ranked(
                        "retail",
                        source_fence("pool", "old-uid", 20_u64.saturating_add(u64::from(sequence))),
                        &replacement
                    )
                    .len(),
                1,
                "valid fence traffic does not immediately discard retired authority"
            );
        }
        assert!(
            slots
                .bound_source_ranked("retail", source_fence("pool", "old-uid", 40), &replacement)
                .is_empty(),
            "fence traffic cannot renew expired authority"
        );
    }

    #[test]
    fn ranked_fence_history_is_bounded_under_catalog_churn_and_unknown_fences() {
        let slots = PeerSlots::default();
        for round in 0..3 {
            let admitted: BTreeMap<_, _> = (0..MAX_PEER_PROVIDERS)
                .map(|index| {
                    let provider = format!("p{round}-{index}");
                    (provider.clone(), BTreeMap::from([(format!("uid-{provider}"), 7)]))
                })
                .collect();
            let answer = admitted
                .iter()
                .flat_map(|(provider, uids)| source_batch(provider, uids.keys().next().expect("one uid"), 1, 1.0))
                .collect();
            drop(slots.bound_source_ranked("retail", answer, &admitted));
            let history = slots.1.lock().expect("history lock");
            let identities = &history.get("retail").expect("peer history").identities;
            assert!(identities.len() <= MAX_PEER_PROVIDERS * 2);
            if round == 2 {
                assert!(!identities.keys().any(|(provider, _)| provider.starts_with("p0-")));
                assert!(identities.keys().any(|(provider, _)| provider.starts_with("p1-")));
            }
            drop(history);
        }
        let unknown = (0..MAX_PEER_PROVIDERS * 3)
            .flat_map(|index| source_fence(&format!("unknown-{index}"), "unknown-uid", 2))
            .collect();
        assert!(
            slots
                .bound_source_ranked("retail", unknown, &BTreeMap::new())
                .is_empty()
        );
        assert!(
            slots
                .1
                .lock()
                .expect("history lock")
                .get("retail")
                .expect("peer history")
                .identities
                .len()
                <= MAX_PEER_PROVIDERS * 2
        );
    }

    #[test]
    fn same_uid_cached_samples_from_a_prior_spec_generation_are_not_admitted() {
        let allowed = source_generations("pool", "same-uid", 8);
        let cached = source_batch_generation("pool", "same-uid", 7, 2, 7.0);
        let slots = PeerSlots::default();
        slots.0.lock().expect("slot lock").insert(
            "retail".to_owned(),
            Slots {
                held: BTreeMap::from([("legacy-provider".to_owned(), 0)]),
                waiting: BTreeSet::default(),
            },
        );

        let rejected = slots.bound_source_ranked_with_status("retail", cached, &allowed);

        assert!(rejected.spec_generation_mismatch);
        assert_eq!(
            rejected.observations.len(),
            1,
            "only the source ordering fence survives"
        );
        assert_eq!(
            rejected.observations.first().map(|row| row.metric.as_str()),
            Some(grid_signals::revision::METRIC),
            "cached payload from the old spec generation is not admitted"
        );
        assert_eq!(
            rejected
                .observations
                .first()
                .and_then(|row| row.labels.get(grid_signals::revision::SAMPLES_LABEL))
                .map(String::as_str),
            Some("0"),
            "the old generation is converted to a complete invalidation"
        );
        assert!(slots.0.lock().expect("slot lock").contains_key("retail"));

        let current = source_batch_generation("pool", "same-uid", 8, 3, 8.0);
        let admitted = slots.bound_source_ranked_with_status("retail", current, &allowed);
        assert!(!admitted.spec_generation_mismatch);
        assert_eq!(
            admitted.observations.len(),
            2,
            "the catalog's current spec generation is admitted"
        );
        assert!(!slots.0.lock().expect("slot lock").contains_key("retail"));
    }

    #[test]
    fn a_missing_provider_keeps_its_slot_for_some_answers_and_then_frees_it() {
        let without_last = || serving().take(MAX_PEER_PROVIDERS - 1).chain(["a000".to_owned()]);
        let mut slots = Slots::default();
        drop(bound_peer(ready(serving()), "retail", &mut slots));
        for answer in 1..SLOT_MISSES {
            let missed = bound_peer(ready(without_last()), "retail", &mut slots);
            assert!(
                !named(&missed).contains("a000"),
                "answer {answer} without it does not give the slot away"
            );
        }
        let back = bound_peer(ready(serving()), "retail", &mut slots);
        assert_eq!(
            named(&back).len(),
            MAX_PEER_PROVIDERS,
            "its provider takes the slot up again"
        );
        for answer in 1..SLOT_MISSES {
            let missed = bound_peer(ready(without_last()), "retail", &mut slots);
            assert!(
                !named(&missed).contains("a000"),
                "its return reset the count: answer {answer} without it still gives nothing away"
            );
        }
        let gone = bound_peer(ready(without_last()), "retail", &mut slots);
        assert!(
            named(&gone).contains("a000"),
            "a provider gone for {SLOT_MISSES} answers frees its slot"
        );
    }

    #[test]
    fn metadata_alone_neither_takes_nor_keeps_a_slot() {
        let metadata = parse(&revision_text())
            .into_iter()
            .find(|row| row.metric == grid_signals::revision::METRIC)
            .expect("metadata");
        let idle = |provider: String| {
            let mut row = invalidation(&metadata);
            row.labels.insert(PROVIDER_LABEL.to_owned(), provider);
            row
        };
        let mut slots = Slots::default();
        drop(bound_peer(serving().map(idle).collect(), "east", &mut slots));
        assert!(slots.held.is_empty(), "providers with no load hold nothing");
        drop(bound_peer(ready(serving()), "east", &mut slots));
        assert_eq!(slots.held.len(), MAX_PEER_PROVIDERS, "load takes the slots");
        // One provider keeps sending load, so each answer speaks for the rest.
        let mostly_idle = || {
            ready(serving().take(1))
                .into_iter()
                .chain(serving().skip(1).map(idle))
                .collect::<Vec<_>>()
        };
        for _ in 0..SLOT_MISSES {
            drop(bound_peer(mostly_idle(), "east", &mut slots));
        }
        assert_eq!(slots.held.len(), 1, "and metadata alone does not keep them");
    }

    #[test]
    fn an_answer_with_no_load_at_all_releases_no_slot() {
        let metadata = parse(&revision_text())
            .into_iter()
            .find(|row| row.metric == grid_signals::revision::METRIC)
            .expect("metadata");
        let mut slots = Slots::default();
        drop(bound_peer(ready(serving()), "east", &mut slots));
        for _ in 0..SLOT_MISSES * 2 {
            drop(bound_peer(Vec::new(), "east", &mut slots));
            drop(bound_peer(vec![invalidation(&metadata)], "east", &mut slots));
        }
        assert_eq!(
            slots.held.len(),
            MAX_PEER_PROVIDERS,
            "a peer with nothing to report keeps its slots"
        );
        let after = bound_peer(ready(serving().chain(["a000".to_owned()])), "east", &mut slots);
        assert!(
            !named(&after).contains("a000"),
            "so an early name still waits when load returns"
        );
    }

    #[test]
    fn a_provider_whose_rows_stay_refused_loses_its_slot_to_one_that_waits() {
        // `model` holds a slot, then every later batch of its has a row out of range.
        let good = parse(&revision_text());
        let refused = || parse(&revision_text().replace(" 2 2000", " -2 2000"));
        let others = || serving().take(MAX_PEER_PROVIDERS - 1);
        let mut slots = Slots::default();
        let first: Vec<_> = good.into_iter().chain(ready(others())).collect();
        drop(bound_peer(first, "east", &mut slots));
        assert_eq!(
            slots.held.len(),
            MAX_PEER_PROVIDERS,
            "the cap is full, with `model` in it"
        );
        let waiting = || {
            refused()
                .into_iter()
                .chain(ready(others().chain(["zz-new".to_owned()])))
                .collect::<Vec<_>>()
        };
        for answer in 1..SLOT_MISSES {
            let kept = bound_peer(waiting(), "east", &mut slots);
            assert!(
                !named(&kept).contains("zz-new"),
                "answer {answer}: the slot is still held"
            );
        }
        let kept = bound_peer(waiting(), "east", &mut slots);
        assert!(
            named(&kept).contains("zz-new"),
            "rows that stay refused do not keep the slot from a provider that waits"
        );
    }

    #[test]
    fn a_provider_whose_rows_are_refused_holds_no_slot() {
        // A revision batch with one row out of range is cut to its invalidation.
        let refused = parse(&revision_text().replace(" 2 2000", " -2 2000"));
        let mut slots = Slots::default();
        let kept = bound_peer(refused, "east", &mut slots);
        assert_eq!(kept.len(), 1, "only the invalidation is relayed");
        assert!(slots.held.is_empty(), "and what is left of the batch holds nothing");
    }

    #[test]
    fn slots_follow_their_peer_and_leave_with_it() {
        let slots = PeerSlots::default();
        for peer in ["east", "west"] {
            let mut held = slots.0.lock().expect("lock");
            drop(bound_peer(
                ready(serving()),
                peer,
                held.entry(peer.to_owned()).or_default(),
            ));
        }
        slots.retain_sites(|site| site == "east");
        let peers: Vec<String> = slots.0.lock().expect("lock").keys().cloned().collect();
        assert_eq!(peers, ["east"], "a departed peer's slots go");
    }

    #[test]
    fn a_hub_fills_free_slots_with_the_first_providers_of_a_peer_in_name_order() {
        let observations: Vec<Observation> = (0..MAX_PEER_PROVIDERS + 5)
            .map(|i| peer_sample(crate::readiness::READY_SIGNAL, &format!("p{i:03}"), 1.0))
            .collect();
        let kept = bound_fresh(observations, "retail");
        assert_eq!(kept.len(), MAX_PEER_PROVIDERS);
        let past = format!("p{MAX_PEER_PROVIDERS:03}");
        assert!(
            kept.iter()
                .all(|o| o.labels.get(PROVIDER_LABEL).is_some_and(|p| *p < past)),
            "the first {MAX_PEER_PROVIDERS} in name order are kept"
        );
    }

    #[tokio::test]
    async fn a_polled_row_is_bound_to_the_dialed_peer() {
        crate::init_process_crypto();
        let body = "inference_pool_average_queue_size{grid_site=\"west\",grid_provider=\"pool\"} 1\n\
                    inference_pool_average_queue_size{grid_provider=\"own\"} 2\n"
            .to_owned();
        let sites = [peer_serving("east", body).await];
        let poll = PollPeers {
            attempts: 1,
            ..PollPeers::default()
        };
        let round = poll.collect(&sites).await;
        let rows = round.get("east").expect("east polled");
        assert_eq!(rows.len(), 1, "the row naming west is refused: {rows:?}");
        let row = rows.first().expect("one row");
        assert_eq!(row.labels.get(SITE_LABEL).map(String::as_str), Some("east"));
        assert_eq!(row.labels.get("grid_provider").map(String::as_str), Some("own"));
    }

    #[tokio::test]
    async fn a_row_dropped_for_its_age_takes_no_provider_slot() {
        crate::init_process_crypto();
        let (date, date_ms) = dated(UNIX_EPOCH + Duration::from_secs(1_700_000_000));
        let line = |provider: &str, stamp: i64| {
            format!("inference_pool_average_queue_size{{grid_provider=\"{provider}\"}} 1 {stamp}\n")
        };
        let body: String = (0..MAX_PEER_PROVIDERS)
            .map(|i| line(&format!("a{i:03}"), date_ms + 60_000))
            .chain(std::iter::once(line("zz", date_ms)))
            .collect();
        let round = poll_one_peer("age-slots", body, date).await;
        let kept: Vec<&str> = round
            .get("age-slots")
            .expect("the peer answered")
            .iter()
            .filter_map(|row| row.labels.get(PROVIDER_LABEL).map(String::as_str))
            .collect();
        assert_eq!(
            kept,
            ["zz"],
            "the rows dropped for their age do not fill the provider cap first"
        );
    }

    #[tokio::test]
    async fn a_peer_that_adds_an_early_name_keeps_the_providers_it_already_has() {
        crate::init_process_crypto();
        let (date, date_ms) = dated(UNIX_EPOCH + Duration::from_secs(1_700_000_000));
        let line =
            |provider: &str| format!("inference_pool_average_queue_size{{grid_provider=\"{provider}\"}} 1 {date_ms}\n");
        let serving: String = (0..MAX_PEER_PROVIDERS).map(|i| line(&format!("p{i:03}"))).collect();
        let poll = one_attempt();
        let first = poll
            .collect(&[dated_peer("grown", serving.clone(), date.clone()).await])
            .await;
        let grown = format!("{}{serving}", line("a000"));
        let second = poll.collect(&[dated_peer("grown", grown, date).await]).await;
        let (before, after) = (
            named(first.get("grown").expect("the peer answered")),
            named(second.get("grown").expect("the peer answered again")),
        );
        assert_eq!(
            before.len(),
            MAX_PEER_PROVIDERS,
            "the cap is full after the first round"
        );
        assert_eq!(
            after, before,
            "the round that adds an early name keeps every provider in use"
        );
    }

    #[test]
    fn peer_row_rejection_cannot_leave_a_partially_qualified_batch() {
        let parsed = parse(&revision_text().replace(" 2 2000", " -2 2000"));
        assert_eq!(parsed.len(), 3, "wire completeness precedes value policy");
        let bounded = bound_fresh(parsed, "east");
        let (body, ..) = render_contract_block(&bounded, &[], Duration::ZERO, SystemTime::now(), MAX_RELAY_BYTES);
        let rows = parse(&body);
        assert_eq!(rows.len(), 1, "rejected raw rows preserve only an ordered invalidation");
        assert_eq!(
            rows.first()
                .and_then(|row| row.labels.get(grid_signals::revision::SAMPLES_LABEL))
                .map(String::as_str),
            Some("0")
        );
    }

    #[test]
    fn relay_invalidation_fences_old_data_and_allows_later_learning() {
        let old = revision_text();
        let new = old
            .replace("publisher_epoch=\"1\"", "publisher_epoch=\"2\"")
            .replace("provider_uid=\"u1\"", "provider_uid=\"u2\"");
        for invalid in [
            new.replace("batch_samples=\"2\"", "batch_samples=\"3\""),
            new.replace(" 2 2000", " -2 2000"),
            new.replace(" 2 2000", " 2 1999"),
            format!(
                "{new}{}",
                old.replace("grid_provider=\"model\"", "grid_provider=\"unrelated\"")
                    .replace(" 7 2000", " 0 2000")
            ),
        ] {
            let receiver = grid_signals::LoadStore::new(Duration::from_secs(60)).with_revision_guard(30_000);
            ingest_revision_relay(&receiver, &old);
            assert!(receiver.learning_state("east/model", 10_000, 30_000).epoch.is_some());
            ingest_revision_relay(&receiver, &invalid);
            assert_eq!(receiver.learning_state("east/model", 10_000, 30_000).epoch, None);
            assert!(receiver.latest("east/model", "llm_d_epp_average_queue_size").is_none());
            ingest_revision_relay(
                &receiver,
                &old.replace("batch_sequence=\"2\"", "batch_sequence=\"999\""),
            );
            ingest_revision_relay(&receiver, &new);
            assert_eq!(
                receiver.learning_state("east/model", 10_000, 30_000).epoch,
                None,
                "neither old authority nor an equal-order repair can re-enable learning"
            );
            ingest_revision_relay(&receiver, &new.replace("batch_sequence=\"2\"", "batch_sequence=\"3\""));
            assert!(
                receiver.learning_state("east/model", 10_000, 30_000).epoch.is_some(),
                "a later complete publication restores learning"
            );
        }
    }

    #[test]
    fn metadata_only_providers_do_not_displace_a_live_pressure_batch() {
        let metadata = parse(&revision_text())
            .into_iter()
            .find(|row| row.metric == grid_signals::revision::METRIC)
            .expect("metadata");
        let mut rows: Vec<_> = (0..MAX_PEER_PROVIDERS)
            .map(|index| {
                let mut row = invalidation(&metadata);
                row.labels.insert(PROVIDER_LABEL.to_owned(), format!("a{index:02}"));
                row
            })
            .collect();
        rows.extend(parse(
            &revision_text().replace("grid_provider=\"model\"", "grid_provider=\"z-live\""),
        ));
        let kept = bound_fresh(rows, "east");
        assert_eq!(
            kept.iter()
                .filter(|row| row
                    .labels
                    .get(PROVIDER_LABEL)
                    .is_some_and(|provider| provider == "z-live"))
                .count(),
            3,
            "a pressure-bearing provider survives metadata cardinality"
        );
    }

    #[test]
    fn the_257th_epp_provider_is_admission_capped_before_rendering_the_256_provider_envelope() {
        let mut rows = Vec::new();
        for index in 0..=MAX_PEER_PROVIDERS {
            let (_, batch) = epp_provider_batch(index);
            rows.extend(batch);
        }

        let admitted = bound_fresh(rows, "peer");
        let expected: ProviderSet<_> = (0..MAX_PEER_PROVIDERS)
            .map(|index| format!("pool-{index:03}"))
            .collect();
        let admitted_providers: ProviderSet<_> = admitted
            .iter()
            .filter(|sample| sample.metric == grid_signals::revision::METRIC)
            .filter_map(|sample| sample.labels.get(PROVIDER_LABEL).cloned())
            .collect();
        assert_eq!(
            admitted_providers, expected,
            "the 257th sorted provider is outside the existing admission contract"
        );
        assert_eq!(
            admitted.len(),
            MAX_PEER_PROVIDERS * 27,
            "admission retains complete provider batches"
        );

        let store = SignalStore::new();
        store.refresh(BTreeMap::from([("peer".to_owned(), admitted)]), Duration::from_secs(60));
        let rendered = store.render_bounded(None, &[], MAX_RELAY_BYTES, ClockReading::now());
        let parsed = parse(&rendered.body);
        let emitted: ProviderSet<_> = parsed
            .iter()
            .filter(|sample| sample.metric == grid_signals::revision::METRIC)
            .filter_map(|sample| sample.labels.get(PROVIDER_LABEL).cloned())
            .collect();
        assert_eq!(emitted, expected, "the full admitted provider envelope is rendered");
        assert_eq!(parsed.len(), MAX_PEER_PROVIDERS * 27);
        assert!(rendered.body.len() <= MAX_RELAY_BYTES);
        assert_eq!(rendered.targets_dropped, 0);
        assert_eq!(rendered.lines_cut, 0);
        assert_eq!(rendered.providers_omitted_by_rows, 0);
        assert_eq!(rendered.providers_omitted_by_bytes, 0);
        assert_eq!(rendered.invalid_batches, 0);
    }

    #[test]
    fn a_peer_serving_another_sites_row_is_refused() {
        // A peer relaying a third site is importing measurements it did not
        // make. Unlike a provider mislabelling its own output, there is nothing
        // here this site may attribute, so the row is refused rather than
        // re-attributed to the peer that served it.
        let observations = parse(&format!(r#"{QUEUE}{{grid_site="west",name="pool-a"}} 3"#));

        let out = stamp_origin(observations, "east");

        assert!(out.is_empty(), "a third site's row must not enter this site's view");
    }

    #[test]
    fn resolved_provider_kv_cache_signal_rejects_out_of_range_peer_values() {
        let name = crate::readiness::KV_CACHE_SIGNAL;
        assert_eq!(refusal(&peer_sample(name, "pool-b", 0.6)), None);
        assert_eq!(
            refusal(&peer_sample(name, "pool-b", 1.01)),
            Some(PeerSignalRefusal::Value)
        );
        assert_eq!(
            refusal(&peer_sample(name, "pool-b", -0.01)),
            Some(PeerSignalRefusal::Value)
        );
    }
}
