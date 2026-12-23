//! Peer provider catalogs and source-ranked admission.
//!
//! A peer's catalog is fetched separately from its signals. This module pairs
//! the two by version, stages a changed catalog until a signal answer names
//! the same body, and filters source-ranked rows against the exact catalog
//! that authorized them.

use std::collections::BTreeMap;

use crate::{
    metrics::PeerCatalogOutcome,
    signals::{Observation, PeerSlots},
    site_providers,
};

/// Whether a peer's catalog is due a read: on the [`CATALOG_ROUNDS`] schedule, the floor under a
/// version that misses a change, and between, when the version it names differs from the one
/// last read.
pub(super) fn catalog_stale(named: Option<&str>, last_read: Option<&str>, scheduled: bool) -> bool {
    scheduled || named.is_some_and(|version| last_read != Some(version))
}

/// Whether this poll may use receiver-local legacy slots or the source's version-matched set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ProviderAdmissionMode {
    /// Both answers predate the source-ranked extension.
    Legacy,
    /// Both answers name the supported extension and the same catalog body.
    SourceRanked,
    /// The source views differ or an unsupported extension was advertised.
    Unmatched,
}

/// One fetched peer catalog waiting for a signal answer that names its body version.
#[derive(Clone, Debug)]
pub(super) struct PendingProviderCatalog {
    /// Providers from the bounded, access-filtered body.
    pub(super) providers: Vec<site_providers::WireProvider>,
    /// The response header naming the exact body, absent only for a legacy response.
    pub(super) version: Option<String>,
    /// The supported source-admission extension, absent for legacy providers.
    pub(super) admission_contract: Option<String>,
}

/// Contract and version headers attached to one provider catalog response.
#[derive(Clone, Copy)]
pub(super) struct ProviderCatalogIdentity<'headers> {
    /// Published provider-admission contract.
    pub(super) contract: Option<&'headers str>,
    /// Digest of the exact response body.
    pub(super) version: Option<&'headers str>,
}

/// A peer signal response admitted against one catalog view.
struct AdmittedPeerSignal {
    /// Signal rows after applying the selected catalog's admission rules.
    observations: Vec<Observation>,
    /// Whether the catalog paired with these rows should replace the held catalog.
    use_pending: bool,
}

/// Applies completed peer polls against their selected provider catalog versions.
pub(super) struct PeerSignalApply<'round> {
    /// Shared provider signal store.
    pub(super) peers: &'round crate::signals::SignalStore,
    /// Providers that have sent load rows.
    pub(super) heard: &'round crate::signals::LoadHeard,
    /// Current peer provider catalogs.
    pub(super) catalogs: &'round site_providers::PeerProviders,
    /// Provider slot state used by legacy admission and source-ranked filtering.
    pub(super) slots: &'round PeerSlots,
    /// Active `GridNetwork`, when one is selected.
    pub(super) active_network: Option<String>,
    /// Signal TTL for the peer store.
    pub(super) ttl: std::time::Duration,
    /// Catalog versions currently accepted for each peer.
    pub(super) catalog_versions: &'round mut std::collections::HashMap<String, String>,
    /// Admission contracts currently accepted for each peer.
    pub(super) catalog_admission_contracts: &'round mut std::collections::HashMap<String, String>,
    /// Catalogs staged until a matching signal response arrives.
    pub(super) pending_catalogs: &'round mut std::collections::HashMap<String, PendingProviderCatalog>,
}

impl PeerSignalApply<'_> {
    /// Select and apply one peer's signal response, promoting a matching staged catalog afterward.
    pub(super) fn apply(
        &mut self,
        peer: &str,
        offered_rows: Vec<Observation>,
        malformed: bool,
        stamp: &crate::metrics_scraper::Stamp,
    ) {
        if malformed {
            tracing::warn!(
                peer,
                "malformed peer signal frame; retaining the prior catalog and signals"
            );
            return;
        }
        let Some(admitted) = self.admit(peer, offered_rows, stamp) else {
            return;
        };
        self.heard.record(peer, &admitted.observations);
        self.peers
            .refresh(BTreeMap::from([(peer.to_owned(), admitted.observations)]), self.ttl);
        if admitted.use_pending
            && let Some(candidate) = self.pending_catalogs.remove(peer)
        {
            self.promote(peer, candidate);
        }
    }

    /// Match one peer's signal and catalog versions, then filter the samples they authorize.
    fn admit(
        &self,
        peer: &str,
        offered_rows: Vec<Observation>,
        stamp: &crate::metrics_scraper::Stamp,
    ) -> Option<AdmittedPeerSignal> {
        let signal_contract = stamp.providers_admission_contract.as_deref();
        let catalog_contract = self.catalog_admission_contracts.get(peer).map(String::as_str);
        let catalog_version = self.catalog_versions.get(peer).map(String::as_str);
        let selection = select_provider_admission(
            signal_contract,
            stamp.providers_version.as_deref(),
            catalog_contract,
            catalog_version,
            self.pending_catalogs.get(peer),
        );
        let admitted = match selection.mode {
            ProviderAdmissionMode::Legacy if self.catalogs.holds(peer) || selection.use_pending => {
                Some(self.slots.bound_legacy(peer, offered_rows))
            },
            ProviderAdmissionMode::SourceRanked => self.admit_ranked(peer, offered_rows, selection),
            ProviderAdmissionMode::Legacy | ProviderAdmissionMode::Unmatched => None,
        };
        let Some(admitted_rows) = admitted else {
            tracing::warn!(
                peer,
                mode = ?selection.mode,
                signal_contract = ?signal_contract,
                catalog_contract = ?catalog_contract,
                signal_version = ?stamp.providers_version,
                ?catalog_version,
                "peer signals were not applied because their provider catalog view is not matched"
            );
            return None;
        };
        Some(AdmittedPeerSignal {
            observations: admitted_rows,
            use_pending: selection.use_pending,
        })
    }

    /// Filter ranked rows against the exact selected catalog without advancing a malformed pair.
    fn admit_ranked(
        &self,
        peer: &str,
        offered_rows: Vec<Observation>,
        selection: ProviderAdmissionSelection,
    ) -> Option<Vec<Observation>> {
        let network = self.active_network.as_deref()?;
        let held_providers = (!selection.use_pending)
            .then(|| self.catalogs.providers_for(peer))
            .flatten();
        let source_providers = if selection.use_pending {
            self.pending_catalogs
                .get(peer)
                .map(|catalog| catalog.providers.as_slice())
        } else {
            held_providers.as_deref()
        };
        let allowed = source_ranked_provider_generations(source_providers.unwrap_or_default(), network);
        let filtered = self.slots.bound_source_ranked_with_status(peer, offered_rows, &allowed);
        if filtered.malformed_batch {
            tracing::warn!(peer, "malformed ranked peer batch; retaining the prior pair");
            return None;
        }
        if !selection.accepts_signal_generation(filtered.spec_generation_mismatch) {
            tracing::warn!(
                peer,
                "peer signal/catalog digest matched but a provider spec generation did not; retaining the prior pair"
            );
            return None;
        }
        Some(filtered.observations)
    }

    /// Replace the held catalog with the staged catalog paired to the applied signals.
    fn promote(&mut self, peer: &str, candidate: PendingProviderCatalog) {
        self.catalogs.replace(peer, candidate.providers);
        crate::metrics::record_peer_catalog(peer, PeerCatalogOutcome::Replaced);
        if candidate.admission_contract.is_some() {
            crate::metrics::record_peer_catalog(peer, PeerCatalogOutcome::RankedPromoted);
        }
        match candidate.version {
            Some(version) => self.catalog_versions.insert(peer.to_owned(), version),
            None => self.catalog_versions.remove(peer),
        };
        match candidate.admission_contract {
            Some(contract) => self.catalog_admission_contracts.insert(peer.to_owned(), contract),
            None => self.catalog_admission_contracts.remove(peer),
        };
    }
}

/// Select whether signal rows can use the receiver's legacy catalog or its version-matched view.
fn provider_admission_mode(
    signal_contract: Option<&str>,
    catalog_contract: Option<&str>,
    signal_version: Option<&str>,
    catalog_version: Option<&str>,
) -> ProviderAdmissionMode {
    match (signal_contract, catalog_contract) {
        (None, None) => ProviderAdmissionMode::Legacy,
        (Some(signal), Some(catalog))
            if signal.parse::<u32>().ok() == Some(site_providers::ADMISSION_CONTRACT_VERSION)
                && catalog.parse::<u32>().ok() == Some(site_providers::ADMISSION_CONTRACT_VERSION)
                && signal_version.is_some_and(provider_version_is_digest)
                && signal_version == catalog_version =>
        {
            ProviderAdmissionMode::SourceRanked
        },
        _ => ProviderAdmissionMode::Unmatched,
    }
}

/// Whether a catalog header carries the 64-bit digest format used by provider responses.
fn provider_version_is_digest(version: &str) -> bool {
    version.len() == 16 && version.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Whether both legacy responses name the same catalog version, or both predate version headers.
fn catalog_versions_match(signal_version: Option<&str>, catalog_version: Option<&str>) -> bool {
    matches!((signal_version, catalog_version), (Some(signal), Some(catalog)) if signal == catalog)
        || matches!((signal_version, catalog_version), (None, None))
}

/// Match a fetched catalog against one signal answer before promoting the catalog.
fn pending_admission_mode(
    signal_contract: Option<&str>,
    catalog_contract: Option<&str>,
    signal_version: Option<&str>,
    catalog_version: Option<&str>,
) -> ProviderAdmissionMode {
    let mode = provider_admission_mode(signal_contract, catalog_contract, signal_version, catalog_version);
    if mode == ProviderAdmissionMode::Unmatched {
        return mode;
    }
    if catalog_versions_match(signal_version, catalog_version) {
        mode
    } else {
        ProviderAdmissionMode::Unmatched
    }
}

/// The accepted current or pending catalog view for one signals answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProviderAdmissionSelection {
    /// The compatibility/admission path to use for the answer.
    mode: ProviderAdmissionMode,
    /// Whether the exact pending catalog should be promoted after its rows are applied.
    use_pending: bool,
}

impl ProviderAdmissionSelection {
    /// Refuse a source-ranked catalog promotion until its signal batches name matching generations.
    fn accepts_signal_generation(self, spec_generation_mismatch: bool) -> bool {
        self.mode != ProviderAdmissionMode::SourceRanked || !spec_generation_mismatch
    }
}

/// Keep the current pair while it matches; otherwise use only a pending pair with the exact digest.
fn select_provider_admission(
    signal_contract: Option<&str>,
    signal_version: Option<&str>,
    current_contract: Option<&str>,
    current_version: Option<&str>,
    pending: Option<&PendingProviderCatalog>,
) -> ProviderAdmissionSelection {
    let current_mode = provider_admission_mode(signal_contract, current_contract, signal_version, current_version);
    let current_mode =
        if current_mode == ProviderAdmissionMode::Legacy && !catalog_versions_match(signal_version, current_version) {
            ProviderAdmissionMode::Unmatched
        } else {
            current_mode
        };
    let pending_mode = pending.map_or(ProviderAdmissionMode::Unmatched, |candidate| {
        pending_admission_mode(
            signal_contract,
            candidate.admission_contract.as_deref(),
            signal_version,
            candidate.version.as_deref(),
        )
    });
    let use_pending =
        current_mode == ProviderAdmissionMode::Unmatched && pending_mode != ProviderAdmissionMode::Unmatched;
    ProviderAdmissionSelection {
        mode: if use_pending { pending_mode } else { current_mode },
        use_pending,
    }
}

/// Whether a catalog read must be staged until it matches the signals contract that named it.
pub(super) fn catalog_read_requires_pair(
    signal: ProviderCatalogIdentity<'_>,
    current_contract: Option<&str>,
    has_pending: bool,
    fetched: ProviderCatalogIdentity<'_>,
) -> bool {
    let unversioned_legacy_source = signal.contract.is_none()
        && signal.version.is_none()
        && fetched.contract.is_none()
        && fetched.version.is_none();
    !unversioned_legacy_source
        && (signal.contract.is_some()
            || signal.version.is_some()
            || current_contract.is_some()
            || has_pending
            || fetched.contract.is_some()
            || fetched.version.is_some())
}

/// Metric labels admitted by the exact active-network catalog view.
fn source_ranked_provider_generations(
    providers: &[site_providers::WireProvider],
    network: &str,
) -> BTreeMap<String, BTreeMap<String, u64>> {
    let mut admitted = BTreeMap::<String, BTreeMap<String, u64>>::new();
    for provider in providers.iter().filter(|provider| provider.network_id == network) {
        if let (Some(rank), Some(generation)) = (&provider.admission_rank, provider.spec_generation) {
            admitted
                .entry(provider.routing_cluster.clone())
                .or_default()
                .insert(rank.uid.clone(), generation);
        }
    }
    admitted
}

/// Rounds between reads of a peer's catalog, which changes with its providers, not its load.
pub(super) const CATALOG_ROUNDS: usize = 6;

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[expect(unused_qualifications, reason = "moved tests keep their original qualified paths")]
#[allow(clippy::expect_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn a_catalog_is_read_when_its_version_changes_and_on_schedule_regardless() {
        assert!(
            catalog_stale(Some("b"), Some("a"), false),
            "a new version is read at once"
        );
        assert!(catalog_stale(Some("a"), None, false), "a version never read is read");
        assert!(
            !catalog_stale(Some("a"), Some("a"), false),
            "an unchanged version is not re-read between scheduled reads"
        );
        assert!(
            catalog_stale(Some("a"), Some("a"), true),
            "the schedule re-reads even an unchanged version, the floor under a missed change"
        );
        assert!(catalog_stale(None, Some("a"), true), "no version: the schedule decides");
        assert!(!catalog_stale(None, Some("a"), false), "no version, not due");
    }

    #[test]
    fn source_admission_requires_matching_supported_catalog_and_signal_versions() {
        let version_a = "a".repeat(16);
        let version_b = "b".repeat(16);
        assert_eq!(
            provider_admission_mode(None, None, None, None),
            ProviderAdmissionMode::Legacy,
            "old peers retain their receiver-local slot behavior"
        );
        assert_eq!(
            provider_admission_mode(Some("1"), Some("1"), Some(&version_a), Some(&version_a)),
            ProviderAdmissionMode::SourceRanked,
            "a matched source catalog enables source-ranked admission"
        );
        for (signal_contract, catalog_contract, signal_version, catalog_version) in [
            (Some("1"), Some("1"), Some(version_a.as_str()), Some(version_b.as_str())),
            (Some("1"), None, Some(version_a.as_str()), Some(version_a.as_str())),
            (None, Some("1"), Some(version_a.as_str()), Some(version_a.as_str())),
            (Some("2"), Some("2"), Some(version_a.as_str()), Some(version_a.as_str())),
            (Some("1"), Some("1"), None, None),
            (Some("1"), Some("1"), Some("catalog-a"), Some("catalog-a")),
        ] {
            assert_eq!(
                provider_admission_mode(signal_contract, catalog_contract, signal_version, catalog_version),
                ProviderAdmissionMode::Unmatched,
                "unpaired or unsupported source views must not be partially applied"
            );
        }
    }

    #[test]
    fn a_pending_catalog_promotes_only_for_its_exact_signal_version() {
        let version_a = "a".repeat(16);
        let version_b = "b".repeat(16);
        assert_eq!(
            pending_admission_mode(Some("1"), Some("1"), Some(&version_b), Some(&version_b)),
            ProviderAdmissionMode::SourceRanked,
            "a pending source-ranked catalog is usable only after its named signal arrives"
        );
        assert_eq!(
            pending_admission_mode(Some("1"), Some("1"), Some(&version_a), Some(&version_b)),
            ProviderAdmissionMode::Unmatched,
            "a stale signal cannot promote a newer catalog"
        );
        assert_eq!(
            pending_admission_mode(None, None, Some(&version_b), Some(&version_b)),
            ProviderAdmissionMode::Legacy,
            "a version-matched pre-extension catalog retains legacy slot semantics"
        );
        assert_eq!(
            pending_admission_mode(None, None, None, None),
            ProviderAdmissionMode::Legacy,
            "a legacy source with no version headers remains compatible"
        );
        assert_eq!(
            pending_admission_mode(None, None, Some(&version_a), Some(&version_b)),
            ProviderAdmissionMode::Unmatched,
            "even a legacy pending catalog needs matching body versions for promotion"
        );
    }

    #[test]
    fn the_accepted_catalog_pair_stays_active_until_the_pending_digest_is_named() {
        let version_a = "a".repeat(16);
        let version_b = "b".repeat(16);
        let version_c = "c".repeat(16);
        let pending = PendingProviderCatalog {
            providers: Vec::new(),
            version: Some(version_b.clone()),
            admission_contract: Some("1".to_owned()),
        };

        let old_pair =
            select_provider_admission(Some("1"), Some(&version_a), Some("1"), Some(&version_a), Some(&pending));
        assert_eq!(
            old_pair,
            ProviderAdmissionSelection {
                mode: ProviderAdmissionMode::SourceRanked,
                use_pending: false,
            },
            "the previously accepted catalog remains paired with its matching signals"
        );

        let new_pair =
            select_provider_admission(Some("1"), Some(&version_b), Some("1"), Some(&version_a), Some(&pending));
        assert_eq!(
            new_pair,
            ProviderAdmissionSelection {
                mode: ProviderAdmissionMode::SourceRanked,
                use_pending: true,
            },
            "the pending catalog can be promoted only when its exact digest is named"
        );

        let mismatch =
            select_provider_admission(Some("1"), Some(&version_c), Some("1"), Some(&version_a), Some(&pending));
        assert_eq!(
            mismatch,
            ProviderAdmissionSelection {
                mode: ProviderAdmissionMode::Unmatched,
                use_pending: false,
            },
            "an answer naming neither held nor pending catalog leaves the accepted pair untouched"
        );
    }

    #[test]
    fn a_legacy_catalog_cannot_replace_an_active_pair_named_by_extended_signals() {
        let version_a = "a".repeat(16);
        let version_b = "b".repeat(16);
        let fetched_legacy = PendingProviderCatalog {
            providers: Vec::new(),
            version: Some(version_b.clone()),
            admission_contract: None,
        };

        assert!(
            catalog_read_requires_pair(
                ProviderCatalogIdentity {
                    contract: Some("1"),
                    version: Some(&version_a),
                },
                None,
                false,
                ProviderCatalogIdentity {
                    contract: None,
                    version: None,
                },
            ),
            "an extended signals response requires pairing even when no extended catalog is held yet"
        );
        assert!(
            catalog_read_requires_pair(
                ProviderCatalogIdentity {
                    contract: Some("1"),
                    version: Some(&version_a),
                },
                Some("1"),
                false,
                ProviderCatalogIdentity {
                    contract: None,
                    version: None,
                },
            ),
            "an existing extended catalog also keeps reads version-paired"
        );
        assert!(
            !catalog_read_requires_pair(
                ProviderCatalogIdentity {
                    contract: None,
                    version: None,
                },
                None,
                false,
                ProviderCatalogIdentity {
                    contract: None,
                    version: None,
                },
            ),
            "a genuinely legacy source retains its legacy catalog update behavior"
        );
        let selection = select_provider_admission(
            Some("1"),
            Some(&version_b),
            Some("1"),
            Some(&version_a),
            Some(&fetched_legacy),
        );
        assert_eq!(
            selection,
            ProviderAdmissionSelection {
                mode: ProviderAdmissionMode::Unmatched,
                use_pending: false,
            },
            "a mixed-version legacy catalog cannot replace the last accepted source-ranked view"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the rollback scenario is one staged-catalog state sequence"
    )]

    fn a_changed_legacy_catalog_promotes_after_a_staged_upgrade_rolls_back() {
        let legacy_a = "a".repeat(16);
        let upgraded = "b".repeat(16);
        let legacy_b = "c".repeat(16);
        let mut accepted_contract = None;
        let mut accepted_version = Some(legacy_a);
        let mut pending: Option<PendingProviderCatalog> = None;

        let upgrade_answer = select_provider_admission(
            Some("1"),
            Some(&upgraded),
            accepted_contract.as_deref(),
            accepted_version.as_deref(),
            pending.as_ref(),
        );
        assert_eq!(
            upgrade_answer,
            ProviderAdmissionSelection {
                mode: ProviderAdmissionMode::Unmatched,
                use_pending: false,
            },
            "the current legacy catalog remains active until its upgraded pair arrives"
        );
        pending = Some(PendingProviderCatalog {
            providers: Vec::new(),
            version: Some(upgraded),
            admission_contract: Some("1".to_owned()),
        });

        let rollback_answer = select_provider_admission(
            None,
            Some(&legacy_b),
            accepted_contract.as_deref(),
            accepted_version.as_deref(),
            pending.as_ref(),
        );
        assert_eq!(
            rollback_answer,
            ProviderAdmissionSelection {
                mode: ProviderAdmissionMode::Unmatched,
                use_pending: false,
            },
            "a changed legacy signal remains fail-closed until its own catalog is staged"
        );
        assert!(catalog_read_requires_pair(
            ProviderCatalogIdentity {
                contract: None,
                version: Some(&legacy_b),
            },
            None,
            true,
            ProviderCatalogIdentity {
                contract: None,
                version: Some(&legacy_b),
            }
        ));
        pending = Some(PendingProviderCatalog {
            providers: Vec::new(),
            version: Some(legacy_b.clone()),
            admission_contract: None,
        });

        let recovered_legacy_answer = select_provider_admission(
            None,
            Some(&legacy_b),
            accepted_contract.as_deref(),
            accepted_version.as_deref(),
            pending.as_ref(),
        );
        assert_eq!(
            recovered_legacy_answer,
            ProviderAdmissionSelection {
                mode: ProviderAdmissionMode::Legacy,
                use_pending: true,
            },
            "the exact version-matched rollback catalog replaces the older legacy view"
        );
        if recovered_legacy_answer.use_pending {
            accepted_contract = pending.as_ref().and_then(|catalog| catalog.admission_contract.clone());
            accepted_version = pending.as_ref().and_then(|catalog| catalog.version.clone());
            pending = None;
        }
        assert_eq!(accepted_contract, None);
        assert_eq!(accepted_version.as_deref(), Some(legacy_b.as_str()));
        assert!(pending.is_none());
        let stable_legacy_answer = select_provider_admission(
            None,
            accepted_version.as_deref(),
            accepted_contract.as_deref(),
            accepted_version.as_deref(),
            None,
        );
        assert!(
            !stable_legacy_answer.use_pending && stable_legacy_answer.mode == ProviderAdmissionMode::Legacy,
            "the promoted legacy catalog remains active when its digest still matches"
        );
        assert!(!catalog_read_requires_pair(
            ProviderCatalogIdentity {
                contract: None,
                version: None,
            },
            None,
            true,
            ProviderCatalogIdentity {
                contract: None,
                version: None,
            },
        ));
    }

    #[test]
    fn a_matching_catalog_digest_does_not_promote_until_provider_generation_matches() {
        let version_a = "a".repeat(16);
        let version_b = "b".repeat(16);
        let pending = PendingProviderCatalog {
            providers: Vec::new(),
            version: Some(version_b.clone()),
            admission_contract: Some("1".to_owned()),
        };
        let allowed = BTreeMap::from([("pool".to_owned(), BTreeMap::from([("same-uid".to_owned(), 8)]))]);
        let make_batch = |generation: f64, sequence: &str| {
            let labels = || {
                BTreeMap::from([
                    (crate::signals::SITE_LABEL.to_owned(), "peer".to_owned()),
                    (crate::signals::PROVIDER_LABEL.to_owned(), "pool".to_owned()),
                ])
            };
            let mut revision_labels = labels();
            revision_labels.insert(grid_signals::revision::UID_LABEL.to_owned(), "same-uid".to_owned());
            revision_labels.insert(grid_signals::revision::EPOCH_LABEL.to_owned(), "1".to_owned());
            revision_labels.insert(grid_signals::revision::SEQUENCE_LABEL.to_owned(), sequence.to_owned());
            revision_labels.insert(grid_signals::revision::SAMPLES_LABEL.to_owned(), "1".to_owned());
            vec![
                crate::signals::Observation {
                    metric: grid_signals::revision::METRIC.to_owned(),
                    labels: revision_labels,
                    value: generation,
                    timestamp_ms: Some(2_000),
                    age: std::time::Duration::ZERO,
                },
                crate::signals::Observation {
                    metric: "llm_d_epp_average_queue_size".to_owned(),
                    labels: labels(),
                    value: generation,
                    timestamp_ms: Some(2_000),
                    age: std::time::Duration::ZERO,
                },
            ]
        };
        let mut accepted_version = Some(version_a.clone());
        let mut pending_catalog = Some(pending);
        let selection = select_provider_admission(
            Some("1"),
            Some(&version_b),
            Some("1"),
            accepted_version.as_deref(),
            pending_catalog.as_ref(),
        );
        assert!(selection.use_pending, "the new digest has an exact staged catalog");
        let mut accepted_signals = vec![42.0];
        let stale = crate::signals::PeerSlots::default().bound_source_ranked_with_status(
            "peer",
            make_batch(7.0, "1"),
            &allowed,
        );
        assert!(stale.spec_generation_mismatch);
        if selection.accepts_signal_generation(stale.spec_generation_mismatch) && selection.use_pending {
            accepted_version = pending_catalog.as_ref().and_then(|catalog| catalog.version.clone());
            accepted_signals = stale
                .observations
                .iter()
                .filter(|row| row.metric != grid_signals::revision::METRIC)
                .map(|row| row.value)
                .collect();
            pending_catalog = None;
        }
        assert_eq!(accepted_version.as_deref(), Some(version_a.as_str()));
        assert_eq!(accepted_signals, [42.0]);
        assert_eq!(
            pending_catalog.as_ref().and_then(|catalog| catalog.version.as_deref()),
            Some(version_b.as_str()),
            "the prior catalog and signal snapshot stay accepted while the new version remains pending"
        );

        let current = crate::signals::PeerSlots::default().bound_source_ranked_with_status(
            "peer",
            make_batch(8.0, "2"),
            &allowed,
        );
        assert!(!current.spec_generation_mismatch);
        if selection.accepts_signal_generation(current.spec_generation_mismatch) && selection.use_pending {
            accepted_version = pending_catalog.as_ref().and_then(|catalog| catalog.version.clone());
            accepted_signals = current
                .observations
                .iter()
                .filter(|row| row.metric != grid_signals::revision::METRIC)
                .map(|row| row.value)
                .collect();
            pending_catalog = None;
        }
        assert_eq!(accepted_version.as_deref(), Some(version_b.as_str()));
        assert_eq!(accepted_signals, [8.0]);
        assert!(pending_catalog.is_none());
    }

    #[test]
    fn pending_catalog_is_retained_on_rejection_and_consumed_after_signal_admission() {
        let provider = |name: &str| {
            serde_json::from_value::<crate::site_providers::WireProvider>(serde_json::json!({
                "networkId": "net", "providerId": name, "routingCluster": name,
                "capacityWeight": 1, "phase": "Available", "revision": 1,
                "specGeneration": 1, "admissionRank": { "createdAtNs": 1, "uid": "uid" }
            }))
            .expect("ranked provider fixture")
        };
        let peers = crate::signals::SignalStore::new();
        let heard = crate::signals::LoadHeard::default();
        let catalogs = crate::site_providers::PeerProviders::default();
        let slots = crate::signals::PeerSlots::default();
        catalogs.replace("peer", vec![provider("old")]);
        let mut versions = std::collections::HashMap::from([("peer".to_owned(), "a".repeat(16))]);
        let mut contracts = std::collections::HashMap::from([("peer".to_owned(), "1".to_owned())]);
        let mut pending = std::collections::HashMap::from([(
            "peer".to_owned(),
            PendingProviderCatalog {
                providers: vec![provider("new")],
                version: Some("b".repeat(16)),
                admission_contract: Some("1".to_owned()),
            },
        )]);
        peers.refresh(
            BTreeMap::from([(
                "peer".to_owned(),
                crate::signals::parse("llm_d_epp_ready_endpoints{grid_site=\"peer\",grid_provider=\"old\"} 42"),
            )]),
            std::time::Duration::from_secs(60),
        );
        let mut apply = PeerSignalApply {
            peers: &peers,
            heard: &heard,
            catalogs: &catalogs,
            slots: &slots,
            active_network: Some("net".to_owned()),
            ttl: std::time::Duration::from_secs(60),
            catalog_versions: &mut versions,
            catalog_admission_contracts: &mut contracts,
            pending_catalogs: &mut pending,
        };
        assert_malformed_peer_frames_are_rejected(&mut apply);
        apply.apply(
            "peer",
            Vec::new(),
            false,
            &crate::metrics_scraper::Stamp {
                providers_version: Some("c".repeat(16)),
                providers_admission_contract: Some("1".to_owned()),
                ..Default::default()
            },
        );
        assert!(
            apply.pending_catalogs.contains_key("peer"),
            "rejection keeps the pending catalog"
        );
        assert_eq!(apply.catalog_versions.get("peer"), Some(&"a".repeat(16)));
        assert_eq!(
            catalogs
                .providers_for("peer")
                .expect("held catalog")
                .first()
                .expect("one provider")
                .provider_id,
            "old"
        );
        apply.apply(
            "peer",
            Vec::new(),
            false,
            &crate::metrics_scraper::Stamp {
                providers_version: Some("b".repeat(16)),
                providers_admission_contract: Some("1".to_owned()),
                ..Default::default()
            },
        );
        assert!(
            !apply.pending_catalogs.contains_key("peer"),
            "promotion consumes the pending catalog"
        );
        assert_eq!(apply.catalog_versions.get("peer"), Some(&"b".repeat(16)));
        assert_eq!(
            catalogs
                .providers_for("peer")
                .expect("promoted catalog")
                .first()
                .expect("one provider")
                .provider_id,
            "new"
        );
    }

    #[test]
    fn out_of_range_provider_row_rejects_mixed_frame_but_healthy_batch_applies_when_sender_omits_it() {
        let provider = |name: &str| {
            serde_json::from_value::<crate::site_providers::WireProvider>(serde_json::json!({
                "networkId": "net", "providerId": name, "routingCluster": name,
                "capacityWeight": 1, "phase": "Available", "revision": 1,
                "specGeneration": 1,
                "admissionRank": { "createdAtNs": 1, "uid": format!("uid-{name}") }
            }))
            .expect("ranked provider fixture")
        };
        let old = "a".repeat(16);
        let updated = "b".repeat(16);
        let providers = vec![provider("bad"), provider("healthy")];
        let peers = crate::signals::SignalStore::new();
        let heard = crate::signals::LoadHeard::default();
        let catalogs = crate::site_providers::PeerProviders::default();
        let slots = crate::signals::PeerSlots::default();
        catalogs.replace("peer", vec![provider("old"), provider("bad")]);
        let mut versions = std::collections::HashMap::from([("peer".to_owned(), old.clone())]);
        let mut contracts = std::collections::HashMap::from([("peer".to_owned(), "1".to_owned())]);
        let mut pending = std::collections::HashMap::from([(
            "peer".to_owned(),
            PendingProviderCatalog {
                providers,
                version: Some(updated.clone()),
                admission_contract: Some("1".to_owned()),
            },
        )]);
        peers.refresh(
            BTreeMap::from([(
                "peer".to_owned(),
                crate::signals::parse(concat!(
                    "llm_d_epp_ready_endpoints{grid_site=\"peer\",grid_provider=\"old\"} 42\n",
                    "llm_d_epp_ready_endpoints{grid_site=\"peer\",grid_provider=\"bad\"} 3\n",
                )),
            )]),
            std::time::Duration::from_secs(60),
        );
        let mut apply = PeerSignalApply {
            peers: &peers,
            heard: &heard,
            catalogs: &catalogs,
            slots: &slots,
            active_network: Some("net".to_owned()),
            ttl: std::time::Duration::from_secs(60),
            catalog_versions: &mut versions,
            catalog_admission_contracts: &mut contracts,
            pending_catalogs: &mut pending,
        };
        let malformed = concat!(
            "grid_provider_config_generation{grid_site=\"peer\",grid_provider=\"bad\",provider_uid=\"uid-bad\",publisher_epoch=\"1\",batch_sequence=\"2\",batch_samples=\"1\"} 1 2000\n",
            "llm_d_epp_average_queue_size{grid_site=\"peer\",grid_provider=\"bad\"} -1 2000\n",
            "grid_provider_config_generation{grid_site=\"peer\",grid_provider=\"healthy\",provider_uid=\"uid-healthy\",publisher_epoch=\"1\",batch_sequence=\"2\",batch_samples=\"1\"} 1 2000\n",
            "llm_d_epp_average_queue_size{grid_site=\"peer\",grid_provider=\"healthy\"} 7 2000\n",
        );
        let (rows, malformed_frame) = crate::signals::parse_peer_frame(malformed);
        assert!(malformed_frame, "the out-of-range row makes the frame malformed");
        let stamp = crate::metrics_scraper::Stamp {
            providers_version: Some(updated.clone()),
            providers_admission_contract: Some("1".to_owned()),
            ..Default::default()
        };
        apply.apply("peer", rows, malformed_frame, &stamp);
        assert_eq!(apply.catalog_versions.get("peer"), Some(&old));
        assert!(apply.pending_catalogs.contains_key("peer"));
        let (held, _) = peers.render(None, &[], None, crate::signals::ClockReading::now());
        assert!(held.contains(" 42 ") && !held.contains(" 7 "));
        assert!(
            held.contains("provider=\"bad\""),
            "a malformed response preserves prior telemetry"
        );
        assert!(!heard.heard("peer", "healthy"));

        let valid_after_sender_filter = concat!(
            "grid_provider_config_generation{grid_site=\"peer\",grid_provider=\"healthy\",provider_uid=\"uid-healthy\",publisher_epoch=\"1\",batch_sequence=\"2\",batch_samples=\"1\"} 1 2000\n",
            "llm_d_epp_average_queue_size{grid_site=\"peer\",grid_provider=\"healthy\"} 7 2000\n",
        );
        let (accepted_rows, accepted_malformed_frame) = crate::signals::parse_peer_frame(valid_after_sender_filter);
        assert!(!accepted_malformed_frame);
        apply.apply("peer", accepted_rows, accepted_malformed_frame, &stamp);

        assert!(!apply.pending_catalogs.contains_key("peer"));
        assert_eq!(apply.catalog_versions.get("peer"), Some(&updated));
        let served_catalog = catalogs.providers_for("peer").expect("promoted catalog");
        assert_eq!(served_catalog.len(), 2, "the bad-metric provider was not withdrawn");
        let (served_signals, _) = peers.render(None, &[], None, crate::signals::ClockReading::now());
        assert!(served_signals.contains(" 7 ") && !served_signals.contains(" 42 "));
        assert!(served_signals.contains("batch_samples=\"1\""));
        assert!(
            !served_signals.contains("provider=\"bad\""),
            "an accepted snapshot omitting bad replaces its old telemetry"
        );
        assert!(heard.heard("peer", "healthy"));
        assert!(!heard.heard("peer", "bad"));
    }

    /// Check that malformed or unversioned ranked frames keep both halves of the prior pair.
    fn assert_malformed_peer_frames_are_rejected(apply: &mut PeerSignalApply<'_>) {
        let revision = "grid_provider_config_generation{grid_site=\"peer\",grid_provider=\"new\",provider_uid=\"uid\",publisher_epoch=\"1\",batch_sequence=\"2\",batch_samples=\"0\"} 1 2000";
        for text in [
            format!("{revision}\n{revision}\n"),
            format!(
                "{}\n{revision}\n{revision}\n",
                revision.replace("grid_provider=\"new\"", "grid_provider=\"old\"")
            ),
            revision.replace("batch_samples=\"0\"", "batch_samples=\"1\""),
            "not exposition".to_owned(),
        ] {
            let (malformed_rows, malformed) = crate::signals::parse_peer_frame(&text);
            assert!(malformed);
            apply.apply(
                "peer",
                malformed_rows,
                malformed,
                &crate::metrics_scraper::Stamp {
                    providers_version: Some("b".repeat(16)),
                    providers_admission_contract: Some("1".to_owned()),
                    ..Default::default()
                },
            );
            assert!(
                apply.pending_catalogs.contains_key("peer"),
                "malformed matched frames remain staged"
            );
            assert_eq!(apply.catalog_versions.get("peer"), Some(&"a".repeat(16)));
            let (held_rows, _) = apply.peers.render(None, &[], None, crate::signals::ClockReading::now());
            assert!(
                held_rows.contains(" 42 "),
                "malformed frames preserve the held signal snapshot"
            );
        }
        let (unversioned, malformed) = crate::signals::parse_peer_frame(
            "llm_d_epp_ready_endpoints{grid_site=\"peer\",grid_provider=\"new\"} 1 2000",
        );
        assert!(!malformed, "unversioned exposition remains valid for legacy readers");
        apply.apply(
            "peer",
            unversioned,
            malformed,
            &crate::metrics_scraper::Stamp {
                providers_version: Some("b".repeat(16)),
                providers_admission_contract: Some("1".to_owned()),
                ..Default::default()
            },
        );
        assert!(
            apply.pending_catalogs.contains_key("peer"),
            "ranked payload requires a revision row"
        );
        assert_eq!(apply.catalog_versions.get("peer"), Some(&"a".repeat(16)));
        let (held_rows, _) = apply.peers.render(None, &[], None, crate::signals::ClockReading::now());
        assert!(
            held_rows.contains(" 42 "),
            "unversioned ranked payload retains prior signals"
        );
    }

    #[test]
    fn source_ranked_provider_generations_follow_the_access_filtered_active_network_catalog() {
        let make_provider =
            |network: &str, id: &str, cluster: &str, restricted: bool| crate::site_providers::WireProvider {
                network_id: network.to_owned(),
                provider_id: id.to_owned(),
                routing_cluster: cluster.to_owned(),
                models: vec!["model".to_owned()],
                tools: Vec::new(),
                backend_kind: "local".to_owned(),
                capacity_weight: 1,
                phase: crdt::ProviderPhase::Available,
                match_labels: if restricted {
                    BTreeMap::from([("tier".to_owned(), "gold".to_owned())])
                } else {
                    BTreeMap::new()
                },
                revision: 1,
                spec_generation: Some(1),
                admission_rank: Some(crate::site_providers::AdmissionRank {
                    created_at_ns: 1,
                    uid: format!("uid-{id}"),
                }),
            };
        let local = crate::site_providers::LocalProviders::default();
        local.replace(
            "network-a",
            vec![
                make_provider("network-a", "a-first", "shared-cluster", false),
                make_provider("network-a", "a-second", "shared-cluster", false),
                make_provider("network-a", "a-hidden", "hidden-cluster", true),
            ],
        );
        local.replace(
            "network-b",
            vec![make_provider("network-b", "b-only", "other-network-cluster", false)],
        );
        let reader = BTreeMap::new();
        let rendered = local
            .rendered(crate::site_providers::Reader::Peer(&reader))
            .unwrap_or_else(|| std::process::abort());
        let body = std::str::from_utf8(&rendered.body).unwrap_or_else(|_| std::process::abort());
        let providers = crate::site_providers::parse(body).unwrap_or_else(|| std::process::abort());

        assert_eq!(
            source_ranked_provider_generations(&providers, "network-a"),
            BTreeMap::from([(
                "shared-cluster".to_owned(),
                BTreeMap::from([("uid-a-first".to_owned(), 1), ("uid-a-second".to_owned(), 1)]),
            )]),
            "duplicate provider records retain each authorized UID under their shared routing-cluster label"
        );
        assert!(
            providers.iter().all(|provider| provider.provider_id != "a-hidden"),
            "a provider hidden by source access labels is not admitted"
        );
        assert!(
            !source_ranked_provider_generations(&providers, "network-a").contains_key("other-network-cluster"),
            "a different GridNetwork cannot contribute signal labels"
        );
    }
}
