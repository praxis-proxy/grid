//! Peer signal polling.
//!
//! Under poll mode each site reads its peers' catalogs and coarse signal
//! rollups over mTLS. The poller rebuilds when this site's certificate
//! changes, fails closed without verified material, and writes the peer
//! conditions on `GridNetwork` and `GridSite`.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::SystemTime,
};

use futures::StreamExt as _;
use kube::{
    Api, Client,
    api::{Patch, PatchParams},
};

use super::{
    PEER_AGES_WRITE_TIMEOUT, SIGNALS_TLS_POLL,
    catalog::{
        CATALOG_ROUNDS, PeerSignalApply, PendingProviderCatalog, ProviderCatalogIdentity, catalog_read_requires_pair,
        catalog_stale,
    },
    material_changed, sole_own_leaf,
};
use crate::{
    cli::Membership,
    controller::grid_network::{self, OperatorCtx},
    crd::grid_network::GridNetwork,
    metrics::PeerCatalogOutcome,
    site_name, swim_runtime,
    swim_startup::{SwimStartup, swim_settled},
};

/// Poll every alive peer's signals endpoint on a coarse interval, fail closed.
///
/// The wire path is mTLS only, so a round requires verified client material.
/// Without it the poller idles rather than polling peers in plaintext, and it
/// rebuilds when this site's certificate changes.
///
/// # Errors
///
/// Returns an error only if the polling task fails unexpectedly; shutdown is
/// a normal return.
pub async fn run_peer_poller(
    settings: Option<crate::cli::SignalsArgs>,
    ctx: Arc<OperatorCtx>,
    swim: SwimStartup,
    client: Client,
    shutdown: crate::shutdown::Shutdown,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let Some(settings) = settings else {
        return Ok(());
    };
    let swim = swim_settled(swim).await;
    if swim.is_none() {
        tracing::info!("peer signals poller polls declared endpoints only: SWIM is not running");
    }
    let poller = PeerPoller {
        ctx,
        swim,
        client,
        settings,
        shutdown,
        ages: crate::peer_ages::PeerAges::default(),
        memberships: crate::peer_membership::PeerMemberships::default(),
        reach: crate::peer_reach::PeerReach::default(),
        misses: crate::peer_reach::Misses::default(),
        written: NetworkWritten::default(),
        catalogs: crate::peer_reach::PeerReach::none(&crate::peer_reach::CATALOGS),
        sites_written: false,
        catalog_versions: std::collections::HashMap::new(),
        catalog_admission_contracts: std::collections::HashMap::new(),
        pending_catalogs: std::collections::HashMap::new(),
        selected_network: None,
        remembered: BTreeMap::new(),
        unanswered: BTreeSet::new(),
        turn: 0,
    };
    Box::pin(poller.run()).await;
    Ok(())
}

/// The invariant state one peer-polling session threads through every round.
struct PeerPoller {
    /// Where polled peer signals are published and peer identities are read.
    ctx: Arc<OperatorCtx>,
    /// Membership, for the peers and their advertised addresses, `None` without SWIM.
    swim: Option<Arc<swim_runtime::SwimHandle>>,
    /// Kube client, for resolving this site's TLS material.
    client: Client,
    /// Poll cadence, timeouts, and what to collect.
    settings: crate::cli::SignalsArgs,
    /// Lets an in-flight round stand down when the process is stopping.
    shutdown: crate::shutdown::Shutdown,
    /// Peers whose relayed ages the last rounds rejected, for the `GridNetwork` condition.
    ages: crate::peer_ages::PeerAges,
    /// Peers naming a different membership mode, for the `GridNetwork` condition.
    memberships: crate::peer_membership::PeerMemberships,
    /// Under Local membership, which peers' signals endpoints did not answer, as last written.
    reach: crate::peer_reach::PeerReach,
    /// Rounds in a row each peer went unanswered, which a reachable peer outlasts.
    misses: crate::peer_reach::Misses,
    /// What the `GridNetwork`'s peer conditions were last written from.
    written: NetworkWritten,
    /// Under Local membership, which peers' catalogs were refused, as last written.
    catalogs: crate::peer_reach::PeerReach,
    /// Whether the peer `GridSite` conditions were last written in full.
    sites_written: bool,
    /// Each peer's catalog version as last read, so a changed one is read in the next round.
    catalog_versions: std::collections::HashMap<String, String>,
    /// Each peer's source-admission extension, absent for legacy catalog producers.
    catalog_admission_contracts: std::collections::HashMap<String, String>,
    /// Versioned catalogs kept out of candidate selection until a signal answer names them.
    pending_catalogs: std::collections::HashMap<String, PendingProviderCatalog>,
    /// The last successfully selected receiver network, retained across transient API failure.
    selected_network: Option<String>,
    /// Each peer where it was last polled, so one SWIM no longer lists is still polled there.
    remembered: BTreeMap<String, crate::signals::PeerSite>,
    /// Peers polled last round that did not answer, polled last and briefly.
    unanswered: BTreeSet<String>,
    /// Rounds run, which rotates the order the unanswered peers are polled in.
    turn: usize,
}

impl PeerPoller {
    /// Rebuild and poll until shutdown.
    async fn run(mut self) {
        while !self.shutdown.is_triggered() && self.cycle().await {}
        tracing::info!("peer signals poller stopped");
    }

    /// One build-and-poll cycle; `false` means shutdown arrived while idle.
    async fn cycle(&mut self) -> bool {
        let own = Box::pin(sole_own_leaf(&self.client)).await;
        let Some(mut source) = Box::pin(peer_source(
            &self.client,
            self.shutdown.clone(),
            (
                self.ctx.peer_settings().trust,
                self.ctx.site_name().unwrap_or_default().to_owned(),
            ),
            &self.settings,
        ))
        .await
        else {
            tracing::warn!("peer signals poller idle: TLS material unavailable (fail closed)");
            return self.idle_until_retry().await;
        };
        // A rebuilt collector keeps the slots its peers already hold.
        source.slots = self.ctx.peer_slots();
        tracing::info!(
            interval_secs = self.settings.peer_interval_secs,
            source = "poll",
            "peer signals poller started"
        );
        self.poll_until_changed(&source, material_changed(self.client.clone(), own))
            .await;
        true
    }

    /// Wait out the TLS poll interval; `false` if shutdown arrives first.
    async fn idle_until_retry(&self) -> bool {
        tokio::select! {
            biased;
            () = self.shutdown.triggered() => false,
            () = tokio::time::sleep(SIGNALS_TLS_POLL) => true,
        }
    }

    /// Poll every interval until this site's material changes, or shutdown.
    async fn poll_until_changed(
        &mut self,
        source: &crate::signals::PollPeers,
        changed: impl Future<Output = ()> + Send,
    ) {
        let interval = std::time::Duration::from_secs(self.settings.peer_interval_secs);
        let mut changed = std::pin::pin!(changed);
        let mut next = tokio::time::Instant::now();
        loop {
            tokio::select! {
                biased;
                () = self.shutdown.triggered() => return,
                () = &mut changed => {
                    tracing::info!("peer signals TLS material changed; rebuilding the client");
                    return;
                },
                () = tokio::time::sleep_until(next) => {},
            }
            self.poll_once(source).await;
            // Each round is spread apart, so sites that started together do not poll in step.
            next = round_after(next, interval);
        }
    }

    /// Under Local membership, write on each peer's `GridSite` whether its signals endpoint
    /// answered and its catalog was accepted, and the counts on the `GridNetwork`, when that
    /// changed. Under Swim, remove what a Local run left on the `GridSite` objects, once.
    async fn report_reach(
        &mut self,
        (source, local_site): (&crate::signals::PollPeers, &str),
        polled: &[String],
        answered: &BTreeMap<String, usize>,
        urls: &std::collections::HashMap<String, String>,
    ) {
        use crate::peer_reach::{CATALOGS, PeerReach, REACH};
        if self.ctx.membership() != Membership::Local {
            if !self.sites_written {
                let none = [PeerReach::none(&REACH), PeerReach::none(&CATALOGS)];
                let sites = Box::pin(write_site_conditions(&self.client, &none, &self.shutdown)).await;
                let network = Box::pin(withdraw_network_conditions(&self.client, &self.shutdown)).await;
                self.sites_written = sites && network;
            }
            return;
        }
        let (reach, catalogs, skipped) = self.judge((source, local_site), polled, answered, urls);
        Box::pin(self.write_network((&reach, &catalogs), (skipped, polled.len()))).await;
        for (peer, judged) in reach.judged() {
            crate::metrics::set_peer_signals_reachable(peer, judged.is_clear());
        }
        for (peer, judged) in catalogs.judged() {
            crate::metrics::set_peer_catalog_refused(peer, !judged.is_clear());
        }
        let changed = reach != self.reach || catalogs != self.catalogs;
        // Rechecked against the live objects on the catalog schedule, so a lost write heals.
        if changed || !self.sites_written || self.turn.is_multiple_of(CATALOG_ROUNDS) {
            let judged = [reach.clone(), catalogs.clone()];
            self.sites_written = Box::pin(write_site_conditions(&self.client, &judged, &self.shutdown)).await;
        }
        self.reach = reach;
        self.catalogs = catalogs;
    }

    /// Under Local membership with no peer `GridSite` declared, write every `GridNetwork` peer
    /// condition `Unknown` until all land, and forget what earlier rounds judged.
    async fn report_no_peers(&mut self, membership_ready: bool) {
        use crate::{
            peer_ages::{self, PEER_TIME_VALID},
            peer_membership::{self, PEER_MEMBERSHIP},
            peer_reach::{CATALOGS, PEER_POLLS_COMPLETE, POLLS_FIELD_MANAGER, PeerReach, REACH},
        };
        self.reach = PeerReach::default();
        self.catalogs = PeerReach::none(&CATALOGS);
        self.ages = peer_ages::PeerAges::default();
        self.memberships = peer_membership::PeerMemberships::default();
        let Some(identity) = Box::pin(site_name::network_or_none(&self.client))
            .await
            .as_ref()
            .map(NetworkIdentity::of)
        else {
            self.written = NetworkWritten::default();
            return;
        };
        if self.written.lone.as_ref() == Some(&identity) {
            return;
        }
        let mut conditions = vec![
            (REACH.field_manager, REACH.type_, true),
            (CATALOGS.field_manager, CATALOGS.type_, true),
            (POLLS_FIELD_MANAGER, PEER_POLLS_COMPLETE, false),
        ];
        if membership_ready {
            conditions.push((peer_ages::FIELD_MANAGER, PEER_TIME_VALID, true));
            conditions.push((peer_membership::FIELD_MANAGER, PEER_MEMBERSHIP, true));
        }
        let mut landed = membership_ready;
        for (manager, type_, generational) in conditions {
            landed &= Box::pin(write_network_condition(
                &self.client,
                manager,
                |network, now| {
                    let generation = network.metadata.generation.filter(|_| generational);
                    crate::peer_reach::network_patch(network, |current| {
                        crate::peer_reach::no_peers_condition(type_, current, now, generation)
                    })
                },
                &self.shutdown,
            ))
            .await;
        }
        self.written = NetworkWritten {
            lone: landed.then_some(identity),
            ..NetworkWritten::default()
        };
    }

    /// Write each `GridNetwork` peer condition this round changed, or whose last write failed.
    async fn write_network(
        &mut self,
        (reach, catalogs): (&crate::peer_reach::PeerReach, &crate::peer_reach::PeerReach),
        polls: (usize, usize),
    ) {
        if write_due(self.written.polls.as_ref(), &polls) {
            let landed = Box::pin(write_peer_polls(&self.client, polls, &self.shutdown)).await;
            self.written.polls = landed.then_some(polls);
        }
        if write_due(self.written.reach.as_ref(), reach) {
            let landed = Box::pin(write_peer_reach(&self.client, reach, &self.shutdown)).await;
            self.written.reach = landed.then(|| reach.clone());
        }
        if write_due(self.written.catalogs.as_ref(), catalogs) {
            let landed = Box::pin(write_peer_reach(&self.client, catalogs, &self.shutdown)).await;
            self.written.catalogs = landed.then(|| catalogs.clone());
        }
    }

    /// This round's signals and catalog verdicts on each peer, and how many peers it had no
    /// time to poll.
    fn judge(
        &self,
        (source, local_site): (&crate::signals::PollPeers, &str),
        polled: &[String],
        answered: &BTreeMap<String, usize>,
        urls: &std::collections::HashMap<String, String>,
    ) -> (crate::peer_reach::PeerReach, crate::peer_reach::PeerReach, usize) {
        use crate::peer_reach::PeerReach;
        let without_endpoint = self.ctx.peer_identities().without_endpoint(local_site);
        let reach = PeerReach::of(
            answered.keys().map(String::as_str),
            self.unanswered.iter().map(|peer| {
                let failure = source
                    .failures
                    .of(peer)
                    .map(|why| (why, urls.get(peer).map_or("", String::as_str)));
                (peer.as_str(), failure)
            }),
            without_endpoint.iter().map(String::as_str),
        );
        let skipped = reach.skipped();
        let reach = reach.held_over(&self.reach, &self.misses);
        let held = self.ctx.peer_providers();
        let catalogs = PeerReach::catalogs(
            polled.iter().map(String::as_str).filter(|site| held.holds(site)),
            &held.verdicts(),
        );
        (reach, catalogs, skipped)
    }

    /// Collect from every known peer, replace what is published for them, and say
    /// on the `GridNetwork` whose relayed ages are being rejected.
    #[expect(
        clippy::too_many_lines,
        reason = "one round: targets, order, collection, then what it taught"
    )]
    async fn poll_once(&mut self, source: &crate::signals::PollPeers) {
        let membership_ready = self.ctx.membership_hold().is_none();
        let snapshot = self.swim.as_ref().map(|swim| swim.snapshot());
        let Some(local_site) = self
            .swim
            .as_ref()
            .map(|swim| swim.site_name())
            .or_else(|| self.ctx.site_name())
            .map(str::to_owned)
        else {
            tracing::debug!("peer polling waits for this site's name");
            return;
        };
        let identities = self.ctx.peer_identities();
        let targets = Targeting {
            identities: &identities,
            trust: source.trust,
            encrypted: self.swim.as_ref().is_some_and(|swim| swim.is_encrypted()),
            local_site: &local_site,
        }
        .targets(snapshot.as_ref(), &mut self.remembered);
        // A Local site whose peers are all endpoint-less still reports on them, and clears what
        // the last pollable one left.
        let idle = idle_round(self.ctx.membership(), identities.loaded());
        let Some(mut sites) = targets.or_else(|| idle.then(Vec::new)) else {
            return;
        };
        self.turn = self.turn.wrapping_add(1);
        order_targets(&mut sites, &self.unanswered, self.turn);
        for site in sites.iter_mut().filter(|site| !site.answering) {
            site.answering = self.misses.full_budget_due(&site.name);
        }
        // Each peer lands as it answers, so one slow peer cannot age out the rest.
        let peers = self.ctx.peers();
        let heard = self.ctx.load_heard();
        heard.retain_sites(|site| identities.knows(site));
        self.ctx.peer_slots().retain_sites(|site| identities.knows(site));
        let catalogs = self.ctx.peer_providers();
        let slots = source.slots.clone();
        let active_network = selected_peer_network(&self.client, &mut self.selected_network).await;
        let mut catalog_versions = self.catalog_versions.clone();
        let mut catalog_admission_contracts = self.catalog_admission_contracts.clone();
        let mut pending_catalogs = self.pending_catalogs.clone();
        let ttl = self.settings.peer_ttl();
        let mut answered = BTreeMap::new();
        let mut modes = BTreeMap::new();
        let mut versions = std::collections::HashMap::<String, Option<String>>::new();
        let mut admission_versions = std::collections::HashMap::<String, Option<String>>::new();
        {
            let mut apply_signals = PeerSignalApply {
                peers: &peers,
                heard: &heard,
                catalogs: &catalogs,
                slots: &slots,
                active_network,
                ttl,
                catalog_versions: &mut catalog_versions,
                catalog_admission_contracts: &mut catalog_admission_contracts,
                pending_catalogs: &mut pending_catalogs,
            };
            source
                .collect_each_raw(&sites, |peer, observations, rejected, malformed, stamp| {
                    answered.insert(peer.clone(), rejected);
                    modes.insert(peer.clone(), stamp.membership.clone());
                    versions.insert(peer.clone(), stamp.providers_version.clone());
                    admission_versions.insert(peer.clone(), stamp.providers_admission_contract.clone());
                    if rejected > 0 {
                        tracing::debug!(peer, rejected, "peer signal rows rejected during collection");
                    }
                    apply_signals.apply(&peer, observations, malformed, &stamp);
                })
                .await;
        }
        self.catalog_versions.clone_from(&catalog_versions);
        self.catalog_admission_contracts
            .clone_from(&catalog_admission_contracts);
        self.pending_catalogs.clone_from(&pending_catalogs);
        // A round stood down by shutdown learned nothing, and writing would hold termination open.
        if self.shutdown.is_triggered() {
            return;
        }
        // Catalogs change rarely: a peer's is read when none is held, then every
        // CATALOG_ROUNDS rounds, within one round. A silent peer keeps what it last served.
        let due = self.turn.is_multiple_of(CATALOG_ROUNDS);
        let read_at = &catalog_versions;
        let stale = |site: &str| {
            catalog_stale(
                versions.get(site).and_then(Option::as_deref),
                read_at.get(site).map(String::as_str),
                due,
            )
        };
        let admission_changed = |site: &str| {
            admission_versions.get(site).map(Option::as_deref)
                != Some(catalog_admission_contracts.get(site).map(String::as_str))
        };
        let wanted = sites.iter().filter(|site| {
            answered.contains_key(&site.name)
                && (stale(&site.name) || admission_changed(&site.name) || !catalogs.holds(&site.name))
        });
        let concurrency = source.dial_concurrency(sites.len());
        let Some(read) = read_catalogs(source, wanted, concurrency, &self.shutdown).await else {
            return;
        };
        // A source-ranked catalog is staged until a signal answer names the same version. This
        // keeps the previous candidate set paired with its last accepted signal snapshot.
        for (site, providers, version, admission_contract) in read {
            let signal_contract = admission_versions.get(&site).and_then(Option::as_deref);
            let signal_version = versions.get(&site).and_then(Option::as_deref);
            let current_contract = catalog_admission_contracts.get(&site).map(String::as_str);
            let has_pending = pending_catalogs.contains_key(&site);
            let uses_source_admission = catalog_read_requires_pair(
                ProviderCatalogIdentity {
                    contract: signal_contract,
                    version: signal_version,
                },
                current_contract,
                has_pending,
                ProviderCatalogIdentity {
                    contract: admission_contract.as_deref(),
                    version: version.as_deref(),
                },
            );
            if uses_source_admission {
                let same_as_held = version.as_deref() == catalog_versions.get(&site).map(String::as_str)
                    && admission_contract.as_deref() == catalog_admission_contracts.get(&site).map(String::as_str)
                    && catalogs.providers_for(&site).as_deref() == Some(providers.as_slice());
                if same_as_held {
                    crate::metrics::record_peer_catalog(&site, PeerCatalogOutcome::Unchanged);
                    pending_catalogs.remove(&site);
                } else {
                    crate::metrics::record_peer_catalog(&site, PeerCatalogOutcome::Staged);
                    pending_catalogs.insert(
                        site,
                        PendingProviderCatalog {
                            providers,
                            version,
                            admission_contract,
                        },
                    );
                }
            } else {
                catalogs.replace(&site, providers);
                crate::metrics::record_peer_catalog(&site, PeerCatalogOutcome::Replaced);
                match version {
                    Some(version) => catalog_versions.insert(site.clone(), version),
                    None => catalog_versions.remove(&site),
                };
                match admission_contract {
                    Some(contract) => catalog_admission_contracts.insert(site.clone(), contract),
                    None => catalog_admission_contracts.remove(&site),
                };
                pending_catalogs.remove(&site);
            }
        }
        let urls: std::collections::HashMap<String, String> =
            sites.iter().map(|site| (site.name.clone(), site.url.clone())).collect();
        let polled: Vec<String> = sites.into_iter().map(|site| site.name).collect();
        catalog_versions.retain(|site, _| polled.contains(site));
        catalog_admission_contracts.retain(|site, _| polled.contains(site));
        pending_catalogs.retain(|site, _| polled.contains(site));
        self.catalog_versions = catalog_versions;
        self.catalog_admission_contracts = catalog_admission_contracts;
        self.pending_catalogs = pending_catalogs;
        self.ctx
            .peer_providers()
            .retain_sites(|site| polled.iter().any(|polled| polled == site));
        crate::metrics::retain_peers(|site| polled.iter().any(|polled| polled == site));
        self.ctx
            .peer_catch_up()
            .record(&polled, |site| answered.contains_key(site), |site| catalogs.holds(site));
        self.ctx.peer_rounds().record(&polled, SystemTime::now());
        self.misses.record(
            &polled,
            |site| answered.contains_key(site),
            |site| source.failures.of(site) == Some(crate::signals::Unreachable::RoundDeadline),
        );
        self.unanswered = polled
            .iter()
            .filter(|site| !answered.contains_key(*site))
            .cloned()
            .collect();
        if lone_round(self.ctx.membership(), &identities, &local_site) {
            Box::pin(self.report_no_peers(membership_ready)).await;
            return;
        }
        self.written.lone = None;
        Box::pin(self.report_reach((source, &local_site), &polled, &answered, &urls)).await;
        if observe_peer_ages(membership_ready, &mut self.ages, &polled, &answered) {
            Box::pin(write_peer_ages(&self.client, &self.ages, &self.shutdown)).await;
        }
        if membership_ready {
            let ours = self.ctx.membership().as_str();
            self.memberships.observe(&polled, &modes, ours);
            Box::pin(write_peer_memberships(
                &self.client,
                &self.memberships,
                ours,
                &self.shutdown,
            ))
            .await;
        }
    }
}

/// Read the catalogs of `wanted` into `catalogs` within one round, with the version each
/// answer named, or `None` when shutdown stood the reads down.
async fn read_catalogs(
    source: &crate::signals::PollPeers,
    wanted: impl Iterator<Item = &crate::signals::PeerSite>,
    concurrency: usize,
    shutdown: &crate::shutdown::Shutdown,
) -> Option<
    Vec<(
        String,
        Vec<crate::site_providers::WireProvider>,
        Option<String>,
        Option<String>,
    )>,
> {
    let read = std::sync::Mutex::new(Vec::new());
    let reads = futures::stream::iter(wanted).for_each_concurrent(concurrency, |site| async {
        if let Some((providers, version, admission_contract)) = source.fetch_providers(site).await {
            read.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push((
                site.name.clone(),
                providers,
                version,
                admission_contract,
            ));
        } else {
            crate::metrics::record_peer_catalog(&site.name, PeerCatalogOutcome::Failed);
        }
    });
    let finished = tokio::select! {
        biased;
        () = shutdown.triggered() => return None,
        finished = tokio::time::timeout(source.round, reads) => finished,
    };
    if finished.is_err() {
        tracing::debug!("peer catalog reads cut at the round deadline");
    }
    Some(read.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner))
}

/// When the round after one started at `started` begins: `interval` later, jittered, and never
/// in the past, so a round that overran is followed at once and not by a burst.
fn round_after(started: tokio::time::Instant, interval: std::time::Duration) -> tokio::time::Instant {
    (started + crate::enroll::jittered(interval)).max(tokio::time::Instant::now())
}

/// The order a round polls `sites` in.
///
/// One peer that did not answer last round goes first, so a peer cut from a saturated round
/// always has a way back; then the peers that answered; then the other unanswered peers. Both
/// groups rotate by `turn`, so a round that runs out cuts different peers each time.
fn order_targets(sites: &mut [crate::signals::PeerSite], unanswered: &BTreeSet<String>, turn: usize) {
    for site in sites.iter_mut() {
        site.answering = !unanswered.contains(&site.name);
    }
    sites.sort_by_key(|site| !site.answering);
    let split = sites.partition_point(|site| site.answering);
    let (answering, rest) = sites.split_at_mut(split);
    for group in [&mut *answering, &mut *rest] {
        if !group.is_empty() {
            let len = group.len();
            group.rotate_left(turn % len);
        }
    }
    // The reserved slot: the head of the unanswered group moves ahead of every answering peer.
    if !rest.is_empty() {
        sites
            .get_mut(..=split)
            .into_iter()
            .for_each(|front| front.rotate_right(1));
    }
}

/// Observe a round only if membership converged before its target snapshot, so
/// convergence during collection cannot make an old startup snapshot erase evidence.
fn observe_peer_ages(
    membership_ready: bool,
    ages: &mut crate::peer_ages::PeerAges,
    polled: &[String],
    answered: &BTreeMap<String, usize>,
) -> bool {
    if !membership_ready {
        return false;
    }
    ages.observe(polled, answered);
    true
}

/// Write the `PeerTimeValid` condition on the sole `GridNetwork` when it changed.
///
/// Compared against the live status every round, so a restart, a recreated
/// `GridNetwork` or an edited status is set right on the next round, and nothing
/// is written while the condition already says this.
async fn write_peer_ages(client: &Client, ages: &crate::peer_ages::PeerAges, shutdown: &crate::shutdown::Shutdown) {
    tokio::select! {
        biased;
        () = shutdown.triggered() => {},
        result = tokio::time::timeout(PEER_AGES_WRITE_TIMEOUT, Box::pin(apply_peer_ages(client, ages))) => {
            if result.is_err() {
                tracing::warn!("peer ages condition write timed out; retrying next round");
            }
        },
    }
}

/// Look up the live network and apply its peer-age condition when changed.
async fn apply_peer_ages(client: &Client, ages: &crate::peer_ages::PeerAges) {
    let Some(network) = Box::pin(site_name::network_or_none(client)).await else {
        return;
    };
    let Ok(now) = time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339) else {
        return;
    };
    let Some((name, patch)) = crate::peer_ages::patch(&network, ages, &now) else {
        return;
    };
    let api: Api<GridNetwork> = Api::all(client.clone());
    let params = PatchParams::apply(crate::peer_ages::FIELD_MANAGER).force();
    match Box::pin(api.patch_status(name, &params, &Patch::Apply(patch))).await {
        Ok(_) if ages.rejecting().is_empty() => {
            tracing::info!("relayed signal ages accepted from every polled peer");
        },
        Ok(_) => tracing::warn!(
            peers = ?ages.rejecting(),
            "relayed signal ages rejected from peers; check their clocks"
        ),
        Err(error) => tracing::warn!(%error, "peer ages condition not written; retrying next round"),
    }
}

/// Write the `PeerSignalsReachable` or `PeerCatalogsAccepted` count on the sole `GridNetwork`,
/// bounded and cut short by shutdown.
async fn write_peer_reach(
    client: &Client,
    reach: &crate::peer_reach::PeerReach,
    shutdown: &crate::shutdown::Shutdown,
) -> bool {
    Box::pin(write_network_condition(
        client,
        reach.kind().field_manager,
        |network, now| crate::peer_reach::patch(network, reach, now),
        shutdown,
    ))
    .await
}

/// Whether a `GridNetwork` condition judged as `next` is to be written: it differs from what
/// was `written` last, `None` when that write did not land.
fn write_due<T: PartialEq>(written: Option<&T>, next: &T) -> bool {
    written != Some(next)
}

/// What the `GridNetwork`'s peer conditions were last written from, each `None` until a write
/// lands, so one that failed is written again however the next round judges.
#[derive(Default)]
struct NetworkWritten {
    /// Peers a round had no time for, of how many it polled.
    polls: Option<(usize, usize)>,
    /// `PeerSignalsReachable`'s verdicts.
    reach: Option<crate::peer_reach::PeerReach>,
    /// `PeerCatalogsAccepted`'s verdicts.
    catalogs: Option<crate::peer_reach::PeerReach>,
    /// The `GridNetwork` every peer condition landed `Unknown` on for a round with no peer declared.
    lone: Option<NetworkIdentity>,
}

/// Which `GridNetwork`, at which spec generation, a write was made against.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NetworkIdentity {
    /// The object's UID, new when the network is recreated.
    uid: Option<String>,
    /// The spec generation, bumped by a spec edit.
    generation: Option<i64>,
}

impl NetworkIdentity {
    /// The identity of `network` as read now.
    fn of(network: &GridNetwork) -> Self {
        Self {
            uid: network.metadata.uid.clone(),
            generation: network.metadata.generation,
        }
    }
}

/// Whether a round with nothing to poll still runs: under Local once the peers are read, so
/// endpoint-less peers are reported and a last endpoint's removal is seen. Without that input
/// the round waits.
fn idle_round(membership: Membership, peers_read: bool) -> bool {
    membership == Membership::Local && peers_read
}

/// Whether a round has no peer `GridSite` declared besides this site, under Local membership.
fn lone_round(membership: Membership, identities: &crate::signals::PeerIdentities, local_site: &str) -> bool {
    membership == Membership::Local && identities.peers_besides(local_site) == 0
}

/// Withdraw what a Local run left on the `GridNetwork`, so a site now under Swim is not
/// degraded by it. `true` once every one is gone.
async fn withdraw_network_conditions(client: &Client, shutdown: &crate::shutdown::Shutdown) -> bool {
    use crate::peer_reach::{CATALOGS, PEER_POLLS_COMPLETE, POLLS_FIELD_MANAGER, REACH};
    let mut withdrawn = true;
    for (manager, type_) in [
        (REACH.field_manager, REACH.type_),
        (CATALOGS.field_manager, CATALOGS.type_),
        (POLLS_FIELD_MANAGER, PEER_POLLS_COMPLETE),
    ] {
        withdrawn &= Box::pin(write_network_condition(
            client,
            manager,
            |network, _| crate::peer_reach::withdrawal(network, type_),
            shutdown,
        ))
        .await;
    }
    withdrawn
}

/// Write `PeerPollsComplete` after a round that had no time for `skipped` of its `judged` peers,
/// `true` once written.
async fn write_peer_polls(
    client: &Client,
    (skipped, judged): (usize, usize),
    shutdown: &crate::shutdown::Shutdown,
) -> bool {
    Box::pin(write_network_condition(
        client,
        crate::peer_reach::POLLS_FIELD_MANAGER,
        |network, now| {
            crate::peer_reach::network_patch(network, |current| {
                crate::peer_reach::polls_condition(current, (skipped, judged), now)
            })
        },
        shutdown,
    ))
    .await
}

/// Apply the condition `build` makes for the sole `GridNetwork` under `manager`, bounded and
/// stood down by shutdown. `true` when it landed or the live status already says it.
async fn write_network_condition<Build>(
    client: &Client,
    manager: &str,
    build: Build,
    shutdown: &crate::shutdown::Shutdown,
) -> bool
where
    Build: for<'network> FnOnce(&'network GridNetwork, &str) -> Option<(&'network str, serde_json::Value)> + Send,
{
    let apply = async {
        let Some(network) = Box::pin(site_name::network_or_none(client)).await else {
            return false;
        };
        let Ok(now) = time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339) else {
            return false;
        };
        let Some((name, patch)) = build(&network, &now) else {
            return true;
        };
        let api: Api<GridNetwork> = Api::all(client.clone());
        let params = PatchParams::apply(manager).force();
        Box::pin(api.patch_status(name, &params, &Patch::Apply(patch)))
            .await
            .inspect_err(|error| tracing::warn!(%error, manager, "peer condition not written; retrying next round"))
            .is_ok()
    };
    tokio::select! {
        biased;
        () = shutdown.triggered() => false,
        result = tokio::time::timeout(PEER_AGES_WRITE_TIMEOUT, apply) => result.unwrap_or_else(|_elapsed| {
            tracing::warn!(manager, "peer condition write timed out; retrying next round");
            false
        }),
    }
}

/// Write each `GridSite`'s condition for every one of `judged`, against the live objects,
/// bounded and cut short by shutdown. `true` when every write landed.
async fn write_site_conditions(
    client: &Client,
    judged: &[crate::peer_reach::PeerReach],
    shutdown: &crate::shutdown::Shutdown,
) -> bool {
    tokio::select! {
        biased;
        () = shutdown.triggered() => false,
        result = tokio::time::timeout(PEER_AGES_WRITE_TIMEOUT, Box::pin(apply_site_conditions(client, judged))) => {
            result.unwrap_or_else(|_| {
                tracing::warn!("peer GridSite condition writes timed out; retrying next round");
                false
            })
        },
    }
}

/// List the `GridSite` objects and apply each condition of `judged` that differs; `true` when
/// every write landed.
async fn apply_site_conditions(client: &Client, judged: &[crate::peer_reach::PeerReach]) -> bool {
    let api: Api<crate::crd::grid_site::GridSite> = Api::all(client.clone());
    let sites = match Box::pin(api.list(&kube::api::ListParams::default())).await {
        Ok(sites) => sites,
        Err(error) => {
            tracing::warn!(%error, "peer GridSites not listed; their conditions retry next round");
            return false;
        },
    };
    let Ok(now) = time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339) else {
        return false;
    };
    let mut landed = true;
    for site in &sites.items {
        for reach in judged {
            let Some((name, patch)) = reach.site_patch(site, &now) else {
                continue;
            };
            let params = PatchParams::apply(reach.kind().field_manager).force();
            if let Err(error) = Box::pin(api.patch_status(name, &params, &Patch::Apply(patch))).await {
                tracing::warn!(%error, site = name, "peer GridSite condition not written; retrying next round");
                landed = false;
            }
        }
    }
    landed
}

/// Write the `PeerMembership` condition on the sole `GridNetwork` when it changed.
async fn write_peer_memberships(
    client: &Client,
    memberships: &crate::peer_membership::PeerMemberships,
    ours: &str,
    shutdown: &crate::shutdown::Shutdown,
) {
    let apply = async {
        let Some(network) = Box::pin(site_name::network_or_none(client)).await else {
            return;
        };
        let Ok(now) = time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339) else {
            return;
        };
        let Some((name, patch)) = crate::peer_membership::patch(&network, memberships, ours, &now) else {
            return;
        };
        let api: Api<GridNetwork> = Api::all(client.clone());
        let params = PatchParams::apply(crate::peer_membership::FIELD_MANAGER).force();
        match Box::pin(api.patch_status(name, &params, &Patch::Apply(patch))).await {
            Ok(_) if memberships.mismatched().is_empty() => {},
            Ok(_) => tracing::warn!(peers = ?memberships.mismatched(), ours, "peers run a different membership mode"),
            Err(error) => tracing::warn!(%error, "peer membership condition not written; retrying next round"),
        }
    };
    tokio::select! {
        biased;
        () = shutdown.triggered() => {},
        result = tokio::time::timeout(PEER_AGES_WRITE_TIMEOUT, apply) => {
            if result.is_err() {
                tracing::warn!("peer membership condition write timed out; retrying next round");
            }
        },
    }
}

/// What one round polls, from the local `GridSite` objects and, when readable, gossip.
struct Targeting<'round> {
    /// Who may be polled, and where each is declared.
    identities: &'round crate::signals::PeerIdentities,
    /// How peers are authorized.
    trust: crate::signals::PeerTrustMode,
    /// Whether gossip is encrypted, which SPIFFE trust needs before reading it.
    encrypted: bool,
    /// This site, never polled.
    local_site: &'round str,
}

impl Targeting<'_> {
    /// Whether `site` is one this site would name under its trust.
    fn named(&self, site: &str) -> bool {
        if self.trust == crate::signals::PeerTrustMode::Pin {
            !self.identities.refuses(site)
        } else {
            self.identities.labels_for(site).is_some()
        }
    }

    /// Peers this site would name, `None` when there is none to poll.
    ///
    /// Gossiped peers first: every member whatever its SWIM state at the signals address it
    /// gossiped, then each peer SWIM no longer lists at the address it was last polled at while
    /// its `GridSite` still names it, so polling never waits on gossip. Gossip is not read in
    /// SPIFFE mode while plaintext. A `GridSite` that declares a signals endpoint is then polled
    /// there, without SWIM and over any gossiped address.
    fn targets(
        &self,
        snapshot: Option<&crate::swim::MembershipSnapshot>,
        remembered: &mut BTreeMap<String, crate::signals::PeerSite>,
    ) -> Option<Vec<crate::signals::PeerSite>> {
        let pinned = self.trust == crate::signals::PeerTrustMode::Pin;
        if !pinned && !self.encrypted {
            tracing::debug!("SPIFFE peer polling ignores plaintext gossip");
        }
        let gossiped = snapshot.filter(|_| pinned || self.encrypted);
        let mut targets = BTreeMap::new();
        if let Some(members) = gossiped {
            self.gossiped(members, remembered, &mut targets);
        }
        for (name, declared) in self.identities.declared_endpoints() {
            if name == self.local_site || !self.named(&name) {
                continue;
            }
            if let Some(site) = declared.peer_site(name) {
                targets.insert(site.name.clone(), site);
            }
        }
        if gossiped.is_none() && targets.is_empty() {
            return None;
        }
        let mut sites: Vec<_> = targets.into_values().collect();
        if pinned {
            for site in &mut sites {
                site.pins = self.identities.pins_for(&site.name);
            }
        }
        Some(sites)
    }

    /// The gossiped peers into `targets`, each remembered where it was last polled.
    fn gossiped(
        &self,
        members: &crate::swim::MembershipSnapshot,
        remembered: &mut BTreeMap<String, crate::signals::PeerSite>,
        targets: &mut BTreeMap<String, crate::signals::PeerSite>,
    ) {
        let listed = members
            .members
            .iter()
            .filter(|m| m.signals_address.is_some() && self.named(&m.site_id));
        let sites = crate::signals::peer_sites(listed, self.local_site, "https", 0);
        remembered.retain(|site, _| self.named(site));
        for site in sites {
            remembered.insert(site.name.clone(), site);
        }
        targets.extend(remembered.iter().map(|(name, site)| (name.clone(), site.clone())));
    }
}

/// Build the peer poller source from verified TLS material, or `None` when absent.
async fn peer_source(
    client: &Client,
    shutdown: crate::shutdown::Shutdown,
    (trust, local_site): (crate::signals::PeerTrustMode, String),
    settings: &crate::cli::SignalsArgs,
) -> Option<crate::signals::PollPeers> {
    let tls = peer_tls(client).await?;
    Some(crate::signals::PollPeers {
        timeout: std::time::Duration::from_secs(settings.peer_timeout_secs),
        tls: Some(tls),
        collect: settings.peer_collect(),
        concurrency: settings.peer_concurrency,
        attempts: settings.peer_attempts,
        backoff: std::time::Duration::from_millis(settings.peer_backoff_ms),
        budget: std::time::Duration::from_secs(settings.peer_budget_secs),
        round: std::time::Duration::from_secs(settings.peer_interval_secs),
        slow_after: std::time::Duration::from_millis(settings.peer_slow_ms),
        shutdown,
        trust,
        transports: crate::signals::PeerTransports::default(),
        slots: crate::signals::PeerSlots::default(),
        failures: crate::signals::PeerFailures::default(),
        local_site,
    })
}

/// Client TLS for peer polling, or `None` when unconfigured or unreadable.
///
/// Fails closed: configured-but-unreadable material returns `None` so the
/// poller idles rather than dialing peers in plaintext.
async fn peer_tls(client: &Client) -> Option<Arc<crate::signals::PeerTlsMaterial>> {
    let networks: Api<GridNetwork> = Api::all(client.clone());
    let list = networks.list(&kube::api::ListParams::default()).await.ok()?;
    let network = list.items.into_iter().next()?;
    match grid_network::peer_tls_config(&network, client).await {
        Ok(Some(material)) => Some(material),
        Ok(None) => {
            tracing::info!("peer signals: no TLS configured; peers not polled");
            None
        },
        Err(error) => {
            tracing::warn!(%error, "peer signals TLS configured but unavailable; not polling (fail closed)");
            None
        },
    }
}

/// Refresh the receiver's one selected network without losing it to transient API failure.
async fn selected_peer_network(client: &Client, selected: &mut Option<String>) -> Option<String> {
    if let Ok(Ok(network)) =
        tokio::time::timeout(PEER_AGES_WRITE_TIMEOUT, Box::pin(site_name::sole_network(client))).await
    {
        *selected = network.and_then(|network| network.metadata.name);
    }
    selected.clone()
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::expect_used, reason = "tests")]
mod tests {
    use clap::Parser as _;

    use super::*;
    use crate::{
        cli::Cli,
        crd::{grid_network::SignalMode, inference_provider::ConditionStatus},
    };

    fn network_modes_client(spec: Option<serde_json::Value>) -> Client {
        let items: Vec<_> = spec
            .into_iter()
            .map(|spec| {
                serde_json::json!({
                    "apiVersion": "grid.praxis.fast/v1alpha1", "kind": "GridNetwork",
                    "metadata": {"name": "grid"}, "spec": spec
                })
            })
            .collect();
        let body = serde_json::json!({
            "apiVersion": "grid.praxis.fast/v1alpha1", "kind": "GridNetworkList",
            "metadata": {}, "items": items
        })
        .to_string();
        Client::new(
            tower::service_fn(move |_request: http::Request<kube::client::Body>| {
                let body = body.clone();
                async move { Ok::<_, std::convert::Infallible>(http::Response::new(axum::body::Body::from(body))) }
            }),
            "default",
        )
    }

    fn gpu() -> BTreeMap<String, String> {
        BTreeMap::from([("tier".to_owned(), "gpu".to_owned())])
    }
    #[tokio::test]
    async fn peer_age_observation_waits_for_membership_release() {
        let client = stalled_peer_ages_client(false, Arc::new(std::sync::atomic::AtomicUsize::new(0)));
        let ctx = OperatorCtx::new(client, None, SignalMode::Poll).hold_membership();
        let mut ages = crate::peer_ages::PeerAges::default();
        ages.observe(&["east".to_owned()], &BTreeMap::from([("east".to_owned(), 1)]));
        let previous = ages.clone();
        let live = ages
            .condition(&[], "t0", Some(1))
            .expect("rejection recorded before convergence");
        let held_round = ctx.membership_hold().is_none();
        ctx.release_membership();
        assert!(
            !observe_peer_ages(held_round, &mut ages, &[], &BTreeMap::new()),
            "release during collection must not make a held startup snapshot publishable"
        );
        assert_eq!(ages, previous, "the membership hold must prevent evidence pruning");
        let ready_round = ctx.membership_hold().is_none();
        assert!(
            observe_peer_ages(ready_round, &mut ages, &[], &BTreeMap::new()),
            "the following converged round enables observation and publication"
        );
        assert_eq!(
            ages.condition(std::slice::from_ref(&live), "t1", Some(1))
                .map(|condition| condition.status),
            Some(ConditionStatus::True),
            "a genuinely empty snapshot after convergence clears rejection"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn peer_age_publication_bounds_stalled_lookups_and_patches() {
        for stall_patch in [false, true] {
            let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let client = stalled_peer_ages_client(stall_patch, Arc::clone(&requests));
            let ages = crate::peer_ages::PeerAges::default();
            let shutdown = crate::shutdown::Shutdown::never();
            let start = tokio::time::Instant::now();
            let completed = tokio::time::timeout(
                PEER_AGES_WRITE_TIMEOUT.saturating_add(std::time::Duration::from_secs(1)),
                write_peer_ages(&client, &ages, &shutdown),
            )
            .await;
            assert!(completed.is_ok(), "a stalled API must release the peer polling round");
            assert_eq!(
                start.elapsed(),
                PEER_AGES_WRITE_TIMEOUT,
                "one budget covers lookup and patch"
            );
            assert_eq!(
                requests.load(std::sync::atomic::Ordering::SeqCst),
                if stall_patch { 2 } else { 1 },
                "the test must reach the intended stalled request"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_cancels_peer_age_publication_during_lookup_or_patch() {
        for stall_patch in [false, true] {
            let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let client = stalled_peer_ages_client(stall_patch, Arc::clone(&requests));
            let ages = crate::peer_ages::PeerAges::default();
            let (trigger, shutdown) = crate::shutdown::Trigger::new();
            let writing = tokio::spawn(async move { write_peer_ages(&client, &ages, &shutdown).await });
            let expected_requests = if stall_patch { 2 } else { 1 };
            wait_for_peer_age_requests(&requests, expected_requests).await;
            let start = tokio::time::Instant::now();
            trigger.trigger();
            assert!(
                writing.await.is_ok(),
                "a stalled diagnostic must not hold termination open"
            );
            assert_eq!(
                start.elapsed(),
                std::time::Duration::ZERO,
                "shutdown must beat the deadline"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_already_triggered_shutdown_skips_peer_age_publication() {
        let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let client = stalled_peer_ages_client(false, Arc::clone(&requests));
        let ages = crate::peer_ages::PeerAges::default();
        let (trigger, shutdown) = crate::shutdown::Trigger::new();
        trigger.trigger();
        write_peer_ages(&client, &ages, &shutdown).await;
        assert_eq!(
            requests.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "shutdown must not start a diagnostic request"
        );
    }

    /// A caller is scoped from its certificate, and nothing is trusted for
    /// presenting nothing: only this site's own certificate earns `Local`, and
    /// a missing or undeclared certificate is served nothing.
    /// After a renewal the co-located gateway stays Local on either leaf until it reloads.
    #[tokio::test]
    async fn ranked_receiver_selects_its_network_without_a_local_publisher() {
        let client = network_modes_client(Some(serde_json::json!({
            "membership": {"mode": "Swim"}, "signalTransport": {"mode": "poll"}
        })));
        let ctx = OperatorCtx::new(client.clone(), None, SignalMode::Poll);
        assert!(ctx.publisher().is_none());
        assert!(ctx.signal_network_name().is_none());
        let mut selected = None;
        assert_eq!(
            selected_peer_network(&client, &mut selected).await.as_deref(),
            Some("grid")
        );
        assert_eq!(selected.as_deref(), Some("grid"));
        let missing = network_modes_client(None);
        assert!(selected_peer_network(&missing, &mut selected).await.is_none());
        assert!(selected.is_none(), "a successful deletion clears the previous network");
        selected = Some("previous-grid".to_owned());
        assert_eq!(
            selected_peer_network(&client, &mut selected).await.as_deref(),
            Some("grid")
        );
        assert_eq!(
            selected.as_deref(),
            Some("grid"),
            "a successful lookup replaces the old network"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn ranked_receiver_network_lookup_is_bounded_when_the_api_stalls() {
        let client = Client::new(
            tower::service_fn(|_request: http::Request<kube::client::Body>| async {
                std::future::pending::<Result<http::Response<axum::body::Body>, std::convert::Infallible>>().await
            }),
            "default",
        );
        for previous in [None, Some("grid".to_owned())] {
            let mut selected = previous.clone();
            let started = tokio::time::Instant::now();
            assert_eq!(selected_peer_network(&client, &mut selected).await, previous);
            assert_eq!(selected, previous, "a timeout retains only previously known selection");
            assert_eq!(started.elapsed(), PEER_AGES_WRITE_TIMEOUT);
        }
    }

    #[tokio::test]
    async fn ranked_receiver_network_lookup_retains_selection_on_api_error() {
        let client = Client::new(
            tower::service_fn(|_request: http::Request<kube::client::Body>| async {
                Err::<http::Response<axum::body::Body>, _>(std::io::Error::other("injected API failure"))
            }),
            "default",
        );
        for previous in [None, Some("grid".to_owned())] {
            let mut selected = previous.clone();
            assert_eq!(selected_peer_network(&client, &mut selected).await, previous);
            assert_eq!(
                selected, previous,
                "an API error retains only previously known selection"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn rounds_are_spread_apart_and_an_overrun_round_is_followed_at_once() {
        let interval = std::time::Duration::from_secs(10);
        let started = tokio::time::Instant::now();
        let next = round_after(started, interval);
        assert!(
            (interval..=interval + interval / 10).contains(&(next - started)),
            "an interval later, spread by up to a tenth: {:?}",
            next - started
        );
        tokio::time::advance(interval * 3).await;
        assert_eq!(
            round_after(started, interval),
            tokio::time::Instant::now(),
            "a round that overran is followed now, not by the rounds it missed"
        );
    }

    #[test]
    fn peers_are_polled_only_when_this_site_would_name_them() {
        let member = |site: &str, endpoint: &str| crate::swim::MemberRecord {
            site_id: site.to_owned(),
            endpoint: endpoint.to_owned(),
            incarnation: 0,
            status: crate::swim::MemberStatus::Alive,
            age_secs: 0,
            gateway_address: None,
            site_cert_pem: None,
            signals_address: Some(endpoint.replace(":7946", ":9443")),
        };
        let snapshot = crate::swim::MembershipSnapshot {
            members: vec![
                member("hub", "10.0.0.1:7946"),
                member("east", "10.0.0.2:7946"),
                member("west", "10.0.0.3:7946"),
                member("stranger", "10.0.0.4:7946"),
                crate::swim::MemberRecord {
                    signals_address: None,
                    ..member("mute", "10.0.0.5:7946")
                },
            ],
        };
        let identities = crate::signals::PeerIdentities::new();
        identities.set(BTreeMap::from([
            (
                "mute".to_owned(),
                crate::signals::PeerRecord {
                    labels: gpu(),
                    pins: vec!["bb".to_owned()],
                    signals: None,
                    sovereignty_zone: None,
                },
            ),
            (
                "east".to_owned(),
                crate::signals::PeerRecord {
                    labels: gpu(),
                    pins: vec!["aa".to_owned()],
                    signals: None,
                    sovereignty_zone: None,
                },
            ),
            (
                "west".to_owned(),
                crate::signals::PeerRecord {
                    labels: gpu(),
                    pins: Vec::new(),
                    signals: None,
                    sovereignty_zone: None,
                },
            ),
        ]));
        let names = |trust, encrypted| {
            Targeting {
                identities: &identities,
                trust,
                encrypted,
                local_site: "hub",
            }
            .targets(Some(&snapshot), &mut BTreeMap::new())
            .map(|sites| sites.into_iter().map(|site| site.name).collect::<Vec<_>>())
        };
        let (pin, spiffe) = (
            crate::signals::PeerTrustMode::Pin,
            crate::signals::PeerTrustMode::Spiffe,
        );
        assert_eq!(
            names(pin, false),
            Some(vec!["east".to_owned()]),
            "pins guard plaintext gossip"
        );
        assert_eq!(names(spiffe, false), None, "SPIFFE waits for encrypted gossip");
        assert_eq!(
            names(spiffe, true),
            Some(vec!["east".to_owned(), "west".to_owned()]),
            "named sites only"
        );
    }

    #[test]
    fn a_declared_endpoint_is_polled_without_gossip_and_over_a_gossiped_address() {
        let declared = |address: &str, server_name: Option<&str>, pins: Vec<String>| crate::signals::PeerRecord {
            labels: BTreeMap::new(),
            pins,
            signals: Some(crate::signals::DeclaredSignals {
                endpoint: crate::signals::SignalsEndpoint::parse(address).expect("endpoint"),
                server_name: server_name.map(str::to_owned),
            }),
            sovereignty_zone: None,
        };
        let pinned = || vec!["aa".to_owned()];
        let identities = crate::signals::PeerIdentities::new();
        identities.set(BTreeMap::from([
            (
                "east".to_owned(),
                declared("router.example.com:443", Some("east-signals.grid.internal"), pinned()),
            ),
            ("west".to_owned(), declared("10.0.0.3:9443", None, pinned())),
            ("hub".to_owned(), declared("10.0.0.1:9443", None, pinned())),
            ("unpinned".to_owned(), declared("10.0.0.4:9443", None, Vec::new())),
        ]));
        let mut remembered = BTreeMap::new();
        let round = |snapshot: Option<&crate::swim::MembershipSnapshot>, memory: &mut BTreeMap<_, _>| {
            Targeting {
                identities: &identities,
                trust: crate::signals::PeerTrustMode::Pin,
                encrypted: false,
                local_site: "hub",
            }
            .targets(snapshot, memory)
            .map(|sites| {
                sites
                    .into_iter()
                    .map(|site| (site.name.clone(), site))
                    .collect::<BTreeMap<_, _>>()
            })
        };
        let sites = round(None, &mut remembered).expect("declared peers are polled without SWIM");
        assert_eq!(
            sites.keys().collect::<Vec<_>>(),
            ["east", "west"],
            "not this site, not an unpinned one"
        );
        let east = sites.get("east").expect("east");
        assert_eq!(east.url, "https://east-signals.grid.internal:443/v1/site/signals");
        assert_eq!(east.alias(), Some(("east-signals.grid.internal", "router.example.com")));
        assert_eq!(east.pins, pinned());
        let west = sites.get("west").expect("west");
        assert_eq!(west.url, "https://10.0.0.3:9443/v1/site/signals");
        assert_eq!(west.alias(), None);

        let snapshot = crate::swim::MembershipSnapshot {
            members: vec![crate::swim::MemberRecord {
                site_id: "west".to_owned(),
                endpoint: "10.0.0.9:7946".to_owned(),
                incarnation: 0,
                status: crate::swim::MemberStatus::Alive,
                age_secs: 0,
                gateway_address: None,
                site_cert_pem: None,
                signals_address: Some("10.0.0.9:9443".to_owned()),
            }],
        };
        let with_gossip = round(Some(&snapshot), &mut remembered).expect("peers");
        assert_eq!(
            with_gossip.get("west").map(|site| site.url.as_str()),
            Some("https://10.0.0.3:9443/v1/site/signals"),
            "a declared address wins over a gossiped one"
        );

        // SPIFFE trust waits for encrypted gossip before reading gossiped addresses; a declared
        // address is admitted by the local object, so it is polled over plaintext gossip or none.
        let spiffe = Targeting {
            identities: &identities,
            trust: crate::signals::PeerTrustMode::Spiffe,
            encrypted: false,
            local_site: "hub",
        };
        let declared_only = spiffe
            .targets(Some(&snapshot), &mut BTreeMap::new())
            .expect("declared peers are polled under SPIFFE without encrypted gossip");
        assert_eq!(
            declared_only.iter().map(|site| site.name.as_str()).collect::<Vec<_>>(),
            ["east", "unpinned", "west"],
            "every declared peer with a record, pins or not, and nothing from gossip"
        );

        identities.set(BTreeMap::new());
        assert!(
            round(None, &mut remembered).is_none(),
            "nothing declared and no gossip is nothing to poll"
        );
    }

    #[test]
    fn a_failed_network_write_is_retried_though_the_next_round_judges_the_same() {
        assert!(write_due(None, &1), "the last write did not land");
        assert!(write_due(Some(&1), &2), "the verdict changed");
        assert!(!write_due(Some(&1), &1), "unchanged and written");
    }

    #[test]
    fn report_no_peers_dispatches_on_local_membership_without_declared_peers() {
        use crate::signals::{PeerIdentities, PeerRecord};
        let dispatches = lone_round;

        let identities = PeerIdentities::new();
        assert!(
            !dispatches(Membership::Swim, &identities, "site-a"),
            "Swim membership never dispatches to report_no_peers"
        );
        assert!(
            dispatches(Membership::Local, &identities, "site-a"),
            "Local with empty store dispatches to report_no_peers"
        );

        identities.set(BTreeMap::from([("site-a".to_owned(), PeerRecord::default())]));
        assert!(
            dispatches(Membership::Local, &identities, "site-a"),
            "Local with only own record dispatches to report_no_peers"
        );

        identities.set(BTreeMap::from([
            ("site-a".to_owned(), PeerRecord::default()),
            ("site-b".to_owned(), PeerRecord::default()),
        ]));
        assert!(
            !dispatches(Membership::Local, &identities, "site-a"),
            "Local with a declared peer does not dispatch to report_no_peers"
        );
    }

    #[tokio::test]
    async fn report_no_peers_writes_unknown_conditions_then_is_idempotent() {
        use std::sync::{
            Arc as StdArc,
            atomic::{AtomicI64, AtomicUsize, Ordering},
        };

        use crate::peer_reach::CATALOGS;

        let writes = StdArc::new(AtomicUsize::new(0));
        let generation = StdArc::new(AtomicI64::new(1));
        let w = StdArc::clone(&writes);
        let g = StdArc::clone(&generation);
        let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
            let w = StdArc::clone(&w);
            let g = StdArc::clone(&g);
            async move {
                let network = serde_json::json!({
                    "apiVersion": "grid.praxis.fast/v1alpha1",
                    "kind": "GridNetwork",
                    "metadata": {"name": "grid", "uid": "grid-uid", "generation": g.load(Ordering::SeqCst)},
                    "spec": {"seeds": []}
                });
                let body = if request.method() == http::Method::GET {
                    serde_json::json!({
                        "apiVersion": "grid.praxis.fast/v1alpha1",
                        "kind": "GridNetworkList",
                        "metadata": {}, "items": [network]
                    })
                } else {
                    w.fetch_add(1, Ordering::SeqCst);
                    network
                };
                Ok::<_, std::convert::Infallible>(http::Response::new(axum::body::Body::from(body.to_string())))
            }
        });
        let client = Client::new(service, "default");
        let shutdown = crate::shutdown::Shutdown::never();
        let ctx = Arc::new(OperatorCtx::new(client.clone(), None, SignalMode::Poll));
        let settings = Cli::try_parse_from(["operator"]).expect("default CLI settings").signals;

        let mut poller = PeerPoller {
            ctx,
            swim: None,
            client,
            settings,
            shutdown,
            ages: crate::peer_ages::PeerAges::default(),
            memberships: crate::peer_membership::PeerMemberships::default(),
            reach: crate::peer_reach::PeerReach::default(),
            misses: crate::peer_reach::Misses::default(),
            written: NetworkWritten::default(),
            catalogs: crate::peer_reach::PeerReach::none(&CATALOGS),
            sites_written: false,
            catalog_versions: std::collections::HashMap::default(),
            catalog_admission_contracts: std::collections::HashMap::default(),
            pending_catalogs: std::collections::HashMap::default(),
            selected_network: None,
            remembered: BTreeMap::default(),
            unanswered: BTreeSet::default(),
            turn: 0,
        };

        poller.report_no_peers(true).await;
        assert_eq!(
            writes.load(Ordering::SeqCst),
            5,
            "five conditions written for membership_ready=true"
        );
        assert!(
            poller.written.lone.is_some(),
            "lone identity set after successful write"
        );

        poller.report_no_peers(true).await;
        assert_eq!(
            writes.load(Ordering::SeqCst),
            5,
            "lone guard suppresses redundant writes"
        );

        generation.store(2, Ordering::SeqCst);
        poller.report_no_peers(true).await;
        assert_eq!(
            writes.load(Ordering::SeqCst),
            5 + 5,
            "a spec edit rewrites the conditions at the new generation"
        );

        poller.written.lone = None;
        poller.report_no_peers(false).await;
        assert_eq!(
            writes.load(Ordering::SeqCst),
            5 + 5 + 3,
            "three conditions written when membership not ready"
        );
        assert!(
            poller.written.lone.is_none(),
            "lone not set when membership write was excluded"
        );
    }

    #[test]
    fn a_local_round_with_only_endpoint_less_peers_still_reports_them() {
        let identities = crate::signals::PeerIdentities::new();
        identities.set(BTreeMap::from([(
            "east".to_owned(),
            crate::signals::PeerRecord::default(),
        )]));
        let targets = Targeting {
            identities: &identities,
            trust: crate::signals::PeerTrustMode::Spiffe,
            encrypted: true,
            local_site: "hub",
        }
        .targets(None, &mut BTreeMap::new());
        assert!(targets.is_none(), "nothing to poll");
        assert!(
            idle_round(Membership::Local, identities.loaded()),
            "yet the round runs, so east reads EgressOnly and a removed endpoint is cleared"
        );
        assert!(
            !idle_round(Membership::Local, crate::signals::PeerIdentities::new().loaded()),
            "before the peers are read, the round waits for them"
        );
        assert!(
            !idle_round(Membership::Swim, true),
            "under Swim gossip drives the round"
        );
    }

    #[test]
    fn this_site_never_polls_itself_though_its_own_grid_site_declares_an_endpoint() {
        let declared = |host: &str| crate::signals::PeerRecord {
            labels: BTreeMap::new(),
            pins: vec!["aa".to_owned()],
            signals: crate::signals::SignalsEndpoint::parse(&format!("{host}:9443")).map(|endpoint| {
                crate::signals::DeclaredSignals {
                    endpoint,
                    server_name: None,
                }
            }),
            sovereignty_zone: None,
        };
        let identities = crate::signals::PeerIdentities::new();
        identities.set(BTreeMap::from([
            ("hub".to_owned(), declared("hub.example.com")),
            ("east".to_owned(), declared("east.example.com")),
        ]));
        let gossip = |site: &str| crate::swim::MemberRecord {
            site_id: site.to_owned(),
            endpoint: format!("{site}.example.com:7946"),
            incarnation: 0,
            status: crate::swim::MemberStatus::Alive,
            age_secs: 0,
            gateway_address: None,
            site_cert_pem: None,
            signals_address: Some(format!("{site}.example.com:9443")),
        };
        let snapshot = crate::swim::MembershipSnapshot {
            members: vec![gossip("hub"), gossip("east")],
        };
        let polled: Vec<String> = Targeting {
            identities: &identities,
            trust: crate::signals::PeerTrustMode::Pin,
            encrypted: false,
            local_site: "hub",
        }
        .targets(Some(&snapshot), &mut BTreeMap::new())
        .unwrap_or_default()
        .into_iter()
        .map(|site| site.name)
        .collect();
        assert_eq!(polled, ["east"], "declared and gossiped alike, the own site is skipped");
    }

    #[test]
    fn a_peer_swim_lost_is_still_polled_while_its_grid_site_names_it() {
        let member = |site: &str, endpoint: &str, status| crate::swim::MemberRecord {
            site_id: site.to_owned(),
            endpoint: endpoint.to_owned(),
            incarnation: 0,
            status,
            age_secs: 0,
            gateway_address: None,
            site_cert_pem: None,
            signals_address: Some(endpoint.replace(":7946", ":9443")),
        };
        let alive = || member("east", "10.0.0.2:7946", crate::swim::MemberStatus::Alive);
        let dead = || member("west", "10.0.0.3:7946", crate::swim::MemberStatus::Dead);
        let record = || crate::signals::PeerRecord {
            labels: BTreeMap::new(),
            pins: vec!["aa".to_owned()],
            signals: None,
            sovereignty_zone: None,
        };
        let identities = crate::signals::PeerIdentities::new();
        identities.set(BTreeMap::from([
            ("east".to_owned(), record()),
            ("west".to_owned(), record()),
        ]));
        let mut remembered = BTreeMap::new();
        let mut round = |members| {
            let snapshot = crate::swim::MembershipSnapshot { members };
            Targeting {
                identities: &identities,
                trust: crate::signals::PeerTrustMode::Pin,
                encrypted: false,
                local_site: "hub",
            }
            .targets(Some(&snapshot), &mut remembered)
            .unwrap_or_default()
            .into_iter()
            .map(|site| (site.name, site.url))
            .collect::<Vec<_>>()
        };
        let east = ("east".to_owned(), "https://10.0.0.2:9443/v1/site/signals".to_owned());
        let west = ("west".to_owned(), "https://10.0.0.3:9443/v1/site/signals".to_owned());

        assert_eq!(
            round(vec![dead(), alive()]),
            [east.clone(), west.clone()],
            "a dead member is polled"
        );
        assert_eq!(
            round(vec![alive()]),
            [east.clone(), west],
            "a member SWIM dropped is polled where it last was"
        );
        identities.set(BTreeMap::from([("east".to_owned(), record())]));
        assert_eq!(
            round(vec![alive()]),
            [east],
            "a site whose GridSite is gone is forgotten"
        );
    }

    #[test]
    fn one_peer_that_did_not_answer_leads_each_round_in_turn() {
        let site = |name: &str| crate::signals::PeerSite {
            name: name.to_owned(),
            url: format!("https://{name}:9443/v1/site/signals"),
            pins: Vec::new(),
            answering: true,
            alias: None,
        };
        let unanswered: BTreeSet<String> = ["a", "b", "c"].iter().map(|name| (*name).to_owned()).collect();
        let order = |turn| {
            let mut sites: Vec<_> = ["a", "b", "c", "x", "y"].iter().map(|name| site(name)).collect();
            order_targets(&mut sites, &unanswered, turn);
            sites.into_iter().map(|target| target.name).collect::<Vec<_>>()
        };
        assert_eq!(order(0), ["a", "x", "y", "b", "c"]);
        assert_eq!(order(1), ["b", "y", "x", "c", "a"]);
        assert_eq!(order(2), ["c", "x", "y", "a", "b"]);
    }

    #[test]
    fn a_round_too_small_for_every_peer_still_reaches_each_in_turn() {
        // Four peers that each fill a slot, a round with room for two: whoever is dialled answers.
        let names = ["a", "b", "c", "d"];
        let mut unanswered = BTreeSet::new();
        let mut reached = BTreeSet::new();
        for turn in 1..=6 {
            let mut sites: Vec<_> = names
                .iter()
                .map(|name| crate::signals::PeerSite {
                    name: (*name).to_owned(),
                    url: format!("https://{name}:9443/v1/site/signals"),
                    pins: Vec::new(),
                    answering: true,
                    alias: None,
                })
                .collect();
            order_targets(&mut sites, &unanswered, turn);
            let (dialled, cut) = sites.split_at(2);
            reached.extend(dialled.iter().map(|target| target.name.clone()));
            unanswered = cut.iter().map(|target| target.name.clone()).collect();
        }
        assert_eq!(reached.len(), names.len(), "every peer was dialled: {reached:?}");
    }

    /// A listener fixture serving `mesh`'s CA with an east leaf, admitting west.
    async fn wait_for_peer_age_requests(requests: &std::sync::atomic::AtomicUsize, expected: usize) {
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while requests.load(std::sync::atomic::Ordering::SeqCst) < expected {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the intended diagnostic request is reached");
    }

    /// A Kubernetes client whose list or status patch never produces a response.
    fn stalled_peer_ages_client(stall_patch: bool, requests: Arc<std::sync::atomic::AtomicUsize>) -> Client {
        let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
            requests.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move {
                if !stall_patch || request.method() == http::Method::PATCH {
                    std::future::pending::<()>().await;
                }
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                let body = serde_json::json!({
                    "apiVersion": "grid.praxis.fast/v1alpha1",
                    "kind": "GridNetworkList",
                    "items": [{
                        "apiVersion": "grid.praxis.fast/v1alpha1",
                        "kind": "GridNetwork",
                        "metadata": { "name": "grid", "generation": 1 },
                        "spec": { "seeds": [], "gridId": "test-id" }
                    }]
                });
                Ok::<_, std::convert::Infallible>(http::Response::new(axum::body::Body::from(body.to_string())))
            }
        });
        Client::new(service, "default")
    }
}
