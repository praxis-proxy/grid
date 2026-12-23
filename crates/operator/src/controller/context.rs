//! Shared controller context.
//!
//! The [`GridNetwork`] controller's reconcile loop and the operator binary
//! share these types: the process-wide
//! [`OperatorCtx`](crate::controller::context::OperatorCtx), the
//! [`GridModes`](crate::controller::context::GridModes) resolved at startup,
//! the [`Publisher`](crate::controller::context::Publisher) identity, and the
//! [`PeerSettings`](crate::controller::context::PeerSettings) for peer polling.
//! They live apart from the reconcile implementation so
//! extracted controller and binary modules can import them from one stable
//! location.
//!
//! [`GridNetwork`]: crate::crd::grid_network::GridNetwork

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use kube::{Client, runtime::controller::Action};
use tokio::sync::Mutex;

use crate::{
    crd::grid_network::{GridNetwork, MembershipMode, PeerTrustMode, SignalMode},
    readiness,
    resources::{
        provider_admission, provider_metrics,
        serving_config::{self, WriteGate},
    },
    served_models, signals, site_providers,
    swim_runtime::SwimHandle,
};

// ---------------------------------------------------------------------------
// Operator context
// ---------------------------------------------------------------------------

/// Shared context passed to the [`GridNetwork`] controller's reconcile loop.
///
/// Bundles the Kubernetes client with an optional live SWIM handle.
/// When `swim` is `Some`, each reconcile obtains a fresh
/// [`MembershipSnapshot`](crate::swim::MembershipSnapshot) to feed into
/// `determine_phase` and `update_status`. When `swim` is `None`, phase follows the configured
/// membership mode and local identity prerequisites.
#[expect(
    clippy::partial_pub_fields,
    reason = "client is public API; the SWIM handle and caches are reached through methods"
)]
pub struct OperatorCtx {
    /// One provider collection/publication pass at a time, across networks.
    pub(crate) signal_pass: tokio::sync::Semaphore,
    /// Monotonic batch sequence within this process's immutable publisher epoch.
    pub(crate) signal_sequence: std::sync::atomic::AtomicU64,
    /// A superseded publisher never reacquires authority in the same process.
    pub(crate) signal_fenced: std::sync::atomic::AtomicBool,
    /// Publication ordering is scoped to the single supported network.
    pub(crate) signal_network: std::sync::OnceLock<String>,
    /// Kubernetes API client.
    pub client: Client,

    /// The live SWIM runtime once started, empty without a SWIM bind address.
    swim: std::sync::OnceLock<Arc<SwimHandle>>,

    /// Who publishes this site's signals, set once its revision lease is reserved.
    publisher: std::sync::OnceLock<Publisher>,

    /// Cross-reconcile cache of recently-scraped provider metrics.
    ///
    /// Keyed by `(network_name, provider_routing_identity)`.  Each successful
    /// Prometheus scrape updates this cache.  When a subsequent scrape fails
    /// and the provider's `metricsConfig.stale_metrics_seconds` grace period is
    /// configured, the cached sample is used instead of falling back to neutral
    /// scoring immediately.
    ///
    /// The cache is shared across concurrent reconcile invocations via the
    /// wrapping `Arc`; the inner [`Mutex`] ensures safe concurrent access.
    pub(crate) metrics_cache: Mutex<provider_metrics::MetricsCache>,

    /// Stateful admission memory keyed by provider routing identity.
    ///
    /// Admission is evaluated in the control plane and the resulting wire
    /// state is copied into the overlay. It is never consulted by a request.
    pub(crate) admission_memory: Mutex<provider_admission::AdmissionMemory>,

    /// Tracks the seed set announced on the last reconcile per `GridNetwork`.
    ///
    /// Keyed by `GridNetwork` name.  On each reconcile, the new seed set is
    /// compared against the stored set via
    /// [`diff_seed_sets`](crate::controller::grid_network::diff_seed_sets) to log additions
    /// and removals.  Seeds are always announced in full (idempotent); this
    /// state is used only for diagnostics.
    ///
    /// Uses [`std::sync::Mutex`] because seed tracking is updated synchronously
    /// after async DNS resolution and the SWIM channel announcement.
    pub(crate) last_seeds: std::sync::Mutex<HashMap<String, Vec<SocketAddr>>>,

    /// Sites each `GridNetwork`'s serving config last refused, for warning on change.
    pub(crate) refused_sites: serving_config::RefusedSites,

    /// Clusters each gateway's dial file last refused, for warning on change.
    pub(crate) refused_dials: serving_config::RefusedSites,

    /// Who may read the signals endpoint, keyed by presented-cert fingerprint.
    /// Set by reconcile from each `GridSite`'s trust pins.
    pub(crate) peer_identities: signals::PeerIdentities,

    /// Signals polled from peers, keyed by site name. Kept apart from local so a
    /// scoped read returns only what this site observed, never a second-hand copy.
    pub(crate) peers: signals::SignalStore,
    /// When the poller's last round that included each peer ended.
    pub(crate) peer_rounds: signals::PeerRounds,
    /// Latest response-size result of this process's local-gateway relay.
    pub(crate) relay_capacity: signals::RelayCapacity,
    /// Whether each polled peer has caught up since this process started.
    pub(crate) peer_catch_up: signals::CatchUp,
    /// Each peer provider the poller has received load rows for.
    pub(crate) load_heard: signals::LoadHeard,
    /// The provider slots each peer holds, kept across poller rebuilds.
    pub(crate) peer_slots: signals::PeerSlots,

    /// This site's scraped signals, served to gateways and peers.
    pub(crate) signals: signals::SignalStore,

    /// This site's providers, served to peers on the providers path.
    pub(crate) local_providers: site_providers::LocalProviders,
    /// Providers polled from peers, the poll-mode source of remote candidates.
    pub(crate) peer_providers: site_providers::PeerProviders,

    /// Served-model sets discovered from this site's providers.
    pub(crate) served_models: served_models::ServedModelStore,

    /// Each provider's latest scrape, from which its readiness is resolved.
    pub(crate) readiness: readiness::ReadinessStore,

    /// How often the signals loop scrapes providers; a readiness window is at least two.
    pub(crate) scrape_interval: Duration,

    /// How long a published site signal is served before it expires.
    pub(crate) site_signals_ttl: Duration,

    /// Duration of each network's latest provider-scrape pass.
    ///
    /// Used to widen the readiness window when a pass takes longer than one
    /// scrape interval, so healthy providers are not marked stale before the
    /// next pass can refresh them. The measurement covers only that network's
    /// `collect_provider_signals` call; provider listing, peer registration,
    /// and other networks' passes are excluded.
    last_scrape_passes: std::sync::Mutex<HashMap<String, Duration>>,

    /// Signal transport resolved once at startup: gossip or poll.
    ///
    /// Under poll the operator stops carrying metrics in gossip and scoring the
    /// overlay, and the gateway ranks from the signal it pulls instead.
    pub(crate) signal_mode: SignalMode,

    /// Last serving config write per `ConfigMap`, to coalesce membership churn.
    pub(crate) serving_writes: WriteGate,

    /// Peer addressing and trust, resolved once at startup.
    pub(crate) peer_settings: PeerSettings,

    /// Whether membership-derived writes may run, cleared while SWIM converges.
    membership_ready: std::sync::atomic::AtomicBool,

    /// Where the declared peer trust goes, so site identity rotation follows it.
    declared_trust: Option<tokio::sync::watch::Sender<PeerTrustMode>>,

    /// This operator's own settings, which say whether this site enrolls.
    pub(crate) operator_config: crate::operator_config::ConfigWatch,

    /// Where a mode change asks for the graceful restart that applies it.
    mode_restart: Option<tokio::sync::watch::Sender<Option<GridModes>>>,

    /// This site's name, which a certificate the operator issues itself carries.
    pub(crate) site_name: Option<String>,

    /// How this site learns its members.
    membership: crate::cli::Membership,

    /// Membership selected by the install when the network omits its override.
    pub(crate) membership_fallback: MembershipMode,

    /// The last value logged per state, so a pass logs at INFO only what changed.
    pub(crate) logged: ChangeLog,

    /// When this operator started, so discovery never judges a site absent before gossip could vouch for it.
    pub(crate) started: Instant,
}

/// The last value logged per key, so transition messages fire on change rather than every pass.
#[derive(Debug, Default)]
pub(crate) struct ChangeLog(std::sync::Mutex<HashMap<String, String>>);

impl ChangeLog {
    /// Whether `value` differs from the last one recorded for `key`, recording it.
    pub(crate) fn changed(&self, key: &str, value: String) -> bool {
        let mut held = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if held.get(key) == Some(&value) {
            return false;
        }
        held.insert(key.to_owned(), value);
        true
    }

    /// Forget every key under `prefix` not in `keep`, so departed objects do not grow the log.
    pub(crate) fn retain_under(&self, prefix: &str, keep: &std::collections::HashSet<String>) {
        let mut held = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        held.retain(|key, _| !key.starts_with(prefix) || keep.contains(key));
    }
}

/// Send `declared` to `sender`, returning whether it changed, so a repeat wakes nobody.
pub(crate) fn send_declared_trust(sender: &tokio::sync::watch::Sender<PeerTrustMode>, declared: PeerTrustMode) -> bool {
    sender.send_if_modified(|trust| {
        let changed = *trust != declared;
        *trust = declared;
        changed
    })
}

/// Grid-wide modes, fixed for the life of the process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GridModes {
    /// Membership discovery.
    pub membership: MembershipMode,
    /// Signal propagation.
    pub signal: SignalMode,
    /// Peer authorization on the signals path.
    pub trust: PeerTrustMode,
}

impl GridModes {
    /// Without a `GridNetwork`: SPIFFE trust in the Grid CA identity, never an implicit pin.
    pub const WITHOUT_NETWORK: Self = Self {
        membership: MembershipMode::Swim,
        signal: SignalMode::Gossip,
        trust: PeerTrustMode::Spiffe,
    };

    /// The modes to start in with no `GridNetwork` yet: the install's declared modes,
    /// else [`Self::WITHOUT_NETWORK`]. Matching the network the install will create
    /// means a fresh install never restarts once it appears.
    #[must_use]
    pub fn without_network(signal: Option<SignalMode>, trust: Option<PeerTrustMode>) -> Self {
        Self {
            membership: Self::WITHOUT_NETWORK.membership,
            signal: signal.unwrap_or(Self::WITHOUT_NETWORK.signal),
            trust: trust.unwrap_or(Self::WITHOUT_NETWORK.trust),
        }
    }

    /// Select the install's membership before a network overrides it.
    #[must_use]
    pub const fn with_membership(mut self, membership: MembershipMode) -> Self {
        self.membership = membership;
        self
    }

    /// The modes `network` declares, using `membership` when its override is absent.
    #[must_use]
    pub fn of(network: &GridNetwork, membership: MembershipMode) -> Self {
        Self {
            membership: network
                .spec
                .membership
                .as_ref()
                .map_or(membership, |policy| policy.mode),
            signal: network
                .spec
                .signal_transport
                .as_ref()
                .map(|t| t.mode)
                .unwrap_or_default(),
            trust: network.spec.peer_trust.as_ref().map(|t| t.mode).unwrap_or_default(),
        }
    }

    /// Whether the site identity renews: a pinned peer would refuse the renewed leaf.
    #[must_use]
    pub const fn renews(self) -> bool {
        matches!(self.trust, PeerTrustMode::Spiffe)
    }

    /// The modes to restart into when `network` declares other than `self`, the running modes.
    #[must_use]
    pub fn restart_for(self, network: Option<&GridNetwork>, membership_fallback: MembershipMode) -> Option<Self> {
        // Only the poll path reads trust, so a trust change under gossip needs no restart.
        network
            .map(|network| Self::of(network, membership_fallback))
            .filter(|declared| {
                declared.membership != self.membership
                    || declared.signal != self.signal
                    || (declared.signal == SignalMode::Poll && declared.trust != self.trust)
            })
    }
}

/// The site publishing signals, and the immutable node-generation range fencing it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Publisher {
    /// The site the revision lease is reserved for.
    pub site: String,
    /// First and last node generation of the lease.
    pub reservation: (u64, u64),
}

impl Publisher {
    /// The publisher a running SWIM runtime reserved for.
    #[must_use]
    pub fn of(handle: &SwimHandle) -> Self {
        Self {
            site: handle.site_name().to_owned(),
            reservation: handle.publisher_reservation(),
        }
    }
}

/// Peer addressing and trust, resolved once at startup.
#[derive(Clone, Debug)]
pub struct PeerSettings {
    /// This site's own signals endpoint, for its gateway.
    pub local_signals_addr: Option<String>,
    /// How peers prove their identity.
    pub trust: PeerTrustMode,
    /// Port dialed for a peer that gossips no signals endpoint.
    pub peer_port: u16,
    /// Port a declared peer serves signals on at its gateway host. Unset, the gateway's
    /// own port, behind the same router.
    pub signals_port: Option<u16>,
    /// How often this operator polls each peer.
    pub peer_interval: Duration,
    /// The most one peer poll may take, attempts included.
    pub peer_budget: Duration,
}

impl Default for PeerSettings {
    fn default() -> Self {
        Self {
            local_signals_addr: None,
            trust: PeerTrustMode::default(),
            peer_port: signals::DEFAULT_PEER_PORT,
            signals_port: None,
            peer_interval: Duration::from_secs(30),
            peer_budget: Duration::from_secs(10),
        }
    }
}

/// Requeue for a reconcile held while SWIM membership converges.
pub(crate) const MEMBERSHIP_HOLD_REQUEUE: Duration = Duration::from_secs(5);

impl OperatorCtx {
    /// Create a new [`OperatorCtx`] with an empty metrics cache.
    ///
    /// This is the canonical constructor used by the operator binary so that
    /// the internal metrics cache type does not need to be exported from the
    /// library crate.
    pub fn new(client: Client, swim: Option<Arc<SwimHandle>>, signal_mode: SignalMode) -> Self {
        Self {
            client,
            signal_pass: tokio::sync::Semaphore::new(1),
            signal_sequence: std::sync::atomic::AtomicU64::new(0),
            signal_fenced: std::sync::atomic::AtomicBool::new(false),
            signal_network: std::sync::OnceLock::new(),
            publisher: swim
                .as_ref()
                .map(|handle| std::sync::OnceLock::from(Publisher::of(handle)))
                .unwrap_or_default(),
            swim: swim.map(std::sync::OnceLock::from).unwrap_or_default(),
            metrics_cache: Mutex::new(provider_metrics::MetricsCache::new()),
            admission_memory: Mutex::new(provider_admission::AdmissionMemory::default()),
            last_seeds: std::sync::Mutex::new(HashMap::new()),
            refused_sites: std::sync::Mutex::new(HashMap::new()),
            refused_dials: std::sync::Mutex::new(HashMap::new()),
            peer_identities: signals::PeerIdentities::new(),
            peers: signals::SignalStore::new(),
            peer_rounds: signals::PeerRounds::default(),
            relay_capacity: signals::RelayCapacity::default(),
            peer_catch_up: signals::CatchUp::default(),
            load_heard: signals::LoadHeard::default(),
            peer_slots: signals::PeerSlots::default(),
            signals: signals::SignalStore::new(),
            local_providers: site_providers::LocalProviders::default(),
            peer_providers: site_providers::PeerProviders::default(),
            served_models: served_models::ServedModelStore::new(),
            readiness: readiness::ReadinessStore::default(),
            scrape_interval: Duration::ZERO,
            site_signals_ttl: DEFAULT_SITE_SIGNALS_TTL,
            last_scrape_passes: std::sync::Mutex::new(HashMap::new()),
            signal_mode,
            serving_writes: WriteGate::default(),
            peer_settings: PeerSettings::default(),
            membership_ready: std::sync::atomic::AtomicBool::new(true),
            declared_trust: None,
            operator_config: crate::operator_config::ConfigWatch::fixed(crate::operator_config::Snapshot::absent()),
            mode_restart: None,
            site_name: None,
            membership: crate::cli::Membership::Swim,
            membership_fallback: MembershipMode::Swim,
            logged: ChangeLog::default(),
            started: Instant::now(),
        }
    }

    /// Read this operator's own settings from `config`.
    #[must_use]
    pub fn with_operator_config(mut self, config: crate::operator_config::ConfigWatch) -> Self {
        self.operator_config = config;
        self
    }

    /// Send the declared peer trust here whenever a `GridNetwork` changes it.
    #[must_use]
    pub fn with_declared_trust(mut self, declared_trust: tokio::sync::watch::Sender<PeerTrustMode>) -> Self {
        self.declared_trust = Some(declared_trust);
        self
    }

    /// Ask here for a graceful restart when a `GridNetwork` declares modes other than the running ones.
    #[must_use]
    pub fn with_mode_restart(mut self, mode_restart: tokio::sync::watch::Sender<Option<GridModes>>) -> Self {
        self.mode_restart = Some(mode_restart);
        self
    }

    /// Ask for the graceful restart that starts the process in `next`.
    pub(crate) fn owe_restart(&self, next: GridModes) {
        if let Some(sender) = &self.mode_restart {
            sender.send_replace(Some(next));
        } else {
            tracing::warn!(?next, "no restart is wired; the declared modes apply at the next start");
        }
    }

    /// Publish the trust `network` declares, waking its watchers only on a change.
    pub(crate) fn publish_declared_trust(&self, network: &GridNetwork) {
        if let Some(sender) = &self.declared_trust {
            send_declared_trust(sender, GridModes::of(network, self.membership_fallback).trust);
        }
    }

    /// Hold membership-derived writes until [`release_membership`](Self::release_membership).
    #[must_use]
    pub fn hold_membership(self) -> Self {
        self.membership_ready.store(false, std::sync::atomic::Ordering::Release);
        self
    }

    /// Let membership-derived writes run once SWIM has settled and converged.
    pub fn release_membership(&self) {
        self.membership_ready.store(true, std::sync::atomic::Ordering::Release);
    }

    /// The requeue for a reconcile held while membership converges, `None` once released.
    #[must_use]
    pub fn membership_hold(&self) -> Option<Action> {
        (!self.membership_ready.load(std::sync::atomic::Ordering::Acquire))
            .then(|| Action::requeue(MEMBERSHIP_HOLD_REQUEUE))
    }

    /// The SWIM runtime, `None` until it starts or without one.
    #[must_use]
    pub fn swim(&self) -> Option<&Arc<SwimHandle>> {
        self.swim.get()
    }

    /// Install the SWIM runtime once it starts, `false` if one already was.
    pub fn set_swim(&self, handle: Arc<SwimHandle>) -> bool {
        // A publisher reserved without SWIM keeps its fence.
        let _held = self.publisher.set(Publisher::of(&handle));
        self.swim.set(handle).is_ok()
    }

    /// Who publishes this site's signals, `None` until a revision lease is reserved.
    #[must_use]
    pub fn publisher(&self) -> Option<&Publisher> {
        self.publisher.get()
    }

    /// Install the publisher reserved without SWIM, `false` if one already was.
    pub fn set_publisher(&self, publisher: Publisher) -> bool {
        self.publisher.set(publisher).is_ok()
    }

    /// Peer settings resolved at startup.
    #[must_use]
    pub fn peer_settings(&self) -> &PeerSettings {
        &self.peer_settings
    }

    /// Replace the peer settings resolved at startup.
    #[must_use]
    pub fn with_peer_settings(mut self, settings: PeerSettings) -> Self {
        self.peer_settings = settings;
        self
    }

    /// The signal transport this operator runs, fixed for its lifetime.
    #[must_use]
    pub const fn signal_mode(&self) -> SignalMode {
        self.signal_mode
    }

    /// The configured site name, when the install sets a valid one.
    #[must_use]
    pub fn site_name(&self) -> Option<&str> {
        self.site_name.as_deref()
    }

    /// Record how often the signals loop scrapes providers.
    #[must_use]
    pub const fn with_scrape_interval(mut self, interval: Duration) -> Self {
        self.scrape_interval = interval;
        self
    }

    /// Record how long a published site signal is served.
    #[must_use]
    pub const fn with_site_signals_ttl(mut self, ttl: Duration) -> Self {
        self.site_signals_ttl = ttl;
        self
    }

    /// Record how long one network's latest provider-scrape pass took.
    pub(crate) fn record_scrape_pass(&self, network: &str, duration: Duration) {
        let mut passes = self
            .last_scrape_passes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        passes.insert(network.to_owned(), duration);
    }

    /// The latest measured provider-scrape pass for `network`.
    pub(crate) fn last_scrape_pass(&self, network: &str) -> Duration {
        self.last_scrape_passes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(network)
            .copied()
            .unwrap_or(Duration::ZERO)
    }

    /// Learn members the way `membership` says.
    #[must_use]
    pub const fn with_membership(mut self, membership: crate::cli::Membership) -> Self {
        self.membership = membership;
        self.membership_fallback = membership;
        self
    }

    /// Restore the install's membership if the network override is removed.
    #[must_use]
    pub const fn with_membership_fallback(mut self, membership: MembershipMode) -> Self {
        self.membership_fallback = membership;
        self
    }

    /// How this site learns its members.
    #[must_use]
    pub const fn membership(&self) -> crate::cli::Membership {
        self.membership
    }

    /// Name the certificate the operator issues itself after this site, not the network.
    #[must_use]
    pub fn with_site_name(mut self, site_name: Option<String>) -> Self {
        self.site_name = site_name.filter(|name| match certs::validate_site_name(name) {
            Ok(()) => true,
            Err(error) => {
                tracing::warn!(site = %name, %error, "site name is not a valid label; certificates name the network");
                false
            },
        });
        self
    }

    /// A handle to what this site publishes, for the signals listener.
    #[must_use]
    pub fn signals(&self) -> signals::SignalStore {
        self.signals.clone()
    }

    /// A handle to what peers publish, for the signals listener and poller.
    #[must_use]
    pub fn peers(&self) -> signals::SignalStore {
        self.peers.clone()
    }

    /// A handle to this site's providers, for the signals listener.
    #[must_use]
    pub fn local_providers(&self) -> site_providers::LocalProviders {
        self.local_providers.clone()
    }

    /// A handle to the providers polled from peers, for the poller and reconcile.
    #[must_use]
    pub fn peer_providers(&self) -> site_providers::PeerProviders {
        self.peer_providers.clone()
    }

    /// Whether each polled peer has caught up since start, for the poller and the restart hold.
    #[must_use]
    pub fn peer_catch_up(&self) -> signals::CatchUp {
        self.peer_catch_up.clone()
    }

    /// A handle to the poller's rounds, for the poller and this site's own gateway.
    #[must_use]
    pub fn peer_rounds(&self) -> signals::PeerRounds {
        self.peer_rounds.clone()
    }

    /// A handle to the latest local-gateway relay capacity result.
    #[must_use]
    pub fn relay_capacity(&self) -> signals::RelayCapacity {
        self.relay_capacity.clone()
    }

    /// A handle to the peer providers the poller has heard load for.
    #[must_use]
    pub fn load_heard(&self) -> signals::LoadHeard {
        self.load_heard.clone()
    }

    /// A handle to the provider slots each peer holds.
    #[must_use]
    pub fn peer_slots(&self) -> signals::PeerSlots {
        self.peer_slots.clone()
    }

    /// The one network this operator has selected for ordered signal publication, if selected.
    #[must_use]
    pub fn signal_network_name(&self) -> Option<&str> {
        self.signal_network.get().map(String::as_str)
    }

    /// A handle to who may read, for the signals listener and poller.
    #[must_use]
    pub fn peer_identities(&self) -> signals::PeerIdentities {
        self.peer_identities.clone()
    }
}

/// How long a published site signal is served before it expires, by default.
///
/// Several scrape intervals, so a couple of missed scrapes do not erase what is
/// known; absence, not a stale flag, is what tells a reader a writer stopped.
pub const DEFAULT_SITE_SIGNALS_TTL: Duration = Duration::from_secs(30);
