//! Peer transports, polling state, and HTTP mechanics.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex, PoisonError, RwLock},
    time::{Duration, Instant, SystemTime},
};

use futures::StreamExt as _;
use grid_client::RequestOutcome;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

use super::{
    PeerTrustMode,
    admission::{PeerSlots, read_catalog, stamp_origin},
    endpoints::PeerSite,
    parse::{Observation, parse_peer_frame},
    render::reexpress_peer_ages,
};
use crate::{
    metrics_scraper::{MetricsScrapeError, PeerTransport, scrape_peer},
    resources::tls_backend::{self, ClientTlsConfig},
};

/// What bounds one peer request's attempts.
#[derive(Clone, Copy, Debug)]
struct Attempt {
    /// When the request began.
    started: Instant,
    /// The most it may take, attempts included.
    budget: Duration,
    /// Whether its retries count in the peer-poll metrics.
    counted: Counted,
    /// The largest body read.
    max_body: usize,
}

impl Attempt {
    /// A signals poll, counted in the peer-poll metrics.
    const fn signals(started: Instant, budget: Duration) -> Self {
        Self {
            started,
            budget,
            counted: Counted::Yes,
            max_body: crate::metrics_scraper::MAX_RESPONSE_BODY_BYTES,
        }
    }

    /// A catalog read, not counted.
    const fn catalog(started: Instant, budget: Duration) -> Self {
        Self {
            started,
            budget,
            counted: Counted::No,
            max_body: crate::site_providers::MAX_BODY_BYTES,
        }
    }
}

/// Whether a request's retries count in the peer-poll metrics, which track signals only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Counted {
    /// A signals poll.
    Yes,
    /// A catalog read, visible in its log line by path.
    No,
}

/// The most one poll of a peer that did not answer last time may take, attempts included.
pub const UNANSWERED_PEER_BUDGET: Duration = Duration::from_secs(2);

/// Everything outside the RFC 3986 unreserved set is escaped in a query value.
const QUERY_VALUE: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');

/// Classify a scrape failure.
fn classify(error: &MetricsScrapeError) -> RequestOutcome {
    match error {
        MetricsScrapeError::Timeout(_) => RequestOutcome::Timeout,
        MetricsScrapeError::NonOkStatus { status, .. } => {
            match http::StatusCode::from_u16(*status).map(grid_client::from_status) {
                // A 2xx carried in an error means the scrape failed while the
                // status said it worked, so nothing was answered.
                Ok(RequestOutcome::Ok) | Err(_) => RequestOutcome::Transport,
                Ok(outcome) => outcome,
            }
        },
        MetricsScrapeError::Encoding(_) | MetricsScrapeError::InvalidAdmissionContract => RequestOutcome::Encoding,
        MetricsScrapeError::BodyTooLarge(_) => RequestOutcome::Transport,
        MetricsScrapeError::InvalidUrl(_)
        | MetricsScrapeError::HttpWithTls(_)
        | MetricsScrapeError::TlsMaterial(_)
        | MetricsScrapeError::Credential(_)
        | MetricsScrapeError::PlaintextCredential(_) => RequestOutcome::Config,
        MetricsScrapeError::Transport(inner) => classify_transport(&**inner),
    }
}

/// Separate a trust failure from an unreachable peer.
///
/// Both arrive as transport errors, and they call for opposite responses: one
/// is worth retrying and the other will fail identically until a certificate is
/// replaced. The chain is walked rather than the message matched, because an
/// error string is not an interface.
fn classify_transport(error: &(dyn std::error::Error + 'static)) -> RequestOutcome {
    let (tls, io_kind) = tls_backend::transport_error_details(error);
    if tls {
        return RequestOutcome::Tls;
    }

    match io_kind {
        Some(
            std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::ConnectionReset,
        ) => RequestOutcome::Refused,
        Some(std::io::ErrorKind::TimedOut) => RequestOutcome::Timeout,
        Some(_) | None => RequestOutcome::Transport,
    }
}

/// Delay before attempt `attempt`, counting the first retry as zero.
///
/// Exponential and capped, spread by a value derived from the peer's name so
/// peers that failed on one partition do not retry in step and herd when it
/// heals. Deriving the spread from the name decorrelates peers repeatably.
fn backoff(base: Duration, attempt: u32, peer: &str) -> Duration {
    let factor = 1_u32 << attempt.min(5);
    let scaled = base.saturating_mul(factor);
    let spread = peer
        .bytes()
        .fold(0_u32, |acc, b| acc.wrapping_mul(31).wrapping_add(u32::from(b)));
    // Up to a quarter of the interval, added rather than subtracted so a delay
    // is never shorter than the backoff asked for.
    let jitter = (scaled / 4).saturating_mul(spread % 100) / 100;
    scaled.saturating_add(jitter)
}

/// One peer's client config under `mode`: its declared pins, or its SPIFFE ID.
fn peer_client_config(
    material: &PeerTlsMaterial,
    mode: PeerTrustMode,
    peer: &str,
    pins: &[String],
) -> Result<ClientTlsConfig, MetricsScrapeError> {
    let cert = material.identity.as_ref().map(|id| id.cert.as_slice());
    let key = material.identity.as_ref().map(|id| id.key.as_slice());
    match mode {
        PeerTrustMode::Pin => crate::metrics_scraper::build_pinned_client_config(&material.ca, cert, key, peer, pins),
        PeerTrustMode::Spiffe => crate::metrics_scraper::build_spiffe_client_config(&material.ca, cert, key, peer),
    }
}

/// PEM material a peer client is built from.
///
/// Kept as bytes rather than a finished config so a config can be made per
/// peer, each verifying against that peer's own declared fingerprints.
#[derive(Clone)]
pub struct PeerTlsMaterial {
    /// Authority the peer's chain is verified against, PEM.
    pub ca: Vec<u8>,
    /// What this site presents to a peer, which is how the peer names us.
    pub identity: Option<PeerClientIdentity>,
}

/// A certificate and the key that goes with it.
///
/// One type because the pair is the only legal shape: a certificate cannot be
/// presented without its key.
#[derive(Clone)]
pub struct PeerClientIdentity {
    /// Certificate chain, PEM.
    pub cert: Vec<u8>,
    /// Private key for `cert`, PEM.
    pub key: zeroize::Zeroizing<Vec<u8>>,
}

/// Prints nothing of the key, which this type exists to hold.
impl std::fmt::Debug for PeerTlsMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerTlsMaterial")
            .field("ca_len", &self.ca.len())
            .field("identity", &self.identity.is_some())
            .finish()
    }
}

/// How long an unused peer connection is kept.
///
/// Above the default poll interval, but below the signals listener's 10s idle
/// timeout and the idle window a stateful firewall is likely to enforce.
const PEER_POOL_IDLE: Duration = Duration::from_secs(8);

/// How long a peer transport may live before it is rebuilt.
///
/// A pooled connection is verified once, when it is made. Rebuilding forces a
/// fresh handshake, and so a fresh leaf check, bounding how long a revoked or
/// expired certificate stays reachable.
const PEER_TRANSPORT_MAX_AGE: Duration = Duration::from_mins(1);

/// Most peers dialled at once, whatever the configured concurrency.
const MAX_PEER_CONCURRENCY: usize = 32;

/// `peer`'s transport age bound: [`PEER_TRANSPORT_MAX_AGE`] spread by up to a fifth either
/// way, fixed per peer, so a fleet's rebuilds and their handshakes do not all land at once.
fn transport_max_age(local: &str, peer: &str) -> Duration {
    // Seeded with both ends, so the sites polling one peer do not rebuild toward it together.
    let spread = local
        .bytes()
        .chain(std::iter::once(0))
        .chain(peer.bytes())
        .fold(0_u32, |acc, b| acc.wrapping_mul(31).wrapping_add(u32::from(b)));
    PEER_TRANSPORT_MAX_AGE.saturating_mul(80 + spread % 41) / 100
}

/// Per-peer transports, with the pins each was built for.
///
/// Held across rounds because building one parses a private key and opens a
/// connection. Keyed by peer with the pins in the value, because keying on the
/// pins would leak an entry per rotation. Each entry owns a connection pool,
/// so an entry is dropped once its peer leaves the grid or its transport
/// reaches its age.
#[derive(Default)]
pub struct PeerTransports(Mutex<HashMap<String, HeldTransport>>);

/// A peer's transport, the pins it was built for, and when it was built.
struct HeldTransport {
    /// The pins the transport verifies against.
    pins: Vec<String>,
    /// The `(server name, host)` it dials under, when not the URL host.
    alias: Option<(String, String)>,
    /// The client, whose pool outlives a round.
    transport: Arc<PeerTransport>,
    /// When it was built, which bounds how long a connection may live.
    built: Instant,
}

impl std::fmt::Debug for PeerTransports {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerTransports").finish_non_exhaustive()
    }
}

/// Reads each peer's signals endpoint over HTTP.
pub struct PollPeers {
    /// Per-attempt request timeout.
    pub timeout: Duration,
    /// Client TLS material, once peers require it.
    ///
    /// The material rather than a built config, because each peer is verified
    /// against its own declared fingerprints and so needs its own verifier.
    pub tls: Option<Arc<PeerTlsMaterial>>,
    /// Signals to ask each peer for; empty asks for all of them.
    pub collect: Vec<String>,
    /// How many peers to poll at once.
    ///
    /// A round fans out to every peer, and at fifty sites that is fifty sockets
    /// opened at once against fifty different networks. Bounding it keeps a
    /// round's cost proportional to the pool rather than to the grid.
    pub concurrency: usize,
    /// Attempts per peer, including the first.
    pub attempts: u32,
    /// Base delay between attempts.
    pub backoff: Duration,
    /// Total time a single peer may take, retries included.
    ///
    /// Without this a peer that fails slowly could hold a round open past the
    /// next one, and rounds would overlap until the pool was full of work
    /// nobody is waiting for any more.
    pub budget: Duration,
    /// The most one round may take. A poll still running at its end times out and is tried again
    /// next round, so peers that cannot answer never delay the rest.
    pub round: Duration,
    /// Duration past which a poll is counted as slow.
    pub slow_after: Duration,
    /// Per-peer transports, held across rounds.
    pub transports: PeerTransports,
    /// The provider slots each peer holds, shared so they outlive this collector.
    pub slots: PeerSlots,
    /// Signal that the process is stopping.
    ///
    /// Lets an in-flight round stand down cleanly; dropping the future instead
    /// would stop it anywhere and leave a poll's accounting half done.
    pub shutdown: crate::shutdown::Shutdown,
    /// How each peer's certificate is authorized.
    pub trust: PeerTrustMode,
    /// Why each peer's signals endpoint last failed to answer.
    pub failures: PeerFailures,
    /// This site's name, which spreads its transport rebuilds apart from other sites'.
    pub local_site: String,
}

impl Default for PollPeers {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(2),
            tls: None,
            collect: Vec::new(),
            concurrency: 8,
            attempts: 3,
            backoff: Duration::from_millis(50),
            budget: Duration::from_secs(5),
            round: Duration::from_secs(5),
            slow_after: Duration::from_secs(1),
            shutdown: crate::shutdown::Shutdown::never(),
            trust: PeerTrustMode::Pin,
            transports: PeerTransports::default(),
            slots: PeerSlots::default(),
            failures: PeerFailures::default(),
            local_site: String::new(),
        }
    }
}

/// Why a peer's signals endpoint did not answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unreachable {
    /// It answered 404: something listens there, but not this endpoint's signals.
    NotFound,
    /// It did not answer in time.
    Timeout,
    /// The TLS handshake or the peer's identity was refused.
    Tls,
    /// The connection was refused or never established.
    Refused,
    /// This site's round ran out before the peer could be polled in full.
    RoundDeadline,
    /// Any other failure, by its outcome.
    Failed(RequestOutcome),
}

impl Unreachable {
    /// The failure for a poll that ended in `outcome`, with the last HTTP `status` it read.
    #[must_use]
    pub const fn of(outcome: RequestOutcome, status: Option<u16>) -> Self {
        match (outcome, status) {
            (_, Some(404)) => Self::NotFound,
            (RequestOutcome::Deadline, _) => Self::RoundDeadline,
            (RequestOutcome::Timeout, _) => Self::Timeout,
            (RequestOutcome::Tls, _) => Self::Tls,
            (RequestOutcome::Refused, _) => Self::Refused,
            (other, _) => Self::Failed(other),
        }
    }

    /// The condition reason naming it.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::NotFound => "NotFound",
            Self::Timeout => "Timeout",
            Self::Tls => "TLSRefused",
            Self::Refused => "ConnectionRefused",
            Self::RoundDeadline => "RoundDeadline",
            Self::Failed(_) => "RequestFailed",
        }
    }

    /// What an admin is told about it.
    #[must_use]
    pub fn describe(self) -> String {
        match self {
            Self::NotFound => "answered 404: check its signals endpoint and port".to_owned(),
            Self::Timeout => "timed out".to_owned(),
            Self::Tls => "TLS handshake or identity refused".to_owned(),
            Self::Refused => "connection refused".to_owned(),
            Self::RoundDeadline => {
                "not polled in full: this site's poll round ran out first, so lengthen the round or raise \
                 the dial concurrency"
                    .to_owned()
            },
            Self::Failed(outcome) => format!("failed: {}", outcome.as_str()),
        }
    }
}

/// Why each polled peer's signals endpoint last failed, until it answers again.
#[derive(Clone, Debug, Default)]
pub struct PeerFailures(Arc<RwLock<HashMap<String, Unreachable>>>);

impl PeerFailures {
    /// Record a poll of `peer`: forgotten when it `answered`, else failed for `why`.
    fn observe(&self, peer: &str, answered: bool, why: Unreachable) {
        if let Ok(mut failures) = self.0.write() {
            if answered {
                failures.remove(peer);
            } else {
                failures.insert(peer.to_owned(), why);
            }
        }
    }

    /// Why `peer` last failed, `None` once it answered.
    #[must_use]
    pub fn of(&self, peer: &str) -> Option<Unreachable> {
        self.0.read().ok()?.get(peer).copied()
    }
}

impl PollPeers {
    /// Poll one peer, retrying what is worth retrying, and record what happened.
    ///
    /// Returns the body, or nothing if every attempt failed. The outcome is
    /// recorded either way, because a peer that is never reachable has to be
    /// distinguishable from one that has nothing to say.
    async fn poll_one(
        &self,
        target: &Target<'_>,
        (budget, cut): (Duration, bool),
    ) -> Option<(String, crate::metrics_scraper::Stamp)> {
        let Target { peer, url, pins, .. } = target;
        // The guard owns the accounting, including the drop-mid-await path that
        // used to leave the in-flight gauge counting a poll that had ended.
        let mut guard = PollGuard::enter(peer, self.slow_after);
        // A peer the round has no time left for is not dialled at all.
        if budget.is_zero() {
            guard.finish(RequestOutcome::Deadline, 0);
            self.failures.observe(peer, false, Unreachable::RoundDeadline);
            return None;
        }

        let transport = match self.peer_transport(peer, pins, target.alias) {
            Ok(transport) => transport,
            Err(error) => {
                tracing::warn!(peer, %error, "peer client config unusable; not polling");
                guard.finish(RequestOutcome::Config, 0);
                return None;
            },
        };
        let ran_out = if cut {
            RequestOutcome::Deadline
        } else {
            RequestOutcome::Timeout
        };
        let (outcome, result, status) = tokio::time::timeout(
            budget,
            self.attempt_until(peer, url, &transport, Attempt::signals(guard.started, budget)),
        )
        .await
        .unwrap_or((ran_out, None, None));
        guard.finish(outcome, result.as_ref().map_or(0, |(body, _)| body.len()));
        self.failures
            .observe(peer, result.is_some(), Unreachable::of(outcome, status));
        result
    }

    /// Peers dialled at once for `peers` targets: the configured concurrency, at most 32, and
    /// never more than there are peers.
    #[must_use]
    pub fn dial_concurrency(&self, peers: usize) -> usize {
        self.concurrency.min(MAX_PEER_CONCURRENCY).min(peers).max(1)
    }

    /// `peer`'s held transport while it still fits `pins` and `alias` and is under its age.
    fn held_transport(&self, peer: &str, pins: &[String], alias: Option<(&str, &str)>) -> Option<Arc<PeerTransport>> {
        let max_age = transport_max_age(&self.local_site, peer);
        let fresh = |held: &&HeldTransport| {
            held.pins == pins
                && held.alias.as_ref().map(|(name, host)| (name.as_str(), host.as_str())) == alias
                && held.built.elapsed() < max_age
        };
        self.transports
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(peer)
            .filter(fresh)
            .map(|held| Arc::clone(&held.transport))
    }

    /// The transport for `peer`, built on first use and rebuilt when its pins
    /// or alias change or it reaches [`PEER_TRANSPORT_MAX_AGE`].
    ///
    /// The build runs outside the lock; concurrent callers may keep different
    /// usable transports for their rounds, and the last insert stays cached.
    fn peer_transport(
        &self,
        peer: &str,
        pins: &[String],
        alias: Option<(&str, &str)>,
    ) -> Result<Arc<PeerTransport>, MetricsScrapeError> {
        let held = self.held_transport(peer, pins, alias);
        if let Some(transport) = held {
            return Ok(transport);
        }
        let config = match self.tls.as_ref() {
            Some(material) => Some(peer_client_config(material, self.trust, peer, pins)?),
            None => None,
        };
        let transport = Arc::new(PeerTransport::new(config.as_ref(), Some(PEER_POOL_IDLE), alias)?);
        self.transports.0.lock().unwrap_or_else(PoisonError::into_inner).insert(
            peer.to_owned(),
            HeldTransport {
                pins: pins.to_vec(),
                alias: alias.map(|(name, host)| (name.to_owned(), host.to_owned())),
                transport: Arc::clone(&transport),
                built: Instant::now(),
            },
        );
        Ok(transport)
    }

    /// Drop the transports of peers no longer in the grid.
    ///
    /// Without this a departed peer keeps its material for the life of the
    /// process.
    fn retain_transports(&self, current: &[Target<'_>]) {
        self.transports
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|peer, _| current.iter().any(|target| target.peer == peer));
    }

    /// How many peer transports are held.
    #[cfg(all(test, not(feature = "fips")))]
    fn held_transports(&self) -> usize {
        self.transports.0.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    /// One request, abandoned if the process is stopping.
    ///
    /// The request races the signal. A peer that is slow to answer must not
    /// hold termination open for the length of a timeout it was never going to
    /// beat. `None` means the signal won.
    async fn scrape_or_stand_down(
        &self,
        url: &str,
        transport: &PeerTransport,
        (timeout, max_body): (Duration, usize),
    ) -> Option<Result<(String, crate::metrics_scraper::Stamp), MetricsScrapeError>> {
        tokio::select! {
            biased;
            () = self.shutdown.triggered() => None,
            result = scrape_peer(url, timeout, transport, max_body) => Some(result),
        }
    }

    /// Back off before the next attempt, unless the process is stopping.
    ///
    /// Waiting out a backoff is the easiest place to be stuck during shutdown,
    /// and the least excusable. Returns whether the wait completed.
    async fn wait_before_retry(&self, peer: &str, attempt: u32, started: Instant, budget: Duration) -> bool {
        let wait = backoff(self.backoff, attempt, peer);
        let remaining = budget.saturating_sub(started.elapsed());
        tokio::select! {
            biased;
            () = self.shutdown.triggered() => false,
            () = tokio::time::sleep(wait.min(remaining)) => true,
        }
    }

    /// Attempt until one succeeds, the budget from `started` runs out, or retrying is pointless.
    async fn attempt_until(
        &self,
        peer: &str,
        url: &str,
        transport: &PeerTransport,
        bounds: Attempt,
    ) -> (
        RequestOutcome,
        Option<(String, crate::metrics_scraper::Stamp)>,
        Option<u16>,
    ) {
        let Attempt {
            started,
            budget,
            counted,
            max_body,
        } = bounds;
        let attempts = self.attempts.max(1);
        let mut outcome = RequestOutcome::Transport;
        let mut status = None;
        for attempt in 0..attempts {
            if self.shutdown.is_triggered() {
                return (RequestOutcome::Cancelled, None, status);
            }
            if started.elapsed() >= budget {
                break;
            }

            // Each attempt may use what the budget has left, up to the configured timeout, so a slow
            // peer on a short budget is not timed out sooner than it would answer.
            let timeout = self.timeout.min(budget.saturating_sub(started.elapsed()));
            let Some(scrape) = self.scrape_or_stand_down(url, transport, (timeout, max_body)).await else {
                return (RequestOutcome::Cancelled, None, status);
            };

            match scrape {
                Ok(pair) => return (RequestOutcome::Ok, Some(pair), None),
                Err(error) => {
                    outcome = classify(&error);
                    status = if let MetricsScrapeError::NonOkStatus { status: code, .. } = &error {
                        Some(*code)
                    } else {
                        None
                    };
                    if attempt + 1 >= attempts || !outcome.is_retryable() {
                        tracing::warn!(site = %peer, %url, outcome = outcome.as_str(), %error, "peer poll failed");
                        break;
                    }
                    if counted == Counted::Yes {
                        crate::metrics::record_peer_retry(peer, outcome);
                    }
                    if !self.wait_before_retry(peer, attempt, started, budget).await {
                        return (RequestOutcome::Cancelled, None, status);
                    }
                },
            }
        }
        (outcome, None, status)
    }

    /// Observations for each site, keyed by site name.
    ///
    /// A site that did not answer is absent rather than empty, so a caller can
    /// tell silence from a site that genuinely has nothing to report.
    pub async fn collect(&self, sites: &[PeerSite]) -> BTreeMap<String, Vec<Observation>> {
        let mut collected = BTreeMap::new();
        self.collect_each(sites, |peer, observations, _, _| {
            collected.insert(peer, observations);
        })
        .await;
        collected
    }

    /// Hand each site's observations to `publish` as its poll completes, with how
    /// many of its rows were dropped for an implausible age.
    pub async fn collect_each<Publish>(&self, sites: &[PeerSite], mut publish: Publish)
    where
        Publish: FnMut(String, Vec<Observation>, usize, crate::metrics_scraper::Stamp),
    {
        let slots = self.slots.clone();
        self.collect_each_raw(sites, move |peer, observations, rejected, _malformed, stamp| {
            publish(peer.clone(), slots.bound_legacy(&peer, observations), rejected, stamp);
        })
        .await;
    }

    /// Hand each peer's complete, aged rows to `publish` without applying receiver-local slots.
    ///
    /// The versioned source-admission path uses this to wait until the answer's catalog version
    /// is known before choosing which rows to hold. The callback receives an explicit malformed-frame
    /// flag before the response stamp. Legacy callers should use [`Self::collect_each`].
    pub async fn collect_each_raw<Publish>(&self, sites: &[PeerSite], mut publish: Publish)
    where
        Publish: FnMut(String, Vec<Observation>, usize, bool, crate::metrics_scraper::Stamp),
    {
        let collect_query = self
            .collect
            .iter()
            .map(|c| format!("collect[]={}", utf8_percent_encode(c, QUERY_VALUE)))
            .collect::<Vec<_>>()
            .join("&");

        let targets = peer_urls(sites, &collect_query);
        self.retain_transports(&targets);
        let deadline = Instant::now() + self.round;
        let fetches = targets.into_iter().map(|target| async move {
            let budget = if target.answering {
                self.budget
            } else {
                self.budget.min(UNANSWERED_PEER_BUDGET)
            };
            // Too little left for one attempt to finish is not dialled: it waits for the next round.
            let left = deadline.saturating_duration_since(Instant::now());
            let left = if left < self.timeout.min(UNANSWERED_PEER_BUDGET).min(self.round) / 2 {
                Duration::ZERO
            } else {
                left
            };
            let (body, stamp) = self.poll_one(&target, (budget.min(left), left < budget)).await?;
            let peer = target.peer.to_owned();
            let (parsed, malformed) = parse_peer_frame(&body);
            let (observations, rejected) = reexpress_peer_ages(stamp_origin(parsed, &peer), stamp.date, &peer);
            Some((peer, observations, rejected, malformed, stamp))
        });

        // A failed peer is absent, not empty, so silence stays distinct from nothing to report.
        let mut done = futures::stream::iter(fetches).buffer_unordered(self.dial_concurrency(sites.len()));
        while let Some(result) = done.next().await {
            if let Some((peer, observations, rejected, malformed, stamp)) = result {
                publish(peer, observations, rejected, malformed, stamp);
            }
        }
    }

    /// The providers `site` serves this one, over the transport and trust its signals are polled on.
    ///
    /// `None` for a peer that did not answer or answered with a body a reader refuses, so a
    /// caller keeps what it last held rather than reading silence as no providers.
    pub async fn fetch_providers(
        &self,
        site: &PeerSite,
    ) -> Option<(Vec<crate::site_providers::WireProvider>, Option<String>, Option<String>)> {
        let url = with_path(&site.url, crate::site_providers::PROVIDERS_PATH)?;
        let transport = self
            .peer_transport(&site.name, &site.pins, site.alias())
            .inspect_err(
                |error| tracing::warn!(peer = %site.name, %error, "peer client config unusable; not reading providers"),
            )
            .ok()?;
        let budget = if site.answering {
            self.budget
        } else {
            self.budget.min(UNANSWERED_PEER_BUDGET)
        };
        let started = Instant::now();
        let (_, answer, _) = tokio::time::timeout(
            budget,
            self.attempt_until(&site.name, &url, &transport, Attempt::catalog(started, budget)),
        )
        .await
        .ok()?;
        let (body, stamp) = answer?;
        read_catalog(
            &site.name,
            &body,
            stamp.providers_contract.as_deref(),
            stamp.providers_admission_contract.as_deref(),
            stamp.providers_version.as_deref(),
        )
        .map(|providers| (providers, stamp.providers_version, stamp.providers_admission_contract))
    }
}

/// `url` with its path replaced by `path` and no query, rebuilt through the URI parser.
fn with_path(url: &str, path: &'static str) -> Option<String> {
    let mut parts = url.parse::<http::Uri>().ok()?.into_parts();
    parts.path_and_query = Some(http::uri::PathAndQuery::from_static(path));
    http::Uri::from_parts(parts).ok().map(|uri| uri.to_string())
}

/// Owns the accounting for one poll, however that poll ends.
///
/// A cancelled poll is recorded as cancelled, not dropped: a poll stopped by
/// shutdown is not a failure, and conflating them shows a restart as an outage.
struct PollGuard<'poll> {
    /// Peer being polled.
    peer: &'poll str,
    /// When the poll began.
    started: Instant,
    /// Threshold for counting the poll slow.
    slow_after: Duration,
    /// Set once the outcome has been recorded.
    recorded: bool,
}

impl<'poll> PollGuard<'poll> {
    /// Begin a poll, counting it in flight.
    fn enter(peer: &'poll str, slow_after: Duration) -> Self {
        crate::metrics::peer_polls_in_flight(1);
        Self {
            peer,
            started: Instant::now(),
            slow_after,
            recorded: false,
        }
    }

    /// Record a poll that ran to a conclusion.
    fn finish(&mut self, outcome: RequestOutcome, bytes: usize) {
        self.record(outcome, bytes);
    }

    /// Record an outcome once and only once.
    fn record(&mut self, outcome: RequestOutcome, bytes: usize) {
        if self.recorded {
            return;
        }
        self.recorded = true;
        crate::metrics::record_peer_poll(self.peer, outcome, self.started.elapsed(), bytes, self.slow_after);
        // Reachability is claimed only when the poll concluded: a cancelled
        // poll learned nothing, and marking it down would fake an outage.
        if outcome != RequestOutcome::Cancelled {
            crate::metrics::set_peer_collection_up(self.peer, outcome == RequestOutcome::Ok, SystemTime::now());
        }
    }
}

impl Drop for PollGuard<'_> {
    fn drop(&mut self) {
        crate::metrics::peer_polls_in_flight(-1);
        self.record(RequestOutcome::Cancelled, 0);
    }
}

/// One peer's request, as a round makes it.
struct Target<'sites> {
    /// Site name.
    peer: &'sites str,
    /// What is asked for.
    url: String,
    /// Fingerprints the peer is verified against.
    pins: &'sites [String],
    /// Whether it answered last round.
    answering: bool,
    /// `(server name, host)` when the peer is dialled under another name.
    alias: Option<(&'sites str, &'sites str)>,
}

/// Build the request URL for each peer.
///
/// No `target`: it names a provider, not a site, so passing a site name matches
/// nothing and the peer answers empty. Scoping a peer's answer is the
/// publisher's job; the reader re-checks the site label on receipt.
fn peer_urls<'sites>(sites: &'sites [PeerSite], collect_query: &str) -> Vec<Target<'sites>> {
    sites
        .iter()
        .filter_map(|site| {
            let url = if collect_query.is_empty() {
                site.url.clone()
            } else {
                with_query(&site.url, collect_query)?
            };
            Some(Target {
                peer: &site.name,
                url,
                pins: &site.pins,
                answering: site.answering,
                alias: site.alias(),
            })
        })
        .collect()
}

/// `url` with its query replaced by `query`, rebuilt through the URI parser.
fn with_query(url: &str, query: &str) -> Option<String> {
    let mut parts = url.parse::<http::Uri>().ok()?.into_parts();
    let path = parts.path_and_query.as_ref().map_or("/", http::uri::PathAndQuery::path);
    parts.path_and_query = Some(format!("{path}?{query}").parse().ok()?);
    http::Uri::from_parts(parts).ok().map(|uri| uri.to_string())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use grid_signals::MAX_RELAY_AGE_MS;

    use super::*;
    use crate::{crd::inference_provider::ConditionStatus, signals::test_support::*};

    #[tokio::test]
    async fn a_slow_peer_does_not_hold_back_a_fast_one() {
        crate::init_process_crypto();
        let (release_fast, fast_gate) = tokio::sync::oneshot::channel();
        let (release_slow, slow_gate) = tokio::sync::oneshot::channel();
        let sites = [held_peer("slow", slow_gate).await, held_peer("fast", fast_gate).await];
        release_fast.send(()).unwrap_or(());
        let poll = PollPeers {
            attempts: 1,
            ..PollPeers::default()
        };
        let mut release_slow = Some(release_slow);
        let mut order = Vec::new();
        let round = poll.collect_each(&sites, |peer, observations, _, _| {
            assert_eq!(observations.len(), 1, "{peer}");
            if let Some(release) = release_slow.take() {
                release.send(()).unwrap_or(());
            }
            order.push(peer);
        });
        tokio::time::timeout(Duration::from_secs(10), round)
            .await
            .expect("the fast peer was published before the slow one answered");
        assert_eq!(order, ["fast", "slow"]);
    }

    #[tokio::test]
    async fn a_peer_stalled_mid_body_does_not_hold_the_round() {
        crate::init_process_crypto();
        for (label, timeout, budget) in [
            ("request deadline", Duration::from_millis(200), Duration::from_secs(5)),
            ("peer budget", Duration::from_secs(20), Duration::from_millis(300)),
        ] {
            let (release, gate) = tokio::sync::oneshot::channel();
            release.send(()).unwrap_or(());
            let sites = [stalled_peer("stalled").await, held_peer("live", gate).await];
            let poll = PollPeers {
                attempts: 1,
                timeout,
                budget,
                ..PollPeers::default()
            };
            let round = tokio::time::timeout(Duration::from_secs(5), poll.collect(&sites))
                .await
                .expect(label);
            assert_eq!(round.keys().collect::<Vec<_>>(), ["live"], "{label}");
        }
    }

    #[tokio::test]
    async fn a_slow_peer_that_missed_a_round_still_answers_inside_its_short_budget() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        crate::init_process_crypto();
        let (date, date_ms) = dated(UNIX_EPOCH + Duration::from_secs(1_700_000_000));
        let body = format!("inference_pool_average_queue_size{{grid_provider=\"pool-a\"}} 1 {date_ms}\n");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut request = [0_u8; 1024];
            drop(stream.read(&mut request).await);
            tokio::time::sleep(Duration::from_secs(1)).await;
            let response = format!("HTTP/1.1 200 OK\r\n{date}Content-Length: {}\r\n\r\n{body}", body.len());
            drop(stream.write_all(response.as_bytes()).await);
        });
        let slow = PeerSite {
            name: "east".to_owned(),
            url: format!("http://{addr}{SIGNALS_PATH}"),
            pins: Vec::new(),
            answering: false,
            alias: None,
        };
        let poll = PollPeers {
            timeout: Duration::from_secs(5),
            budget: Duration::from_secs(10),
            round: Duration::from_secs(5),
            ..PollPeers::default()
        };
        let round = poll.collect(&[slow]).await;
        assert!(
            round.contains_key("east"),
            "a peer that answers inside the short budget is included in the round"
        );
    }

    #[tokio::test]
    async fn a_peer_that_did_not_answer_gets_the_short_budget() {
        crate::init_process_crypto();
        let poll = PollPeers {
            attempts: 1,
            timeout: Duration::from_secs(20),
            budget: Duration::from_secs(20),
            round: Duration::from_secs(20),
            ..PollPeers::default()
        };
        let unanswered = PeerSite {
            answering: false,
            ..stalled_peer("stalled").await
        };
        let started = Instant::now();
        let round = tokio::time::timeout(Duration::from_secs(10), poll.collect(&[unanswered]))
            .await
            .expect("the short budget ends the poll");
        assert!(round.is_empty());
        assert!(started.elapsed() < UNANSWERED_PEER_BUDGET + Duration::from_secs(1));

        let answering = stalled_peer("stalled").await;
        assert!(
            tokio::time::timeout(UNANSWERED_PEER_BUDGET * 2, poll.collect(&[answering]))
                .await
                .is_err(),
            "a peer that answered keeps the full budget"
        );
    }

    #[tokio::test]
    async fn a_round_ends_on_time_however_many_peers_cannot_answer() {
        crate::init_process_crypto();
        let (release, gate) = tokio::sync::oneshot::channel();
        release.send(()).unwrap_or(());
        let mut sites = vec![held_peer("live", gate).await];
        for index in 0..32 {
            sites.push(PeerSite {
                answering: false,
                ..stalled_peer(&format!("dead-{index}")).await
            });
        }
        let poll = PollPeers {
            attempts: 1,
            timeout: Duration::from_secs(20),
            budget: Duration::from_secs(20),
            round: Duration::from_secs(1),
            ..PollPeers::default()
        };
        let started = Instant::now();
        let round = poll.collect(&sites).await;
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the round took {:?}",
            started.elapsed()
        );
        assert_eq!(round.keys().collect::<Vec<_>>(), ["live"]);
    }

    #[test]
    fn a_collect_query_is_rebuilt_through_the_uri_parser() {
        let url = "https://[fd00::1]:9091/v1/site/signals";
        assert_eq!(
            with_query(url, "collect[]=a").as_deref(),
            Some("https://[fd00::1]:9091/v1/site/signals?collect[]=a")
        );
        assert_eq!(with_query(url, "a b"), None, "an invalid query is refused");
    }

    #[tokio::test]
    async fn a_polled_row_with_an_implausible_age_is_dropped_and_counted() {
        crate::init_process_crypto();
        let (date, date_ms) = dated(UNIX_EPOCH + Duration::from_secs(1_700_000_000));
        let line = |provider: &str, stamp: i64| {
            format!("inference_pool_average_queue_size{{grid_provider=\"{provider}\"}} 1 {stamp}\n")
        };
        let body = [
            line("ahead-by-a-second", date_ms + 1_000),
            line("ahead-past-a-second", date_ms + 1_001),
            line("a-day-old", date_ms - MAX_RELAY_AGE_MS),
            line("past-a-day-old", date_ms - MAX_RELAY_AGE_MS - 1),
        ]
        .concat();
        let round = poll_one_peer("age-bounds", body, date).await;
        let providers: Vec<&str> = round
            .get("age-bounds")
            .expect("the peer answered")
            .iter()
            .filter_map(|row| row.labels.get(PROVIDER_LABEL).map(String::as_str))
            .collect();
        assert_eq!(
            providers,
            ["ahead-by-a-second", "a-day-old"],
            "an age under minus one second or over a day is dropped, not refreshed"
        );
        assert!(
            refused_metric("age-bounds", "skew", 2),
            "both drops are counted as skew"
        );
    }

    #[tokio::test]
    async fn a_peer_serving_implausible_ages_is_named_on_the_condition() {
        crate::init_process_crypto();
        let (date, date_ms) = dated(UNIX_EPOCH + Duration::from_secs(1_700_000_000));
        let mut sites = Vec::new();
        for (peer, stamp) in [
            ("ahead", date_ms + 1_001),
            ("ancient", date_ms - MAX_RELAY_AGE_MS - 1),
            ("clean", date_ms - 1_000),
        ] {
            let body = format!("inference_pool_average_queue_size{{grid_provider=\"pool-a\"}} 1 {stamp}\n");
            sites.push(dated_peer(peer, body, date.clone()).await);
        }
        let mut answered = BTreeMap::new();
        one_attempt()
            .collect_each(&sites, |peer, _, rejected, _| {
                answered.insert(peer, rejected);
            })
            .await;
        let mut ages = crate::peer_ages::PeerAges::default();
        ages.observe(
            &sites.iter().map(|site| site.name.clone()).collect::<Vec<_>>(),
            &answered,
        );
        let condition = ages.condition(&[], "t0", Some(1)).expect("raised");
        assert_eq!(condition.status, ConditionStatus::False, "{condition:?}");
        assert!(
            condition.message.contains("from ahead, ancient:"),
            "the peers stamping past their Date and a day behind it are named, the clean one is not: {}",
            condition.message
        );
    }

    #[tokio::test]
    async fn a_peer_cannot_relay_poller_rounds() {
        crate::init_process_crypto();
        let (date, date_ms) = dated(UNIX_EPOCH + Duration::from_secs(1_700_000_000));
        let body = format!(
            "inference_pool_average_queue_size{{grid_provider=\"pool-a\"}} 1 {date_ms}\n\
             inference_pool_average_queue_size{{grid_provider=\"{provider}\"}} 1 {date_ms}\n\
             {}{{grid_site=\"west\",grid_provider=\"{provider}\"}} 1 {date_ms}\n",
            grid_signals::poller::METRIC,
            provider = grid_signals::poller::PROVIDER,
        );
        let round = poll_one_peer("east", body, date).await;
        let metrics: Vec<&str> = round
            .get("east")
            .expect("east answered")
            .iter()
            .map(|row| row.metric.as_str())
            .collect();
        assert_eq!(metrics, ["inference_pool_average_queue_size"]);
    }

    #[tokio::test]
    async fn raw_peer_collection_keeps_frame_validity_distinct_from_emptiness() {
        crate::init_process_crypto();
        let (date, date_ms) = dated(UNIX_EPOCH + Duration::from_secs(1_700_000_000));
        let valid = revision_text().replace(" 2000", &format!(" {date_ms}"));
        let revision = valid.lines().next().expect("revision metadata");
        for (body, expected_malformed) in [
            (String::new(), false),
            (revision.replace("batch_samples=\"2\"", "batch_samples=\"0\""), false),
            (format!("{valid}{revision}\n"), true),
            ("not exposition".to_owned(), true),
        ] {
            let peer = dated_peer("frame-validity", body, date.clone()).await;
            let mut result = None;
            one_attempt()
                .collect_each_raw(&[peer], |_, _, _, malformed, _| result = Some(malformed))
                .await;
            assert_eq!(result, Some(expected_malformed));
        }
    }

    #[tokio::test]
    async fn a_default_peer_poll_projects_custom_metrics_without_losing_revision() {
        crate::init_process_crypto();
        let body = format!(
            "{}vendor_custom_gauge{{grid_site=\"east\",grid_provider=\"model\"}} 4 2000\n",
            revision_text().replace("batch_samples=\"2\"", "batch_samples=\"3\"")
        );
        let (headers, _) = dated(UNIX_EPOCH + Duration::from_secs(3));
        let peer = PeerSite {
            name: "east".to_owned(),
            url: serve_once_with(body, headers).await,
            pins: Vec::new(),
            answering: true,
            alias: None,
        };
        let collected = one_attempt().collect(&[peer]).await;
        let hub = SignalStore::new();
        hub.refresh(collected, Duration::from_secs(60));
        let clock = ClockReading::now();
        let rendered = hub.render_bounded(None, &[], MAX_RELAY_BYTES, clock);
        let rows = parse(&rendered.body);
        assert_eq!(
            rows.len(),
            3,
            "custom gauges cannot erase legitimate telemetry: {}",
            rendered.body
        );
        assert!(!rendered.body.contains("vendor_custom_gauge"));
        assert!(rendered.body.contains("batch_samples=\"2\""));
        let receiver = grid_signals::LoadStore::new(Duration::from_secs(60)).with_revision_guard(30_000);
        receiver.ingest_at(&rendered.body, wall_millis(clock.wall, Duration::ZERO), 10_000, "east");
        assert!(receiver.learning_state("east/model", 10_000, 30_000).epoch.is_some());
        assert_eq!(
            receiver
                .latest("east/model", "llm_d_epp_average_queue_size")
                .map(|sample| sample.value),
            Some(2.0)
        );
    }

    #[tokio::test]
    async fn a_revision_without_date_relays_only_a_stale_invalidation() {
        crate::init_process_crypto();
        let peer = peer_serving("east", revision_text()).await;
        let collected = one_attempt().collect(&[peer]).await;
        let rows = collected.get("east").expect("peer answered");
        assert_eq!(rows.len(), 1, "undated payload cannot be rejuvenated");
        let metadata = rows.first().expect("ordered invalidation");
        assert_eq!(
            metadata
                .labels
                .get(grid_signals::revision::SAMPLES_LABEL)
                .map(String::as_str),
            Some("0")
        );
        assert!(
            metadata.age > Duration::from_secs(86_400),
            "uncertain freshness never becomes current"
        );
    }

    #[test]
    fn a_peer_is_not_asked_for_a_target() {
        // target names one provider, and a peer serves from a store keyed by
        // provider. A site name matches nothing, so the peer answers empty and
        // no site relays another's data.
        let sites = vec![PeerSite {
            name: "pool-b".to_owned(),
            url: "http://10.0.0.2:9091/v1/site/signals".to_owned(),
            pins: Vec::new(),
            answering: true,
            alias: None,
        }];
        let urls = peer_urls(&sites, "");
        assert_eq!(
            urls.first().map(|target| target.url.as_str()),
            Some("http://10.0.0.2:9091/v1/site/signals"),
            "the whole site is asked for, with no target"
        );
    }

    #[test]
    fn requested_signal_names_still_reach_the_peer() {
        let sites = vec![PeerSite {
            name: "pool-b".to_owned(),
            url: "http://10.0.0.2:9091/v1/site/signals".to_owned(),
            pins: Vec::new(),
            answering: true,
            alias: None,
        }];
        let urls = peer_urls(&sites, "collect[]=queue");
        assert_eq!(
            urls.first().map(|target| target.url.as_str()),
            Some("http://10.0.0.2:9091/v1/site/signals?collect[]=queue")
        );
    }

    #[test]
    fn a_throttled_peer_is_named_without_being_hit_again_this_round() {
        // Three attempts at a 50ms base is not the schedule a 429 asked for.
        assert_eq!(classify(&non_ok(429)), RequestOutcome::Throttled);
        assert!(!classify(&non_ok(429)).is_retryable());
        assert!(!classify(&non_ok(403)).is_retryable());
    }

    #[test]
    fn a_success_status_carried_in_an_error_is_not_read_as_an_answer() {
        // Marking the peer up here would publish a round that scraped nothing.
        assert_eq!(classify(&non_ok(204)), RequestOutcome::Transport);
    }

    #[test]
    fn a_status_is_split_at_five_hundred() {
        let client = classify(&non_ok(403));
        let server = classify(&non_ok(503));
        assert_eq!(client, RequestOutcome::ClientError, "the peer answered and refused");
        assert_eq!(server, RequestOutcome::ServerError, "the peer is having a bad time");
        assert!(!client.is_retryable() && server.is_retryable());
    }

    #[test]
    fn a_refused_connection_is_told_apart_from_a_trust_failure() {
        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert_eq!(classify_transport(&refused), RequestOutcome::Refused);

        #[cfg(not(feature = "fips"))]
        let tls_err = rustls::Error::DecryptError;
        #[cfg(feature = "fips")]
        let tls_err = openssl::error::ErrorStack::get();
        let wrapped = std::io::Error::new(std::io::ErrorKind::InvalidData, tls_err);
        assert_eq!(
            classify_transport(&wrapped),
            RequestOutcome::Tls,
            "the wrapped TLS failure should remain distinguishable from transport I/O"
        );
    }

    #[test]
    #[cfg(not(feature = "fips"))]
    fn a_peer_transport_is_held_across_rounds_and_rebuilt_when_its_pins_change() {
        let poll = PollPeers {
            tls: Some(test_material()),
            trust: PeerTrustMode::Pin,
            ..PollPeers::default()
        };
        let pins = vec!["a".repeat(64)];
        let first = poll.peer_transport("east", &pins, None).expect("built");
        let again = poll.peer_transport("east", &pins, None).expect("built");
        assert!(
            Arc::ptr_eq(&first, &again),
            "building twice parses the private key and reopens the connection"
        );
        assert_eq!(poll.held_transports(), 1);

        // A rotation replaces the entry rather than adding one, and takes the
        // old pool with it.
        let rotated = vec!["b".repeat(64)];
        let after = poll.peer_transport("east", &rotated, None).expect("built");
        assert!(!Arc::ptr_eq(&first, &after), "rotated pins must not reuse the socket");
        assert_eq!(poll.held_transports(), 1, "keyed by peer, not by pin set");
    }

    #[test]
    #[cfg(not(feature = "fips"))]
    fn a_transport_past_its_age_is_rebuilt_so_the_leaf_is_checked_again() {
        let poll = PollPeers {
            tls: Some(test_material()),
            trust: PeerTrustMode::Pin,
            ..PollPeers::default()
        };
        let pins = vec!["a".repeat(64)];
        let first = poll.peer_transport("east", &pins, None).expect("built");

        // Age the entry past the bound without waiting for it.
        let aged = Instant::now()
            .checked_sub(transport_max_age("", "east") + Duration::from_secs(1))
            .expect("a time before the bound");
        let mut held = poll.transports.0.lock().unwrap_or_else(PoisonError::into_inner);
        held.get_mut("east").expect("an entry").built = aged;
        drop(held);

        let after = poll.peer_transport("east", &pins, None).expect("built");
        assert!(
            !Arc::ptr_eq(&first, &after),
            "an aged transport must be rebuilt, or a pooled connection is never verified again"
        );
        assert_eq!(
            poll.held_transports(),
            1,
            "the rebuild replaces rather than accumulates"
        );
    }

    #[test]
    #[cfg(not(feature = "fips"))]
    fn a_departed_peer_does_not_keep_its_config() {
        let poll = PollPeers {
            tls: Some(test_material()),
            trust: PeerTrustMode::Pin,
            ..PollPeers::default()
        };
        let pins = vec!["a".repeat(64)];
        drop(poll.peer_transport("east", &pins, None).expect("built"));
        drop(poll.peer_transport("west", &pins, None).expect("built"));
        assert_eq!(poll.held_transports(), 2);

        poll.retain_transports(&[Target {
            peer: "east",
            url: String::new(),
            pins: &pins,
            answering: true,
            alias: None,
        }]);
        assert_eq!(poll.held_transports(), 1, "west left the grid and took its material");
    }

    #[test]
    fn outcome_labels_are_stable() {
        // Dashboards and alert rules are written against these strings, so a
        // rename is a break for anyone already watching.
        assert_eq!(RequestOutcome::Ok.as_str(), "ok");
        assert_eq!(RequestOutcome::Timeout.as_str(), "timeout");
        assert_eq!(RequestOutcome::Refused.as_str(), "refused");
        assert_eq!(RequestOutcome::Tls.as_str(), "tls");
        assert_eq!(RequestOutcome::ClientError.as_str(), "client_error");
        assert_eq!(RequestOutcome::ServerError.as_str(), "server_error");
        assert_eq!(RequestOutcome::Throttled.as_str(), "throttled");
    }

    #[test]
    fn transport_ages_spread_within_a_fifth_and_hold_per_peer() {
        let ages: Vec<Duration> = ["east", "west", "north", "south", "hub"]
            .iter()
            .map(|peer| transport_max_age("hub", peer))
            .collect();
        for age in &ages {
            assert!(
                *age >= Duration::from_secs(48) && *age <= Duration::from_secs(72),
                "{age:?}"
            );
        }
        assert!(
            ages.iter().any(|age| Some(age) != ages.first()),
            "peers spread: {ages:?}"
        );
        assert_eq!(
            transport_max_age("hub", "east"),
            transport_max_age("hub", "east"),
            "fixed per peer"
        );
        let toward_east: Vec<Duration> = ["hub", "west", "north", "south"]
            .iter()
            .map(|local| transport_max_age(local, "east"))
            .collect();
        assert!(
            toward_east.iter().any(|age| Some(age) != toward_east.first()),
            "the sites polling one peer spread too: {toward_east:?}"
        );
    }

    #[test]
    fn dial_concurrency_is_the_peers_up_to_the_cap() {
        let poll = PollPeers {
            concurrency: 100,
            ..PollPeers::default()
        };
        assert_eq!(poll.dial_concurrency(3), 3);
        assert_eq!(poll.dial_concurrency(500), MAX_PEER_CONCURRENCY);
        assert_eq!(poll.dial_concurrency(0), 1);
    }

    #[test]
    fn backoff_grows_and_then_stops_growing() {
        let base = Duration::from_millis(50);
        let delays: Vec<_> = (0..8).map(|a| backoff(base, a, "west")).collect();
        for pair in delays.windows(2).take(5) {
            let [first, second] = pair else { continue };
            assert!(second > first, "each attempt waits longer: {first:?} then {second:?}");
        }
        let last = delays.last().copied().unwrap_or_default();
        assert!(
            last <= base * 64,
            "and the growth is capped so a retry cannot outlive a round: {last:?}"
        );
    }

    #[test]
    fn two_peers_failing_together_do_not_retry_together() {
        // Peers cut off together would otherwise retry in step and herd when
        // the partition heals.
        let base = Duration::from_millis(50);
        assert_ne!(
            backoff(base, 2, "east"),
            backoff(base, 2, "west"),
            "the spread is derived from the peer name"
        );
    }

    #[test]
    fn the_same_peer_backs_off_the_same_way_every_run() {
        // Spread, not randomness: a failing run has to be repeatable.
        let base = Duration::from_millis(50);
        assert_eq!(backoff(base, 3, "north"), backoff(base, 3, "north"));
    }
}
