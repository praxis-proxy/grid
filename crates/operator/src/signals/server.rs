//! The signals mTLS listener.
//!
//! One listener serves the coarse rollup, the provider catalog, and gateway
//! feedback. Scope comes from the certificate a connection presents: the
//! co-located gateway reads everything, a named peer reads only what its
//! labels admit, and an unnamed caller is refused. There is no plaintext
//! branch; without verified TLS material the listener fails closed.

use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::SystemTime};

use axum::response::IntoResponse as _;
use kube::Client;

use super::{SIGNALS_TLS_POLL, material_changed, own_leaf};
use crate::{
    controller::grid_network::{self, OperatorCtx},
    crd::grid_network::GridNetwork,
    metrics::SignalsShedLimit,
    resources::tls_backend::{self, ServerTlsConfig},
    runtime::SHUTDOWN_GRACE,
    signals::{PeerIdentities, PeerTrustMode},
    site_name, site_providers,
    swim_startup::{SwimStartup, swim_settled},
};

/// Dual-stack signals listener address when `GRID_SIGNALS_ADDR` is unset.
const SIGNALS_DEFAULT_V6: SocketAddr = SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 9091);

/// IPv4 signals listener address when the host has no IPv6.
const SIGNALS_DEFAULT_V4: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 9091);

/// `EAFNOSUPPORT`, which std maps to no stable error kind.
const EAFNOSUPPORT: i32 = if cfg!(target_os = "linux") { 97 } else { 47 };

/// Concurrent signals connections at least, however few members the grid declares.
const SIGNALS_MAX_CONNECTIONS: usize = 256;

/// Concurrent signals connections at most, however many members the grid declares.
const SIGNALS_CONNECTIONS_CEILING: usize = 4096;

/// Handshakes in progress across every source, so handshakes cannot hold the slots that
/// authenticated connections need.
const SIGNALS_MAX_HANDSHAKES: usize = 64;

/// Connections peers can never hold, kept for the co-located gateway.
const SIGNALS_LOCAL_RESERVE: usize = 8;

/// Concurrent handshakes from one global unicast IPv6 /48, across its /64s, at least.
const SIGNALS_MAX_PER_SOURCE_48: usize = 32;

/// Pause after a failed accept.
const SIGNALS_ACCEPT_BACKOFF: std::time::Duration = std::time::Duration::from_millis(100);

/// Least time between warnings about shed connections.
const SIGNALS_SHED_WARN_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// Bound on the TLS handshake.
const SIGNALS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// How long an accepted connection may send nothing before it is dropped. A connection that
/// has not begun its handshake costs a slot and proves nothing, and a source that opens many
/// of them is the cheapest way to hold the share.
const SIGNALS_SILENT_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

/// Bound on reading request headers, including between keep-alive requests.
const SIGNALS_HEADER_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Bound on a response write that makes no progress.
const SIGNALS_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Age at which an authenticated connection is closed after its current request.
const SIGNALS_MAX_CONNECTION_AGE: std::time::Duration = std::time::Duration::from_secs(300);

/// Header naming the producer's release on every cross-site answer.
const GRID_VERSION_HEADER: &str = "x-grid-version";

/// Who is asking, which decides what they are served.
///
/// Decided from the certificate a connection presented, before any request
/// parameter is read, so a caller cannot widen its scope by asking differently.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Caller {
    /// Another site, named by the certificate it presented.
    ///
    /// Carries the labels this site holds for that peer, matched against the
    /// local `GridSite` record rather than the peer's own claim. `None` when
    /// this site holds no record for the name, holds one that refuses reads, or
    /// holds pins the presented key does not match, or when no certificate was
    /// presented at all. A `None` peer is served nothing.
    Peer(Option<BTreeMap<String, String>>),
    /// The co-located gateway, proven by this site's own certificate.
    Local,
}

/// How a caller is named on the signals listener.
#[derive(Clone)]
struct SignalsIdentity {
    /// Keys peers have declared, and the labels held for each.
    peers: PeerIdentities,
    /// This site's own leaf, when it has one.
    own: Option<grid_network::OwnLeaf>,
    /// Whether callers are named by pinned key or by SPIFFE ID.
    trust: PeerTrustMode,
}

/// Everything this operator publishes on the signals path.
#[derive(Clone)]
pub struct Published {
    /// Independently persisted gateway diagnostic evidence.
    feedback: crate::gateway_ages::GatewayFeedback,
    /// This site's own signals.
    site: crate::signals::SignalStore,
    /// What peers reported about themselves.
    peers: crate::signals::SignalStore,
    /// When the poller last tried each peer, for this site's own gateway only.
    rounds: crate::signals::PeerRounds,
    /// Latest response-size result of the local Gateway's process-wide relay.
    relay_capacity: crate::signals::RelayCapacity,
    /// This site's providers, for peers building candidates.
    providers: site_providers::LocalProviders,
    /// This site's membership mode, named on every answer.
    membership: &'static str,
    /// Whether settled startup reserved an ordered signal publisher for this source.
    ordered_publication: bool,
}

impl Published {
    /// Everything the listener serves, with ordered publication decided after startup settles.
    #[expect(
        clippy::too_many_arguments,
        reason = "the publication state is one cohesive snapshot"
    )]
    #[must_use]
    pub fn new(
        feedback: crate::gateway_ages::GatewayFeedback,
        site: crate::signals::SignalStore,
        peers: crate::signals::SignalStore,
        rounds: crate::signals::PeerRounds,
        relay_capacity: crate::signals::RelayCapacity,
        providers: site_providers::LocalProviders,
        membership: &'static str,
    ) -> Self {
        Self {
            feedback,
            site,
            peers,
            rounds,
            relay_capacity,
            providers,
            membership,
            ordered_publication: false,
        }
    }
}

/// What the signals listener needs from startup.
pub struct SignalsListener {
    /// Explicit bind address, else [`SIGNALS_DEFAULT_V6`] with an IPv4 fallback.
    bind: Option<SocketAddr>,
    /// Kube client, for this site's TLS material.
    client: Client,
    /// The actual publisher reservation, inspected after startup settles.
    publication: Arc<OperatorCtx>,
    /// What is served.
    published: Published,
    /// Keys peers have declared, and the labels held for each.
    peer_identities: PeerIdentities,
    /// Whether callers are named by pinned key or by SPIFFE ID.
    trust: PeerTrustMode,
    /// Authenticated connections one identity may hold.
    max_per_peer: usize,
    /// Concurrent handshakes one source address may hold.
    max_per_source: usize,
}

impl SignalsListener {
    /// A listener over `bind`, serving `published` to callers named by `peer_identities`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the listener configuration is one startup snapshot"
    )]
    #[must_use]
    pub fn new(
        bind: Option<SocketAddr>,
        client: Client,
        publication: Arc<OperatorCtx>,
        published: Published,
        peer_identities: PeerIdentities,
        trust: PeerTrustMode,
        max_per_peer: usize,
        max_per_source: usize,
    ) -> Self {
        Self {
            bind,
            client,
            publication,
            published,
            peer_identities,
            trust,
            max_per_peer,
            max_per_source,
        }
    }

    /// Serve until this site's TLS material changes, or wait while it is unavailable.
    async fn serve_once(
        &self,
        app: &axum::Router,
        advertised: Option<&str>,
        shutdown: crate::shutdown::Shutdown,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (tls, own) = Box::pin(signals_identity(&self.client)).await;
        let Some(tls) = tls else {
            tracing::warn!("signals: TLS material unavailable; not serving the rollup (fail closed)");
            tokio::time::sleep(SIGNALS_TLS_POLL).await;
            return Ok(());
        };
        let identity = SignalsIdentity {
            peers: self.peer_identities.clone(),
            own: own.clone(),
            trust: self.trust,
        };
        let listener = bind_signals(self.bind).await?;
        let bound = listener
            .local_addr()
            .map_or_else(|_| "unknown".to_owned(), |a| a.to_string());
        tracing::info!(addr = %bound, advertised = ?advertised, tls = true, "signals server serving; peers poll the advertised endpoint");
        let admission = Admission::new(self.max_per_peer, self.max_per_source, self.peer_identities.clone());
        let changed = material_changed(self.client.clone(), own);
        let serving = Serving {
            tls,
            app: app.clone(),
            identity,
        };
        serve_signals_tls(listener, serving, admission, changed, shutdown).await
    }
}

/// Serve the coarse signal rollup on the single mTLS wire path, fail closed.
///
/// There is no plaintext branch: without verified TLS material the rollup is
/// not exposed at all, rather than served to every caller as `Local`. The
/// listener rebinds whenever this site's certificate changes, because rustls
/// fixes the verifier at build time.
///
/// # Errors
///
/// Returns an error when the listener cannot serve and retrying is no longer
/// possible.
pub async fn run_signals_server(
    listener: Option<SignalsListener>,
    swim: SwimStartup,
    shutdown: crate::shutdown::Shutdown,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let Some(mut listener) = listener else {
        return Ok(());
    };
    // Peers learn this listener from the advertised address, so it waits for SWIM to settle.
    let swim = swim_settled(swim).await;
    listener.published.ordered_publication = ordered_publication_capable(&listener.publication);
    let advertised = swim.and_then(|handle| handle.signals_address().map(str::to_owned));
    let app = signals_app(listener.published.clone());

    // The opt-in listener rebinds on every material change, so a transient
    // bind blip (a socket in TIME_WAIT across a rebind) must not be fatal to
    // reconcile and the metrics server through `try_join!`: a serve error logs
    // and retries rather than propagating.
    while !shutdown.is_triggered() {
        match listener.serve_once(&app, advertised.as_deref(), shutdown.clone()).await {
            Ok(()) if !shutdown.is_triggered() => {
                tracing::info!("signals TLS material changed; serving again");
            },
            Ok(()) => {},
            Err(error) => {
                tracing::error!(%error, bind = ?listener.bind, "signals listener error; retrying");
                tokio::time::sleep(SIGNALS_TLS_POLL).await;
            },
        }
    }
    Ok(())
}

/// Whether settled startup installed a publisher that can emit provider revision rows.
///
/// A configured mode or site name alone does not establish a reserved publisher.
fn ordered_publication_capable(ctx: &OperatorCtx) -> bool {
    ctx.publisher().is_some()
}

/// Bind `explicit`, else [`SIGNALS_DEFAULT_V6`], falling back to [`SIGNALS_DEFAULT_V4`] without IPv6.
async fn bind_signals(explicit: Option<SocketAddr>) -> std::io::Result<tokio::net::TcpListener> {
    bind_with_fallback(explicit, |addr| std::future::ready(bind_dual_stack(addr))).await
}

/// Bind `addr`, an IPv6 wildcard accepting IPv4 too even where `bindv6only` is set.
fn bind_dual_stack(addr: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        socket.set_only_v6(false)?;
    }
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    tokio::net::TcpListener::from_std(socket.into())
}

/// Bind with `bind`, falling back to IPv4 only for the default address on a host without IPv6.
async fn bind_with_fallback<Listener, Bind, Bound>(
    explicit: Option<SocketAddr>,
    bind: Bind,
) -> std::io::Result<Listener>
where
    Bind: Fn(SocketAddr) -> Bound,
    Bound: Future<Output = std::io::Result<Listener>>,
{
    if let Some(addr) = explicit {
        return bind(addr).await;
    }
    match bind(SIGNALS_DEFAULT_V6).await {
        Err(error) if lacks_ipv6(&error) => {
            tracing::info!(%error, fallback = %SIGNALS_DEFAULT_V4, "no IPv6 for the signals listener; binding IPv4");
            bind(SIGNALS_DEFAULT_V4).await
        },
        bound => bound,
    }
}

/// Whether a bind failed because the host has no IPv6.
fn lacks_ipv6(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::AddrNotAvailable || error.raw_os_error() == Some(EAFNOSUPPORT)
}

/// What every connection on one listener is served with.
#[derive(Clone)]
struct Serving {
    /// TLS for the handshake.
    tls: ServerTlsConfig,
    /// The signals routes.
    app: axum::Router,
    /// How callers are named.
    identity: SignalsIdentity,
}

/// Accept signals connections, deciding scope from the certificate presented.
async fn serve_signals_tls(
    listener: tokio::net::TcpListener,
    serving: Serving,
    mut admission: Admission,
    changed: impl Future<Output = ()> + Send,
    shutdown: crate::shutdown::Shutdown,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut changed = std::pin::pin!(changed);
    loop {
        let accepted = tokio::select! {
            biased;
            () = shutdown.triggered() => {
                // Close the socket, so a new connection is refused at once rather than left in
                // the backlog until its client times out, then let open connections finish.
                drop(listener);
                drain_connections(&admission.slots, admission.capacity).await;
                return Ok(());
            },
            () = &mut changed => return Ok(()),
            accepted = listener.accept() => accepted,
        };
        let Some((stream, remote)) = accepted_or_backoff(accepted).await else {
            continue;
        };
        let Some((slot, turn, source, silent)) = admission.admit(remote) else {
            continue;
        };
        let serve = Box::pin(serve_signals_connection(
            serving.clone(),
            stream,
            remote,
            Handshaking {
                turn,
                source,
                silent,
                peers: admission.peers.clone(),
                warned: Arc::clone(&admission.warned),
            },
            shutdown.clone(),
        ));
        tokio::spawn(async move {
            serve.await;
            drop(slot);
        });
    }
}

/// Wait for every open signals connection to finish, up to [`SHUTDOWN_GRACE`].
///
/// Holding every permit means nothing is being served, which is the only way
/// to know no peer is mid-answer. A peer still answering at the end of the
/// grace loses its connection when the process goes.
async fn drain_connections(slots: &Arc<tokio::sync::Semaphore>, capacity: usize) {
    let all = u32::try_from(capacity).unwrap_or(u32::MAX);
    match tokio::time::timeout(SHUTDOWN_GRACE, slots.acquire_many(all)).await {
        Ok(Ok(permits)) => {
            drop(permits);
            tracing::debug!("signals: every connection closed");
        },
        Ok(Err(_closed)) => {},
        Err(_elapsed) => tracing::warn!("signals: connections still open at the end of the grace"),
    }
}

/// The accepted connection, or `None` after pausing on a failed accept.
async fn accepted_or_backoff(
    accepted: std::io::Result<(tokio::net::TcpStream, SocketAddr)>,
) -> Option<(tokio::net::TcpStream, SocketAddr)> {
    match accepted {
        Ok(accepted) => Some(accepted),
        Err(error) => {
            // EMFILE fails every accept until a descriptor frees.
            tracing::warn!(%error, "signals accept failed");
            tokio::time::sleep(SIGNALS_ACCEPT_BACKOFF).await;
            None
        },
    }
}

/// The connection caps one listener enforces.
struct Admission {
    /// Every open connection.
    slots: Arc<tokio::sync::Semaphore>,
    /// The permits [`Self::slots`] was given.
    capacity: usize,
    /// Handshakes in progress, across every source.
    handshakes: Arc<tokio::sync::Semaphore>,
    /// Handshakes in progress, per source.
    sources: SourceSlots,
    /// Accepted connections that have sent nothing yet, per source. Separate from `sources`
    /// and much tighter: behind a router every peer is one source, so the handshake cap has
    /// to cover the whole peer set, while a source that sends nothing earns a quarter of it.
    silent: SourceSlots,
    /// Authenticated peer connections, per site.
    peers: PeerSlots,
    /// Connections one peer may hold.
    per_peer: usize,
    /// The declared members the caps are sized for.
    members: PeerIdentities,
    /// When a shed connection was last warned about, shared with every connection task.
    warned: Arc<std::sync::Mutex<Option<std::time::Instant>>>,
}

impl Admission {
    /// Caps for one listener: `max_per_peer` connections per site, `max_per_source`
    /// handshakes per source address, and room for every one of `members`.
    fn new(max_per_peer: usize, max_per_source: usize, members: PeerIdentities) -> Self {
        let share = SIGNALS_MAX_HANDSHAKES / 2;
        let mut admission = Self {
            slots: Arc::new(tokio::sync::Semaphore::new(SIGNALS_MAX_CONNECTIONS)),
            capacity: SIGNALS_MAX_CONNECTIONS,
            handshakes: Arc::new(tokio::sync::Semaphore::new(SIGNALS_MAX_HANDSHAKES)),
            sources: SourceSlots::new(
                max_per_source.min(share),
                max_per_source.max(SIGNALS_MAX_PER_SOURCE_48).min(share),
            ),
            silent: SourceSlots::new((share / 4).max(1), (share / 4).max(1)),
            peers: PeerSlots::new(
                max_per_peer,
                SIGNALS_MAX_CONNECTIONS.saturating_sub(SIGNALS_LOCAL_RESERVE + SIGNALS_MAX_HANDSHAKES),
            ),
            per_peer: max_per_peer.max(1),
            members,
            warned: Arc::default(),
        };
        admission.size_for_members();
        crate::metrics::set_signals_connection_cap(admission.capacity);
        crate::metrics::set_signals_admission(crate::metrics::AdmissionHandles {
            slots: Arc::clone(&admission.slots),
            handshakes: Arc::clone(&admission.handshakes),
            max_handshakes: SIGNALS_MAX_HANDSHAKES,
            sources: Arc::clone(&admission.sources.pending),
            source_cap: admission.sources.limit,
        });
        admission
    }

    /// Grow the caps to fit every declared member, never shrinking them under a held slot.
    fn size_for_members(&mut self) {
        let wanted = self
            .members
            .count()
            .saturating_mul(self.per_peer)
            .saturating_add(SIGNALS_LOCAL_RESERVE + SIGNALS_MAX_HANDSHAKES)
            .clamp(SIGNALS_MAX_CONNECTIONS, SIGNALS_CONNECTIONS_CEILING);
        let grow = wanted.saturating_sub(self.capacity);
        if grow > 0 {
            self.slots.add_permits(grow);
            self.peers.total.add_permits(grow);
            self.capacity = wanted;
            crate::metrics::set_signals_connection_cap(wanted);
            tracing::info!(cap = wanted, "signals connection cap grown for the declared members");
        }
    }

    /// A connection slot, a handshake turn and a source slot for `remote`, or `None` to shed it.
    fn admit(
        &mut self,
        remote: SocketAddr,
    ) -> Option<(
        tokio::sync::OwnedSemaphorePermit,
        tokio::sync::OwnedSemaphorePermit,
        SourceSlot,
        SourceSlot,
    )> {
        self.size_for_members();
        let held = Arc::clone(&self.slots)
            .try_acquire_owned()
            .map_err(|_full| SignalsShedLimit::Total)
            .and_then(|slot| {
                let turn = Arc::clone(&self.handshakes)
                    .try_acquire_owned()
                    .map_err(|_full| SignalsShedLimit::Handshake)?;
                let source = self.sources.acquire(remote.ip()).ok_or(SignalsShedLimit::Source)?;
                let silent = self.silent.acquire(remote.ip()).ok_or(SignalsShedLimit::Silent)?;
                Ok((slot, turn, source, silent))
            });
        held.inspect_err(|limit| shed(remote, *limit, &self.warned)).ok()
    }
}

/// Record a shed connection, warning at most once per [`SIGNALS_SHED_WARN_EVERY`].
fn shed(remote: SocketAddr, limit: SignalsShedLimit, warned: &std::sync::Mutex<Option<std::time::Instant>>) {
    crate::metrics::record_signals_shed(limit);
    let quiet = {
        let mut warned = warned.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let quiet = warned.is_some_and(|at| at.elapsed() < SIGNALS_SHED_WARN_EVERY);
        if !quiet {
            *warned = Some(std::time::Instant::now());
        }
        quiet
    };
    if quiet {
        tracing::debug!(%remote, limit = limit.as_str(), "signals connection shed");
    } else {
        tracing::warn!(%remote, limit = limit.as_str(), "signals connection limit reached; shedding");
    }
}

/// Open handshakes per source, each capped, with a second cap per global IPv6 /48. At a cap the
/// newest handshake is refused, so a flood from one source cannot cut its own handshakes that are
/// already in progress; [`SIGNALS_HANDSHAKE_TIMEOUT`] bounds how long a slow one holds a slot.
#[derive(Clone)]
struct SourceSlots {
    /// Pending handshakes by source key.
    pending: Arc<std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>>,
    /// Cap per source key.
    limit: usize,
    /// Cap per global unicast IPv6 /48.
    limit_48: usize,
}

impl SourceSlots {
    /// A tracker allowing `limit` handshakes per source and `limit_48` per IPv6 /48.
    fn new(limit: usize, limit_48: usize) -> Self {
        Self {
            pending: Arc::default(),
            limit,
            limit_48,
        }
    }

    /// A slot for `ip`, released on drop, or `None` at either cap.
    fn acquire(&self, ip: std::net::IpAddr) -> Option<SourceSlot> {
        let (key, wider) = source_keys(ip);
        let mut pending = self.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let full = std::iter::once((key, self.limit))
            .chain(wider.map(|wider| (wider, self.limit_48)))
            .any(|(counted, limit)| pending.get(&counted).copied().unwrap_or(0) >= limit);
        if full {
            return None;
        }
        for counted in std::iter::once(key).chain(wider) {
            *pending.entry(counted).or_default() += 1;
        }
        drop(pending);
        Some(SourceSlot {
            slots: self.clone(),
            keys: (key, wider),
        })
    }

    /// Handshakes pending for `ip`'s source key.
    #[cfg(test)]
    fn held(&self, ip: std::net::IpAddr) -> usize {
        let (key, _) = source_keys(ip);
        let pending = self.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        pending.get(&key).copied().unwrap_or(0)
    }
}

/// The keys a source counts against: a global unicast IPv6 /64 and its /48, else its own address.
fn source_keys(ip: std::net::IpAddr) -> (std::net::IpAddr, Option<std::net::IpAddr>) {
    let prefix = |v6: std::net::Ipv6Addr, bits: u32| -> std::net::IpAddr {
        std::net::Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << (128 - bits))).into()
    };
    match ip.to_canonical() {
        // 2000::/3 is the global unicast range.
        std::net::IpAddr::V6(v6) if v6.to_bits() >> 125 == 0b001 => (prefix(v6, 64), Some(prefix(v6, 48))),
        scoped @ (std::net::IpAddr::V4(_) | std::net::IpAddr::V6(_)) => (scoped, None),
    }
}

/// One held handshake slot.
struct SourceSlot {
    /// The tracker to release into.
    slots: SourceSlots,
    /// The keys counted.
    keys: (std::net::IpAddr, Option<std::net::IpAddr>),
}

impl Drop for SourceSlot {
    fn drop(&mut self) {
        let mut pending = self
            .slots
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for key in std::iter::once(self.keys.0).chain(self.keys.1) {
            if let std::collections::hash_map::Entry::Occupied(mut held) = pending.entry(key) {
                *held.get_mut() = held.get().saturating_sub(1);
                if *held.get() == 0 {
                    held.remove();
                }
            }
        }
    }
}

/// Open authenticated peer connections per site, under a cap across all peers.
#[derive(Clone)]
struct PeerSlots {
    /// Open connections by site.
    open: Arc<std::sync::Mutex<std::collections::HashMap<String, usize>>>,
    /// Cap per site.
    limit: usize,
    /// Cap across every peer.
    total: Arc<tokio::sync::Semaphore>,
}

impl PeerSlots {
    /// A tracker allowing `limit` connections per site and `total` across them.
    fn new(limit: usize, total: usize) -> Self {
        Self {
            open: Arc::default(),
            limit: limit.max(1),
            total: Arc::new(tokio::sync::Semaphore::new(total.max(1))),
        }
    }

    /// A slot for `site`, released on drop, or `None` at either cap.
    fn acquire(&self, site: &str) -> Option<PeerSlot> {
        let permit = Arc::clone(&self.total).try_acquire_owned().ok()?;
        let mut open = self.open.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = open.entry(site.to_owned()).or_default();
        if *count >= self.limit {
            return None;
        }
        *count = count.saturating_add(1);
        drop(open);
        Some(PeerSlot {
            slots: self.clone(),
            site: site.to_owned(),
            _permit: permit,
        })
    }
}

/// One held authenticated slot.
struct PeerSlot {
    /// The tracker to release into.
    slots: PeerSlots,
    /// The site counted.
    site: String,
    /// The share of the cap across peers.
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for PeerSlot {
    fn drop(&mut self) {
        let mut open = self
            .slots
            .open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = open.get_mut(&self.site) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                open.remove(&self.site);
            }
        }
    }
}

/// A connection still in its handshake: the slots it holds, and the per-peer caps that follow.
struct Handshaking {
    /// Released once the handshake ends.
    turn: tokio::sync::OwnedSemaphorePermit,
    /// Released once the handshake ends.
    source: SourceSlot,
    /// Released as soon as the connection sends anything, or when it is dropped for sending
    /// nothing. It covers only the window before the first byte.
    silent: SourceSlot,
    /// Where the authenticated connection is counted.
    peers: PeerSlots,
    /// When a shed connection was last warned about, shared across the listener.
    warned: Arc<std::sync::Mutex<Option<std::time::Instant>>>,
}

/// Who a leaf speaks for and the site it counts against, `Local` only for this site's current leaf.
fn caller_for(leaf: Option<&[u8]>, identity: &SignalsIdentity, remote: SocketAddr) -> (Caller, Option<String>) {
    let Some(leaf) = leaf else {
        tracing::debug!(%remote, "signals caller presented no certificate");
        return (Caller::Peer(None), None);
    };
    let fingerprint = crate::signals::leaf_fingerprint(leaf);
    if identity.own.as_ref().is_some_and(|own| own.is_own(&fingerprint)) {
        return (Caller::Local, None);
    }
    let named = match identity.trust {
        PeerTrustMode::Pin => identity.peers.resolve_site_by_key(&fingerprint),
        PeerTrustMode::Spiffe => site_by_spiffe(leaf, identity),
    };
    let Some((site, labels)) = named else {
        tracing::debug!(%remote, "signals caller is not a site this one names");
        return (Caller::Peer(None), None);
    };
    // A pin or SPIFFE ID picks the site; the leaf must also name only that site, as the poller
    // requires of the peers it reads.
    if !certs::leaf_names_site(leaf, &site) {
        tracing::debug!(%remote, %site, "signals caller's leaf does not name the site it matched");
        return (Caller::Peer(None), None);
    }
    (Caller::Peer(Some(labels)), Some(site))
}

/// Spiffe mode: the site the leaf's SPIFFE ID names, with its labels, never this site's own.
fn site_by_spiffe(leaf: &[u8], identity: &SignalsIdentity) -> Option<(String, BTreeMap<String, String>)> {
    let spiffe = certs::leaf_spiffe_id(leaf)?;
    let own_id = identity.own.as_ref().and_then(|own| own.spiffe.as_ref());
    if own_id == Some(&spiffe) {
        return None;
    }
    let site = certs::site_of_spiffe_id(&spiffe)?;
    identity.peers.labels_for(site).map(|labels| (site.to_owned(), labels))
}

/// Whether `tcp` sent anything within [`SIGNALS_SILENT_TIMEOUT`].
///
/// A connection that never speaks costs a slot and proves nothing, and opening many of them
/// is the cheapest way to hold the handshake share. Require at least one byte before the
/// deadline; `peek()` does not consume it, so the TLS handshake still sees the `ClientHello`.
/// Returns `false` if shutdown wins the race.
async fn spoke_in_time(tcp: &tokio::net::TcpStream, remote: SocketAddr, shutdown: &crate::shutdown::Shutdown) -> bool {
    let mut first_byte = [0_u8; 1];
    let ready = tokio::select! {
        biased;
        () = shutdown.triggered() => return false,
        ready = tokio::time::timeout(SIGNALS_SILENT_TIMEOUT, tcp.peek(&mut first_byte)) => ready,
    };
    if matches!(ready, Ok(Ok(bytes_read)) if bytes_read > 0) {
        return true;
    }
    crate::metrics::record_signals_shed(SignalsShedLimit::Silent);
    tracing::debug!(%remote, "signals connection sent nothing; dropping");
    false
}

/// Handshake one connection, then serve it with the scope its certificate earns.
#[cfg_attr(
    not(feature = "fips"),
    expect(clippy::large_stack_frames, reason = "async future over a rustls handshake")
)]
async fn serve_signals_connection(
    serving: Serving,
    tcp: tokio::net::TcpStream,
    remote: SocketAddr,
    handshaking: Handshaking,
    shutdown: crate::shutdown::Shutdown,
) {
    let handshake = (handshaking.turn, handshaking.source);
    if !spoke_in_time(&tcp, remote, &shutdown).await {
        return;
    }
    // It has spoken, so it no longer counts against the silent cap; the handshake caps take over.
    drop(handshaking.silent);
    let accepted = tokio::select! {
        biased;
        () = shutdown.triggered() => return,
        accepted = tokio::time::timeout(SIGNALS_HANDSHAKE_TIMEOUT, tls_backend::accept(tcp, &serving.tls)) => accepted,
    };
    // The handshake caps cover only the unauthenticated phase.
    drop(handshake);
    let Ok(Ok(stream)) = accepted else {
        tracing::debug!(%remote, "signals handshake failed or timed out");
        return;
    };
    let Some(leaf) = tls_backend::server_peer_leaf_der(&stream) else {
        return;
    };
    let (caller, site) = caller_for(Some(&leaf), &serving.identity, remote);
    let slot = match (&caller, site) {
        (Caller::Local, _) => None,
        (_, Some(site)) => {
            let Some(slot) = handshaking.peers.acquire(&site) else {
                shed(remote, SignalsShedLimit::Peer, &handshaking.warned);
                tracing::debug!(%remote, site, "signals site at its connection cap; answering 503");
                Box::pin(serve_http(
                    stream,
                    unavailable(),
                    (Caller::Peer(None), None),
                    remote,
                    shutdown,
                ))
                .await;
                return;
            };
            Some(slot)
        },
        (_, None) => return,
    };
    let rescope = Some((Arc::<[u8]>::from(leaf), serving.identity));
    Box::pin(serve_http(stream, serving.app, (caller, rescope), remote, shutdown)).await;
    drop(slot);
}

/// Answers every request 503, for a caller shed at its cap.
fn unavailable() -> axum::Router {
    axum::Router::new().fallback(|| std::future::ready(http::StatusCode::SERVICE_UNAVAILABLE))
}

/// A connection's caller, and the leaf and identity to name it again by on each request.
type Scope = (Caller, Option<(Arc<[u8]>, SignalsIdentity)>);

/// Serve HTTP on an authenticated stream with the scope `caller` earned, bounded by every signals timeout.
///
/// With a leaf and identity to rescope by, each request is named again against the current
/// peer records, so a peer removed or re-keyed is refused on its next request, not at reconnect.
async fn serve_http(
    stream: tls_backend::ServerTlsStream,
    app: axum::Router,
    (caller, rescope): Scope,
    remote: SocketAddr,
    shutdown: crate::shutdown::Shutdown,
) {
    // A shed caller gets one answer, then the connection closes.
    let keep_alive = caller != Caller::Peer(None);
    let service = hyper::service::service_fn(move |request: http::Request<hyper::body::Incoming>| {
        use tower::Service as _;
        let mut request = request;
        let scoped = rescope.as_ref().map_or_else(
            || caller.clone(),
            |(leaf, identity)| caller_for(Some(leaf), identity, remote).0,
        );
        request.extensions_mut().insert(scoped);
        app.clone().call(request)
    });
    let io = hyper_util::rt::TokioIo::new(WriteDeadline::new(stream, SIGNALS_WRITE_TIMEOUT));
    let connection = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(SIGNALS_HEADER_READ_TIMEOUT)
        .keep_alive(keep_alive)
        .serve_connection(io, service);
    if let Err(error) = Box::pin(serve_until_aged(connection, SIGNALS_MAX_CONNECTION_AGE, shutdown)).await {
        tracing::debug!(%remote, %error, "signals connection ended");
    }
}

/// Serve `connection`, then let it finish its current request and close once it reaches `max_age`.
async fn serve_until_aged<Io, Service>(
    connection: hyper::server::conn::http1::Connection<Io, Service>,
    max_age: std::time::Duration,
    shutdown: crate::shutdown::Shutdown,
) -> hyper::Result<()>
where
    Io: hyper::rt::Read + hyper::rt::Write + Unpin,
    Service: hyper::service::HttpService<hyper::body::Incoming>,
    Service::ResBody: 'static,
    <Service::ResBody as hyper::body::Body>::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let mut connection = std::pin::pin!(connection);
    tokio::select! {
        biased;
        result = connection.as_mut() => return result,
        () = shutdown.triggered() => {},
        () = tokio::time::sleep(max_age) => {},
    }
    connection.as_mut().graceful_shutdown();
    tokio::time::timeout(SIGNALS_WRITE_TIMEOUT, connection)
        .await
        .unwrap_or(Ok(()))
}

/// A stream whose writes fail once they make no progress for `limit`.
struct WriteDeadline<Stream> {
    /// The wrapped stream.
    inner: Stream,
    /// Longest a write may stay pending.
    limit: std::time::Duration,
    /// Armed while a write is pending.
    stalled: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl<Stream> WriteDeadline<Stream> {
    /// Wrap `inner`, failing a write pending longer than `limit`.
    fn new(inner: Stream, limit: std::time::Duration) -> Self {
        Self {
            inner,
            limit,
            stalled: None,
        }
    }

    /// Track one write attempt, turning a stall past the limit into an error.
    fn guard<Output>(
        &mut self,
        cx: &mut std::task::Context<'_>,
        attempt: std::task::Poll<std::io::Result<Output>>,
    ) -> std::task::Poll<std::io::Result<Output>> {
        if attempt.is_ready() {
            self.stalled = None;
            return attempt;
        }
        let limit = self.limit;
        let stalled = self.stalled.get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        match stalled.as_mut().poll(cx) {
            std::task::Poll::Ready(()) => std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "signals response write stalled",
            ))),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl<Stream: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for WriteDeadline<Stream> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<Stream: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for WriteDeadline<Stream> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let attempt = std::pin::Pin::new(&mut this.inner).poll_write(cx, buf);
        this.guard(cx, attempt)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let attempt = std::pin::Pin::new(&mut this.inner).poll_flush(cx);
        this.guard(cx, attempt)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let attempt = std::pin::Pin::new(&mut this.inner).poll_shutdown(cx);
        this.guard(cx, attempt)
    }
}

/// Signals and feedback routes sharing the certificate-derived caller scope.
fn signals_app(published: Published) -> axum::Router {
    let membership = http::HeaderValue::from_static(published.membership);
    axum::Router::new()
        .route(crate::signals::SIGNALS_PATH, axum::routing::get(signals_handler))
        .route(site_providers::PROVIDERS_PATH, axum::routing::get(providers_handler))
        .route(grid_signals::feedback::INGEST_PATH, axum::routing::post(ingest_handler))
        .with_state(published)
        .layer(axum::middleware::map_response(
            move |mut response: axum::response::Response| {
                let headers = response.headers_mut();
                headers.insert(crate::signals::MEMBERSHIP_HEADER, membership.clone());
                headers.insert(GRID_VERSION_HEADER, http::HeaderValue::from_static(version::VERSION));
                std::future::ready(response)
            },
        ))
}

/// Accept completed ingests only from the certificate-proven local gateway.
async fn ingest_handler(
    axum::extract::State(published): axum::extract::State<Published>,
    axum::Extension(caller): axum::Extension<Caller>,
    request: axum::extract::Request,
) -> axum::response::Response {
    published.feedback.respond(caller == Caller::Local, request).await
}

/// Serve the coarse rollup, following the multi-target exporter pattern.
///
/// `target` names one provider, `collect[]` names the signals wanted. Scope
/// comes from the connection, so no parameter can widen it.
async fn signals_handler(
    axum::extract::State(published): axum::extract::State<Published>,
    axum::Extension(caller): axum::Extension<Caller>,
    axum::extract::Query(params): axum::extract::Query<Vec<(String, String)>>,
) -> axum::response::Response {
    let target = params.iter().find(|(k, _)| k == "target").map(|(_, v)| v.as_str());
    let collect: Vec<String> = params
        .iter()
        .filter(|(k, _)| k == "collect[]" || k == "collect")
        .map(|(_, v)| v.clone())
        .collect();

    // Local, the site's own data plane, gets the whole grid view unscoped.
    // Access policy bounds peer reads, not the site reading itself.
    let now = crate::signals::ClockReading::now();
    let (body, oldest, reader) = match &caller {
        Caller::Local => {
            let (body, oldest) = local_relay(&published, target, &collect, now);
            (body, oldest, site_providers::Reader::Local)
        },
        Caller::Peer(Some(labels)) => {
            let (body, oldest) = published.site.render(target, &collect, Some(labels), now);
            (body, oldest, site_providers::Reader::Peer(labels))
        },
        Caller::Peer(None) => return refused(),
    };
    with_catalog_version(served(body, oldest, now.wall), &published, reader)
}

/// `response` naming the version of the catalog `reader` would read, so it re-reads only when
/// that changes.
fn with_catalog_version(
    mut response: axum::response::Response,
    published: &Published,
    reader: site_providers::Reader<'_>,
) -> axum::response::Response {
    if let Some(rendered) = published.providers.rendered(reader) {
        if let Ok(version) = http::HeaderValue::from_str(&rendered.version) {
            response.headers_mut().insert(site_providers::VERSION_HEADER, version);
        }
        response = with_admission_contract(
            response,
            rendered.admission_contract.filter(|_| published.ordered_publication),
        );
    }
    response
}

/// Name the source-ranked admission extension only when the paired provider view is complete.
fn with_admission_contract(
    mut response: axum::response::Response,
    admission_contract: Option<u32>,
) -> axum::response::Response {
    if let Some(contract) = admission_contract
        && let Ok(value) = http::HeaderValue::from_str(&contract.to_string())
    {
        response
            .headers_mut()
            .insert(site_providers::ADMISSION_CONTRACT_HEADER, value);
    }
    response
}

/// Serve this site's providers, scoped by the caller's certificate like its signals.
async fn providers_handler(
    axum::extract::State(published): axum::extract::State<Published>,
    axum::Extension(caller): axum::Extension<Caller>,
) -> axum::response::Response {
    let reader = match &caller {
        Caller::Local => site_providers::Reader::Local,
        Caller::Peer(Some(labels)) => site_providers::Reader::Peer(labels),
        Caller::Peer(None) => return refused(),
    };
    // Before the first publish an answer would read as no providers, so a peer keeps what it holds.
    let Some(rendered) = published.providers.rendered(reader) else {
        return http::StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let contract = site_providers::CONTRACT_VERSION.to_string();
    // The version and the body come from one render, so the reader records what it read.
    let response = (
        [
            (http::header::CONTENT_TYPE.as_str(), "application/json"),
            (site_providers::CONTRACT_HEADER, contract.as_str()),
            (site_providers::VERSION_HEADER, rendered.version.as_str()),
        ],
        rendered.body,
    )
        .into_response();
    with_admission_contract(
        response,
        rendered.admission_contract.filter(|_| published.ordered_publication),
    )
}

/// Reserve poll-round rows first so provider payloads cannot hide the evidence of a silent peer.
/// Local provider batches then precede peer batches in the remaining bytes.
fn local_relay(
    published: &Published,
    target: Option<&str>,
    collect: &[String],
    now: crate::signals::ClockReading,
) -> (String, std::time::Duration) {
    let rounds = published.rounds.render_bounded(crate::signals::MAX_RELAY_BYTES);
    let remaining = crate::signals::MAX_RELAY_BYTES.saturating_sub(rounds.body.len());
    let site = published.site.render_bounded(target, collect, remaining, now);
    // Peers relay only to Local, and the peers store carries no access map.
    // A Peer(Some) relay would need per-target scoping added here.
    let peers = published
        .peers
        .render_bounded(target, collect, remaining.saturating_sub(site.body.len()), now);
    crate::metrics::record_relay_truncated(crate::metrics::RelayStore::Site, &site);
    crate::metrics::record_relay_truncated(crate::metrics::RelayStore::Peers, &peers);
    crate::metrics::record_relay_poll_rounds_omitted(rounds.rows_omitted);
    published.relay_capacity.observe(&site, &peers, rounds.rows_omitted);
    let mut body = rounds.body;
    body.push_str(&site.body);
    body.push_str(&peers.body);
    (body, site.oldest.max(peers.oldest))
}

/// Refuse a caller this site will not serve.
///
/// A status rather than an empty body: an empty exposition says nothing is held
/// right now, which a peer would chase as a fault; a refusal says the answer
/// will not change until an administrator changes it. The reason is the same
/// for every cause, so a caller learns only that it is refused.
fn refused() -> axum::response::Response {
    (
        http::StatusCode::FORBIDDEN,
        "signals: caller is not permitted to read this site\n",
    )
        .into_response()
}

/// One exposition response, with `Age` bounding the whole body and `Date` the
/// wall reading its stamps were written from.
///
/// A reader takes each row's age as `Date` minus its stamp. hyper's own `Date` is
/// cached and, after a backward clock step, stays frozen for about the size of
/// the step, which would age every row by that much; an explicit `Date` wins over
/// it.
fn served(body: String, oldest: std::time::Duration, wall: SystemTime) -> axum::response::Response {
    (
        [
            (http::header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8"),
            (http::header::AGE, &*oldest.as_secs().to_string()),
            (http::header::DATE, &*httpdate::fmt_http_date(wall)),
        ],
        body,
    )
        .into_response()
}

/// TLS for the signals listener, `None` when absent or unreadable, and this site's own leaf.
async fn signals_identity(client: &Client) -> (Option<ServerTlsConfig>, Option<grid_network::OwnLeaf>) {
    let Some(network) = site_name::network_or_none(client).await else {
        return (None, None);
    };
    (
        Box::pin(signals_listener_tls(&network, client)).await,
        Box::pin(own_leaf(&network, client)).await,
    )
}

/// TLS for the listener, or `None` when unconfigured or unreadable.
async fn signals_listener_tls(network: &GridNetwork, client: &Client) -> Option<ServerTlsConfig> {
    match grid_network::signals_server_config(network, client).await {
        Ok(config) => {
            if config.is_none() {
                tracing::info!("signals TLS not configured; rollup not exposed");
            }
            config
        },
        Err(error) => {
            // Configured but unreadable: fail closed rather than serve plaintext.
            tracing::error!(%error, "signals TLS configured but unavailable; not serving (fail closed)");
            None
        },
    }
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[expect(unused_qualifications, reason = "moved tests keep their original qualified paths")]
#[allow(clippy::expect_used, reason = "tests")]
mod tests {
    use std::time::UNIX_EPOCH;

    use kube::api::{Patch, PatchParams, PostParams};

    use super::*;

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
    use kube::Api;

    use crate::{
        cli::Membership,
        crd::{grid_network::SignalMode, inference_provider::ConditionStatus},
        runtime,
    };

    #[tokio::test]
    async fn feedback_handler_refuses_every_peer_scope() {
        let client = Client::new(
            tower::service_fn(|_request: http::Request<kube::client::Body>| async {
                std::future::pending::<Result<http::Response<axum::body::Body>, std::convert::Infallible>>().await
            }),
            "default",
        );
        let published = Published {
            site: crate::signals::SignalStore::new(),
            peers: crate::signals::SignalStore::new(),
            rounds: crate::signals::PeerRounds::default(),
            relay_capacity: crate::signals::RelayCapacity::default(),
            providers: crate::site_providers::LocalProviders::default(),
            membership: "Swim",
            ordered_publication: false,
            feedback: crate::gateway_ages::GatewayFeedback::new(client, crate::shutdown::Shutdown::never()),
        };
        for caller in [Caller::Peer(None), Caller::Peer(Some(BTreeMap::new()))] {
            let response = ingest_handler(
                axum::extract::State(published.clone()),
                axum::Extension(caller),
                http::Request::new(axum::body::Body::empty()),
            )
            .await;
            assert_eq!(
                response.status(),
                http::StatusCode::FORBIDDEN,
                "neither authorized peers nor absent identities can publish gateway status"
            );
        }
    }

    #[test]
    fn the_replaced_leaf_stays_local_until_the_gateway_reloads() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let (renewed, replaced, stranger) = ([1_u8, 1], [2_u8, 2], [3_u8, 3]);
        let identity = SignalsIdentity {
            peers: crate::signals::PeerIdentities::new(),
            own: Some(grid_network::OwnLeaf {
                fingerprint: crate::signals::leaf_fingerprint(&renewed),
                spiffe: None,
                previous: Some(crate::signals::leaf_fingerprint(&replaced)),
                anchors: None,
            }),
            trust: crate::signals::PeerTrustMode::Pin,
        };
        assert_eq!(
            caller_for(Some(&renewed), &identity, addr).0,
            Caller::Local,
            "the renewed leaf"
        );
        assert_eq!(
            caller_for(Some(&replaced), &identity, addr).0,
            Caller::Local,
            "the replaced leaf"
        );
        assert_eq!(
            caller_for(Some(&stranger), &identity, addr),
            (Caller::Peer(None), None),
            "anything else is not this site"
        );
    }

    #[test]
    fn signals_caller_scope_requires_a_positive_credential() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let leaf = [1_u8, 2, 3, 4];
        let own = |fingerprint: String| {
            Some(grid_network::OwnLeaf {
                fingerprint,
                spiffe: None,
                previous: None,
                anchors: None,
            })
        };

        let owner = SignalsIdentity {
            peers: crate::signals::PeerIdentities::new(),
            own: own(crate::signals::leaf_fingerprint(&leaf)),
            trust: crate::signals::PeerTrustMode::Pin,
        };
        // A caller that presents no certificate is served nothing, never Local.
        assert_eq!(caller_for(None, &owner, addr), (Caller::Peer(None), None));
        // This site's own certificate is the only key that earns Local.
        assert_eq!(caller_for(Some(&leaf), &owner, addr), (Caller::Local, None));

        // A certificate this site has not declared is served nothing, not Local.
        let stranger = SignalsIdentity {
            peers: crate::signals::PeerIdentities::new(),
            own: own("0".repeat(64)),
            trust: crate::signals::PeerTrustMode::Pin,
        };
        assert_eq!(caller_for(Some(&leaf), &stranger, addr), (Caller::Peer(None), None));
    }

    /// DER of a Grid-CA site certificate for `site`.
    fn site_der(site: &str) -> Vec<u8> {
        let ca = certs::generate_ca("grid-ca").expect("fixture");
        let cert = certs::generate_site_cert(&ca, site).expect("fixture");
        pem_der(&cert.cert_pem)
    }

    /// DER of the first PEM block.
    fn pem_der(pem: &str) -> Vec<u8> {
        pem::parse(pem).expect("fixture").into_contents()
    }

    /// Labels held for every known site in these tests.
    fn gpu() -> BTreeMap<String, String> {
        BTreeMap::from([("tier".to_owned(), "gpu".to_owned())])
    }

    /// A listener for site `hub` under `trust`, knowing `east` (pinned to `east_der`) and `west` (no pins).
    fn hub_identity(trust: crate::signals::PeerTrustMode, own: &[u8], east_der: &[u8]) -> SignalsIdentity {
        let record = |pins: Vec<String>| crate::signals::PeerRecord {
            labels: gpu(),
            pins,
            signals: None,
            sovereignty_zone: None,
        };
        let peers = crate::signals::PeerIdentities::new();
        peers.set(BTreeMap::from([
            (
                "east".to_owned(),
                record(vec![crate::signals::leaf_fingerprint(east_der)]),
            ),
            ("west".to_owned(), record(Vec::new())),
        ]));
        SignalsIdentity {
            peers,
            own: Some(grid_network::OwnLeaf {
                fingerprint: crate::signals::leaf_fingerprint(own),
                spiffe: Some(certs::spiffe_id("hub")),
                previous: None,
                anchors: None,
            }),
            trust,
        }
    }

    /// A key pinned for `east` whose leaf names another site is refused, as the poller refuses it.
    #[test]
    fn a_pinned_leaf_must_name_the_site_its_pin_picks() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let (own, west) = (site_der("hub"), site_der("west"));
        // west's leaf, pinned as east's.
        let pin = hub_identity(crate::signals::PeerTrustMode::Pin, &own, &west);
        assert_eq!(caller_for(Some(&west), &pin, addr), (Caller::Peer(None), None));
    }

    /// The same callers under both trust modes.
    #[test]
    fn signals_caller_by_trust_mode() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let (own, east, west, stranger) = (site_der("hub"), site_der("east"), site_der("west"), site_der("nowhere"));
        let reissued = site_der("hub");
        let pin = hub_identity(crate::signals::PeerTrustMode::Pin, &own, &east);
        let spiffe = hub_identity(crate::signals::PeerTrustMode::Spiffe, &own, &east);
        let named = || Caller::Peer(Some(gpu()));
        let cases = [
            ("own cert", Some(own.as_slice()), &pin, Caller::Local),
            ("pinned peer", Some(east.as_slice()), &pin, named()),
            ("unpinned peer", Some(west.as_slice()), &pin, Caller::Peer(None)),
            (
                "own site, another leaf",
                Some(reissued.as_slice()),
                &pin,
                Caller::Peer(None),
            ),
            ("own spiffe id", Some(own.as_slice()), &spiffe, Caller::Local),
            (
                "own spiffe id, another leaf",
                Some(reissued.as_slice()),
                &spiffe,
                Caller::Peer(None),
            ),
            ("known site", Some(east.as_slice()), &spiffe, named()),
            ("known site without pins", Some(west.as_slice()), &spiffe, named()),
            ("unknown site", Some(stranger.as_slice()), &spiffe, Caller::Peer(None)),
            ("junk leaf", Some(b"junk".as_slice()), &spiffe, Caller::Peer(None)),
            ("no certificate", None, &spiffe, Caller::Peer(None)),
        ];
        for (label, leaf, listener, want) in cases {
            let (caller, site) = caller_for(leaf, listener, addr);
            assert_eq!(caller, want, "{label}");
            let counted = matches!(want, Caller::Peer(Some(_)))
                .then(|| if leaf == Some(west.as_slice()) { "west" } else { "east" });
            assert_eq!(site.as_deref(), counted, "{label}: counted against the resolved site");
        }
    }

    /// Fresh caps, and a handshake slot for loopback against them. `silent` is its own
    /// tracker, as in the listener, so a test can watch either cap on its own.
    fn handshaking(sources: &SourceSlots, peers: &PeerSlots) -> Handshaking {
        handshaking_with(sources, &SourceSlots::new(1, 1), peers)
    }

    /// As [`handshaking`], with the quiet tracker named.
    fn handshaking_with(sources: &SourceSlots, silent: &SourceSlots, peers: &PeerSlots) -> Handshaking {
        let loopback = std::net::IpAddr::from([127, 0, 0, 1]);
        Handshaking {
            warned: Arc::default(),
            turn: Arc::new(tokio::sync::Semaphore::new(1))
                .try_acquire_owned()
                .expect("a free turn"),
            source: sources.acquire(loopback).expect("a free slot"),
            silent: silent.acquire(loopback).expect("a free quiet slot"),
            peers: peers.clone(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_client_is_dropped_before_its_handshake_is_waited_out() {
        let ca = certs::generate_ca("grid-ca").expect("fixture");
        let site = certs::generate_site_cert(&ca, "east").expect("fixture");
        let tls = tls_backend::build_server_config(
            ca.cert_pem.as_bytes(),
            site.cert_pem.as_bytes(),
            site.key_pem.as_bytes(),
        )
        .expect("fixture");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("fixture");
        let addr = listener.local_addr().expect("fixture");
        // Connects and never speaks.
        let _silent = tokio::net::TcpStream::connect(addr).await.expect("fixture");
        let (stream, remote) = listener.accept().await.expect("fixture");
        let identity = SignalsIdentity {
            peers: crate::signals::PeerIdentities::new(),
            own: None,
            trust: crate::signals::PeerTrustMode::Pin,
        };
        let sources = SourceSlots::new(1, 1);
        let started = tokio::time::Instant::now();
        let serving = Serving {
            tls,
            app: axum::Router::new(),
            identity,
        };
        let serve = Box::pin(serve_signals_connection(
            serving,
            stream,
            remote,
            handshaking(&sources, &PeerSlots::new(1, 8)),
            crate::shutdown::Shutdown::never(),
        ));
        let silent = SourceSlots::new(1, 1);
        tokio::time::timeout(SIGNALS_HANDSHAKE_TIMEOUT * 2, serve)
            .await
            .expect("released by the silence bound");
        assert_eq!(
            started.elapsed(),
            SIGNALS_SILENT_TIMEOUT,
            "a connection that sends nothing goes at the silence bound, not the handshake one"
        );
        assert!(
            SIGNALS_SILENT_TIMEOUT < SIGNALS_HANDSHAKE_TIMEOUT,
            "silence is the tighter of the two, or this proves nothing"
        );
        assert_eq!(
            sources.held(remote.ip()),
            0,
            "a dropped connection frees its source slot"
        );
        assert_eq!(silent.held(remote.ip()), 0, "and holds no quiet slot once it is gone");
    }

    #[test]
    fn the_quiet_cap_is_a_quarter_of_the_handshake_share() {
        let share = SIGNALS_MAX_HANDSHAKES / 2;
        let admission = Admission::new(8, share, crate::signals::PeerIdentities::new());
        let loopback = std::net::IpAddr::from([127, 0, 0, 1]);
        // The handshake cap is the whole share, which is what a peer set behind one router
        // needs; the quiet cap is a quarter of it, which is what one slow source gets.
        let mut held = Vec::new();
        for _ in 0..share {
            held.push(admission.sources.acquire(loopback).expect("the share is available"));
        }
        assert!(
            admission.sources.acquire(loopback).is_none(),
            "the handshake cap stops at the share"
        );
        let mut quiet = Vec::new();
        for _ in 0..(share / 4) {
            quiet.push(admission.silent.acquire(loopback).expect("a quarter is available"));
        }
        assert!(
            admission.silent.acquire(loopback).is_none(),
            "the quiet cap stops at a quarter of the share"
        );
        assert_eq!(quiet.len() * 4, held.len(), "a quarter, whatever the share is");
    }

    /// A rustls client presenting `client` (a Grid-CA site cert) to a server named `east`.
    #[cfg(not(feature = "fips"))]
    fn site_client(ca: &certs::CaCert, client: &certs::SiteCertOutput) -> tokio_rustls::TlsConnector {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(ca.cert_pem.as_bytes()).expect("fixture"))
            .expect("fixture");
        let chain = vec![CertificateDer::from_pem_slice(client.cert_pem.as_bytes()).expect("fixture")];
        let key = PrivateKeyDer::from_pem_slice(client.key_pem.as_bytes()).expect("fixture");
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("fixture")
            .with_root_certificates(roots)
            .with_client_auth_cert(chain, key)
            .expect("fixture");
        tokio_rustls::TlsConnector::from(Arc::new(config))
    }

    /// A Grid CA, a server `east`, and a client `west`.
    #[cfg(not(feature = "fips"))]
    struct Mesh {
        /// The Grid CA.
        ca: certs::CaCert,
        /// The listening site.
        east: certs::SiteCertOutput,
        /// The calling site.
        west: certs::SiteCertOutput,
    }

    /// Serve one fixture connection without lifecycle cancellation.
    #[cfg(not(feature = "fips"))]
    async fn serve_fixture(
        serving: Serving,
        stream: tokio::net::TcpStream,
        remote: SocketAddr,
        handshaking: Handshaking,
    ) {
        Box::pin(serve_signals_connection(
            serving,
            stream,
            remote,
            handshaking,
            crate::shutdown::Shutdown::never(),
        ))
        .await;
    }

    #[cfg(not(feature = "fips"))]
    impl Mesh {
        fn new() -> Self {
            let ca = certs::generate_ca("grid-ca").expect("fixture");
            let east = certs::generate_site_cert(&ca, "east").expect("fixture");
            let west = certs::generate_site_cert(&ca, "west").expect("fixture");
            Self { ca, east, west }
        }

        /// A listener on which `west` is this site's own, Local, caller.
        fn west_is_local(&self) -> SignalsIdentity {
            SignalsIdentity {
                peers: crate::signals::PeerIdentities::new(),
                own: Some(grid_network::OwnLeaf {
                    fingerprint: crate::signals::leaf_fingerprint(&pem_der(&self.west.cert_pem)),
                    spiffe: None,
                    previous: None,
                    anchors: None,
                }),
                trust: crate::signals::PeerTrustMode::Pin,
            }
        }

        /// A listener that pins `west` as a peer.
        fn west_is_pinned(&self) -> SignalsIdentity {
            let peers = crate::signals::PeerIdentities::new();
            peers.set(BTreeMap::from([(
                "west".to_owned(),
                crate::signals::PeerRecord {
                    labels: gpu(),
                    pins: vec![crate::signals::leaf_fingerprint(&pem_der(&self.west.cert_pem))],
                    signals: None,
                    sovereignty_zone: None,
                },
            )]));
            SignalsIdentity {
                peers,
                own: None,
                trust: crate::signals::PeerTrustMode::Pin,
            }
        }

        /// Serve `connections` connections as `east`, each with a fresh handshake slot.
        async fn serve(
            &self,
            identity: SignalsIdentity,
            app: axum::Router,
            (sources, peers): (&SourceSlots, &PeerSlots),
            connections: usize,
        ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
            let tls = tls_backend::build_server_config(
                self.ca.cert_pem.as_bytes(),
                self.east.cert_pem.as_bytes(),
                self.east.key_pem.as_bytes(),
            )
            .expect("fixture");
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("fixture");
            let addr = listener.local_addr().expect("fixture");
            let (sources, peers) = (sources.clone(), peers.clone());
            let server = tokio::spawn(async move {
                let mut served = tokio::task::JoinSet::new();
                for _ in 0..connections {
                    let (stream, remote) = listener.accept().await.expect("fixture");
                    let handshaking = handshaking(&sources, &peers);
                    let serving = Serving {
                        tls: Arc::clone(&tls),
                        app: app.clone(),
                        identity: identity.clone(),
                    };
                    served.spawn(serve_fixture(serving, stream, remote, handshaking));
                }
                served.join_all().await;
            });
            (addr, server)
        }

        /// Connect to `addr` as `west`.
        async fn connect(&self, addr: SocketAddr) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
            let tcp = tokio::net::TcpStream::connect(addr).await.expect("fixture");
            let name = rustls::pki_types::ServerName::try_from("east.grid.internal").expect("fixture");
            site_client(&self.ca, &self.west)
                .connect(name, tcp)
                .await
                .expect("handshake")
        }
    }

    /// One request on `conn`, returning the start of the response, empty once the server hung up.
    #[cfg(not(feature = "fips"))]
    async fn get(conn: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>) -> Vec<u8> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        if conn
            .write_all(b"GET /v1/site/signals HTTP/1.1\r\nHost: east\r\n\r\n")
            .await
            .is_err()
        {
            return Vec::new();
        }
        let mut answer = vec![0_u8; 512];
        let read = conn.read(&mut answer).await.unwrap_or(0);
        answer.truncate(read);
        answer
    }

    /// An app answering `ok` on the signals path.
    #[cfg(not(feature = "fips"))]
    fn ok_app() -> axum::Router {
        axum::Router::new().route(crate::signals::SIGNALS_PATH, axum::routing::get(|| async { "ok" }))
    }

    /// A provider served to every site, and one only `tier=gold` sites may read.
    #[cfg(not(feature = "fips"))]
    fn open_and_gold() -> crate::site_providers::LocalProviders {
        let provider = |id: &str, labels: BTreeMap<String, String>| {
            crate::site_providers::WireProvider {
                network_id: "net".to_owned(),
                provider_id: id.to_owned(),
                routing_cluster: id.to_owned(),
                models: vec!["m".to_owned()],
                tools: Vec::new(),
                backend_kind: "local".to_owned(),
                capacity_weight: 2,
                phase: crdt::ProviderPhase::Available,
                match_labels: labels,
                revision: 1,
                spec_generation: Some(1),
                admission_rank: None,
            }
            .ranked(crate::site_providers::AdmissionRank {
                created_at_ns: if id == "open" { 1 } else { 2 },
                uid: format!("uid-{id}"),
            })
            .with_spec_generation(1)
        };
        let local = crate::site_providers::LocalProviders::default();
        local.replace(
            "net",
            vec![
                provider("open", BTreeMap::new()),
                provider("gold", BTreeMap::from([("tier".to_owned(), "gold".to_owned())])),
            ],
        );
        local
    }

    /// What a site serving [`open_and_gold`] publishes.
    #[cfg(not(feature = "fips"))]
    fn serving_providers() -> Published {
        Published {
            site: crate::signals::SignalStore::new(),
            peers: crate::signals::SignalStore::new(),
            rounds: crate::signals::PeerRounds::default(),
            relay_capacity: crate::signals::RelayCapacity::default(),
            providers: open_and_gold(),
            membership: "Swim",
            ordered_publication: true,
            feedback: crate::gateway_ages::GatewayFeedback::new(
                stalled_peer_ages_client(false, Arc::new(std::sync::atomic::AtomicUsize::new(0))),
                crate::shutdown::Shutdown::never(),
            ),
        }
    }

    /// The real peer client, presenting `west` and trusting the mesh CA.
    #[cfg(not(feature = "fips"))]
    fn west_poller(mesh: &Mesh) -> crate::signals::PollPeers {
        crate::signals::PollPeers {
            tls: Some(Arc::new(crate::signals::PeerTlsMaterial {
                ca: mesh.ca.cert_pem.clone().into_bytes(),
                identity: Some(crate::signals::PeerClientIdentity {
                    cert: mesh.west.cert_pem.clone().into_bytes(),
                    key: zeroize::Zeroizing::new(mesh.west.key_pem.clone().into_bytes()),
                }),
            })),
            attempts: 1,
            ..crate::signals::PollPeers::default()
        }
    }

    /// A pinned peer reads over mTLS only the providers its labels admit, through the real client.
    #[cfg(not(feature = "fips"))]
    #[tokio::test]
    async fn a_peer_reads_only_the_providers_its_labels_admit() {
        let mesh = Mesh::new();
        let app = signals_app(serving_providers());
        let (sources, peers) = (SourceSlots::new(1, 1), PeerSlots::new(1, 8));
        let (addr, server) = mesh.serve(mesh.west_is_pinned(), app, (&sources, &peers), 1).await;
        let poll = west_poller(&mesh);
        let east = crate::signals::PeerSite {
            name: "east".to_owned(),
            url: format!("https://{addr}{}", crate::signals::SIGNALS_PATH),
            pins: vec![crate::signals::leaf_fingerprint(&pem_der(&mesh.east.cert_pem))],
            answering: true,
            alias: None,
        };
        let (read, _, admission_contract) = poll.fetch_providers(&east).await.expect("east answered");
        assert_eq!(
            admission_contract.as_deref(),
            Some("1"),
            "the source exposes its ranked-admission extension"
        );
        let ids: Vec<&str> = read.iter().map(|p| p.provider_id.as_str()).collect();
        assert_eq!(
            ids,
            ["open"],
            "a tier=gpu peer is served the open provider and not the gold one"
        );
        drop(poll);
        server.await.expect("server task");
    }

    /// A peer removed while its connection is open is refused on that connection's next
    /// request, not only when it reconnects.
    #[cfg(not(feature = "fips"))]
    #[tokio::test]
    async fn a_removed_peer_is_refused_on_its_open_connection() {
        let mesh = Mesh::new();
        let identity = mesh.west_is_pinned();
        let records = identity.peers.clone();
        let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&requests);
        let app = axum::Router::new().route(
            crate::site_providers::PROVIDERS_PATH,
            axum::routing::get(move |axum::Extension(caller): axum::Extension<Caller>| {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::future::ready(match caller {
                    Caller::Peer(Some(_)) => (http::StatusCode::OK, r#"{"providers":[]}"#),
                    Caller::Peer(None) | Caller::Local => (http::StatusCode::FORBIDDEN, ""),
                })
            }),
        );
        let (sources, peers) = (SourceSlots::new(1, 1), PeerSlots::new(1, 8));
        let (addr, server) = mesh.serve(identity, app, (&sources, &peers), 1).await;
        let poll = west_poller(&mesh);
        let east = crate::signals::PeerSite {
            name: "east".to_owned(),
            url: format!("https://{addr}{}", crate::signals::SIGNALS_PATH),
            pins: vec![crate::signals::leaf_fingerprint(&pem_der(&mesh.east.cert_pem))],
            answering: true,
            alias: None,
        };
        assert!(poll.fetch_providers(&east).await.is_some(), "admitted while named");
        records.set(BTreeMap::new());
        assert!(poll.fetch_providers(&east).await.is_none(), "refused once removed");
        assert!(
            requests.load(std::sync::atomic::Ordering::SeqCst) >= 2,
            "the refusal came on the one served connection, not a failed reconnect"
        );
        drop(poll);
        server.await.expect("server task");
    }

    /// A catalog is read when its named version changes, else only on the schedule.
    #[tokio::test]
    async fn ranked_publication_requires_a_reserved_publisher() {
        for membership in [Membership::Local, Membership::Swim] {
            let ctx = OperatorCtx::new(network_modes_client(None), None, SignalMode::Poll).with_membership(membership);
            assert!(!ordered_publication_capable(&ctx));
            assert!(ctx.set_publisher(grid_network::Publisher {
                site: "source".to_owned(),
                reservation: (1, 2),
            }));
            assert!(ordered_publication_capable(&ctx));
        }
    }

    #[cfg(not(feature = "fips"))]
    #[tokio::test]
    async fn ranked_endpoint_headers_require_ordered_publication_on_both_paths() {
        for ordered in [false, true] {
            let mut published = serving_providers();
            published.ordered_publication = ordered;
            for caller in [Caller::Local, Caller::Peer(Some(BTreeMap::new()))] {
                let catalog =
                    providers_handler(axum::extract::State(published.clone()), axum::Extension(caller.clone())).await;
                let signals = signals_handler(
                    axum::extract::State(published.clone()),
                    axum::Extension(caller),
                    axum::extract::Query(Vec::new()),
                )
                .await;
                let version = crate::site_providers::VERSION_HEADER;
                assert!(catalog.headers().contains_key(version));
                assert_eq!(catalog.headers().get(version), signals.headers().get(version));
                for response in [catalog, signals] {
                    let advertised = response
                        .headers()
                        .get(crate::site_providers::ADMISSION_CONTRACT_HEADER)
                        .map(|value| value.to_str().expect("ASCII contract"));
                    assert_eq!(advertised, ordered.then_some("1"));
                }
            }
        }
    }

    /// Every signals answer names the catalog version and the producer release.
    #[cfg(not(feature = "fips"))]
    #[tokio::test]
    async fn a_signals_answer_names_the_catalog_version_and_the_release() {
        let mesh = Mesh::new();
        let published = serving_providers();
        let expected = published
            .providers
            .version_for(crate::site_providers::Reader::Peer(&BTreeMap::new()));
        assert!(expected.is_some(), "a published catalog has a version");
        let app = signals_app(published);
        let (sources, peers) = (SourceSlots::new(1, 1), PeerSlots::new(1, 8));
        let (addr, server) = mesh.serve(mesh.west_is_pinned(), app, (&sources, &peers), 1).await;
        let poll = west_poller(&mesh);
        let east = crate::signals::PeerSite {
            name: "east".to_owned(),
            url: format!("https://{addr}{}", crate::signals::SIGNALS_PATH),
            pins: vec![crate::signals::leaf_fingerprint(&pem_der(&mesh.east.cert_pem))],
            answering: true,
            alias: None,
        };
        let mut named = None;
        let mut admission = None;
        poll.collect_each(std::slice::from_ref(&east), |_, _, _, stamp| {
            named = stamp.providers_version;
            admission = stamp.providers_admission_contract;
        })
        .await;
        assert_eq!(named, expected);
        assert_eq!(
            admission.as_deref(),
            Some("1"),
            "signals and provider catalog share admission contract"
        );
        drop(poll);
        server.await.expect("server task");
    }

    /// A site that has not published its providers answers 503, which a reader takes as
    /// nothing new rather than no providers.
    #[cfg(not(feature = "fips"))]
    #[tokio::test]
    async fn an_unpublished_catalog_is_not_read_as_empty() {
        let mesh = Mesh::new();
        let mut published = serving_providers();
        published.providers = crate::site_providers::LocalProviders::default();
        let app = signals_app(published);
        let (sources, peers) = (SourceSlots::new(1, 1), PeerSlots::new(1, 8));
        let (addr, server) = mesh.serve(mesh.west_is_pinned(), app, (&sources, &peers), 1).await;
        let poll = west_poller(&mesh);
        let east = crate::signals::PeerSite {
            name: "east".to_owned(),
            url: format!("https://{addr}{}", crate::signals::SIGNALS_PATH),
            pins: vec![crate::signals::leaf_fingerprint(&pem_der(&mesh.east.cert_pem))],
            answering: true,
            alias: None,
        };
        assert!(
            poll.fetch_providers(&east).await.is_none(),
            "a 503 keeps the reader's copy"
        );
        drop(poll);
        server.await.expect("server task");
    }

    /// Every answer names the serving site's membership mode, and the poller reads it back.
    #[cfg(not(feature = "fips"))]
    #[tokio::test]
    async fn a_peer_answer_names_its_membership_mode() {
        let mesh = Mesh::new();
        let mut published = serving_providers();
        published.membership = "Local";
        let app = signals_app(published);
        let (sources, peers) = (SourceSlots::new(1, 1), PeerSlots::new(1, 8));
        let (addr, server) = mesh.serve(mesh.west_is_pinned(), app, (&sources, &peers), 1).await;
        let poll = west_poller(&mesh);
        let east = crate::signals::PeerSite {
            name: "east".to_owned(),
            url: format!("https://{addr}{}", crate::signals::SIGNALS_PATH),
            pins: vec![crate::signals::leaf_fingerprint(&pem_der(&mesh.east.cert_pem))],
            answering: true,
            alias: None,
        };
        let mut named = None;
        poll.collect_each(std::slice::from_ref(&east), |_, _, _, stamp| named = stamp.membership)
            .await;
        assert_eq!(named.as_deref(), Some("Local"));
        drop(poll);
        server.await.expect("server task");
    }

    /// A peer dialled under another name presents that name and is verified by its pins all the same.
    #[cfg(not(feature = "fips"))]
    #[tokio::test]
    async fn a_peer_behind_a_name_router_is_read_under_its_server_name() {
        let mesh = Mesh::new();
        let app = signals_app(serving_providers());
        let (sources, peers) = (SourceSlots::new(1, 1), PeerSlots::new(1, 8));
        let (addr, server) = mesh.serve(mesh.west_is_pinned(), app, (&sources, &peers), 1).await;
        let poll = west_poller(&mesh);
        let east = crate::signals::PeerSite {
            name: "east".to_owned(),
            url: format!(
                "https://east-signals.grid.internal:{}{}",
                addr.port(),
                crate::signals::SIGNALS_PATH
            ),
            pins: vec![crate::signals::leaf_fingerprint(&pem_der(&mesh.east.cert_pem))],
            answering: true,
            alias: Some(("east-signals.grid.internal".to_owned(), addr.ip().to_string())),
        };
        let (read, ..) = poll
            .fetch_providers(&east)
            .await
            .expect("east answered under its server name");
        assert_eq!(
            read.iter().map(|p| p.provider_id.as_str()).collect::<Vec<_>>(),
            ["open"],
            "the same scoped read, dialled at the address rather than the name"
        );
        drop(poll);
        server.await.expect("server task");
    }

    /// An unnamed peer is refused the providers, and this site's own gateway is served them all.
    #[cfg(not(feature = "fips"))]
    #[tokio::test]
    async fn an_unnamed_peer_is_refused_the_providers_and_local_reads_them_all() {
        let refused = providers_handler(
            axum::extract::State(serving_providers()),
            axum::Extension(Caller::Peer(None)),
        )
        .await;
        assert_eq!(
            refused.status(),
            http::StatusCode::FORBIDDEN,
            "a peer this site holds no record for"
        );
        let local = providers_handler(
            axum::extract::State(serving_providers()),
            axum::Extension(Caller::Local),
        )
        .await;
        let body = axum::body::to_bytes(local.into_body(), crate::site_providers::MAX_BODY_BYTES)
            .await
            .expect("body");
        let read = crate::site_providers::parse(std::str::from_utf8(&body).expect("utf-8")).expect("parses");
        assert_eq!(read.len(), 2, "the local gateway is not scoped by access policy");
    }

    /// A renewal rebinds the listener on the new leaf: a peer's open connection keeps
    /// polling across it, and new connections see the renewed leaf.
    #[cfg(not(feature = "fips"))]
    #[tokio::test]
    async fn a_renewal_rebinds_the_listener_without_dropping_a_peer_poll() {
        let mesh = Mesh::new();
        let renewed = certs::generate_site_cert(&mesh.ca, "east").expect("fixture");
        let identity = || {
            let peers = crate::signals::PeerIdentities::new();
            peers.set(BTreeMap::from([(
                "west".to_owned(),
                crate::signals::PeerRecord {
                    labels: gpu(),
                    pins: Vec::new(),
                    signals: None,
                    sovereignty_zone: None,
                },
            )]));
            SignalsIdentity {
                peers,
                own: None,
                trust: crate::signals::PeerTrustMode::Spiffe,
            }
        };
        let serve = |leaf: &certs::SiteCertOutput| {
            let tls = tls_backend::build_server_config(
                mesh.ca.cert_pem.as_bytes(),
                leaf.cert_pem.as_bytes(),
                leaf.key_pem.as_bytes(),
            )
            .expect("fixture");
            let serving = Serving {
                tls,
                app: ok_app(),
                identity: identity(),
            };
            async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("fixture");
                let addr = listener.local_addr().expect("fixture");
                let (rotate, rotated) = tokio::sync::oneshot::channel::<()>();
                let changed = async move { drop(rotated.await) };
                let server = tokio::spawn(serve_signals_tls(
                    listener,
                    serving,
                    Admission::new(8, 8, crate::signals::PeerIdentities::new()),
                    changed,
                    crate::shutdown::Shutdown::never(),
                ));
                (addr, rotate, server)
            }
        };
        let presented = |conn: &tokio_rustls::client::TlsStream<tokio::net::TcpStream>| {
            conn.get_ref()
                .1
                .peer_certificates()
                .and_then(<[_]>::first)
                .map(|leaf| leaf.as_ref().to_vec())
        };

        let (before, rotate, server) = serve(&mesh.east).await;
        let mut polling = mesh.connect(before).await;
        assert!(get(&mut polling).await.starts_with(b"HTTP/1.1 200"), "polls before");
        rotate.send(()).expect("rotate");
        server
            .await
            .expect("server task")
            .expect("the listener stops for the new leaf");
        assert!(
            get(&mut polling).await.starts_with(b"HTTP/1.1 200"),
            "the open connection still polls across the rotation"
        );

        let (after, _rotate, _server) = serve(&renewed).await;
        let mut fresh = mesh.connect(after).await;
        assert_eq!(
            presented(&fresh),
            Some(pem_der(&renewed.cert_pem)),
            "the rebound listener presents the renewed leaf"
        );
        assert!(get(&mut fresh).await.starts_with(b"HTTP/1.1 200"), "and serves");
    }

    /// An unnamed caller is closed after the handshake without an HTTP answer.
    #[cfg(not(feature = "fips"))]
    #[tokio::test]
    async fn an_unnamed_caller_is_closed_unanswered() {
        use tokio::io::AsyncReadExt as _;
        let mesh = Mesh::new();
        let identity = SignalsIdentity {
            peers: crate::signals::PeerIdentities::new(),
            own: None,
            trust: crate::signals::PeerTrustMode::Pin,
        };
        let (sources, peers) = (SourceSlots::new(1, 1), PeerSlots::new(1, 8));
        let (addr, server) = mesh.serve(identity, ok_app(), (&sources, &peers), 1).await;
        let mut conn = mesh.connect(addr).await;
        let mut rest = Vec::new();
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), conn.read_to_end(&mut rest)).await;
        assert!(read.is_ok() && rest.is_empty(), "closed with no answer");
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("server finished")
            .expect("server task");
    }

    /// An authenticated caller's idle keep-alive connection closes at the header read bound.
    #[cfg(not(feature = "fips"))]
    #[tokio::test]
    async fn an_idle_peer_connection_closes_at_the_header_read_bound() {
        use tokio::io::AsyncReadExt as _;
        let mesh = Mesh::new();
        let (sources, peers) = (SourceSlots::new(1, 1), PeerSlots::new(1, 8));
        let (addr, server) = mesh.serve(mesh.west_is_local(), ok_app(), (&sources, &peers), 1).await;
        let mut conn = mesh.connect(addr).await;
        let requested = tokio::time::Instant::now();
        let head = get(&mut conn).await;
        assert!(head.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&head));
        assert_eq!(
            sources.held(std::net::IpAddr::from([127, 0, 0, 1])),
            0,
            "an authenticated connection holds no source slot"
        );
        tokio::time::pause();
        let mut rest = Vec::new();
        let closed = tokio::time::timeout(SIGNALS_HEADER_READ_TIMEOUT * 2, conn.read_to_end(&mut rest)).await;
        assert!(closed.is_ok(), "the server kept an idle connection open");
        assert!(
            requested.elapsed() >= SIGNALS_HEADER_READ_TIMEOUT,
            "held until the header-read bound after the request started"
        );
        server.await.expect("server task");
    }

    /// A site past its cap is answered 503 and closed, while its first connection serves.
    #[cfg(not(feature = "fips"))]
    #[tokio::test]
    async fn a_peer_site_is_capped_after_the_handshake() {
        use tokio::io::AsyncReadExt as _;
        let mesh = Mesh::new();
        let (sources, peers) = (SourceSlots::new(8, 8), PeerSlots::new(1, 8));
        let (addr, _server) = mesh.serve(mesh.west_is_pinned(), ok_app(), (&sources, &peers), 2).await;
        let mut first = mesh.connect(addr).await;
        assert!(
            get(&mut first).await.starts_with(b"HTTP/1.1 200"),
            "the first connection serves"
        );
        let mut second = mesh.connect(addr).await;
        let head = get(&mut second).await;
        assert!(head.starts_with(b"HTTP/1.1 503"), "{}", String::from_utf8_lossy(&head));
        let mut rest = Vec::new();
        let closed = tokio::time::timeout(std::time::Duration::from_secs(5), second.read_to_end(&mut rest)).await;
        assert!(closed.is_ok(), "then closed");
        assert!(
            get(&mut first).await.starts_with(b"HTTP/1.1 200"),
            "the first still serves"
        );
    }

    #[test]
    #[expect(clippy::significant_drop_tightening, reason = "slots are held to reach the cap")]
    fn peers_never_take_the_local_reserve() {
        let peers = PeerSlots::new(2, 3);
        let held: Vec<PeerSlot> = ["a", "b", "c"].iter().filter_map(|site| peers.acquire(site)).collect();
        assert_eq!(held.len(), 3, "one per site up to the peer total");
        assert!(peers.acquire("d").is_none(), "the peer total holds");
        drop(held);
        let same: Vec<PeerSlot> = (0..3).filter_map(|_| peers.acquire("a")).collect();
        assert_eq!(same.len(), 2, "per site");
        let admission = Admission::new(4, 8, crate::signals::PeerIdentities::new());
        assert_eq!(
            admission.peers.total.available_permits(),
            SIGNALS_MAX_CONNECTIONS - SIGNALS_LOCAL_RESERVE - SIGNALS_MAX_HANDSHAKES,
            "the gateway keeps its reserve, and handshakes their share"
        );
    }

    #[test]
    fn the_connection_cap_grows_with_the_declared_members_up_to_its_ceiling() {
        let members = crate::signals::PeerIdentities::new();
        let mut admission = Admission::new(4, 8, members.clone());
        assert_eq!(admission.capacity, SIGNALS_MAX_CONNECTIONS, "the floor with no members");
        let declare = |count: usize| {
            members.set(
                (0..count)
                    .map(|n| (format!("site-{n}"), crate::signals::PeerRecord::default()))
                    .collect(),
            );
        };
        declare(100);
        let held = admission.admit(([127, 0, 0, 1], 1).into()).expect("admitted");
        let wanted = 100 * 4 + SIGNALS_LOCAL_RESERVE + SIGNALS_MAX_HANDSHAKES;
        assert_eq!(admission.capacity, wanted, "every member's share fits");
        assert_eq!(
            admission.peers.total.available_permits(),
            wanted - SIGNALS_LOCAL_RESERVE - SIGNALS_MAX_HANDSHAKES,
            "peers grow with the cap and keep off the reserve"
        );
        drop(held);
        declare(10);
        admission.size_for_members();
        assert_eq!(admission.capacity, wanted, "never shrunk under a held slot");
        declare(10_000);
        admission.size_for_members();
        assert_eq!(
            admission.capacity, SIGNALS_CONNECTIONS_CEILING,
            "bounded by the ceiling"
        );
    }

    #[test]
    fn handshakes_never_take_the_slots_authenticated_connections_need() {
        let mut admission = Admission::new(4, 64, crate::signals::PeerIdentities::new());
        let held: Vec<_> = (0..=u8::MAX)
            .filter_map(|n| admission.admit(([10, 0, 1, n], 1).into()))
            .collect();
        assert_eq!(held.len(), SIGNALS_MAX_HANDSHAKES, "handshakes stop at their share");
        assert_eq!(
            admission.slots.available_permits(),
            SIGNALS_MAX_CONNECTIONS - SIGNALS_MAX_HANDSHAKES,
            "the rest stay free for authenticated connections"
        );
        drop(held);
        // Through admit the quiet cap binds first, because a connection has not spoken yet
        // when it is admitted: one source gets a quarter of the share while it stays quiet.
        let one_source: Vec<_> = (0..SIGNALS_MAX_HANDSHAKES)
            .filter_map(|_| admission.admit(([10, 0, 2, 1], 1).into()))
            .collect();
        assert_eq!(
            one_source.len(),
            SIGNALS_MAX_HANDSHAKES / 8,
            "a source that has not spoken holds a quarter of the share, whatever its configured cap"
        );
        drop(one_source);
        // The handshake cap itself is still the whole share, which is what a peer set behind
        // one router needs once its connections speak and give their quiet slots back.
        let speaking: Vec<_> = (0..SIGNALS_MAX_HANDSHAKES)
            .filter_map(|_| admission.sources.acquire(std::net::IpAddr::from([10, 0, 2, 1])))
            .collect();
        assert_eq!(
            speaking.len(),
            SIGNALS_MAX_HANDSHAKES / 2,
            "one source holds at most half the handshakes, whatever its configured cap"
        );
    }

    /// Serve a small successful response on an in-memory HTTP/1 connection.
    async fn serve_ok_connection(
        server_io: tokio::io::DuplexStream,
        shutdown: crate::shutdown::Shutdown,
    ) -> hyper::Result<()> {
        let service = hyper::service::service_fn(|_request: http::Request<hyper::body::Incoming>| {
            std::future::ready(Ok::<_, std::convert::Infallible>(http::Response::new(
                http_body_util::Full::new(bytes::Bytes::from_static(b"ok")),
            )))
        });
        let connection = hyper::server::conn::http1::Builder::new()
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(SIGNALS_HEADER_READ_TIMEOUT)
            .serve_connection(hyper_util::rt::TokioIo::new(server_io), service);
        Box::pin(serve_until_aged(connection, SIGNALS_MAX_CONNECTION_AGE, shutdown)).await
    }

    /// Serve one response whose completion the test controls.
    async fn serve_gated_connection(
        server_io: tokio::io::DuplexStream,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        shutdown: crate::shutdown::Shutdown,
    ) -> hyper::Result<()> {
        let service = hyper::service::service_fn(move |_request: http::Request<hyper::body::Incoming>| {
            let (entered, release) = (Arc::clone(&entered), Arc::clone(&release));
            async move {
                entered.notify_one();
                release.notified().await;
                Ok::<_, std::convert::Infallible>(http::Response::new(http_body_util::Full::new(
                    bytes::Bytes::from_static(b"finished"),
                )))
            }
        });
        let connection = hyper::server::conn::http1::Builder::new()
            .serve_connection(hyper_util::rt::TokioIo::new(server_io), service);
        Box::pin(serve_until_aged(connection, SIGNALS_MAX_CONNECTION_AGE, shutdown)).await
    }

    /// Assert an async reader reaches EOF cleanly.
    async fn expect_eof(stream: &mut (impl tokio::io::AsyncRead + Unpin)) {
        use tokio::io::AsyncReadExt as _;
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.expect("closed connection");
    }

    /// A caller that keeps asking is closed once the connection reaches its maximum age.
    #[tokio::test(start_paused = true)]
    async fn a_busy_connection_closes_at_its_maximum_age() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (mut client, server_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(serve_ok_connection(server_io, crate::shutdown::Shutdown::never()));
        let opened = tokio::time::Instant::now();
        let mut answer = [0_u8; 256];
        loop {
            let asked = client.write_all(b"GET / HTTP/1.1\r\nHost: east\r\n\r\n").await;
            let read = client.read(&mut answer).await.unwrap_or(0);
            if asked.is_err() || read == 0 {
                break;
            }
            assert!(opened.elapsed() <= SIGNALS_MAX_CONNECTION_AGE, "outlived its age");
            tokio::time::sleep(SIGNALS_HEADER_READ_TIMEOUT / 2).await;
        }
        assert!(
            opened.elapsed() >= SIGNALS_MAX_CONNECTION_AGE,
            "closed at its age, not before"
        );
        assert!(server.await.expect("server task").is_ok(), "a graceful close");
    }

    /// Shutdown closes an idle keep-alive without waiting for its header timer or maximum age.
    #[tokio::test(start_paused = true)]
    async fn an_idle_connection_closes_promptly_on_shutdown() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (mut client, server_io) = tokio::io::duplex(4096);
        let (trigger, shutdown) = crate::shutdown::Trigger::new();
        let server = tokio::spawn(serve_ok_connection(server_io, shutdown));

        client
            .write_all(b"GET / HTTP/1.1\r\nHost: east\r\n\r\n")
            .await
            .expect("request");
        let mut answer = vec![0_u8; 256];
        let read = client.read(&mut answer).await.expect("response");
        answer.truncate(read);
        assert!(answer.starts_with(b"HTTP/1.1 200"), "request completed");

        let stopped = tokio::time::Instant::now();
        trigger.trigger();
        assert!(server.await.expect("server task").is_ok(), "a graceful close");
        assert!(
            stopped.elapsed() < SIGNALS_HEADER_READ_TIMEOUT,
            "shutdown must beat the idle header timer"
        );
        expect_eof(&mut client).await;
    }

    /// Graceful shutdown lets the request already being answered finish before closing.
    #[tokio::test(start_paused = true)]
    async fn shutdown_finishes_the_in_flight_response() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let (mut client, server_io) = tokio::io::duplex(4096);
        let (trigger, shutdown) = crate::shutdown::Trigger::new();
        let server = tokio::spawn(serve_gated_connection(
            server_io,
            Arc::clone(&entered),
            Arc::clone(&release),
            shutdown,
        ));

        client
            .write_all(b"GET / HTTP/1.1\r\nHost: east\r\n\r\n")
            .await
            .expect("request");
        entered.notified().await;
        trigger.trigger();
        assert!(
            !server.is_finished(),
            "the in-flight response holds graceful shutdown open"
        );

        release.notify_one();
        let mut answer = Vec::new();
        tokio::time::timeout(SIGNALS_WRITE_TIMEOUT, client.read_to_end(&mut answer))
            .await
            .expect("connection close bound")
            .expect("response and EOF");
        assert!(answer.starts_with(b"HTTP/1.1 200"), "the response completed");
        assert!(answer.ends_with(b"finished"), "the complete body was written");
        assert!(server.await.expect("server task").is_ok(), "a graceful close");
    }

    /// A caller that stops reading a large response is dropped at the write bound.
    #[cfg(not(feature = "fips"))]
    #[tokio::test]
    async fn a_stalled_reader_is_dropped_at_the_write_timeout() {
        use tokio::io::AsyncWriteExt as _;
        let mesh = Mesh::new();
        let body = "x".repeat(64 << 20);
        let app = axum::Router::new().route(
            crate::signals::SIGNALS_PATH,
            axum::routing::get(move || std::future::ready(body.clone())),
        );
        let (sources, peers) = (SourceSlots::new(1, 1), PeerSlots::new(1, 8));
        let (addr, server) = mesh.serve(mesh.west_is_local(), app, (&sources, &peers), 1).await;
        let mut conn = mesh.connect(addr).await;
        conn.write_all(b"GET /v1/site/signals HTTP/1.1\r\nHost: east\r\n\r\n")
            .await
            .expect("request");
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        tokio::time::timeout(SIGNALS_WRITE_TIMEOUT * 3, server)
            .await
            .expect("the stalled connection was dropped")
            .expect("server task");
        assert!(started.elapsed() >= SIGNALS_WRITE_TIMEOUT, "held until the write bound");
        drop(conn);
    }

    /// A queue error carrying an apiserver status with `code`.
    #[test]
    fn handshake_sources_are_keyed_by_address_scope() {
        let ip = |text: &str| text.parse::<std::net::IpAddr>().expect("ip");
        let cases = [
            ("ipv4 per address", "10.0.0.1", "10.0.0.1", None),
            ("mapped ipv4 is ipv4", "::ffff:10.0.0.1", "10.0.0.1", None),
            (
                "global ipv6 per /64 and /48",
                "2001:db8:1:2::1",
                "2001:db8:1:2::",
                Some("2001:db8:1::"),
            ),
            ("unique-local per address", "fd00::1", "fd00::1", None),
            ("link-local per address", "fe80::1", "fe80::1", None),
        ];
        for (label, source, key, wider) in cases {
            assert_eq!(source_keys(ip(source)), (ip(key), wider.map(ip)), "{label}");
        }
    }

    #[test]
    fn handshake_slots_cap_a_source_and_a_global_48_by_refusing_the_newest() {
        let slots = SourceSlots::new(1, 2);
        let ip = |text: &str| text.parse::<std::net::IpAddr>().expect("ip");
        let first = slots.acquire(ip("2001:db8:1:1::1")).expect("first");
        assert!(
            slots.acquire(ip("2001:db8:1:1::ffff")).is_none(),
            "same /64: the newest is refused"
        );
        assert_eq!(
            slots.held(ip("2001:db8:1:1::1")),
            1,
            "the handshake in progress is kept"
        );
        let second = slots.acquire(ip("2001:db8:1:2::1")).expect("another /64");
        assert!(
            slots.acquire(ip("2001:db8:1:3::1")).is_none(),
            "the /48 is full: the newest is refused"
        );
        assert!(slots.acquire(ip("2001:db8:2:1::1")).is_some(), "another /48");
        drop(first);
        assert_eq!(
            slots.held(ip("2001:db8:1:1::1")),
            0,
            "a finished handshake frees its slot"
        );
        assert!(slots.acquire(ip("2001:db8:1:3::1")).is_some(), "the /48 has room again");
        drop(second);
        assert!(
            SourceSlots::new(0, 0).acquire(ip("fd00::1")).is_none(),
            "a cap of zero admits nothing"
        );
    }

    #[test]
    #[expect(clippy::significant_drop_tightening, reason = "slots are held to reach the cap")]
    fn peer_slots_cap_one_site_and_release_on_drop() {
        let slots = PeerSlots::new(2, 8);
        let first = slots.acquire("aa");
        let second = slots.acquire("aa");
        assert!(first.is_some() && second.is_some(), "up to the cap");
        assert!(slots.acquire("aa").is_none(), "past the cap");
        assert!(slots.acquire("bb").is_some(), "another leaf is unaffected");
        drop(first);
        assert!(slots.acquire("aa").is_some(), "a closed connection frees its slot");
    }

    #[tokio::test]
    async fn the_ipv6_wildcard_accepts_ipv4() {
        let bound = bind_dual_stack(SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)));
        if bound.as_ref().is_err_and(lacks_ipv6) {
            return;
        }
        let listener = bound.expect("bind");
        assert_eq!(socket2::SockRef::from(&listener).only_v6().ok(), Some(false));
        let port = listener.local_addr().expect("addr").port();
        let connect = tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port)));
        let (connected, accepted) = tokio::join!(connect, listener.accept());
        assert!(
            connected.is_ok() && accepted.is_ok(),
            "an IPv4 client reaches the wildcard"
        );
    }

    #[tokio::test]
    async fn the_default_bind_falls_back_to_ipv4_without_ipv6() {
        let refuse_v6 = |kind: Option<std::io::ErrorKind>, raw: Option<i32>| {
            move |addr: SocketAddr| {
                std::future::ready(match (addr.is_ipv6(), kind, raw) {
                    (true, Some(kind), _) => Err(std::io::Error::from(kind)),
                    (true, None, Some(raw)) => Err(std::io::Error::from_raw_os_error(raw)),
                    _ => Ok(addr),
                })
            }
        };
        let none = refuse_v6(None, None);
        assert_eq!(
            bind_with_fallback(None, none).await.ok(),
            Some(SIGNALS_DEFAULT_V6),
            "dual stack"
        );
        let no_family = refuse_v6(None, Some(EAFNOSUPPORT));
        assert_eq!(bind_with_fallback(None, no_family).await.ok(), Some(SIGNALS_DEFAULT_V4));
        let no_addr = refuse_v6(Some(std::io::ErrorKind::AddrNotAvailable), None);
        assert_eq!(bind_with_fallback(None, no_addr).await.ok(), Some(SIGNALS_DEFAULT_V4));
        let in_use = refuse_v6(Some(std::io::ErrorKind::AddrInUse), None);
        assert!(
            bind_with_fallback(None, in_use).await.is_err(),
            "only a missing family falls back"
        );
        let explicit = SocketAddr::from(([10, 0, 0, 1], 9443));
        let still_no_addr = refuse_v6(Some(std::io::ErrorKind::AddrNotAvailable), None);
        assert_eq!(
            bind_with_fallback(Some(explicit), still_no_addr).await.ok(),
            Some(explicit),
            "explicit as given"
        );
        let listener = bind_signals(Some(SocketAddr::from(([127, 0, 0, 1], 0))))
            .await
            .expect("bind");
        assert!(listener.local_addr().expect("addr").is_ipv4());
    }

    #[cfg(not(feature = "fips"))]
    fn serving_for(mesh: &Mesh) -> Serving {
        let leaf = certs::generate_site_cert(&mesh.ca, "east").expect("fixture");
        let peers = crate::signals::PeerIdentities::new();
        peers.set(BTreeMap::from([(
            "west".to_owned(),
            crate::signals::PeerRecord {
                labels: gpu(),
                pins: Vec::new(),
                signals: None,
                sovereignty_zone: None,
            },
        )]));
        Serving {
            tls: tls_backend::build_server_config(
                mesh.ca.cert_pem.as_bytes(),
                leaf.cert_pem.as_bytes(),
                leaf.key_pem.as_bytes(),
            )
            .expect("fixture"),
            app: ok_app(),
            identity: SignalsIdentity {
                peers,
                own: None,
                trust: crate::signals::PeerTrustMode::Spiffe,
            },
        }
    }

    /// The drain holds for a peer mid-answer, and gives up at the grace.
    #[tokio::test(start_paused = true)]
    async fn the_drain_waits_for_an_open_connection_and_then_gives_up() {
        let slots = Arc::new(tokio::sync::Semaphore::new(SIGNALS_MAX_CONNECTIONS));
        let held = Arc::clone(&slots).try_acquire_owned().expect("a slot");

        let waiting = tokio::time::Instant::now();
        drain_connections(&slots, SIGNALS_MAX_CONNECTIONS).await;
        assert!(
            waiting.elapsed() >= runtime::SHUTDOWN_GRACE,
            "a peer mid-answer must hold the drain open"
        );

        drop(held);
        let idle = tokio::time::Instant::now();
        drain_connections(&slots, SIGNALS_MAX_CONNECTIONS).await;
        assert!(
            idle.elapsed() < runtime::SHUTDOWN_GRACE,
            "with nothing open the drain must not wait out the grace"
        );
    }

    /// Stand-down answers not ready before any worker sees the signal, and a startup that
    /// finishes later cannot make it ready again.
    #[cfg(not(feature = "fips"))]
    #[tokio::test]
    async fn the_drain_refuses_new_connections_at_once() {
        let mesh = Mesh::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("fixture");
        let addr = listener.local_addr().expect("fixture");
        let (trigger, shutdown) = crate::shutdown::Trigger::new();
        let admission = Admission::new(8, 8, crate::signals::PeerIdentities::new());
        // Stands in for a connection mid-answer, which holds the drain.
        let answering = Arc::clone(&admission.slots).acquire_owned().await.expect("slot");
        let server = tokio::spawn(serve_signals_tls(
            listener,
            serving_for(&mesh),
            admission,
            std::future::pending(),
            shutdown,
        ));
        let mut polling = mesh.connect(addr).await;
        assert!(get(&mut polling).await.starts_with(b"HTTP/1.1 200"), "serves before");

        trigger.trigger();
        let refused = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while tokio::net::TcpStream::connect(addr).await.is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(refused.is_ok(), "a new connection is refused within 2s of the signal");
        assert!(!server.is_finished(), "refused while an answer still holds the drain");

        drop(answering);
        tokio::time::timeout(runtime::SHUTDOWN_GRACE, server)
            .await
            .expect("the drain ends once the answer does")
            .expect("server task")
            .expect("the listener stands down cleanly");
    }

    /// The signal closes the listener, where before only SIGKILL did.
    #[cfg(not(feature = "fips"))]
    #[tokio::test]
    async fn the_listener_stops_accepting_once_the_signal_is_given() {
        let mesh = Mesh::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("fixture");
        let addr = listener.local_addr().expect("fixture");
        let (trigger, shutdown) = crate::shutdown::Trigger::new();
        let server = tokio::spawn(serve_signals_tls(
            listener,
            serving_for(&mesh),
            Admission::new(8, 8, crate::signals::PeerIdentities::new()),
            std::future::pending(),
            shutdown,
        ));

        let mut polling = mesh.connect(addr).await;
        assert!(get(&mut polling).await.starts_with(b"HTTP/1.1 200"), "serves before");

        let started = tokio::time::Instant::now();
        trigger.trigger();
        server
            .await
            .expect("server task")
            .expect("the listener stands down cleanly");
        assert!(
            started.elapsed() < runtime::SHUTDOWN_GRACE,
            "an idle connection releases its drain slot"
        );

        expect_eof(&mut polling).await;

        assert!(
            tokio::net::TcpStream::connect(addr).await.is_err(),
            "the listener socket must be closed once the signal is given"
        );
    }

    /// A stage with no handle has nothing to leave, at either read.
    #[test]
    fn a_signals_response_is_dated_from_the_reading_it_was_rendered_at() {
        let stepped_back = UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        let response = served(String::new(), std::time::Duration::from_secs(7), stepped_back);
        let header = |name: http::header::HeaderName| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };
        assert_eq!(
            header(http::header::DATE),
            Some(httpdate::fmt_http_date(stepped_back)),
            "the Date is the render's wall reading, not the server's cached clock"
        );
        assert_eq!(header(http::header::AGE).as_deref(), Some("7"));
    }

    /// hyper writes its cached `Date` only when a response carries none, so the
    /// render's own `Date` is the only one a reader gets.
    /// `Date` carries the origination time per [RFC 9110 Section 6.6.1]; duplicate
    /// field lines are forbidden for this non-list field per [RFC 9110 Section 5.2].
    ///
    /// [RFC 9110 Section 6.6.1]: https://datatracker.ietf.org/doc/html/rfc9110#section-6.6.1
    /// [RFC 9110 Section 5.2]: https://datatracker.ietf.org/doc/html/rfc9110#section-5.2
    #[tokio::test]
    async fn the_explicit_date_is_the_only_date_on_the_wire() {
        let stepped_back = UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        let answer = served_on_the_wire(stepped_back).await;
        let dates: Vec<&str> = answer
            .lines()
            .take_while(|line| !line.is_empty())
            .filter_map(|line| line.split_once(':'))
            .filter(|(name, _)| name.eq_ignore_ascii_case("date"))
            .map(|(_, value)| value.trim())
            .collect();
        assert_eq!(
            dates,
            [httpdate::fmt_http_date(stepped_back)],
            "the render's Date replaces hyper's cached one rather than joining it"
        );
    }

    /// The raw HTTP/1.1 answer hyper writes for an empty exposition rendered at `wall`.
    async fn served_on_the_wire(wall: SystemTime) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (mut client, server_io) = tokio::io::duplex(4096);
        let service = hyper::service::service_fn(move |_request: http::Request<hyper::body::Incoming>| {
            std::future::ready(Ok::<_, std::convert::Infallible>(served(
                String::new(),
                std::time::Duration::ZERO,
                wall,
            )))
        });
        let connection = hyper::server::conn::http1::Builder::new()
            .timer(hyper_util::rt::TokioTimer::new())
            .keep_alive(false)
            .serve_connection(hyper_util::rt::TokioIo::new(server_io), service);
        let server = tokio::spawn(connection);
        client
            .write_all(b"GET /v1/site/signals HTTP/1.1\r\nHost: east\r\n\r\n")
            .await
            .expect("request");
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.expect("response");
        assert!(
            server.await.expect("server task").is_ok(),
            "one answer, then a clean close"
        );
        String::from_utf8_lossy(&answer).into_owned()
    }

    #[tokio::test]
    async fn a_relayed_row_reads_its_own_age_against_the_response_date() {
        let client = stalled_peer_ages_client(false, Arc::new(std::sync::atomic::AtomicUsize::new(0)));
        let published = Published {
            site: crate::signals::SignalStore::new(),
            peers: crate::signals::SignalStore::new(),
            rounds: crate::signals::PeerRounds::default(),
            relay_capacity: crate::signals::RelayCapacity::default(),
            providers: crate::site_providers::LocalProviders::default(),
            membership: "Swim",
            ordered_publication: false,
            feedback: crate::gateway_ages::GatewayFeedback::new(client, crate::shutdown::Shutdown::never()),
        };
        published.peers.refresh(
            BTreeMap::from([("east".to_owned(), vec![row_aged(std::time::Duration::from_secs(30))])]),
            std::time::Duration::from_secs(60),
        );
        let response = signals_handler(
            axum::extract::State(published),
            axum::Extension(Caller::Local),
            axum::extract::Query(Vec::new()),
        )
        .await;
        let date = date_ms_of(&response);
        let stamp = last_stamp_of(response).await;
        assert!(
            (29_000..=31_000).contains(&(date - stamp)),
            "Date minus the stamp is the row's 30 s age: {}",
            date - stamp
        );
    }

    #[tokio::test]
    async fn local_relay_records_capacity_before_the_response_is_delivered() {
        let client = Client::new(
            tower::service_fn(|_request: http::Request<kube::client::Body>| async {
                std::future::pending::<Result<http::Response<axum::body::Body>, std::convert::Infallible>>().await
            }),
            "default",
        );
        let published = Published {
            site: crate::signals::SignalStore::new(),
            peers: crate::signals::SignalStore::new(),
            rounds: crate::signals::PeerRounds::default(),
            relay_capacity: crate::signals::RelayCapacity::default(),
            providers: crate::site_providers::LocalProviders::default(),
            ordered_publication: false,
            membership: "Swim",
            feedback: crate::gateway_ages::GatewayFeedback::new(client, crate::shutdown::Shutdown::never()),
        };
        let oversized = crate::signals::Observation {
            metric: "inference_pool_average_queue_size".to_owned(),
            labels: BTreeMap::from([
                ("grid_provider".to_owned(), "pool-a".to_owned()),
                ("exported_label".to_owned(), "x".repeat(crate::signals::MAX_RELAY_BYTES)),
            ]),
            value: 1.0,
            timestamp_ms: None,
            age: std::time::Duration::ZERO,
        };
        published.peers.refresh(
            BTreeMap::from([("east".to_owned(), vec![oversized])]),
            std::time::Duration::from_secs(60),
        );
        let (discarded_before_recovery, _) = local_relay(&published, None, &[], crate::signals::ClockReading::now());
        drop(discarded_before_recovery);
        assert_eq!(published.relay_capacity.exceeded(), Some(true));

        published.peers.refresh(
            BTreeMap::from([("east".to_owned(), vec![row_aged(std::time::Duration::ZERO)])]),
            std::time::Duration::from_secs(60),
        );
        let (discarded_after_recovery, _) = local_relay(&published, None, &[], crate::signals::ClockReading::now());
        drop(discarded_after_recovery);
        assert_eq!(published.relay_capacity.exceeded(), Some(false));
    }

    #[tokio::test]
    async fn local_relay_reserves_round_metadata_and_local_batches_before_peer_batches() {
        let client = Client::new(
            tower::service_fn(|_request: http::Request<kube::client::Body>| async {
                std::future::pending::<Result<http::Response<axum::body::Body>, std::convert::Infallible>>().await
            }),
            "default",
        );
        let published = Published {
            site: crate::signals::SignalStore::new(),
            peers: crate::signals::SignalStore::new(),
            rounds: crate::signals::PeerRounds::default(),
            relay_capacity: crate::signals::RelayCapacity::default(),
            providers: crate::site_providers::LocalProviders::default(),
            ordered_publication: false,
            membership: "Swim",
            feedback: crate::gateway_ages::GatewayFeedback::new(client, crate::shutdown::Shutdown::never()),
        };
        let local = crate::signals::Observation {
            metric: "inference_pool_average_queue_size".to_owned(),
            labels: BTreeMap::from([
                ("grid_site".to_owned(), "pool-a".to_owned()),
                ("grid_provider".to_owned(), "local-provider".to_owned()),
                ("payload".to_owned(), "l".repeat(680 * 1024)),
            ]),
            value: 1.0,
            timestamp_ms: None,
            age: std::time::Duration::ZERO,
        };
        let remote = crate::signals::Observation {
            metric: "inference_pool_average_queue_size".to_owned(),
            labels: BTreeMap::from([
                ("grid_site".to_owned(), "pool-b".to_owned()),
                ("grid_provider".to_owned(), "peer-provider".to_owned()),
                ("payload".to_owned(), "p".repeat(100 * 1024)),
            ]),
            value: 1.0,
            timestamp_ms: None,
            age: std::time::Duration::ZERO,
        };
        published.site.refresh(
            BTreeMap::from([("pool-a".to_owned(), vec![local])]),
            std::time::Duration::from_secs(60),
        );
        published.peers.refresh(
            BTreeMap::from([("pool-b".to_owned(), vec![remote])]),
            std::time::Duration::from_secs(60),
        );
        published.rounds.record(
            &["pool-b".to_owned()],
            UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
        );

        let (body, _) = local_relay(&published, None, &[], crate::signals::ClockReading::now());

        assert!(body.len() <= crate::signals::MAX_RELAY_BYTES);
        assert!(
            body.contains("grid_site=\"pool-b\""),
            "the relay carries the peer poll-round row"
        );
        assert!(
            body.contains("grid_provider=\"local-provider\""),
            "local batches have priority over peer batches"
        );
        assert!(
            !body.contains("grid_provider=\"peer-provider\""),
            "the peer batch is omitted whole"
        );
        assert_eq!(published.relay_capacity.exceeded(), Some(true));

        // These rounds fit by themselves, but the local batch would displace some of them.
        let peers: Vec<_> = (0..2_048).map(|index| format!("peer-{index:05}")).collect();
        published.rounds.record(&peers, UNIX_EPOCH);
        let rounds = published.rounds.render_bounded(crate::signals::MAX_RELAY_BYTES);
        assert_eq!(rounds.rows_omitted, 0);
        let (relay_with_many_rounds, _) = local_relay(&published, None, &[], crate::signals::ClockReading::now());
        assert!(relay_with_many_rounds.starts_with(&rounds.body));
        assert!(!relay_with_many_rounds.contains("grid_provider=\"local-provider\""));
        assert!(relay_with_many_rounds.contains("grid_provider=\"peer-provider\""));
        assert!(relay_with_many_rounds.len() <= crate::signals::MAX_RELAY_BYTES);
        assert_eq!(published.relay_capacity.exceeded(), Some(true));
    }

    #[tokio::test]
    async fn local_relay_caps_round_metadata_for_many_explicit_peers() {
        let client = Client::new(
            tower::service_fn(|_request: http::Request<kube::client::Body>| async {
                std::future::pending::<Result<http::Response<axum::body::Body>, std::convert::Infallible>>().await
            }),
            "default",
        );
        let published = Published {
            site: crate::signals::SignalStore::new(),
            peers: crate::signals::SignalStore::new(),
            rounds: crate::signals::PeerRounds::default(),
            relay_capacity: crate::signals::RelayCapacity::default(),
            providers: crate::site_providers::LocalProviders::default(),
            ordered_publication: false,
            membership: "Swim",
            feedback: crate::gateway_ages::GatewayFeedback::new(client, crate::shutdown::Shutdown::never()),
        };
        published.site.refresh(
            BTreeMap::from([("pool-a".to_owned(), vec![row_aged(std::time::Duration::ZERO)])]),
            std::time::Duration::from_secs(60),
        );
        let peers: Vec<_> = (0..12_000).map(|index| format!("peer-{index:05}")).collect();
        published
            .rounds
            .record(&peers, UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000));

        let (body, _) = local_relay(&published, None, &[], crate::signals::ClockReading::now());

        assert!(
            body.len() <= crate::signals::MAX_RELAY_BYTES,
            "poll-round metadata and provider rows must remain under the response cap, got {} bytes",
            body.len()
        );
        let rounds = published.rounds.render_bounded(crate::signals::MAX_RELAY_BYTES);
        assert!(rounds.rows_omitted > 0);
        assert!(body.starts_with(&rounds.body));
        assert_eq!(
            published.relay_capacity.exceeded(),
            Some(true),
            "omitted poll-round rows are visible as relay capacity loss"
        );
    }

    /// One relayed contract row, already `age` old when collected.
    fn row_aged(age: std::time::Duration) -> crate::signals::Observation {
        crate::signals::Observation {
            metric: "inference_pool_average_queue_size".to_owned(),
            labels: BTreeMap::from([("grid_provider".to_owned(), "pool-a".to_owned())]),
            value: 1.0,
            timestamp_ms: None,
            age,
        }
    }

    /// The `Date` a response carries, epoch milliseconds.
    fn date_ms_of(response: &axum::response::Response) -> i64 {
        response
            .headers()
            .get(http::header::DATE)
            .and_then(|value| value.to_str().ok())
            .and_then(|text| httpdate::parse_http_date(text).ok())
            .and_then(|when| when.duration_since(UNIX_EPOCH).ok())
            .map(|since| i64::try_from(since.as_millis()).expect("fits i64"))
            .expect("the response carries its own Date")
    }

    /// The trailing stamp of the last row a response carries.
    async fn last_stamp_of(response: axum::response::Response) -> i64 {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        String::from_utf8_lossy(&body)
            .trim_end()
            .rsplit_once(' ')
            .and_then(|(_, stamp)| stamp.parse().ok())
            .expect("a stamped row")
    }

    /// Wait until the mock receives a request, failing instead of spinning if
    /// the expected lookup or patch was never made.
    #[cfg(not(feature = "fips"))]
    mod feedback_contract {
        use super::*;

        /// Object owned only by this isolated contract test.
        const NETWORK: &str = "gateway-feedback-contract";

        #[tokio::test]
        #[ignore = "requires the dedicated pre-install hub Kind cluster and checked-in CRD"]
        async fn tls_feedback_persists_against_real_kubernetes() {
            let client = real_client().await;
            let api: Api<GridNetwork> = Api::all(client.clone());
            initialize(&api).await;
            reject_invalid_schema(&api).await;
            let writes = Arc::new(Writes::default());
            let feedback_client = racing_client(client, Arc::clone(&writes));
            let feedback =
                crate::gateway_ages::GatewayFeedback::new(feedback_client, crate::shutdown::Shutdown::never());
            let mesh = Mesh::new();
            peer_is_forbidden(&mesh, feedback.clone(), &writes).await;
            local_is_acknowledged(&mesh, feedback).await;
            verify_writes(&writes);
            verify_evidence(&api).await;
            api.delete(NETWORK, &kube::api::DeleteParams::default())
                .await
                .expect("remove the test network");
        }

        // ---------------------------------------------------------------------------
        // Test Utilities
        // ---------------------------------------------------------------------------

        /// Observed requests and actual API-server conflicts.
        #[derive(Default)]
        struct Writes {
            /// Real API-server responses carrying HTTP 409.
            conflicts: std::sync::atomic::AtomicUsize,
            /// Forwarded status patches, including the retry.
            patches: std::sync::atomic::AtomicUsize,
        }

        /// A real peer certificate must never cause a gateway status write.
        async fn peer_is_forbidden(mesh: &Mesh, feedback: crate::gateway_ages::GatewayFeedback, writes: &Writes) {
            let peer = post(mesh, mesh.west_is_pinned(), feedback).await;
            assert!(
                peer.starts_with("HTTP/1.1 403"),
                "a real peer certificate cannot ingest: {peer}"
            );
            assert_eq!(
                writes.patches.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "peer makes no status write"
            );
        }

        /// Only the local certificate earns an exact durable receipt.
        async fn local_is_acknowledged(mesh: &Mesh, feedback: crate::gateway_ages::GatewayFeedback) {
            let local = post(mesh, mesh.west_is_local(), feedback).await;
            assert!(
                local.starts_with("HTTP/1.1 204"),
                "the real local certificate is acknowledged: {local}"
            );
            let headers = local.to_ascii_lowercase();
            assert!(
                headers.contains("x-grid-ingest-epoch: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n"),
                "durable acknowledgment identifies the exact epoch"
            );
            assert!(
                headers.contains("x-grid-ingest-sequence: 1\r\n"),
                "durable acknowledgment identifies the exact sequence"
            );
        }

        /// One actual stale-version rejection is followed by one fresh retry.
        fn verify_writes(writes: &Writes) {
            assert_eq!(
                writes.conflicts.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "the API server really rejected a stale version"
            );
            assert_eq!(
                writes.patches.load(std::sync::atomic::Ordering::SeqCst),
                2,
                "one stale patch then one fresh retry"
            );
        }

        /// Use only the explicit isolated cluster supplied by the CI harness.
        async fn real_client() -> Client {
            let context = std::env::var("GRID_FEEDBACK_TEST_CONTEXT").expect("explicit isolated Kind context");
            let options = kube::config::KubeConfigOptions {
                context: Some(context),
                ..Default::default()
            };
            let config = kube::Config::from_kubeconfig(&options)
                .await
                .expect("isolated cluster credentials");
            Client::try_from(config).expect("real Kubernetes client")
        }

        /// Create one network and independently publish the peer's condition.
        async fn initialize(api: &Api<GridNetwork>) {
            let before = api
                .list(&kube::api::ListParams::default())
                .await
                .expect("list isolated cluster");
            assert!(
                before.items.is_empty(),
                "the contract test must not touch existing networks"
            );
            let network = serde_json::from_value(serde_json::json!({"apiVersion":"grid.praxis.fast/v1alpha1","kind":"GridNetwork","metadata":{"name":NETWORK},"spec":{"seeds":[],"gridId":"feedback-test"}})).expect("network fixture");
            api.create(&PostParams::default(), &network)
                .await
                .expect("create network through real CRD");
            let peer = serde_json::json!({
                "apiVersion":"grid.praxis.fast/v1alpha1", "kind":"GridNetwork", "metadata":{"name":NETWORK},
                "status":{"conditions":[{"type":"PeerTimeValid","status":"False","reason":"TimestampOutOfRange","message":"peer rejection must survive gateway evidence","lastTransitionTime":"2026-10-14T00:00:00Z"}]}
            });
            api.patch_status(
                NETWORK,
                &PatchParams::apply(crate::peer_ages::FIELD_MANAGER),
                &Patch::Apply(&peer),
            )
            .await
            .expect("peer field manager");
        }

        /// An integer bound in the checked-in CRD must reject invalid status.
        async fn reject_invalid_schema(api: &Api<GridNetwork>) {
            let invalid = serde_json::json!({"status":{"gatewayAgeReports":[{"epoch":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","replica":"gateway","sequence":0,"skew":0,"rejected":false,"reportedRejected":false,"receivedAt":"2026-10-14T00:00:00Z"}]}});
            let result = api
                .patch_status(NETWORK, &PatchParams::default(), &Patch::Merge(&invalid))
                .await;
            assert!(
                matches!(&result, Err(kube::Error::Api(error)) if error.code == 422),
                "the API server enforces sequence minimum one: {result:?}"
            );
        }

        /// Forward every request to the real API after one competing metadata write.
        fn racing_client(client: Client, writes: Arc<Writes>) -> Client {
            let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
                let (client, writes) = (client.clone(), Arc::clone(&writes));
                async move {
                    if request.method() == http::Method::PATCH
                        && request.uri().path().ends_with("/status")
                        && writes.patches.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0
                    {
                        let api: Api<GridNetwork> = Api::all(client.clone());
                        let competing = serde_json::json!({"metadata":{"annotations":{"feedback-contract-race":"1"}}});
                        api.patch_metadata(NETWORK, &PatchParams::default(), &Patch::Merge(&competing))
                            .await?;
                    }
                    let response = client.send(request).await?;
                    if response.status() == http::StatusCode::CONFLICT {
                        writes.conflicts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    Ok::<_, kube::Error>(response)
                }
            });
            Client::new(service, "default")
        }

        /// Post the wire contract through the same router and TLS classification as production.
        async fn post(
            mesh: &Mesh,
            identity: SignalsIdentity,
            feedback: crate::gateway_ages::GatewayFeedback,
        ) -> String {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let (sources, peers) = (SourceSlots::new(1, 1), PeerSlots::new(1, 8));
            let (addr, server) = mesh
                .serve(identity, feedback_app(feedback), (&sources, &peers), 1)
                .await;
            let mut stream = mesh.connect(addr).await;
            stream.write_all(wire_report().as_bytes()).await.expect("real TLS POST");
            let mut answer = Vec::new();
            tokio::time::timeout(std::time::Duration::from_secs(10), stream.read_to_end(&mut answer))
                .await
                .expect("bounded response")
                .expect("read response");
            server.await.expect("TLS server finished");
            String::from_utf8(answer).expect("HTTP response")
        }

        /// The exact production router with the real status client under test.
        fn feedback_app(feedback: crate::gateway_ages::GatewayFeedback) -> axum::Router {
            signals_app(Published {
                site: crate::signals::SignalStore::new(),
                peers: crate::signals::SignalStore::new(),
                rounds: crate::signals::PeerRounds::default(),
                relay_capacity: crate::signals::RelayCapacity::default(),
                providers: crate::site_providers::LocalProviders::default(),
                membership: "Swim",
                ordered_publication: false,
                feedback,
            })
        }

        /// One empty-body version-one observation on the production POST path.
        fn wire_report() -> String {
            format!(
                "POST {} HTTP/1.1\r\nHost: east\r\nConnection: close\r\nContent-Length: 0\r\nx-grid-ingest-version: 1\r\nx-grid-ingest-replica: gateway\r\nx-grid-ingest-epoch: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\nx-grid-ingest-sequence: 1\r\nx-grid-ingest-skew: 1\r\nx-grid-ingest-rejected: true\r\n\r\n",
                grid_signals::feedback::INGEST_PATH
            )
        }

        /// Both durable evidence and each writer's real SSA ownership survive the retry.
        async fn verify_evidence(api: &Api<GridNetwork>) {
            let network = api.get(NETWORK).await.expect("durable evidence");
            verify_conditions(network.status.as_ref().expect("status persisted"));
            let fields = serde_json::to_value(&network.metadata.managed_fields).expect("managed fields");
            verify_owner(
                &fields,
                crate::peer_ages::FIELD_MANAGER,
                "PeerTimeValid",
                "GatewayAgesRejected",
            );
            verify_owner(
                &fields,
                crate::gateway_ages::FIELD_MANAGER,
                "GatewayAgesRejected",
                "PeerTimeValid",
            );
        }

        /// A gateway's fresh rejection does not recover the independently rejected peer.
        fn verify_conditions(status: &crate::crd::grid_network::GridNetworkStatus) {
            let peer = status
                .conditions
                .iter()
                .find(|held| held.type_ == "PeerTimeValid")
                .expect("peer condition preserved");
            assert_eq!(
                peer.status,
                ConditionStatus::False,
                "gateway publication cannot recover the peer"
            );
            assert_eq!(peer.reason, "TimestampOutOfRange", "peer reason preserved");
            let gateway = status
                .conditions
                .iter()
                .find(|held| held.type_ == "GatewayAgesRejected")
                .expect("gateway condition persisted");
            assert_eq!(
                gateway.status,
                ConditionStatus::True,
                "fresh gateway rejection persisted"
            );
            assert_eq!(status.gateway_age_reports.len(), 1, "one durable reporter");
            assert!(
                status
                    .gateway_age_reports
                    .first()
                    .is_some_and(|report| report.sequence == 1 && report.rejected),
                "exact accepted gateway evidence"
            );
        }

        /// A real field manager owns its keyed condition without claiming the other's key.
        fn verify_owner(fields: &serde_json::Value, manager: &str, own: &str, other: &str) {
            let owner = fields
                .as_array()
                .expect("field managers")
                .iter()
                .find(|entry| entry.get("manager").and_then(serde_json::Value::as_str) == Some(manager))
                .expect("independent manager");
            let conditions = owner
                .pointer("/fieldsV1/f:status/f:conditions")
                .expect("owned condition fields");
            let own_key = format!("k:{{\"type\":\"{own}\"}}");
            let other_key = format!("k:{{\"type\":\"{other}\"}}");
            assert!(conditions.get(&own_key).is_some(), "{manager} owns its keyed condition");
            assert!(
                conditions.get(&other_key).is_none(),
                "{manager} cannot own the other condition"
            );
        }
    }
}
