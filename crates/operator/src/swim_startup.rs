//! SWIM startup and mode reconciliation.
//!
//! The binary starts SWIM off the controllers' path: this module resolves the
//! install's modes, reserves revision leases, waits for an advertise address,
//! starts the runtime, and reports the outcome on the `GridNetwork`.

use std::{net::SocketAddr, sync::Arc};

use futures::StreamExt as _;
use k8s_openapi::api::core::v1::Service;
use kube::{
    Api, Client,
    api::{Patch, PatchParams},
};

use crate::{
    cli::{Cli, Membership},
    controller::grid_network::{GridModes, OperatorCtx, Publisher},
    crd::{
        grid_network::{GridNetwork, SignalMode},
        inference_provider::{Condition, ConditionStatus},
    },
    error::OperatorError,
    gateway, revision_lease,
    runtime::StandDown,
    site_name, swim_advertise,
    swim_endpoint::{SwimEndpoint, resolve_endpoint, resolve_endpoint_list_partial},
    swim_runtime::SwimConfig,
};

/// How long a site runs without SWIM after a start that may succeed on another try.
const SWIM_RETRY: std::time::Duration = std::time::Duration::from_secs(300);

/// Condition type naming whether SWIM runs on this site.
const SWIM_CONDITION: &str = "Swim";

/// Field manager for the [`SWIM_CONDITION`] condition, apart from every other `GridNetwork` writer.
const SWIM_FIELD_MANAGER: &str = "grid-operator-swim";

/// Longest wait between startup key retries.
const STARTUP_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(60);

/// Bound on each startup API call.
const STARTUP_LIST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Wait for a leave to reach peers before exiting.
pub(crate) const LEAVE_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Rounds in a row a peer may go unanswered before the restart hold stops waiting on it.
const UNANSWERED_ROUNDS: u32 = 3;

/// Longest wait for peers' state before membership-derived writes run without it: one state
/// republish, every 30 s, and the membership convergence before it.
const MEMBERSHIP_GRACE: std::time::Duration = std::time::Duration::from_secs(45);

/// Where SWIM startup stands.
#[derive(Clone)]
pub enum SwimStage {
    /// Waiting for the advertise address or the runtime.
    Starting,
    /// Done: the runtime, or `None` when SWIM is not configured.
    Settled(Option<Arc<crate::swim_runtime::SwimHandle>>),
}

/// SWIM startup progress, watched by what waits on the advertise address.
pub type SwimStartup = tokio::sync::watch::Receiver<SwimStage>;

/// Senders that publish SWIM lifecycle progress and the running handle.
pub type SwimStartupSenders = (
    tokio::sync::watch::Sender<SwimStage>,
    tokio::sync::watch::Sender<Option<Arc<crate::swim_runtime::SwimHandle>>>,
);

/// The SWIM handle if one exists, read rather than awaited.
///
/// Awaiting would hold a stand-down for as long as a `LoadBalancer` address
/// takes, which is unbounded.
pub(crate) fn settled(swim: &SwimStartup) -> Option<Arc<crate::swim_runtime::SwimHandle>> {
    match &*swim.borrow() {
        SwimStage::Settled(handle) => handle.clone(),
        SwimStage::Starting => None,
    }
}

/// The SWIM runtime once startup settles, `None` when none runs.
pub(crate) async fn swim_settled(mut startup: SwimStartup) -> Option<Arc<crate::swim_runtime::SwimHandle>> {
    let stage = startup
        .wait_for(|stage| matches!(stage, SwimStage::Settled(_)))
        .await
        .ok()?
        .clone();
    match stage {
        SwimStage::Settled(swim) => swim,
        SwimStage::Starting => None,
    }
}

/// Start SWIM off the controllers' path, marking ready once it runs or is not configured.
///
/// # Errors
///
/// Returns the reason SWIM cannot start, which stops the operator.
pub async fn start_swim(
    cli: Cli,
    ctx: Arc<OperatorCtx>,
    restart: StandDown,
    startup: SwimStartupSenders,
    membership_declared: bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (started, swim_handle) = startup;
    let client = ctx.client.clone();
    let retry = restart.clone();
    let ready = Arc::clone(restart.ready());
    let started_swim = Box::pin(maybe_start_swim(
        &client,
        &cli,
        ctx.signal_mode(),
        restart,
        membership_declared,
    ))
    .await;
    let swim = report_swim(&client, cli.grid.membership, started_swim, retry)?;
    if let Some(handle) = &swim {
        ctx.set_swim(Arc::clone(handle));
        swim_handle.send_replace(Some(Arc::clone(handle)));
        tokio::spawn(release_membership_once_settled(Arc::clone(handle), Arc::clone(&ctx)));
    } else {
        settle_without_swim(&client, cli.grid.membership, &ctx).await?;
    }
    started.send_replace(SwimStage::Settled(swim));
    ready.mark_started();
    Ok(())
}

/// Release membership-derived writes once every live named peer has delivered, or after the grace.
async fn release_membership_once_settled(handle: Arc<crate::swim_runtime::SwimHandle>, ctx: Arc<OperatorCtx>) {
    // Only the poll path hears load and gates on peers' state; push releases on a first member.
    let poll = ctx.signal_mode() == SignalMode::Poll;
    let settled = || {
        let members = handle.snapshot();
        if poll {
            peers_delivered(
                &members,
                &handle.state_snapshot(),
                &ctx.peer_identities(),
                &ctx.load_heard(),
                handle.site_name(),
            )
        } else {
            !members.members.is_empty()
        }
    };
    // Load arrives on poll rounds, which raise no SWIM event, so recheck each second too.
    let ticks = futures::stream::unfold((), |()| async {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        Some(((), ()))
    });
    let changes = futures::stream::select(handle.reconciliation_events(), ticks);
    converged(settled, changes, MEMBERSHIP_GRACE).await;
    ctx.release_membership();
}

/// With no SWIM, reserve the signal revisions a Local site publishes under, and release
/// membership-derived writes: under Local once peers catch up, otherwise at once.
async fn settle_without_swim(client: &Client, membership: Membership, ctx: &Arc<OperatorCtx>) -> Result<(), String> {
    if membership == Membership::Local
        && let Some(site) = ctx.site_name()
    {
        let lease = revision_lease::reserve_revision_lease(client, site)
            .await
            .map_err(|error| format!("reserving signal revisions: {error}"))?;
        ctx.set_publisher(Publisher {
            site: site.to_owned(),
            reservation: (lease.first_node_generation, lease.last_node_generation),
        });
    }
    if membership == Membership::Local {
        tokio::spawn(release_membership_once_caught_up(Arc::clone(ctx)));
        // A site that ran Swim before keeps a Swim condition that no longer says anything.
        tokio::spawn(clear_swim_condition(client.clone()));
    } else {
        ctx.release_membership();
    }
    Ok(())
}

/// Release membership-derived writes once every polled peer's catalog is held, or it has gone
/// [`UNANSWERED_ROUNDS`] rounds unanswered, or after the grace. Without it a restarted Local
/// site's first serving write would carry no remote candidate.
async fn release_membership_once_caught_up(ctx: Arc<OperatorCtx>) {
    let catch_up = ctx.peer_catch_up();
    let ticks = futures::stream::unfold((), |()| async {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        Some(((), ()))
    });
    converged(|| catch_up.caught_up(UNANSWERED_ROUNDS), ticks, MEMBERSHIP_GRACE).await;
    ctx.release_membership();
}

/// Whether a peer is a member and every live member a `GridSite` names has delivered providers
/// and load, so the first serving write after a restart is not missing peers or their load. A
/// live peer that publishes no load holds the write for the whole grace.
fn peers_delivered(
    members: &crate::swim::MembershipSnapshot,
    state: &crdt::GridStateSnapshot,
    identities: &crate::signals::PeerIdentities,
    heard: &crate::signals::LoadHeard,
    local_site: &str,
) -> bool {
    let mut peers = members.members.iter().filter(|m| m.site_id != local_site).peekable();
    identities.loaded()
        && peers.peek().is_some()
        && peers
            .filter(|m| m.status == crate::swim::MemberStatus::Alive && identities.knows(&m.site_id))
            .all(|m| state.providers.values().any(|p| p.site_id == m.site_id) && heard.any_from(&m.site_id))
}

/// Wait until `has_members` holds, rechecked on each `changes` item, or `grace` passes.
async fn converged(
    has_members: impl Fn() -> bool,
    changes: impl futures::Stream<Item = ()>,
    grace: std::time::Duration,
) {
    let mut changes = std::pin::pin!(changes);
    let deadline = tokio::time::sleep(grace);
    let mut deadline = std::pin::pin!(deadline);
    while !has_members() {
        tokio::select! {
            () = &mut deadline => return,
            next = changes.next() => if next.is_none() { return },
        }
    }
}

/// Resolve the grid-wide modes from the sole `GridNetwork`, read once at startup, or
/// `without_network` when none exists yet.
///
/// # Errors
///
/// Returns an error when the networks cannot be listed, more than one exists,
/// or Local membership is combined with a non-poll transport.
pub async fn resolve_grid_modes(
    client: &Client,
    enrolled: bool,
    without_network: GridModes,
) -> Result<(GridModes, bool), String> {
    let networks: Api<GridNetwork> = Api::all(client.clone());
    let items = networks
        .list(&kube::api::ListParams::default())
        .await
        .map_err(|e| format!("listing GridNetworks: {e}"))?
        .items;
    let (modes, declared) = match items.as_slice() {
        [] => {
            let identity = if enrolled { " (enrolled identity)" } else { "" };
            tracing::info!(modes = ?without_network, "no GridNetwork yet; starting in the install's modes{identity}");
            (without_network, false)
        },
        [network] => {
            let modes = GridModes::of(network, without_network.membership);
            tracing::info!(?modes, "resolved grid-wide modes");
            (modes, network.spec.membership.is_some())
        },
        many => {
            return Err(format!(
                "multiple GridNetworks unsupported: found {}; a process-global signals serve/poll path \
             cannot serve more than one grid mode",
                many.len()
            ));
        },
    };
    if modes.membership == Membership::Local && modes.signal != SignalMode::Poll {
        return Err("Local membership requires signalTransport.mode poll".to_owned());
    }
    Ok((modes, declared))
}

/// Optionally start the SWIM runtime from environment variables.
///
/// Returns `Some(handle)` if `GRID_SWIM_BIND_ADDR` is set and the runtime
/// starts successfully, `None` when SWIM is not configured or a non-contract
/// startup dependency is unavailable, and an error when an explicitly
/// configured bind or advertise endpoint is invalid or cannot be resolved.
///
/// Gateway address resolution uses [`crate::gateway::resolve`]:
/// `GRID_GATEWAY_ADDRESS` env var wins; otherwise enabled discovery reads the
/// site's gateway Service `LoadBalancer` IP from Kubernetes.
#[expect(
    clippy::cognitive_complexity,
    clippy::large_stack_frames,
    clippy::too_many_lines,
    reason = "startup resolves each dependency explicitly so a failure names its cause"
)]
async fn maybe_start_swim(
    client: &Client,
    cli: &Cli,
    signal_mode: SignalMode,
    restart: StandDown,
    membership_declared: bool,
) -> Result<Option<Arc<crate::swim_runtime::SwimHandle>>, SwimFailure> {
    let bind = std::env::var("GRID_SWIM_BIND_ADDR").ok();
    if !swim_requested(cli.grid.membership, membership_declared, bind.is_some())? {
        return Ok(None);
    }
    let Some(addr_str) = bind else {
        return Ok(None);
    };
    let bind_addr: SocketAddr = match addr_str.parse() {
        Ok(a) => a,
        Err(e) => {
            tracing::error!(addr = %addr_str, error = %e, "GRID_SWIM_BIND_ADDR not a valid socket address");
            return Err(SwimFailure::new(
                "BindAddressInvalid",
                format!("GRID_SWIM_BIND_ADDR is not a valid socket address: {e}"),
            ));
        },
    };
    let Some(site_name) = cli.swim.site_name.clone() else {
        return Ok(None);
    };
    let Ok(advertised) =
        tokio::time::timeout(swim_advertise::LB_PATIENCE, swim_advertise_addr(client, bind_addr)).await
    else {
        let client = client.clone();
        tokio::spawn(async move {
            let appeared = async { swim_advertise_addr(&client, bind_addr).await.is_ok() };
            Box::pin(restart_when(appeared, restart)).await;
        });
        return Err(SwimFailure::new(
            "AdvertiseAddressPending",
            format!(
                "no SWIM advertise address within {}s; waiting for one and restarting when it appears",
                swim_advertise::LB_PATIENCE.as_secs()
            ),
        ));
    };
    let (advertise_addr, lb_watch) =
        advertised.map_err(|cause| SwimFailure::new("AdvertiseAddressUnresolved", cause))?;
    if advertise_addr.unwrap_or(bind_addr).ip().is_unspecified() {
        return Err(SwimFailure::new(
            "AdvertiseAddressUnspecified",
            "refusing to advertise an unspecified SWIM address; set GRID_SWIM_ADVERTISE_ADDR",
        ));
    }
    let seed_values = std::env::var("GRID_SWIM_SEEDS").unwrap_or_default();
    let seed_values: Vec<String> = seed_values.split(',').map(str::to_owned).collect();
    let seed_resolution = resolve_endpoint_list_partial(&seed_values, "GRID_SWIM_SEEDS").await;
    for failure in &seed_resolution.failures {
        tracing::warn!(
            source = %failure.source,
            endpoint = %failure.endpoint,
            reason = %failure.reason,
            "ignoring unusable SWIM seed"
        );
    }
    if seed_resolution.configured && seed_resolution.addresses.is_empty() {
        tracing::warn!(
            source = "GRID_SWIM_SEEDS",
            failures = seed_resolution.failures.len(),
            "no configured SWIM seeds resolved; keeping SWIM active with a seedless bootstrap"
        );
    }
    let seeds = seed_resolution.addresses;
    let gateway_address = match gateway::resolve(client, &cli.gateway).await {
        Ok(addr) => addr,
        Err(e) => {
            tracing::error!(error = %e, "gateway address discovery failed; continuing without");
            None
        },
    };
    let (key, retry_key) =
        match parse_swim_key_env("GRID_SWIM_ENCRYPT_KEY").map_err(|cause| SwimFailure::new("KeyInvalid", cause))? {
            Some(key) => (crate::swim_runtime::KeyState::Key(Arc::new(key)), false),
            None => startup_key_state(client, cli.swim.require_key).await,
        };
    let revision_lease = revision_lease::reserve_revision_lease(client, &site_name)
        .await
        .map_err(|error| SwimFailure::new("RevisionLeaseFailed", format!("reserving SWIM revisions: {error}")))?;
    let signals_address = match (&cli.signals.advertise_addr, &lb_watch) {
        (Some(explicit), _) => Some(explicit.clone()),
        (None, Some(watch)) => watch.signals.clone(),
        (None, None) => None,
    };
    tracing::debug!(signals = ?signals_address, "signals endpoint to advertise");
    let cfg = SwimConfig {
        bind_addr,
        advertise_addr,
        signals_address,
        site_name: site_name.clone(),
        seeds,
        gateway_address,
        key,
        revision_lease,
        revision_renewer: Some(revision_lease::revision_renewer(client.clone(), site_name.clone())),
        departed: if signal_mode == SignalMode::Poll {
            crate::swim_runtime::Departed::RetainProviders
        } else {
            crate::swim_runtime::Departed::Evict
        },
        dead_member_ttl: cli.swim.dead_member_ttl(),
    };
    match crate::swim_runtime::start(cfg).await {
        Ok(handle) => {
            tracing::info!(addr = %addr_str, "SWIM runtime started");
            if let Some(watch) = lb_watch {
                let track_signals = cli.signals.advertise_addr.is_none();
                tokio::spawn(LbWatch { track_signals, ..watch }.restart_on_change(Arc::clone(&handle)));
            }
            if retry_key {
                tokio::spawn(retry_startup_key(
                    client.clone(),
                    Arc::clone(&handle),
                    cli.swim.require_key,
                ));
            }
            Ok(Some(handle))
        },
        Err(e) => Err(SwimFailure::new(
            "StartFailed",
            format!("SWIM runtime failed to start: {e}"),
        )),
    }
}

/// Whether startup may open SWIM, preserving install validation while honoring a network override.
fn swim_requested(membership: Membership, declared: bool, has_bind: bool) -> Result<bool, SwimFailure> {
    match membership {
        Membership::Local if has_bind && !declared => Err(SwimFailure::new(
            "MembershipConflict",
            "GRID_MEMBERSHIP_SOURCE Local runs no SWIM, but GRID_SWIM_BIND_ADDR is set",
        )),
        Membership::Local => Ok(false),
        Membership::Swim => Ok(has_bind),
    }
}

/// Why SWIM did not start: a reason naming the cause, for the `Swim` condition, and its detail.
#[derive(Clone, Debug)]
struct SwimFailure {
    /// The `Swim` condition's `False` reason.
    reason: &'static str,
    /// What happened, in words.
    cause: String,
}

impl SwimFailure {
    /// Whether another start could succeed with nothing changed, so the site retries it. A
    /// pending advertise address restarts on its own once it appears, and a bad setting waits
    /// for a rollout that fixes it.
    fn retried(&self) -> bool {
        matches!(
            self.reason,
            "AdvertiseAddressUnresolved" | "RevisionLeaseFailed" | "StartFailed"
        )
    }

    /// A failure for `reason`, described by `cause`.
    fn new<Cause: Into<String>>(reason: &'static str, cause: Cause) -> Self {
        Self {
            reason,
            cause: cause.into(),
        }
    }
}

impl std::fmt::Display for SwimFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.cause)
    }
}

/// SWIM's startup outcome, reported: under Swim a failure is logged, counted and written
/// as the `Swim` condition and the site runs on without it; under Local it stops startup.
fn report_swim(
    client: &Client,
    membership: Membership,
    started: Result<Option<Arc<crate::swim_runtime::SwimHandle>>, SwimFailure>,
    retry: StandDown,
) -> Result<Option<Arc<crate::swim_runtime::SwimHandle>>, String> {
    match started {
        // A Local install that sets SWIM contradicts itself, which only a fix to it resolves.
        Err(error) if membership == Membership::Local => Err(format!("SWIM startup failed: {error}")),
        Err(error) => {
            tracing::error!(%error, "SWIM is unavailable; running without membership gossip");
            crate::metrics::set_swim_unavailable(true);
            if error.retried() {
                tokio::spawn(retry_swim_later(retry));
            }
            tokio::spawn(write_swim_condition(client.clone(), Some(error)));
            Ok(None)
        },
        Ok(swim) => {
            if swim.is_some() {
                crate::metrics::set_swim_unavailable(false);
                tokio::spawn(write_swim_condition(client.clone(), None));
            }
            Ok(swim)
        },
    }
}

/// Once `appeared` says the advertise address the startup deadline gave up on exists, stand
/// down so the kubelet restarts the pod and SWIM starts.
async fn restart_when(appeared: impl Future<Output = bool>, stand_down: StandDown) {
    if appeared.await {
        tracing::info!("SWIM advertise address appeared; standing down to restart and start SWIM");
        stand_down.begin().await;
    }
}

/// Once a `GridNetwork` declares other modes, stand down so the restart starts in them.
pub async fn restart_for_modes(mut owed: tokio::sync::watch::Receiver<Option<GridModes>>, stand_down: StandDown) {
    let owed = owed.wait_for(Option::is_some).await.map(|next| *next);
    if let Ok(next) = owed {
        tracing::info!(?next, "standing down to restart in the declared modes");
        stand_down.begin().await;
    }
}

/// After [`SWIM_RETRY`], stand down so the restart tries SWIM again.
async fn retry_swim_later(stand_down: StandDown) {
    tokio::time::sleep(SWIM_RETRY).await;
    tracing::info!("standing down to restart and try SWIM again");
    stand_down.begin().await;
}

/// Write [`SWIM_CONDITION`] on the sole `GridNetwork`, `False` with `unavailable`'s cause,
/// retrying until a network exists and the write lands.
async fn write_swim_condition(client: Client, unavailable: Option<SwimFailure>) {
    loop {
        if let Some(network) = site_name::network_or_none(&client).await
            && let Some(name) = network.metadata.name.as_deref()
            && let Ok(now) = time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339)
        {
            let condition = swim_condition(unavailable.as_ref(), &now, network.metadata.generation);
            let patch = serde_json::json!({
                "apiVersion": "grid.praxis.fast/v1alpha1",
                "kind": "GridNetwork",
                "metadata": { "name": name },
                "status": { "conditions": [condition] }
            });
            let api: Api<GridNetwork> = Api::all(client.clone());
            let params = PatchParams::apply(SWIM_FIELD_MANAGER).force();
            match Box::pin(api.patch_status(name, &params, &Patch::Apply(patch))).await {
                Ok(_) => return,
                Err(error) => tracing::warn!(%error, "Swim condition not written; retrying"),
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    }
}

/// Remove [`SWIM_CONDITION`] from the sole `GridNetwork`, retrying until a network exists and
/// the write lands. Conditions merge by type, so applying none under its field manager removes
/// only the one it wrote.
async fn clear_swim_condition(client: Client) {
    loop {
        if let Some(network) = site_name::network_or_none(&client).await
            && let Some(name) = network.metadata.name.as_deref()
        {
            let api: Api<GridNetwork> = Api::all(client.clone());
            let params = PatchParams::apply(SWIM_FIELD_MANAGER).force();
            match Box::pin(api.patch_status(name, &params, &Patch::Apply(swim_cleared(name)))).await {
                Ok(_) => return,
                Err(error) => tracing::warn!(%error, "Swim condition not cleared; retrying"),
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    }
}

/// The status patch that removes what [`SWIM_FIELD_MANAGER`] wrote on `name`.
fn swim_cleared(name: &str) -> serde_json::Value {
    serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": name },
        "status": { "conditions": [] }
    })
}

/// The [`SWIM_CONDITION`] condition: `True` while SWIM runs, `False` with the cause when it cannot.
fn swim_condition(unavailable: Option<&SwimFailure>, now: &str, generation: Option<i64>) -> Condition {
    let (status, reason, message) = match unavailable {
        Some(failure) => (
            ConditionStatus::False,
            failure.reason,
            format!("SWIM is not running: {}", failure.cause),
        ),
        None => (
            ConditionStatus::True,
            SWIM_CONDITION,
            "SWIM membership gossip is running".to_owned(),
        ),
    };
    Condition {
        type_: SWIM_CONDITION.to_owned(),
        status,
        reason: reason.to_owned(),
        message,
        last_transition_time: now.to_owned(),
        observed_generation: generation,
    }
}

/// What the `GridNetwork`s declare about the SWIM key.
#[derive(Clone, Debug)]
enum DeclaredKey {
    /// No `GridNetwork` exists yet.
    NoNetwork,
    /// A `GridNetwork` exists and names no key.
    None,
    /// The first `swimKeySecretRef` found.
    Ref(crate::crd::grid_network::SecretRef),
}

/// SWIM key state before the first send, and whether listing failed and must be retried.
async fn startup_key_state(client: &Client, require_key: bool) -> (crate::swim_runtime::KeyState, bool) {
    match declared_swim_key(client).await {
        Ok(declared) => (key_state_for(client, &declared, require_key).await, false),
        Err(error) => {
            tracing::warn!(%error, "cannot list GridNetworks at SWIM startup; holding and retrying");
            (crate::swim_runtime::KeyState::Pending, true)
        },
    }
}

/// The state `declared` calls for: held for an unloaded key, or for no network when one is required.
async fn key_state_for(client: &Client, declared: &DeclaredKey, require_key: bool) -> crate::swim_runtime::KeyState {
    use crate::swim_runtime::KeyState;
    let key_ref = match unkeyed_state(declared, require_key) {
        Ok(state) => return state,
        Err(key_ref) => key_ref,
    };
    match crate::resources::secret::read_swim_key(client, key_ref).await {
        Ok(Some(key)) => return KeyState::Key(Arc::new(key)),
        Ok(None) => tracing::warn!(secret = %key_ref.name, "swimKeySecretRef holds no valid key yet; holding SWIM"),
        Err(error) => tracing::warn!(secret = %key_ref.name, %error, "swimKeySecretRef not readable yet; holding SWIM"),
    }
    KeyState::Pending
}

/// The state when no key is to be read, else the key reference to read.
fn unkeyed_state(
    declared: &DeclaredKey,
    require_key: bool,
) -> Result<crate::swim_runtime::KeyState, &crate::crd::grid_network::SecretRef> {
    match declared {
        DeclaredKey::NoNetwork if require_key => Ok(crate::swim_runtime::KeyState::Pending),
        DeclaredKey::NoNetwork | DeclaredKey::None => Ok(crate::swim_runtime::KeyState::Plain),
        DeclaredKey::Ref(key_ref) => Err(key_ref),
    }
}

/// Retry the startup key decision until `GridNetwork`s list, then apply it.
async fn retry_startup_key(client: Client, handle: Arc<crate::swim_runtime::SwimHandle>, require_key: bool) {
    for delay in startup_retry_delays() {
        tokio::time::sleep(delay).await;
        match declared_swim_key(&client).await {
            Ok(declared) => {
                match key_state_for(&client, &declared, require_key).await {
                    crate::swim_runtime::KeyState::Key(key) => drop(handle.set_swim_key(*key)),
                    crate::swim_runtime::KeyState::Plain => drop(handle.release_plain()),
                    crate::swim_runtime::KeyState::Pending => {},
                }
                tracing::info!(?declared, "SWIM startup key decision applied");
                return;
            },
            Err(error) => tracing::warn!(%error, ?delay, "still cannot list GridNetworks for the SWIM key"),
        }
    }
}

/// Backoff between startup key retries: doubling from one second, capped at a minute.
fn startup_retry_delays() -> impl Iterator<Item = std::time::Duration> {
    std::iter::successors(Some(std::time::Duration::from_secs(1)), |delay| {
        Some((*delay * 2).min(STARTUP_RETRY_MAX))
    })
}

/// What the `GridNetwork`s declare about the SWIM key, listed under [`STARTUP_LIST_TIMEOUT`].
async fn declared_swim_key(client: &Client) -> Result<DeclaredKey, String> {
    let networks: Api<GridNetwork> = Api::all(client.clone());
    let list = tokio::time::timeout(STARTUP_LIST_TIMEOUT, networks.list(&kube::api::ListParams::default()))
        .await
        .map_err(|_elapsed| "timed out".to_owned())?
        .map_err(|error| error.to_string())?;
    Ok(declared_of(&list.items))
}

/// The key declaration across `networks`.
fn declared_of(networks: &[GridNetwork]) -> DeclaredKey {
    if networks.is_empty() {
        return DeclaredKey::NoNetwork;
    }
    networks
        .iter()
        .find_map(|n| n.spec.tls.swim_key_secret_ref.clone())
        .map_or(DeclaredKey::None, DeclaredKey::Ref)
}

/// The SWIM advertise address, and the `LoadBalancer` to watch when it was discovered.
async fn swim_advertise_addr(
    client: &Client,
    bind_addr: SocketAddr,
) -> Result<(Option<SocketAddr>, Option<LbWatch>), String> {
    let text = match swim_advertise::plan(
        std::env::var("GRID_SWIM_ADVERTISE_ADDR").ok(),
        std::env::var("GRID_SWIM_ADVERTISE_FALLBACK").ok(),
        std::env::var("GRID_SWIM_SERVICE_NAME").ok(),
    ) {
        swim_advertise::Plan::Explicit(value) => value,
        swim_advertise::Plan::Pod(chart) => std::env::var("POD_IP")
            .ok()
            .and_then(|ip| swim_advertise::pod_endpoint(&ip, bind_addr.port()))
            .unwrap_or(chart),
        swim_advertise::Plan::Local => return Ok((None, None)),
        swim_advertise::Plan::LoadBalancer(service) => {
            let signals_service = std::env::var("GRID_SIGNALS_SERVICE_NAME").ok();
            let watch = LbWatch::discover(client, service, signals_service, bind_addr.port()).await?;
            return Ok((Some(watch.addr), Some(watch)));
        },
    };
    let endpoint = text
        .parse::<SwimEndpoint>()
        .map_err(|error| format!("GRID_SWIM_ADVERTISE_ADDR is invalid: {error}"))?;
    let addresses = resolve_endpoint(&endpoint, "GRID_SWIM_ADVERTISE_ADDR")
        .await
        .map_err(|error| format!("cannot resolve GRID_SWIM_ADVERTISE_ADDR: {error}"))?;
    let resolved = addresses.first().copied();
    if let Some(address) = resolved {
        tracing::info!(configured = %endpoint.as_text(), %address, "resolved SWIM advertise endpoint");
    }
    Ok((resolved, None))
}

/// The SWIM Service whose `LoadBalancer` address this site advertises.
struct LbWatch {
    /// Services in the operator namespace.
    services: Api<Service>,
    /// SWIM Service name.
    service: String,
    /// SWIM bind port, to pick the Service port.
    port: u16,
    /// Address advertised at startup.
    addr: SocketAddr,
    /// Ingress text `addr` was resolved from, watched for change.
    text: String,
    /// Signals Service name. `None` reads the signals port off the SWIM Service.
    signals_service: Option<String>,
    /// Signals endpoint on that Service's `LoadBalancer` address.
    signals: Option<String>,
    /// Whether `signals` is gossiped, so a change to it restarts.
    track_signals: bool,
}

impl LbWatch {
    /// Wait for the Service's `LoadBalancer` address, however long it takes.
    async fn discover(
        client: &Client,
        service: String,
        signals_service: Option<String>,
        port: u16,
    ) -> Result<Self, String> {
        let watch = Self {
            services: Api::default_namespaced(client.clone()),
            service,
            signals_service,
            port,
            addr: SocketAddr::from(([0, 0, 0, 0], 0)),
            text: String::new(),
            signals: None,
            track_signals: true,
        };
        tracing::info!(service = %watch.service, "waiting for SWIM Service LoadBalancer address");
        let (advertised, addr, signals) = swim_advertise::wait_for_lb(
            || watch.resolved(),
            swim_advertise::LB_POLL_INTERVAL,
            swim_advertise::LB_PATIENCE,
        )
        .await?;
        tracing::info!(lb = %advertised, %addr, ?signals, "discovered SWIM advertise address");
        Ok(Self {
            addr,
            text: advertised,
            signals,
            ..watch
        })
    }

    /// The Service, refused when it is not a `LoadBalancer`.
    async fn load_balancer(&self) -> Result<Option<Service>, swim_advertise::LookupError> {
        let svc = self
            .services
            .get_opt(&self.service)
            .await
            .map_err(|error| swim_advertise::LookupError::Retry(error.to_string()))?;
        svc.as_ref().map(swim_advertise::require_load_balancer).transpose()?;
        Ok(svc)
    }

    /// The address text, its first resolution, and the signals endpoint, retried while a hostname has no DNS.
    async fn resolved(&self) -> Result<Option<(String, SocketAddr, Option<String>)>, swim_advertise::LookupError> {
        let Some(text) = self
            .load_balancer()
            .await?
            .and_then(|svc| swim_advertise::lb_advertised(&svc, self.port))
        else {
            return Ok(None);
        };
        if Box::pin(self.signals_pending()).await? {
            return Ok(None);
        }
        let signals = self.signals_endpoint().await?;
        let addresses = resolve_text(&text).await.map_err(swim_advertise::LookupError::Retry)?;
        Ok(addresses.first().map(|addr| (text, *addr, signals)))
    }

    /// Whether a signals `LoadBalancer` of its own is still waiting for ingress.
    ///
    /// The two Services are provisioned independently, so SWIM can have an address while
    /// signals does not. Settling then gossips a site with no signals endpoint, and the
    /// watch takes `LB_CHANGE_CONFIRMATIONS` slow polls to notice, during which peers
    /// cannot poll this site. Only a `LoadBalancer` is awaited: nothing else ever reports
    /// ingress, so waiting on one would never return.
    async fn signals_pending(&self) -> Result<bool, swim_advertise::LookupError> {
        let Some(name) = self.signals_service.as_deref() else {
            return Ok(false);
        };
        let Some(svc) = self
            .services
            .get_opt(name)
            .await
            .map_err(|error| swim_advertise::LookupError::Retry(error.to_string()))?
        else {
            return Ok(false);
        };
        Ok(swim_advertise::signals_awaiting_ingress(&svc))
    }

    /// Every ingress endpoint the Service lists now, unresolved, or none once a tracked signals endpoint moved.
    async fn ingress(&self) -> Result<Option<Vec<String>>, swim_advertise::LookupError> {
        let signals = self.signals_endpoint().await?;
        Ok(self.load_balancer().await?.map(|svc| {
            if self.track_signals && signals != self.signals {
                tracing::warn!(gossiped = ?self.signals, current = ?signals, "signals endpoint changed");
                return Vec::new();
            }
            swim_advertise::lb_endpoints(&svc, self.port)
        }))
    }

    /// The signals endpoint, from its own Service or the SWIM one. No ingress yet gives
    /// `None`, not an error, so discovery keeps waiting.
    async fn signals_endpoint(&self) -> Result<Option<String>, swim_advertise::LookupError> {
        let name = self.signals_service.as_deref().unwrap_or(&self.service);
        let svc = self
            .services
            .get_opt(name)
            .await
            .map_err(|error| swim_advertise::LookupError::Retry(error.to_string()))?;
        Ok(svc.as_ref().and_then(swim_advertise::lb_signals_endpoint))
    }

    /// Leave the cluster and exit once the advertised address changes.
    async fn restart_on_change(self, swim: Arc<crate::swim_runtime::SwimHandle>) {
        let current =
            swim_advertise::watch_lb(|| self.ingress(), &self.text, swim_advertise::LB_SLOW_POLL_INTERVAL).await;
        tracing::warn!(
            advertised = %self.text,
            ?current,
            "SWIM Service LoadBalancer address or signals endpoint changed; leaving to advertise the new one"
        );
        swim.leave(LEAVE_WAIT).await;
        std::process::exit(0);
    }
}

/// Resolve one `host:port` endpoint text.
async fn resolve_text(text: &str) -> Result<Vec<SocketAddr>, String> {
    let endpoint = text
        .parse::<SwimEndpoint>()
        .map_err(|error| format!("{text}: {error}"))?;
    resolve_endpoint(&endpoint, "GRID_SWIM_SERVICE_NAME").await
}

/// Parse `GRID_SWIM_ENCRYPT_KEY` as a 32-byte AES-256-GCM key from 64 hex characters.
///
/// Absent is `Ok(None)`. Present but malformed is an error, never a silent fallback to plaintext.
///
/// # Security invariant
///
/// The decoded key bytes are never written to logs or tracing spans.
fn parse_swim_key_env(name: &str) -> Result<Option<swim::crypto::SwimKey>, String> {
    let Ok(hex) = std::env::var(name) else {
        return Ok(None);
    };
    let key = crate::resources::secret::parse_swim_key_hex(&hex).map_err(|reason| format!("{name} {reason}"))?;
    tracing::info!(env = name, "SWIM encryption key loaded from environment");
    Ok(Some(key))
}

/// What startup does about the site's name and its records.
///
/// The identity names the site and the records need it, so a configured name
/// alone is not enough to proceed: a named site still waits for its identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteStartup {
    /// Neither a name nor an identity: nothing to do until an admin acts.
    Idle,
    /// Named, but the identity has not appeared yet.
    AwaitingIdentity,
    /// Identified, so the records this release owns can be created.
    Identified,
}

impl SiteStartup {
    /// Decide from whether the site has a name and whether its identity is present.
    #[must_use]
    pub const fn resolve(named: bool, has_identity: bool) -> Self {
        match (named, has_identity) {
            // The identity names the site, so being identified settles it either way.
            (_, true) => Self::Identified,
            (true, false) => Self::AwaitingIdentity,
            (false, false) => Self::Idle,
        }
    }

    /// Whether to poll for an identity and exit once one appears.
    #[must_use]
    pub const fn waits_for_identity(self) -> bool {
        !matches!(self, Self::Identified)
    }

    /// Whether the local records can be created now.
    #[must_use]
    pub const fn creates_records(self) -> bool {
        matches!(self, Self::Identified)
    }
}

/// Resolve once the site identity appears, enrolling the site meanwhile, at once on an edit to
/// the operator config, and warning once per distinct error.
pub async fn identity_appears(
    client: &Client,
    config: &Cli,
    enrollment: &mut crate::enroll::local::Enrollment,
    operator_config: &mut crate::operator_config::ConfigWatch,
) {
    let mut last_error = None;
    loop {
        tokio::select! {
            () = tokio::time::sleep(crate::enroll::IDENTITY_POLL) => {},
            () = operator_config.changed() => {},
        }
        let read = operator_config.current();
        if let Err(error) = Box::pin(enrollment.step(client, None, &read)).await {
            tracing::debug!(%error, "listing GridSites to enroll failed");
        }
        match site_from_identity(client, config).await {
            Ok(SiteIdentity { present: true, .. }) => return,
            Ok(_) => last_error = None,
            Err(error) if last_error.as_ref() != Some(&error) => {
                tracing::warn!(%error, "site identity present but unusable");
                last_error = Some(error);
            },
            Err(_) => {},
        }
    }
}

/// Where the identity is, whether it exists, and the site name it gives.
pub struct SiteIdentity {
    /// The identity Secret.
    pub at: site_name::Identity,
    /// Whether the Secret holds a certificate.
    pub present: bool,
    /// The site name, from the identity, else configured.
    pub name: Option<String>,
}

/// Locate the identity and resolve the site name from it, else from configuration.
///
/// # Errors
///
/// Returns an error when the identity Secret cannot be read or its name is
/// invalid.
pub async fn site_from_identity(client: &Client, config: &Cli) -> Result<SiteIdentity, String> {
    let namespace = config
        .grid
        .identity_namespace
        .clone()
        .unwrap_or_else(|| client.default_namespace().to_owned());
    let at = site_name::locate(client, &namespace, crate::enroll::IDENTITY_SECRET)
        .await
        .map_err(|e| e.to_string())?;
    let pem = site_name::identity_pem(client, &at).await.map_err(|e| e.to_string())?;
    let name = site_name::resolve(pem.as_deref(), config.swim.site_name.as_deref())?;
    Ok(SiteIdentity {
        at,
        present: pem.is_some(),
        name,
    })
}

/// Create this site's missing `GridNetwork` and `GridSite`, propagating lookup and creation errors.
///
/// # Errors
///
/// Returns an error when the local records cannot be planned or written.
pub async fn create_local_records(
    client: &Client,
    config: &Cli,
    identity: site_name::Identity,
) -> Result<(), OperatorError> {
    let Some(site) = config.swim.site_name.as_deref() else {
        return Ok(());
    };
    let plan = crate::local_records::Plan {
        network: config.grid.network.clone(),
        site: site.to_owned(),
        identity,
        ca_secret: crate::enroll::CA_SECRET.to_owned(),
        swim_key_secret: None,
        modes: GridModes::without_network(config.grid.signal_transport, config.grid.peer_trust)
            .with_membership(config.grid.membership),
    };
    // Without SWIM the network names no SWIM key.
    let swim_key = match config.grid.membership {
        Membership::Swim => config.grid.swim_key_secret.as_str(),
        Membership::Local => "",
    };
    let outcome = crate::local_records::create(client, client.default_namespace(), plan, swim_key).await?;
    tracing::info!(?outcome, "local grid records checked");
    Ok(())
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::expect_used, reason = "tests")]
mod tests {
    use std::collections::BTreeMap;

    use clap::Parser as _;

    use super::*;
    use crate::runtime::{HolderRouting, Readiness};

    #[tokio::test]
    async fn startup_reads_network_membership_before_selecting_the_swim_listener() -> Result<(), String> {
        let install = GridModes::without_network(Some(SignalMode::Poll), Some(crate::signals::PeerTrustMode::Pin));
        for (spec, expected, declared) in [
            (None, Membership::Swim, false),
            (Some(serde_json::json!({})), Membership::Swim, false),
            (
                Some(serde_json::json!({"membership": {"mode": "Local"}, "signalTransport": {"mode": "poll"}})),
                Membership::Local,
                true,
            ),
            (
                Some(serde_json::json!({"membership": {"mode": "Swim"}})),
                Membership::Swim,
                true,
            ),
        ] {
            let client = network_modes_client(spec.clone());
            let (modes, membership_declared) = resolve_grid_modes(&client, true, install).await?;
            assert_eq!(modes.membership, expected, "spec={spec:?}, modes={modes:?}");
            assert_eq!(membership_declared, declared, "spec={spec:?}, modes={modes:?}");
            let swim = swim_requested(modes.membership, membership_declared, true);
            assert!(
                swim.as_ref()
                    .is_ok_and(|enabled| *enabled == (expected == Membership::Swim)),
                "spec={spec:?}, modes={modes:?}, membership_declared={membership_declared}, swim={swim:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn startup_validates_transport_after_network_overrides() -> Result<(), String> {
        let cli = Cli::try_parse_from(["operator", "--membership-source", "Local", "--grid-signals", "gossip"])
            .map_err(|error| error.to_string())?;
        let install = GridModes::without_network(cli.grid.startup_signal_transport(), cli.grid.peer_trust)
            .with_membership(cli.grid.membership);
        for (spec, expected) in [
            (
                Some(serde_json::json!({"membership": {"mode": "Swim"}, "signalTransport": {"mode": "gossip"}})),
                Some((Membership::Swim, SignalMode::Gossip)),
            ),
            (
                Some(serde_json::json!({"membership": {"mode": "Local"}, "signalTransport": {"mode": "poll"}})),
                Some((Membership::Local, SignalMode::Poll)),
            ),
            (
                Some(serde_json::json!({"membership": {"mode": "Local"}, "signalTransport": {"mode": "gossip"}})),
                None,
            ),
            (None, None),
        ] {
            let resolved = resolve_grid_modes(&network_modes_client(spec.clone()), true, install).await;
            if let Some((membership, signal)) = expected {
                let (modes, declared) = resolved?;
                assert_eq!(
                    (modes.membership, modes.signal),
                    (membership, signal),
                    "spec={spec:?}, modes={modes:?}"
                );
                assert!(
                    declared,
                    "spec={spec:?} must override the install's contradictory modes"
                );
            } else {
                assert!(
                    resolved
                        .as_ref()
                        .is_err_and(|error| error.contains("Local membership requires")),
                    "spec={spec:?} leaves Local/gossip invalid: {resolved:?}"
                );
            }
        }
        Ok(())
    }

    /// An API serving the optional network used to resolve startup modes.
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

    #[test]
    fn declared_local_membership_disables_an_installed_swim_listener() {
        for has_bind in [false, true] {
            assert!(swim_requested(Membership::Local, true, has_bind).is_ok_and(|enabled| !enabled));
            assert!(swim_requested(Membership::Swim, true, has_bind).is_ok_and(|enabled| enabled == has_bind));
        }
        assert!(
            swim_requested(Membership::Local, false, true).is_err(),
            "without a network override, contradictory install settings remain an error"
        );
        assert!(swim_requested(Membership::Local, false, false).is_ok_and(|enabled| !enabled));
    }

    #[test]
    fn the_startup_key_holds_until_a_network_declares_none() {
        let network = |key: Option<&str>| {
            let tls = key.map_or_else(
                || serde_json::json!({}),
                |name| serde_json::json!({"swimKeySecretRef": {"name": name, "namespace": "grid"}}),
            );
            let spec = serde_json::from_value(serde_json::json!({"seeds": [], "tls": tls}));
            GridNetwork::new("net", spec.unwrap_or_else(|_| std::process::abort()))
        };
        let state = |networks: &[GridNetwork], require_key: bool| {
            unkeyed_state(&declared_of(networks), require_key)
                .map(|state| format!("{state:?}"))
                .ok()
        };
        assert_eq!(
            state(&[], true),
            Some("Pending".to_owned()),
            "no network yet holds by default"
        );
        assert_eq!(state(&[], false), Some("Plain".to_owned()), "opted out");
        assert_eq!(
            state(&[network(None)], true),
            Some("Plain".to_owned()),
            "declares no key"
        );
        let declared = declared_of(&[network(None), network(Some("swim-key"))]);
        assert!(
            matches!(unkeyed_state(&declared, true), Err(key_ref) if key_ref.name == "swim-key"),
            "reads the key"
        );
    }

    #[tokio::test]
    async fn gated_tasks_wait_for_swim_to_settle() {
        let (started, startup) = tokio::sync::watch::channel(SwimStage::Starting);
        let mut settled = Box::pin(swim_settled(startup));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut settled)
                .await
                .is_err(),
            "still starting"
        );
        started.send_replace(SwimStage::Settled(None));
        assert!(settled.await.is_none(), "settled without SWIM");
        assert!(Readiness::default().status().0 == http::StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn the_first_write_waits_for_every_live_named_peer_to_deliver() {
        let member = |site: &str, status| crate::swim::MemberRecord {
            site_id: site.to_owned(),
            endpoint: "10.0.0.2:7946".to_owned(),
            incarnation: 0,
            status,
            age_secs: 0,
            gateway_address: None,
            site_cert_pem: None,
            signals_address: None,
        };
        let (alive, dead) = (crate::swim::MemberStatus::Alive, crate::swim::MemberStatus::Dead);
        let identities = crate::signals::PeerIdentities::new();
        let record = crate::signals::PeerRecord {
            labels: BTreeMap::new(),
            pins: vec!["aa".to_owned()],
            signals: None,
            sovereignty_zone: None,
        };
        let heard = crate::signals::LoadHeard::default();
        let nothing = crdt::GridStateSnapshot::new("hub".to_owned());
        let east_alone = crate::swim::MembershipSnapshot {
            members: vec![member("east", alive.clone())],
        };
        assert!(
            !peers_delivered(&east_alone, &nothing, &identities, &heard, "hub"),
            "no GridSite read yet, so no peer is known not to need waiting on"
        );
        identities.set(BTreeMap::from([
            ("east".to_owned(), record.clone()),
            ("west".to_owned(), record),
        ]));
        let mut state = crdt::GridStateSnapshot::new("hub".to_owned());
        let members = |list| crate::swim::MembershipSnapshot { members: list };
        let delivered = |snapshot: &crate::swim::MembershipSnapshot, held: &crdt::GridStateSnapshot| {
            peers_delivered(snapshot, held, &identities, &heard, "hub")
        };

        assert!(
            !delivered(&members(vec![member("hub", alive.clone())]), &state),
            "no peer yet"
        );
        let east_and_west = members(vec![member("east", alive.clone()), member("west", dead)]);
        assert!(!delivered(&east_and_west, &state), "east is live and has said nothing");
        state.upsert_provider(crdt::ProviderState {
            network_id: "net".to_owned(),
            site_id: "east".to_owned(),
            provider_id: "p".to_owned(),
            routing_cluster: "east".to_owned(),
            models: Vec::new(),
            tools: Vec::new(),
            backend_kind: "local".to_owned(),
            capacity_weight: 1,
            phase: crdt::ProviderPhase::Available,
            metrics: crdt::ProviderMetricsSnapshot::default(),
            access_policy: crdt::ProviderAccessPolicy::default(),
            revision: 1,
            writer_id: "east".to_owned(),
        });
        assert!(!delivered(&east_and_west, &state), "east has sent no load yet");
        let row = crate::signals::Observation {
            metric: "inference_pool_average_queue_size".to_owned(),
            labels: BTreeMap::from([("grid_provider".to_owned(), "p".to_owned())]),
            value: 0.0,
            timestamp_ms: None,
            age: std::time::Duration::ZERO,
        };
        heard.record("east", &[row]);
        assert!(delivered(&east_and_west, &state), "a dead peer is not waited on");
        let stranger = members(vec![member("east", alive.clone()), member("stranger", alive)]);
        assert!(delivered(&stranger, &state), "nor one no GridSite names");
    }

    #[tokio::test(start_paused = true)]
    async fn membership_writes_wait_for_a_peer_or_the_grace() {
        let seen = std::sync::atomic::AtomicBool::new(false);
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let changes = futures::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|()| ((), rx)) });
        let wait = converged(
            || seen.load(std::sync::atomic::Ordering::Acquire),
            changes,
            MEMBERSHIP_GRACE,
        );
        let mut wait = std::pin::pin!(wait);
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(1), &mut wait)
                .await
                .is_err(),
            "no peer yet"
        );
        seen.store(true, std::sync::atomic::Ordering::Release);
        tx.send(()).unwrap_or_else(|_| std::process::abort());
        let started = tokio::time::Instant::now();
        wait.await;
        assert!(started.elapsed() < MEMBERSHIP_GRACE, "a peer releases before the grace");

        let alone = tokio::time::Instant::now();
        converged(|| false, futures::stream::pending(), MEMBERSHIP_GRACE).await;
        assert_eq!(alone.elapsed(), MEMBERSHIP_GRACE, "a lone site writes after the grace");
    }

    #[test]
    fn startup_key_retries_back_off_to_a_bound() {
        let delays: Vec<u64> = startup_retry_delays().take(9).map(|d| d.as_secs()).collect();
        assert_eq!(delays, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
    }

    #[test]
    fn a_malformed_env_key_is_an_error_not_plaintext() {
        let good = "ab".repeat(32);
        assert_eq!(crate::resources::secret::parse_swim_key_hex(&good), Ok([0xAB; 32]));
        assert_eq!(
            crate::resources::secret::parse_swim_key_hex(&format!(" {good}\n")),
            Ok([0xAB; 32]),
            "trimmed"
        );
        for bad in ["", "ab", &"zz".repeat(32), &"ab".repeat(33)] {
            assert!(crate::resources::secret::parse_swim_key_hex(bad).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn the_swim_restart_stands_down_in_order() {
        let ready = Arc::new(Readiness::default());
        ready.mark_started();
        let (trigger, shutdown) = crate::shutdown::Trigger::new();
        let stand_down = StandDown::new(Arc::new(trigger), Arc::clone(&ready), HolderRouting::default());
        restart_when(std::future::ready(false), stand_down.clone()).await;
        assert_eq!(ready.status().0, http::StatusCode::OK, "no address, no restart");
        assert!(!shutdown.is_triggered(), "no address, no restart");
        restart_when(std::future::ready(true), stand_down).await;
        assert_eq!(ready.status(), (http::StatusCode::SERVICE_UNAVAILABLE, "stopping"));
        assert!(shutdown.is_triggered(), "the workers are asked to stop");
    }

    /// While an answer still holds the drain open, a new connection is refused at once rather
    /// than left in the backlog.
    #[test]
    fn a_site_with_no_swim_runtime_has_no_handle_to_leave() {
        let (tx, rx) = tokio::sync::watch::channel(SwimStage::Starting);
        assert!(settled(&rx).is_none(), "starting carries no handle");
        tx.send_replace(SwimStage::Settled(None));
        assert!(settled(&rx).is_none(), "settled without a runtime carries no handle");
    }

    /// An apiserver that routes one holder slice, then never answers again.
    #[test]
    fn only_a_swim_start_that_may_succeed_again_is_retried() {
        for reason in ["AdvertiseAddressUnresolved", "RevisionLeaseFailed", "StartFailed"] {
            assert!(SwimFailure::new(reason, "x").retried(), "{reason}");
        }
        for reason in [
            "AdvertiseAddressPending",
            "AdvertiseAddressUnspecified",
            "BindAddressInvalid",
            "KeyInvalid",
            "MembershipConflict",
        ] {
            assert!(!SwimFailure::new(reason, "x").retried(), "{reason}");
        }
        assert_eq!(
            swim_cleared("grid").pointer("/status/conditions"),
            Some(&serde_json::json!([])),
            "clearing applies no conditions under the Swim manager"
        );
    }

    /// SWIM that cannot start reads False with its cause, and running SWIM reads True.
    #[test]
    fn the_swim_condition_names_its_cause() {
        let pending = SwimFailure::new("AdvertiseAddressPending", "no SWIM advertise address within 180s");
        let down = swim_condition(Some(&pending), "t", Some(2));
        assert_eq!(
            (down.type_.as_str(), down.status.as_str(), down.reason.as_str()),
            ("Swim", "False", "AdvertiseAddressPending")
        );
        assert!(down.message.contains("no SWIM advertise address"), "{}", down.message);
        assert_eq!(down.observed_generation, Some(2));
        let up = swim_condition(None, "t", None);
        assert_eq!(
            (up.status.as_str(), up.reason.as_str()),
            ("True", "Swim"),
            "True names the type"
        );
    }

    /// Stand-down cannot start its leave grace until every state writer has stopped.
    mod site_startup {
        use super::super::SiteStartup;

        /// No name and no identity: idle, and still watching for an identity.
        #[test]
        fn unnamed_and_unidentified_idles_and_waits() {
            let startup = SiteStartup::resolve(false, false);
            assert_eq!(startup, SiteStartup::Idle);
            assert!(
                startup.waits_for_identity(),
                "an idle site must notice an identity arriving"
            );
            assert!(!startup.creates_records(), "records need the identity");
        }

        /// Named but not yet identified: the gap that skipped both paths. The
        /// records need the identity, so this site waits for it rather than
        /// proceeding on the name alone.
        #[test]
        fn named_but_unidentified_waits_without_creating_records() {
            let startup = SiteStartup::resolve(true, false);
            assert_eq!(startup, SiteStartup::AwaitingIdentity);
            assert!(
                startup.waits_for_identity(),
                "a named site must still wait for its identity"
            );
            assert!(!startup.creates_records(), "records need the identity");
        }

        /// Named and identified: create the records and stop watching.
        #[test]
        fn named_and_identified_creates_records_and_stops_waiting() {
            let startup = SiteStartup::resolve(true, true);
            assert_eq!(startup, SiteStartup::Identified);
            assert!(
                !startup.waits_for_identity(),
                "an identified site has nothing to wait for"
            );
            assert!(startup.creates_records());
        }

        /// The identity names the site, so an identity without a configured name
        /// is identified too.
        #[test]
        fn unnamed_but_identified_is_identified() {
            let startup = SiteStartup::resolve(false, true);
            assert_eq!(startup, SiteStartup::Identified);
            assert!(!startup.waits_for_identity());
            assert!(startup.creates_records());
        }

        /// Exactly one disposition creates records, and it is the only one that
        /// stops waiting.
        #[test]
        fn creating_records_and_waiting_are_exclusive() {
            for (named, has_identity) in [(false, false), (true, false), (true, true), (false, true)] {
                let startup = SiteStartup::resolve(named, has_identity);
                assert_ne!(
                    startup.creates_records(),
                    startup.waits_for_identity(),
                    "named={named} has_identity={has_identity} must either create records or wait"
                );
            }
        }
    }
}
