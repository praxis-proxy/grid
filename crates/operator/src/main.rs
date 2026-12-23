//! AI Grid operator binary.
//!
//! Runs Kubernetes controllers for [`GridNetwork`], [`GridSite`], and
//! [`InferenceProvider`] resources, and optionally starts a live SWIM
//! membership runtime for peer-to-peer mesh formation.
//!
//! # SWIM configuration
//!
//! Set `GRID_SWIM_BIND_ADDR` (e.g. `"0.0.0.0:7946"`) to enable the SWIM
//! runtime. Set `GRID_SWIM_ADVERTISE_ADDR` when the bind address is not
//! directly reachable by peers, and set `GRID_SWIM_SEEDS` to a comma-separated
//! list of `host:port` seed endpoints. Both literal IP addresses and DNS
//! hostnames are accepted; DNS is resolved once, with a bounded timeout, before
//! the runtime starts. When `GRID_SWIM_BIND_ADDR` is absent
//! the operator runs in static mode (`membership = None`);
//! `GridNetwork.status.connectedSites` and `remoteProviderCount` remain
//! 0, and the phase stays `Pending`/`Initializing` based on TLS configuration
//! only.
//! `GRID_SWIM_SERVICE_NAME` advertises that Service's `LoadBalancer` address instead, and
//! `GRID_SIGNALS_SERVICE_NAME` names the Service carrying the signals port.
//!
//! # SWIM encryption (environment variable)
//!
//! Set `GRID_SWIM_ENCRYPT_KEY` to a 64-character hex string (32 bytes)
//! to enable AES-256-GCM encryption for all SWIM gossip packets.  When set,
//! packets from peers without the same key are dropped.
//! A malformed value stops the operator.
//!
//! This is the environment-variable path, intended for local development and
//! Kind-based testing.  Environment variables are visible to same-host process
//! inspectors, so the production configuration path uses
//! `GridNetwork.spec.tls.swimKeySecretRef` to source the key from a Kubernetes
//! Secret; the `GridNetwork` controller loads it and calls
//! `SwimHandle::set_swim_key` at reconcile time.
//! SWIM holds all traffic until a key loads or no `GridNetwork` declares one.
//!
//! The key value is **never** written to logs or tracing spans.
//!
//! [`GridNetwork`]: operator::crd::grid_network::GridNetwork
//! [`GridSite`]: operator::crd::grid_site::GridSite
//! [`InferenceProvider`]: operator::crd::inference_provider::InferenceProvider

#![deny(unsafe_code)]

use std::sync::Arc;

use clap::Parser as _;
use kube::Client;
use operator::{
    cli::Cli,
    controller::{
        grid_network::{self, GridModes, OperatorCtx},
        launch::{
            model_discovery_config, run_agent_tool_provider_controller, run_grid_network_rollup_watch,
            run_local_scraper, run_model_discovery, run_network_controller, run_provider_controller,
            run_site_controller,
        },
    },
    crd::grid_network::SignalMode,
    gateway,
    runtime::{self, Readiness, StandDown},
    signals::{Published, SignalsListener, run_peer_poller, run_signals_server},
    swim_startup::{self, SiteIdentity, SiteStartup, SwimStage},
};
// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

/// A startup failure that stops the process.
type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Process-wide state shared by every startup phase.
struct Process {
    /// Parsed command line, normalized for the install.
    config: Cli,
    /// Kubernetes client.
    client: Client,
    /// `/readyz` state.
    ready: Arc<Readiness>,
    /// Cooperative shutdown trigger.
    trigger: Arc<operator::shutdown::Trigger>,
    /// Shutdown signal handed to workers.
    shutdown: operator::shutdown::Shutdown,
    /// Holder Service routes.
    routes: runtime::HolderRouting,
    /// The metrics listener, taken by the serving phase.
    metrics_server: Option<tokio::task::JoinHandle<Result<(), BoxError>>>,
}

/// What identity resolution and enrollment established.
struct IdentityState {
    /// Whether to wait for an identity and whether records can be created.
    startup: SiteStartup,
    /// Whether the identity Secret holds a certificate.
    has_identity: bool,
    /// The grid-wide signal transport.
    signal_mode: SignalMode,
    /// The grid-wide peer trust mode.
    trust: operator::crd::grid_network::PeerTrustMode,
    /// Install modes, used as the fallback for the network override.
    install_modes: GridModes,
    /// Whether the `GridNetwork` declared its membership mode.
    membership_declared: bool,
    /// The operator config watch.
    operator_config: operator::operator_config::ConfigWatch,
    /// The enrollment state machine.
    enrollment: operator::enroll::local::Enrollment,
}

/// Starts the operator and its controllers.
#[tokio::main]
#[expect(
    clippy::large_stack_frames,
    clippy::too_many_lines,
    reason = "top-level wiring joins the process's long-lived tasks"
)]
async fn main() {
    let mut process = match bootstrap().await {
        Ok(Some(process)) => process,
        Ok(None) => return,
        Err(error) => {
            tracing::error!(%error, "startup failed");
            std::process::exit(1);
        },
    };
    // Everything below writes, so only the lease holder runs it.
    let stand_down_on_loss = StandDown::new(
        Arc::clone(&process.trigger),
        Arc::clone(&process.ready),
        process.routes.clone(),
    );
    let leadership = match elect(
        &process.client,
        &process.config.leader,
        &process.shutdown,
        stand_down_on_loss,
    )
    .await
    {
        Ok(Some(leadership)) => leadership,
        Ok(None) => {
            tracing::info!("stood down before taking the operator lease");
            return;
        },
        Err(error) => {
            tracing::error!(%error, "invalid leader election settings");
            std::process::exit(1);
        },
    };
    let mut identity = match establish_identity(&mut process).await {
        Ok(Some(identity)) => identity,
        Ok(None) => return,
        Err(error) => {
            tracing::error!(%error, "startup failed");
            std::process::exit(1);
        },
    };
    let (ctx, mode_change, trust_changes) = build_context(&process, &identity);
    let renewal_done = start_renewal(&process, &identity, trust_changes);
    tokio::spawn(swim_startup::restart_for_modes(
        mode_change,
        StandDown::new(
            Arc::clone(&process.trigger),
            Arc::clone(&process.ready),
            process.routes.clone(),
        ),
    ));
    let signals_enabled = matches!(identity.signal_mode, SignalMode::Poll);
    runtime::route_to_holder(
        &process.routes,
        signals_enabled.then(|| ctx.signals()),
        &leadership.holding(),
    );
    let Some(metrics_server) = process.metrics_server.take() else {
        return;
    };

    // Controllers run now; the GridSite controller follows gateway address updates as they arrive.
    let (swim_tx, swim_rx) = tokio::sync::watch::channel(SwimStage::Starting);
    let (swim_handle_tx, swim_handle_rx) = tokio::sync::watch::channel(None);
    let (writers_done_tx, writers_done) = operator::shutdown::Trigger::new();
    let writers = runtime::stop_writers_on_shutdown(
        process.shutdown.clone(),
        writers_done_tx,
        run_writers(&process, Arc::clone(&ctx), swim_rx.clone(), swim_handle_rx),
    );

    // The lease goes once no writer runs and the site has left, before the drain grace.
    let (left_tx, left) = operator::shutdown::Trigger::new();
    let releasing = tokio::spawn(async move {
        left.triggered().await;
        leadership.finish().await;
    });
    let standing_down = runtime::stand_down(
        process.shutdown.clone(),
        (writers_done, renewal_done.clone()),
        swim_rx.clone(),
        left_tx,
    );
    let serving = serve(
        &process,
        Arc::clone(&ctx),
        metrics_server,
        writers,
        (swim_tx, swim_handle_tx),
        swim_rx,
        identity.membership_declared,
        identity.trust,
        signals_enabled,
    );

    // Waiting exits once the identity appears, so the restart names the site from
    // it and creates its records.
    let identified = wait_for_identity(&process, &mut identity);
    // Standing down wins, and dropping the work closes every connection pool
    // it owns. The listener drains while this waits, because both sides stay
    // polled until one of them finishes.
    let result = tokio::select! {
        biased;
        () = standing_down => Ok(()),
        () = identified => {
            // Exit 0 so the kubelet restarts the pod; its restart backoff still applies.
            tracing::info!("restarting under the site identity's name");
            process.trigger.trigger();
            runtime::wait_for_renewal(&renewal_done).await;
            process.routes.withdraw().await;
            drop(releasing.await);
            return;
        },
        result = serving => result,
    };

    drop(releasing.await);
    if let Err(error) = result {
        tracing::error!(%error, "controller error");
        std::process::exit(1);
    }
    // The one line that distinguishes a clean exit from a SIGKILL in pod logs.
    tracing::info!("stood down");
}

/// Initialize the process, parse configuration, and start the metrics listener.
///
/// Returns `Ok(None)` when the Kubernetes client cannot be built, which is
/// logged and leaves the process to exit cleanly.
async fn bootstrap() -> Result<Option<Process>, String> {
    tracing_subscriber::fmt::init();

    let mut config = Cli::parse();
    #[cfg(feature = "fips")]
    if let Err(error) = grid_fips::verify() {
        return Err(format!("refusing to start the FIPS operator: {error}"));
    }

    // Install the process-wide crypto provider the TLS stack requires, once, up
    // front, before any reconciler builds a client.
    operator::init_process_crypto();

    version::get().log_startup("grid-operator");
    // A Local install names its site without the SWIM prefix; either name serves.
    if let Some(site_name) = config.grid.site_name.take() {
        config.swim.site_name.get_or_insert(site_name);
    }
    config.grid.signal_transport = config.grid.startup_signal_transport();

    let client = match Client::try_default().await {
        Ok(client) => client,
        Err(error) => {
            tracing::error!(%error, "failed to create kube client");
            return Ok(None);
        },
    };

    // Probes answer during enrollment and the LoadBalancer wait, except under site identity TLS, which waits for
    // enrollment.
    let ready = Arc::new(Readiness::default());
    let metrics_tls = match operator::metrics_tls::MetricsTls::from_args(
        config.metrics.cert.clone(),
        config.metrics.key.clone(),
        config.metrics.site_identity_secret.clone(),
        &client,
    ) {
        Ok(tls) => tls,
        Err(error) => return Err(format!("invalid metrics TLS settings: {error}")),
    };
    let metrics_server = tokio::spawn(runtime::run_metrics_server(Arc::clone(&ready), metrics_tls));

    // Watched before enrolling, because enrolling retries a retryable failure
    // for as long as it keeps failing and must still answer a SIGTERM.
    let (trigger, shutdown) = operator::shutdown::Trigger::new();
    let trigger = Arc::new(trigger);
    let routes = match runtime::holder_routes(&client, &config) {
        Ok(routes) => routes,
        Err(error) => return Err(format!("invalid leader election settings: {error}")),
    };
    tokio::spawn(runtime::watch_for_termination(StandDown::new(
        Arc::clone(&trigger),
        Arc::clone(&ready),
        routes.clone(),
    )));

    Ok(Some(Process {
        config,
        client,
        ready,
        trigger,
        shutdown,
        routes,
        metrics_server: Some(metrics_server),
    }))
}

/// Resolve the site identity, enroll, and resolve the grid-wide modes.
///
/// `Ok(None)` means shutdown arrived during enrollment. Errors name the failed
/// startup step and stop the process.
#[expect(
    clippy::cognitive_complexity,
    clippy::large_stack_frames,
    reason = "identity resolution and enrollment are a linear sequence of fallible steps"
)]
async fn establish_identity(process: &mut Process) -> Result<Option<IdentityState>, String> {
    let client = &process.client;
    let config = &mut process.config;
    let shutdown = &process.shutdown;

    // The identity names the site, and without one the site idles.
    let mut found = swim_startup::site_from_identity(client, config)
        .await
        .map_err(|error| format!("invalid site identity or name: {error}"))?;
    // The operator config names the site and its signer; an edit applies without a restart.
    let signer_hosts = operator::operator_config::SignerHosts::from_list(&config.signer_hosts);
    if signer_hosts.is_any() {
        tracing::warn!(
            "GRID_SIGNER_HOSTS is unset: the operator config may name any signer host; set it to the signers \
             this install trusts"
        );
    }
    let mut operator_config = operator::operator_config::ConfigWatch::spawn(
        client.clone(),
        client.default_namespace(),
        &config.operator_config,
        signer_hosts,
    );
    // The site enrolls now, else while it waits for an identity.
    let mut enrollment = operator::enroll::local::Enrollment::default();
    let identified_as = found.name.as_deref().filter(|_name| found.present);
    let stepped = tokio::select! {
        biased;
        () = shutdown.triggered() => {
            tracing::info!("stood down before enrolling");
            return Ok(None);
        },
        stepped = async {
            let read = operator_config.read().await;
            Box::pin(enrollment.step(client, identified_as, &read)).await
        } => stepped,
    };
    match stepped {
        // The identity just written names the site, so this process serves under it.
        Ok(operator::enroll::local::Step::Enrolled) => {
            found = swim_startup::site_from_identity(client, config)
                .await
                .map_err(|error| format!("invalid site identity or name: {error}"))?;
        },
        Ok(_) => {},
        Err(error) => {
            tracing::warn!(%error, "listing GridSites to enroll failed, retrying while waiting for an identity");
        },
    }
    let SiteIdentity {
        at: identity,
        present: has_identity,
        name: site_name,
    } = found;
    config.swim.site_name = site_name;
    let startup = SiteStartup::resolve(config.swim.site_name.is_some(), has_identity);
    match startup {
        SiteStartup::Idle => {
            tracing::info!("no site identity or site name: idle until an admin creates or joins a grid");
        },
        SiteStartup::AwaitingIdentity => {
            tracing::info!("site named but not yet identified: waiting for its identity");
        },
        SiteStartup::Identified => {},
    }
    if startup.creates_records() && config.grid.create_local_records {
        Box::pin(swim_startup::create_local_records(client, config, identity))
            .await
            .map_err(|error| format!("local grid records not created: {error}"))?;
    }
    let install_modes = GridModes::without_network(config.grid.signal_transport, config.grid.peer_trust)
        .with_membership(config.grid.membership);
    let (modes, membership_declared) = swim_startup::resolve_grid_modes(client, has_identity, install_modes)
        .await
        .map_err(|error| format!("failed to resolve grid modes: {error}"))?;
    config.grid.membership = modes.membership;
    Ok(Some(IdentityState {
        startup,
        has_identity,
        signal_mode: modes.signal,
        trust: modes.trust,
        install_modes,
        membership_declared,
        operator_config,
        enrollment,
    }))
}

/// Build the operator context and the mode/trust channels that follow it.
fn build_context(
    process: &Process,
    identity: &IdentityState,
) -> (
    Arc<OperatorCtx>,
    tokio::sync::watch::Receiver<Option<GridModes>>,
    tokio::sync::watch::Receiver<operator::crd::grid_network::PeerTrustMode>,
) {
    let config = &process.config;
    // The loop follows the declared peer trust, which may change after startup.
    let (declared_trust, trust_changes) = tokio::sync::watch::channel(identity.trust);
    let (mode_restart, mode_change) = tokio::sync::watch::channel(None);
    let peer_settings = grid_network::PeerSettings {
        local_signals_addr: config.signals.local_addr(),
        trust: identity.trust,
        peer_port: config.signals.peer_port,
        signals_port: config.signals.peer_endpoint_port,
        peer_interval: std::time::Duration::from_secs(config.signals.peer_interval_secs),
        peer_budget: std::time::Duration::from_secs(config.signals.peer_budget_secs),
    };
    let ctx = Arc::new(
        OperatorCtx::new(process.client.clone(), None, identity.signal_mode)
            .with_peer_settings(peer_settings)
            .with_declared_trust(declared_trust)
            .with_operator_config(identity.operator_config.clone())
            .with_mode_restart(mode_restart)
            .with_site_name(config.swim.site_name.clone())
            .with_membership(config.grid.membership)
            .with_membership_fallback(identity.install_modes.membership)
            .with_scrape_interval(config.signals.scrape_interval())
            .with_site_signals_ttl(config.signals.site_ttl())
            .hold_membership(),
    );
    // This site's providers first, then what its peers publish, on /metrics.
    operator::metrics::register_provider_signals(vec![ctx.signals(), ctx.peers()]);
    (ctx, mode_change, trust_changes)
}

/// Start identity renewal and the lost-identity watcher, returning the renewal barrier.
fn start_renewal(
    process: &Process,
    identity: &IdentityState,
    trust_changes: tokio::sync::watch::Receiver<operator::crd::grid_network::PeerTrustMode>,
) -> operator::shutdown::Shutdown {
    // Renews through the signer the operator config names; an unidentified site restarts once enrolled.
    // Released once the renewal loop has returned, after any write it had under way.
    let (renewal_done_tx, renewal_done) = operator::shutdown::Trigger::new();
    let mut renewal_done_tx = Some(renewal_done_tx);
    if identity.has_identity {
        let settings = operator::enroll::renew::Settings::new()
            .with_config(identity.operator_config.clone())
            .with_site(process.config.swim.site_name.clone())
            .with_gateway(&process.config.gateway.namespace, &process.config.gateway.service_name)
            .with_declared_trust(identity.install_modes, trust_changes);
        let (renewing, stop, done) = (process.client.clone(), process.shutdown.clone(), renewal_done_tx.take());
        tokio::spawn(async move {
            operator::enroll::renew::run(renewing, settings, stop).await;
            drop(done);
        });
        // Enrolling runs only while unidentified: a site that loses its identity, with an
        // invite to enroll again, stands down so its restart enrolls, rather than run on unidentified.
        if let Some(site) = process.config.swim.site_name.clone() {
            let stand_down = StandDown::new(
                Arc::clone(&process.trigger),
                Arc::clone(&process.ready),
                process.routes.clone(),
            );
            let (watching, invites) = (process.client.clone(), identity.operator_config.clone());
            tokio::spawn(async move {
                operator::enroll::local::lost_identity_with_invite(&watching, &site, invites).await;
                stand_down.begin().await;
            });
        }
    }
    drop(renewal_done_tx);
    renewal_done
}

/// Run every state writer until shutdown or failure.
#[expect(
    clippy::large_stack_frames,
    reason = "the writer group joins the controllers' futures"
)]
async fn run_writers(
    process: &Process,
    ctx: Arc<OperatorCtx>,
    swim: swim_startup::SwimStartup,
    swim_handle: tokio::sync::watch::Receiver<Option<Arc<operator::swim_runtime::SwimHandle>>>,
) -> Result<(), BoxError> {
    let client = process.client.clone();
    let site_name = ctx.site_name().map(str::to_owned);
    let (gateway_address_tx, gateway_address_rx) =
        tokio::sync::watch::channel(gateway::configured_address(&process.config.gateway));
    if site_name.is_some() {
        tokio::spawn(gateway::run_discovery_poller(
            client.clone(),
            process.config.gateway.clone(),
            gateway_address_tx,
            swim_handle,
        ));
    }
    tokio::try_join!(
        run_network_controller(client.clone(), Arc::clone(&ctx), swim),
        run_site_controller(
            client.clone(),
            ctx.membership(),
            site_name.clone(),
            gateway_address_rx.clone(),
        ),
        run_provider_controller(client.clone(), site_name),
        run_agent_tool_provider_controller(client.clone()),
        run_local_scraper(
            process.config.signals.scrape_interval(),
            Arc::clone(&ctx),
            client.clone(),
        ),
        run_model_discovery(
            model_discovery_config(&process.config.model_discovery),
            ctx,
            client.clone(),
        ),
        run_grid_network_rollup_watch(client),
    )
    .map(|_joined| ())
}

/// Run SWIM, the writers, the metrics listener, the signals server, and the poller together.
#[expect(
    clippy::large_stack_frames,
    clippy::too_many_arguments,
    reason = "the serving phase joins the process's long-lived tasks"
)]
async fn serve(
    process: &Process,
    ctx: Arc<OperatorCtx>,
    metrics_server: tokio::task::JoinHandle<Result<(), BoxError>>,
    writers: impl Future<Output = Result<(), BoxError>>,
    startup: swim_startup::SwimStartupSenders,
    swim: swim_startup::SwimStartup,
    membership_declared: bool,
    trust: operator::crd::grid_network::PeerTrustMode,
    signals_enabled: bool,
) -> Result<(), BoxError> {
    let config = &process.config;
    let stand_down = StandDown::new(
        Arc::clone(&process.trigger),
        Arc::clone(&process.ready),
        process.routes.clone(),
    );
    tokio::try_join!(
        swim_startup::start_swim(
            config.clone(),
            Arc::clone(&ctx),
            stand_down,
            startup,
            membership_declared,
        ),
        writers,
        async { metrics_server.await? },
        run_signals_server(
            signals_enabled.then(|| {
                SignalsListener::new(
                    config.signals.addr,
                    process.client.clone(),
                    Arc::clone(&ctx),
                    Published::new(
                        operator::gateway_ages::GatewayFeedback::new(process.client.clone(), process.shutdown.clone()),
                        ctx.signals(),
                        ctx.peers(),
                        ctx.peer_rounds(),
                        ctx.relay_capacity(),
                        ctx.local_providers(),
                        ctx.membership().as_str(),
                    ),
                    ctx.peer_identities(),
                    trust,
                    config.signals.max_per_peer,
                    config.signals.max_per_source,
                )
            }),
            swim.clone(),
            process.shutdown.clone(),
        ),
        run_peer_poller(
            signals_enabled.then(|| config.signals.clone()),
            Arc::clone(&ctx),
            swim,
            process.client.clone(),
            process.shutdown.clone(),
        ),
    )
    .map(|_joined| ())
}

/// Wait until the site identity appears, so the restart names the site from it.
async fn wait_for_identity(process: &Process, identity: &mut IdentityState) {
    if identity.startup.waits_for_identity() {
        swim_startup::identity_appears(
            &process.client,
            &process.config,
            &mut identity.enrollment,
            &mut identity.operator_config,
        )
        .await;
    } else {
        std::future::pending::<()>().await;
    }
}

/// Take the operator lease named in `args`, standing down if it is later lost.
///
/// `Ok(None)` when shutdown comes first. With no lease configured, this replica writes unelected.
async fn elect(
    client: &Client,
    args: &operator::cli::LeaderArgs,
    shutdown: &operator::shutdown::Shutdown,
    on_loss: StandDown,
) -> Result<Option<Leadership>, String> {
    let Some(lease) = args.lease.as_deref() else {
        tracing::info!("no operator lease configured; writing unelected");
        return Ok(Some(Leadership(None)));
    };
    let identity = args
        .identity
        .clone()
        .filter(|identity| !identity.is_empty())
        .ok_or("GRID_LEADER_LEASE is set but GRID_LEADER_IDENTITY is not")?;
    let store = operator::leader::KubeLease::new(client.clone(), client.default_namespace(), lease);
    let elector = operator::leader::Elector::new(store, identity);
    // A candidate is ready: peers reach only the holder, through the slices it writes.
    on_loss.mark_candidate_ready();
    let lost = move || {
        // Restarting is the only way back to candidacy: SWIM starts once per process.
        tracing::warn!("lost the operator lease; standing down to restart as a candidate");
        tokio::spawn(on_loss.begin_lost());
    };
    let replicas = operator::unelected::Replicas::new(client, args.replica_selector.clone());
    let held = Box::pin(operator::leader::lead(elector, &replicas, shutdown, lost)).await;
    Ok(held.map(|held| Leadership(Some(held))))
}

/// The operator lease while held, or nothing when this replica writes unelected.
struct Leadership(Option<operator::leader::Leadership<operator::leader::KubeLease>>);

impl Leadership {
    /// Whether this replica may still act as the holder; always, unelected.
    fn holding(&self) -> operator::leader::Holding {
        self.0.as_ref().map_or_else(
            operator::leader::Holding::unelected,
            operator::leader::Leadership::holding,
        )
    }

    /// Stop renewing and release the lease, so a successor takes over without waiting it out.
    async fn finish(self) {
        if let Some(held) = self.0 {
            held.finish().await;
        }
    }
}

// ---------------------------------------------------------------------------
// Signals serving and peer polling (poll mode)
// ---------------------------------------------------------------------------
//
// Under poll mode this site serves the coarse rollup over mTLS and polls its
// peers; the gossip-carried signals and local scoring paths are untouched here.
// Poll mode also stops carrying metrics through SWIM gossip and turns off local
// scoring, but that gating lives in the GridNetwork reconcile path, not here.
