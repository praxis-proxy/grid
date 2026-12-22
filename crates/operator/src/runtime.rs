//! Process runtime support for the operator binary.
//!
//! Readiness, cooperative stand-down, holder routing, and the metrics
//! listener live here so `main` only wires them together.

use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};

use kube::Client;

use crate::{cli::Cli, signals::SignalStore, swim_startup};

/// How long a stand-down waits for an identity write or gateway roll under way.
const RENEWAL_DRAIN: std::time::Duration = std::time::Duration::from_secs(5);

/// How long in-flight work has after the cluster has been left.
pub(crate) const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a holder waits for its first signals before peers are routed to it anyway.
const ROUTE_FALLBACK: std::time::Duration = std::time::Duration::from_secs(60);

/// How often the metrics listener checks its certificate for rotation.
const METRICS_TLS_RELOAD: std::time::Duration = std::time::Duration::from_secs(10);

/// Whether `/readyz` answers ready.
#[derive(Debug, Default)]
pub struct Readiness {
    /// Enrollment and SWIM startup, including any `LoadBalancer` wait, have finished.
    started: std::sync::atomic::AtomicBool,
    /// A termination signal arrived; never cleared, so a late start cannot undo it.
    stopping: std::sync::atomic::AtomicBool,
}

impl Readiness {
    /// Startup finished.
    pub(crate) fn mark_started(&self) {
        self.started.store(true, std::sync::atomic::Ordering::Release);
    }

    /// Standing down: not ready from now on, whatever startup does next.
    fn mark_stopping(&self) {
        self.stopping.store(true, std::sync::atomic::Ordering::Release);
    }

    /// The `/readyz` answer.
    #[must_use]
    pub fn status(&self) -> (http::StatusCode, &'static str) {
        if self.stopping.load(std::sync::atomic::Ordering::Acquire) {
            (http::StatusCode::SERVICE_UNAVAILABLE, "stopping")
        } else if self.started.load(std::sync::atomic::Ordering::Acquire) {
            (http::StatusCode::OK, "ok")
        } else {
            (http::StatusCode::SERVICE_UNAVAILABLE, "starting")
        }
    }
}

/// What standing down touches, in the order it touches them.
#[derive(Clone)]
pub struct StandDown {
    /// Asks every worker to stop.
    trigger: Arc<crate::shutdown::Trigger>,
    /// Answers not ready.
    ready: Arc<Readiness>,
    /// Routes peers to this replica while it holds the lease.
    routes: HolderRouting,
}

impl StandDown {
    /// A stand-down handle over `trigger`, `ready`, and the holder `routes`.
    #[must_use]
    pub fn new(trigger: Arc<crate::shutdown::Trigger>, ready: Arc<Readiness>, routes: HolderRouting) -> Self {
        Self { trigger, ready, routes }
    }

    /// Mark this replica as a ready leader candidate.
    pub fn mark_candidate_ready(&self) {
        self.ready.mark_started();
    }

    /// The readiness probe state startup marks once it settles.
    pub(crate) fn ready(&self) -> &Arc<Readiness> {
        &self.ready
    }

    /// Route peers away first, then answer not ready and ask every worker to stop.
    pub async fn begin(self) {
        self.routes.withdraw().await;
        begin_stand_down(&self.trigger, &self.ready);
    }

    /// Stop every writer at once, then route peers away: having lost the lease, a successor
    /// may take over before slow slice writes finish.
    pub async fn begin_lost(self) {
        begin_stand_down(&self.trigger, &self.ready);
        self.routes.withdraw().await;
    }
}

/// The Services peers reach the holder on, each routed to it alone.
#[derive(Clone, Default)]
pub struct HolderRouting {
    /// Routed once the holder has signals to answer with.
    signals: Option<Arc<crate::holder_route::HolderRoutes>>,
    /// Routed at once: SWIM settles only once a `LoadBalancer` has an address, which some
    /// publish only for a Service with an endpoint.
    swim: Option<Arc<crate::holder_route::HolderRoutes>>,
}

impl HolderRouting {
    /// Withdraw every holder route, so peers stop reaching this replica.
    pub async fn withdraw(&self) {
        for routes in [&self.signals, &self.swim].into_iter().flatten() {
            routes.withdraw().await;
        }
    }
}

/// The routes for the Services peers reach the holder on, none when unelected or none are named.
///
/// # Errors
///
/// Returns an error when holder Services are named but the pod identity or
/// address is missing.
pub fn holder_routes(client: &Client, config: &Cli) -> Result<HolderRouting, String> {
    let args = &config.leader;
    if args.lease.is_none() || (args.signals_services.is_empty() && args.swim_services.is_empty()) {
        return Ok(HolderRouting::default());
    }
    let address = args.pod_ip.ok_or("holder Services are named but POD_IP is not set")?;
    let pod = args
        .identity
        .clone()
        .ok_or("holder Services are named but GRID_LEADER_IDENTITY is not set")?;
    let me = crate::holder_route::Me {
        address,
        pod,
        node: args.node_name.clone(),
    };
    let ports = holder_ports(config);
    let routes = |names: &[String]| {
        (!names.is_empty()).then(|| {
            Arc::new(crate::holder_route::HolderRoutes::new(
                client,
                names.to_vec(),
                me.clone(),
                ports.clone(),
            ))
        })
    };
    Ok(HolderRouting {
        signals: routes(&args.signals_services),
        swim: routes(&args.swim_services),
    })
}

/// Named target ports, resolved to the listeners this process binds.
fn holder_ports(config: &Cli) -> BTreeMap<String, i32> {
    let swim = std::env::var("GRID_SWIM_BIND_ADDR")
        .ok()
        .and_then(|bind| bind.parse::<SocketAddr>().ok())
        .map(|bind| ("swim-udp".to_owned(), i32::from(bind.port())));
    let signals = config.signals.addr.map_or(9091, |addr| addr.port());
    std::iter::once(("signals".to_owned(), i32::from(signals)))
        .chain(swim)
        .collect()
}

/// Route the holder's Services to it: SWIM's at once, signals' once it has published or
/// `ROUTE_FALLBACK` has passed, so a site with nothing to publish is still reachable. With
/// no local signals collected, as under gossip, there is no publish to wait for.
pub fn route_to_holder(routes: &HolderRouting, signals: Option<SignalStore>, holding: &crate::leader::Holding) {
    if let Some(swim) = routes.swim.clone() {
        let holding = holding.clone();
        tokio::spawn(async move { swim.route_when(std::future::ready("holding the lease"), holding).await });
    }
    if let Some(routed) = routes.signals.clone() {
        let holding = holding.clone();
        tokio::spawn(async move {
            let published = async {
                let Some(signals) = signals else {
                    return "no local signals to wait for";
                };
                tokio::select! {
                    () = signals.published() => "signals published",
                    () = tokio::time::sleep(ROUTE_FALLBACK) => {
                        tracing::warn!("no signals published in time; routing peers to this holder anyway");
                        "no signals published in time"
                    },
                }
            };
            routed.route_when(published, holding).await;
        });
    }
}

/// Answer not ready first, so nothing new is routed here, then ask every worker to stop.
fn begin_stand_down(trigger: &crate::shutdown::Trigger, ready: &Readiness) {
    ready.mark_stopping();
    trigger.trigger();
}

/// Trigger cooperative shutdown on the first termination signal.
pub async fn watch_for_termination(stand_down: StandDown) {
    let signal = first_termination_signal().await;
    tracing::info!(signal, "standing down");
    stand_down.begin().await;
}

/// Resolve on SIGTERM, or SIGINT, whichever arrives first.
async fn first_termination_signal() -> &'static str {
    let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) else {
        tracing::warn!("cannot watch for SIGTERM; only an interrupt will stand down cleanly");
        drop(tokio::signal::ctrl_c().await);
        return "SIGINT";
    };
    tokio::select! {
        _ = term.recv() => "SIGTERM",
        _ = tokio::signal::ctrl_c() => "SIGINT",
    }
}

/// Cancel every state writer on shutdown, then release the leave barrier.
///
/// # Errors
///
/// Returns the writer group's error when it fails before shutdown.
pub async fn stop_writers_on_shutdown<E, Writers>(
    shutdown: crate::shutdown::Shutdown,
    done: crate::shutdown::Trigger,
    writers: Writers,
) -> Result<(), E>
where
    Writers: Future<Output = Result<(), E>>,
{
    // This drops after the unselected writer future, so observing `done` means
    // no controller or background writer can make another state change.
    let _done_on_drop = done;
    tokio::select! {
        biased;
        () = shutdown.triggered() => Ok(()),
        result = writers => result,
    }
}

/// Resolve once the process should stop, after writers stop and the site leaves.
///
/// Writers stop before leave so the membership change cannot drive a final
/// degraded overlay or touch the stopped SWIM runtime. The grace that follows
/// is what the inbound listener drains in.
pub async fn stand_down(
    shutdown: crate::shutdown::Shutdown,
    (writers_done, renewal_done): (crate::shutdown::Shutdown, crate::shutdown::Shutdown),
    swim: swim_startup::SwimStartup,
    left_site: crate::shutdown::Trigger,
) {
    shutdown.triggered().await;
    writers_done.triggered().await;
    wait_for_renewal(&renewal_done).await;
    let left = match swim_startup::settled(&swim) {
        Some(handle) => {
            handle.leave(swim_startup::LEAVE_WAIT).await;
            true
        },
        None => false,
    };
    left_site.trigger();
    tokio::time::sleep(SHUTDOWN_GRACE).await;
    // The work is still polled through the grace, so SWIM can finish starting
    // and advertise this site after the read above. Leaving a runtime that
    // appeared in that window beats making peers wait for suspicion.
    if let Some(handle) = swim_startup::settled(&swim).filter(|_| !left) {
        handle.leave(swim_startup::LEAVE_WAIT).await;
    }
}

/// Wait, up to `RENEWAL_DRAIN`, for the identity renewal loop to stand down. It gives up a
/// request to the signer at once and finishes only an identity write or gateway roll under way,
/// so neither starts once the lease is released.
pub async fn wait_for_renewal(renewal_done: &crate::shutdown::Shutdown) {
    if tokio::time::timeout(RENEWAL_DRAIN, renewal_done.triggered())
        .await
        .is_err()
    {
        tracing::warn!("identity renewal still under way at the stand-down bound; releasing anyway");
    }
}

/// Serve Prometheus metrics and health endpoints.
///
/// # Errors
///
/// Returns an error when the listener cannot bind or the server fails.
pub async fn run_metrics_server(
    ready: Arc<Readiness>,
    tls: Option<crate::metrics_tls::MetricsTls>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let addr = std::env::var("GRID_METRICS_ADDR").unwrap_or_else(|_| "0.0.0.0:9090".to_owned());
    let app = axum::Router::new()
        .route("/metrics", axum::routing::get(metrics_handler))
        .route("/healthz", axum::routing::get(health_handler))
        .route(
            "/readyz",
            axum::routing::get(move || std::future::ready(ready.status())),
        );
    if let Some(tls) = tls {
        return crate::metrics_tls::serve_metrics_tls(&addr, app, tls, METRICS_TLS_RELOAD).await;
    }
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    let bound_addr = listener.local_addr().map_or_else(|_| addr.clone(), |a| a.to_string());
    tracing::info!(addr = %bound_addr, tls = false, "metrics server started");
    axum::serve(listener, app).await?;
    Ok(())
}

/// Prometheus text-format metrics handler.
async fn metrics_handler() -> impl axum::response::IntoResponse {
    let body = crate::metrics::encode_metrics();
    (
        [(http::header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
}

/// Liveness handler.
async fn health_handler() -> &'static str {
    "ok"
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[expect(unused_qualifications, reason = "moved tests keep their original qualified paths")]
#[allow(clippy::expect_used, reason = "tests")]
mod tests {
    use super::*;
    use crate::{runtime, swim_startup::SwimStage};

    #[tokio::test]
    async fn stand_down_answers_not_ready_before_workers_stop() {
        let ready = Arc::new(Readiness::default());
        ready.mark_started();
        assert_eq!(ready.status().0, http::StatusCode::OK);
        let (trigger, shutdown) = crate::shutdown::Trigger::new();
        let observed = Arc::clone(&ready);
        let worker = tokio::spawn(async move {
            shutdown.triggered().await;
            observed.status()
        });
        begin_stand_down(&trigger, &ready);
        let seen = tokio::time::timeout(std::time::Duration::from_secs(5), worker)
            .await
            .expect("the worker saw the signal")
            .expect("worker task");
        assert_eq!(seen, (http::StatusCode::SERVICE_UNAVAILABLE, "stopping"));
        ready.mark_started();
        assert_eq!(
            ready.status().0,
            http::StatusCode::SERVICE_UNAVAILABLE,
            "stays stopping"
        );
    }

    /// The SWIM restart stands down as a SIGTERM does, and only once the address appears.
    fn routes_then_hangs() -> Arc<crate::holder_route::HolderRoutes> {
        let answered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
            let seen = answered.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move {
                let respond = |code: u16, body: serde_json::Value| {
                    http::Response::builder()
                        .status(code)
                        .body(kube::client::Body::from(body.to_string().into_bytes()))
                        .expect("response")
                };
                match seen {
                    0 => Ok::<_, std::convert::Infallible>(respond(
                        404,
                        serde_json::json!({"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}),
                    )),
                    1 => Ok(respond(
                        200,
                        serde_json::json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"signals","namespace":"grid","uid":"u"},"spec":{"ports":[{"name":"signals","port":9091}]}}),
                    )),
                    2 => {
                        drop(request);
                        Ok(respond(
                            200,
                            serde_json::json!({"apiVersion":"discovery.k8s.io/v1","kind":"EndpointSlice","metadata":{"name":"signals-holder","resourceVersion":"1"},"addressType":"IPv4","endpoints":[]}),
                        ))
                    },
                    _ => std::future::pending().await,
                }
            }
        });
        let me = crate::holder_route::Me {
            address: "10.0.0.1".parse().expect("address"),
            pod: "a".to_owned(),
            node: None,
        };
        Arc::new(crate::holder_route::HolderRoutes::new(
            &Client::new(service, "grid"),
            vec!["signals".to_owned()],
            me,
            BTreeMap::new(),
        ))
    }

    /// Having lost the lease, every writer is told to stop before any slice write, so one that
    /// hangs cannot keep a writer running past the moment a successor may take over.
    #[tokio::test(start_paused = true)]
    async fn a_lost_lease_stops_the_writers_before_routing_away() {
        let routes = routes_then_hangs();
        let routing = routes.route_when(std::future::ready("test"), crate::leader::Holding::unelected());
        drop(tokio::time::timeout(std::time::Duration::from_millis(50), routing).await);
        let (trigger, shutdown) = crate::shutdown::Trigger::new();
        let ready = Arc::new(Readiness::default());
        ready.mark_started();
        let stand_down = StandDown {
            trigger: Arc::new(trigger),
            ready: Arc::clone(&ready),
            routes: HolderRouting {
                signals: Some(routes),
                swim: None,
            },
        };
        let standing_down = tokio::spawn(stand_down.begin_lost());
        let stopped = tokio::time::timeout(std::time::Duration::from_millis(10), shutdown.triggered()).await;
        assert!(stopped.is_ok(), "the writers are told to stop at once");
        assert_eq!(ready.status().0, http::StatusCode::SERVICE_UNAVAILABLE);
        assert!(!standing_down.is_finished(), "while the slice write still hangs");
        assert!(
            crate::leader::RENEW_DEADLINE < crate::leader::LEASE_DURATION,
            "a lost holder stops before a candidate could take the lease"
        );
        standing_down.abort();
    }

    /// An identity renewal under way holds the lease until it finishes, whether the stand-down
    /// began on a signal or on a lost lease.
    #[tokio::test(start_paused = true)]
    async fn a_renewal_under_way_holds_the_lease_release_on_either_path() {
        for lost in [false, true] {
            let (trigger, shutdown) = crate::shutdown::Trigger::new();
            let (writers_done_tx, writers_done) = crate::shutdown::Trigger::new();
            let (renewal_done_tx, renewal_done) = crate::shutdown::Trigger::new();
            let (_swim_tx, swim) = tokio::sync::watch::channel(SwimStage::Settled(None));
            let (left_tx, left) = crate::shutdown::Trigger::new();
            // The renewal loop with a Secret write in flight: it returns only once the write lands.
            let (write_lands, landed) = tokio::sync::oneshot::channel::<()>();
            let renewal_stop = shutdown.clone();
            let renewal = tokio::spawn(async move {
                renewal_stop.triggered().await;
                drop(landed.await);
                drop(renewal_done_tx);
            });
            let standing_down = tokio::spawn(runtime::stand_down(
                shutdown,
                (writers_done, renewal_done),
                swim,
                left_tx,
            ));
            let begin = StandDown {
                trigger: Arc::new(trigger),
                ready: Arc::new(Readiness::default()),
                routes: HolderRouting::default(),
            };
            if lost {
                begin.begin_lost().await;
            } else {
                begin.begin().await;
            }
            drop(writers_done_tx);
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            assert!(
                !left.is_triggered(),
                "lost={lost}: the lease is held while the renewal writes"
            );
            let _sent = write_lands.send(());
            renewal.await.expect("renewal task");
            tokio::task::yield_now().await;
            assert!(left.is_triggered(), "lost={lost}: released once the write has landed");
            tokio::time::advance(runtime::SHUTDOWN_GRACE).await;
            standing_down.await.expect("stand-down task");
        }
    }

    /// A start that may succeed on another try is retried; a pending address or a bad setting is not.
    #[tokio::test(start_paused = true)]
    async fn stand_down_waits_for_writers_before_the_grace() {
        let (shutdown_tx, shutdown) = crate::shutdown::Trigger::new();
        let (writers_done_tx, writers_done) = crate::shutdown::Trigger::new();
        let (_swim_tx, swim) = tokio::sync::watch::channel(SwimStage::Settled(None));
        let (left_tx, left) = crate::shutdown::Trigger::new();
        let (_, no_renewal) = crate::shutdown::Trigger::new();
        let standing_down = tokio::spawn(runtime::stand_down(shutdown, (writers_done, no_renewal), swim, left_tx));

        shutdown_tx.trigger();
        tokio::time::advance(runtime::SHUTDOWN_GRACE * 2).await;
        tokio::task::yield_now().await;
        assert!(!standing_down.is_finished(), "writers hold the leave barrier");
        assert!(!left.is_triggered(), "the lease stays while a writer may run");

        writers_done_tx.trigger();
        tokio::task::yield_now().await;
        assert!(!standing_down.is_finished(), "the grace begins only after writers stop");
        assert!(left.is_triggered(), "the lease goes before the grace");
        tokio::time::advance(runtime::SHUTDOWN_GRACE).await;
        standing_down.await.expect("stand-down task");
    }

    /// The completion latch fires only after cancellation drops the writer future.
    #[tokio::test]
    async fn writer_completion_means_the_writers_are_dropped() {
        struct MarkDropped(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for MarkDropped {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::Release);
            }
        }

        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let marker = MarkDropped(Arc::clone(&dropped));
        let writers = async move {
            let _marker = marker;
            std::future::pending::<Result<(), std::convert::Infallible>>().await
        };
        let (shutdown_tx, shutdown) = crate::shutdown::Trigger::new();
        let (done_tx, done) = crate::shutdown::Trigger::new();
        let stopping = tokio::spawn(runtime::stop_writers_on_shutdown(shutdown, done_tx, writers));

        shutdown_tx.trigger();
        done.triggered().await;
        assert!(
            dropped.load(std::sync::atomic::Ordering::Acquire),
            "the writer future drops before the completion latch fires"
        );
        stopping.await.expect("writer group").expect("stopped");
    }
}
