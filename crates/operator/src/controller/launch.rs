//! Background controller and scraper launchers.
//!
//! Each function runs one long-lived writer for the process lifetime. `main`
//! joins them into the writer group that stands down before the lease is
//! released.

use std::sync::Arc;

use futures::StreamExt as _;
use kube::{
    Api, Client,
    runtime::{WatchStreamExt as _, reflector, watcher},
};
use kube_runtime::{
    Controller,
    controller::{applier, trigger_self},
};

use crate::{
    cli::Membership,
    controller::{
        agent_tool_provider,
        grid_network::{self, OperatorCtx},
        grid_site, inference_provider,
    },
    crd::{
        agent_tool_provider::AgentToolProvider, grid_network::GridNetwork, grid_site::GridSite,
        inference_provider::InferenceProvider,
    },
    error::OperatorError,
    network_watch, served_models,
    swim_startup::{SwimStartup, swim_settled},
};

/// Boxed `GridNetwork` watch after filtering status-only and lifecycle-irrelevant updates.
type GridNetworkWatch = std::pin::Pin<Box<dyn futures::Stream<Item = Result<GridNetwork, watcher::Error>> + Send>>;

/// Boxed watch that refreshes only the network's gateway-age roll-up.
type GridNetworkRollupWatch = std::pin::Pin<Box<dyn Future<Output = ()> + Send>>;

/// Keep the primary watch construction out of the controller's async stack frame.
fn filtered_grid_network_watch(api: Api<GridNetwork>) -> (reflector::Store<GridNetwork>, GridNetworkWatch) {
    let (reader, primary) =
        network_watch::routing_watch(watcher(api, watcher::Config::default()).default_backoff().boxed());
    (reader, Box::pin(primary))
}

/// Watch `GatewayAgesRejected` transitions without routing unrelated status updates.
fn filtered_grid_network_rollup_watch(client: Client) -> GridNetworkRollupWatch {
    let api = Api::<GridNetwork>::all(client.clone());
    Box::pin(
        network_watch::rollup_updates(watcher(api, watcher::Config::default()).default_backoff().boxed()).for_each(
            move |result| {
                let client = client.clone();
                async move {
                    match result {
                        Ok(network) => grid_network::apply_rollup(&client, &network).await,
                        Err(error) => tracing::warn!(%error, "GridNetwork roll-up watch failed"),
                    }
                }
            },
        ),
    )
}

/// Run the status-only `GridNetwork` roll-up watch as a state writer.
///
/// # Errors
///
/// Returns an error when the watch stream fails.
pub async fn run_grid_network_rollup_watch(client: Client) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    filtered_grid_network_rollup_watch(client).await;
    Ok(())
}

/// Run the [`GridNetwork`] controller.
///
/// In addition to watching `GridNetwork` resources, this controller watches
/// `InferenceProvider`, `AgentToolProvider`, and `GridSite` resources. Their changes
/// trigger reconciliation of affected `GridNetwork`s.
///
/// Metrics TLS rotation is detected by bounded requeue rather than a
/// cluster-wide Secret watch; the operator only reads referenced
/// Secrets by explicit namespace/name during reconciliation.
///
/// # Errors
///
/// Returns an error when the controller stream fails.
pub async fn run_network_controller(
    client: Client,
    ctx: Arc<OperatorCtx>,
    swim: SwimStartup,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let api = Api::<GridNetwork>::all(client.clone());

    let (reader, primary) = filtered_grid_network_watch(api);
    let mut requests = futures::stream::SelectAll::new();
    requests.push(trigger_self(primary, ()).boxed());
    requests.push(network_watch::related_requests(
        Api::<InferenceProvider>::all(client.clone()),
        grid_network::network_refs_from_inference_provider,
    ));
    requests.push(network_watch::related_requests(
        Api::<AgentToolProvider>::all(client.clone()),
        grid_network::network_refs_from_agent_tool_provider,
    ));
    requests.push(network_watch::related_requests(
        Api::<GridSite>::all(client.clone()),
        grid_network::network_refs_from_grid_site,
    ));
    // Reconcile everything once SWIM starts, then on every membership change.
    let swim_events = futures::stream::once(swim_settled(swim))
        .filter_map(std::future::ready)
        .flat_map(|handle| futures::stream::once(std::future::ready(())).chain(handle.reconciliation_events()));
    // And whenever a polled peer's catalog changes, which no watched object reflects.
    let catalog_events = ctx.peer_providers().changes();
    requests.push(
        network_watch::bulk_requests(futures::stream::select(swim_events, catalog_events), reader.clone()).boxed(),
    );
    applier(
        |network, ctx| Box::pin(grid_network::reconcile(network, ctx)),
        grid_network::error_policy,
        ctx,
        reader,
        requests.default_backoff(),
        kube_runtime::controller::Config::default(),
    )
    .for_each(|result| async {
        match result {
            Ok((obj, _action)) => tracing::debug!(%obj, "reconciled GridNetwork"),
            Err(e) => log_controller_error("GridNetwork", &e),
        }
    })
    .await;

    Ok(())
}

/// Log a controller error, an expired watch at debug since kube-runtime relists.
fn log_controller_error(kind: &str, error: &kube::runtime::controller::Error<OperatorError, watcher::Error>) {
    if watch_expired(error) {
        tracing::debug!(kind, ?error, "watch expired; relisting");
    } else if reconcile_conflicted(error) {
        tracing::debug!(kind, ?error, "object moved underneath the write; reapplying");
    } else {
        tracing::error!(error = ?error, "{kind} watch error");
    }
}

/// Whether a controller error is the reconciler losing a write race.
///
/// The error policy already requeues these. Both sites have to agree, or a conflict the
/// reconciler treats as routine still reaches the log as a failure.
fn reconcile_conflicted(error: &kube::runtime::controller::Error<OperatorError, watcher::Error>) -> bool {
    matches!(error, kube::runtime::controller::Error::ReconcilerFailed(e, _) if e.is_conflict())
}

/// Whether a controller error is the apiserver expiring a watch's resource version.
fn watch_expired<R>(error: &kube::runtime::controller::Error<R, watcher::Error>) -> bool {
    let kube::runtime::controller::Error::QueueError(queue) = error else {
        return false;
    };
    let code = match queue {
        watcher::Error::WatchError(status)
        | watcher::Error::WatchFailed(kube::Error::Api(status))
        | watcher::Error::WatchStartFailed(kube::Error::Api(status))
        | watcher::Error::InitialListFailed(kube::Error::Api(status)) => status.code,
        watcher::Error::WatchFailed(_)
        | watcher::Error::WatchStartFailed(_)
        | watcher::Error::InitialListFailed(_)
        | watcher::Error::NoResourceVersion => return false,
    };
    code == http::StatusCode::GONE.as_u16()
}

/// Run the [`GridSite`] controller.
///
/// # Errors
///
/// Returns an error when the controller stream fails.
pub async fn run_site_controller(
    client: Client,
    membership: Membership,
    site_name: Option<String>,
    gateway_address: tokio::sync::watch::Receiver<Option<String>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let api = Api::<GridSite>::all(client.clone());
    let address_changes = futures::stream::unfold(gateway_address.clone(), |mut address| async move {
        address.changed().await.ok()?;
        Some(((), address))
    });

    // Unfiltered: a status write from the peer poller reconciles, so Degraded follows it.
    Controller::new(api, watcher::Config::default())
        .reconcile_all_on(address_changes)
        .with_config(kube::runtime::controller::Config::default().concurrency(16))
        .run(
            grid_site::reconcile,
            grid_site::error_policy,
            Arc::new(grid_site::SiteContext {
                client: Arc::new(client),
                membership,
                site_name,
                gateway_address,
            }),
        )
        .for_each(|result| async {
            match result {
                Ok((obj, _action)) => tracing::debug!(%obj, "reconciled GridSite"),
                Err(e) => log_controller_error("GridSite", &e),
            }
        })
        .await;

    Ok(())
}

/// Run the [`InferenceProvider`] controller (OP-02).
///
/// Watches `InferenceProvider` resources, and every `GridSite` because providers resolve
/// `status.matchingSites` from them. Metrics TLS rotation is detected by bounded requeue
/// rather than a cluster-wide Secret watch; the operator only reads referenced Secrets by
/// explicit namespace/name during reconciliation.
///
/// [`InferenceProvider`]: crate::crd::inference_provider::InferenceProvider
///
/// # Errors
///
/// Returns an error when the controller stream fails.
pub async fn run_provider_controller(
    client: Client,
    local_site: Option<String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let api = Api::<InferenceProvider>::all(client.clone());
    let site_api = Api::<GridSite>::all(client.clone());

    // A site is not addressable as one provider, so a change re-resolves them all.
    let mut inputs = inference_provider::SiteMatchInputs::default();
    let site_events = watcher(site_api, watcher::Config::default()).filter_map(move |event| {
        std::future::ready(event.ok().filter(|event| inputs.affects_providers(event)).map(|_| ()))
    });

    Controller::new(api, watcher::Config::default())
        .reconcile_all_on(site_events)
        .run(
            inference_provider::reconcile,
            inference_provider::error_policy,
            Arc::new(inference_provider::ProviderCtx { client, local_site }),
        )
        .for_each(|result| async {
            match result {
                Ok((obj, _action)) => tracing::debug!(%obj, "reconciled InferenceProvider"),
                Err(e) => log_controller_error("InferenceProvider", &e),
            }
        })
        .await;

    Ok(())
}

/// Run the [`AgentToolProvider`] controller (grid#41).
///
/// Watches `AgentToolProvider` resources. Mirrors
/// [`run_provider_controller`]'s structure; cross-resource watches for
/// `GridNetwork`/`GridSite` changes are a follow-up, matching
/// [`InferenceProvider`]'s own documented watch limitation.
///
/// # Errors
///
/// Returns an error when the controller stream fails.
pub async fn run_agent_tool_provider_controller(
    client: Client,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let api = Api::<AgentToolProvider>::all(client.clone());

    Controller::new(api, watcher::Config::default())
        .run(
            agent_tool_provider::reconcile,
            agent_tool_provider::error_policy,
            Arc::new(client),
        )
        .for_each(|result| async {
            match result {
                Ok((obj, _action)) => tracing::debug!(%obj, "reconciled AgentToolProvider"),
                Err(e) => log_controller_error("AgentToolProvider", &e),
            }
        })
        .await;

    Ok(())
}

/// Scrape this site's providers on their own interval, write their readiness, and in Poll
/// mode publish the result.
///
/// Separate from reconcile, which runs on an interval sized for declarations
/// and is two orders of magnitude slower than these values move.
///
/// # Errors
///
/// Returns an error if the scraper stops unexpectedly.
pub async fn run_local_scraper(
    interval: std::time::Duration,
    ctx: Arc<OperatorCtx>,
    client: Client,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing::info!(interval_ms = interval.as_millis(), "local signals scraper started");
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    #[expect(
        clippy::infinite_loop,
        reason = "runs for the process lifetime alongside the controllers"
    )]
    loop {
        ticker.tick().await;
        let networks: Api<GridNetwork> = Api::all(client.clone());
        let Ok(list) = networks.list(&kube::api::ListParams::default()).await else {
            continue;
        };
        let live: Vec<&str> = list.items.iter().filter_map(|n| n.metadata.name.as_deref()).collect();
        // A network deleted with no finalizer is never reconciled again, so forget it here.
        ctx.local_providers().retain_networks(|held| live.contains(&held));
        for network in live {
            if let Err(error) = grid_network::refresh_signals(&ctx, &client, network).await {
                tracing::warn!(network, %error, "local signals refresh failed");
            }
        }
    }
}

/// Poll providers that opt into model discovery and hold what they serve.
///
/// Separate from reconcile: a served set must expire on its own cadence.
///
/// # Errors
///
/// Returns an error if the discovery loop stops unexpectedly.
pub async fn run_model_discovery(
    config: served_models::DiscoveryConfig,
    ctx: Arc<OperatorCtx>,
    client: Client,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing::info!(
        interval_secs = config.interval.as_secs(),
        ttl_secs = config.ttl.as_secs(),
        "model discovery started"
    );

    let mut ticker = tokio::time::interval(config.interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    #[expect(
        clippy::infinite_loop,
        reason = "runs for the process lifetime alongside the controllers"
    )]
    loop {
        ticker.tick().await;
        if let Err(error) = grid_network::refresh_served_models(&ctx, &client, &config).await {
            tracing::warn!(%error, "model discovery round failed");
        }
    }
}

/// Maximum amount of time to retain a discovered model set.
const MAX_MODEL_DISCOVERY_TTL: std::time::Duration = std::time::Duration::from_secs(365 * 24 * 60 * 60);

/// Maximum delay between model-discovery rounds.
const MAX_MODEL_DISCOVERY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30 * 24 * 60 * 60);

/// Maximum time allowed for one model-discovery request.
const MAX_MODEL_DISCOVERY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// Discovery cadence from `--model-discovery-*`.
///
/// Interval and timeout are bounded; the TTL covers both and is capped at one
/// year.
#[must_use]
pub fn model_discovery_config(args: &crate::cli::ModelDiscoveryArgs) -> served_models::DiscoveryConfig {
    let interval = bounded_discovery_duration(
        "GRID_MODEL_DISCOVERY_INTERVAL_SECS",
        args.interval_secs,
        MAX_MODEL_DISCOVERY_INTERVAL,
    );
    let timeout = bounded_discovery_duration(
        "GRID_MODEL_DISCOVERY_TIMEOUT_SECS",
        args.timeout_secs,
        MAX_MODEL_DISCOVERY_TIMEOUT,
    );
    let ttl = bounded_model_discovery_ttl(interval, timeout, args.ttl_secs);

    served_models::DiscoveryConfig {
        interval,
        timeout,
        ttl,
        concurrency: args.concurrency,
    }
}

/// Derive a TTL that covers one poll round and remains within its supported cap.
fn bounded_model_discovery_ttl(
    interval: std::time::Duration,
    timeout: std::time::Duration,
    requested_secs: u64,
) -> std::time::Duration {
    let requested_ttl = std::time::Duration::from_secs(requested_secs.max(1));
    let minimum_ttl = minimum_model_discovery_ttl(interval, timeout);
    let unclamped_ttl = requested_ttl.max(minimum_ttl);
    let ttl = unclamped_ttl.min(MAX_MODEL_DISCOVERY_TTL);
    if unclamped_ttl > MAX_MODEL_DISCOVERY_TTL {
        tracing::warn!(
            requested_ttl_secs = requested_ttl.as_secs(),
            minimum_ttl_secs = minimum_ttl.as_secs(),
            applied_ttl_secs = ttl.as_secs(),
            max_ttl_secs = MAX_MODEL_DISCOVERY_TTL.as_secs(),
            "model discovery TTL exceeds the supported maximum; clamping"
        );
    }
    ttl
}

/// Keep a discovered model alive through a poll round and the gateway's expiry margin.
fn minimum_model_discovery_ttl(interval: std::time::Duration, timeout: std::time::Duration) -> std::time::Duration {
    interval
        .saturating_add(timeout)
        .saturating_add(std::time::Duration::from_millis(
            grid_signals::CANDIDATE_EXPIRY_SKEW_MARGIN_MS,
        ))
}

/// One discovery duration, at least a second and at most `maximum`.
fn bounded_discovery_duration(name: &str, requested_secs: u64, maximum: std::time::Duration) -> std::time::Duration {
    let requested = std::time::Duration::from_secs(requested_secs.max(1));
    if requested > maximum {
        tracing::warn!(
            setting = name,
            requested_secs = requested.as_secs(),
            applied_secs = maximum.as_secs(),
            "model discovery duration exceeds the supported maximum; clamping"
        );
    }
    requested.min(maximum)
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[expect(unused_qualifications, reason = "moved tests keep their original qualified paths")]
#[allow(clippy::expect_used, reason = "tests")]
mod tests {
    use super::*;
    use crate::crd::inference_provider::ConditionStatus;

    #[test]
    fn discovery_ttl_covers_poll_round_and_gateway_expiry_margin() {
        let minimum =
            minimum_model_discovery_ttl(std::time::Duration::from_secs(60), std::time::Duration::from_secs(5));

        assert_eq!(minimum, std::time::Duration::from_secs(95));
        assert!(
            minimum > std::time::Duration::from_millis(grid_signals::CANDIDATE_EXPIRY_SKEW_MARGIN_MS),
            "the TTL must remain valid when received by the gateway"
        );
    }

    #[tokio::test]
    async fn grid_network_filter_suppresses_status_only_updates_and_tracks_lifecycle() {
        let network = |generation: i64,
                       resource_version: &str,
                       remote_provider_count: u32,
                       finalizer: Option<&str>,
                       deletion_timestamp: Option<&str>|
         -> GridNetwork {
            let finalizers = finalizer.map(|value| vec![value]);
            serde_json::from_value(serde_json::json!({
                "apiVersion": "grid.praxis.fast/v1alpha1",
                "kind": "GridNetwork",
                "metadata": {
                    "name": "net",
                    "generation": generation,
                    "resourceVersion": resource_version,
                    "finalizers": finalizers,
                    "deletionTimestamp": deletion_timestamp
                },
                "spec": { "seeds": [], "gridId": "grid" },
                "status": { "remoteProviderCount": remote_provider_count }
            }))
            .expect("GridNetwork fixture")
        };
        let updates = Box::pin(
            crate::network_watch::routing_updates(
                futures::stream::iter([
                    Ok::<_, watcher::Error>(network(1, "1", 0, None, None)),
                    Ok(network(1, "2", 1, None, None)),
                    Ok(network(
                        1,
                        "3",
                        1,
                        Some(grid_network::GRID_NETWORK_WITHDRAWAL_FINALIZER),
                        None,
                    )),
                    Ok(network(
                        1,
                        "4",
                        1,
                        Some(grid_network::GRID_NETWORK_WITHDRAWAL_FINALIZER),
                        Some("2026-01-01T00:00:00Z"),
                    )),
                    Ok(network(
                        2,
                        "5",
                        1,
                        Some(grid_network::GRID_NETWORK_WITHDRAWAL_FINALIZER),
                        Some("2026-01-01T00:00:00Z"),
                    )),
                ])
                .map(|result| result.map(watcher::Event::Apply)),
            )
            .collect::<Vec<_>>(),
        )
        .await;
        assert_eq!(
            updates.len(),
            4,
            "status, finalizer, deletion, and spec changes are filtered independently"
        );
        assert!(
            updates
                .get(1)
                .expect("finalizer update")
                .as_ref()
                .expect("watch result")
                .metadata
                .finalizers
                .as_ref()
                .is_some_and(|finalizers| {
                    finalizers
                        .iter()
                        .any(|finalizer| finalizer == grid_network::GRID_NETWORK_WITHDRAWAL_FINALIZER)
                }),
            "adding the withdrawal finalizer produces a watch trigger"
        );
        assert!(
            updates
                .get(2)
                .expect("deletion update")
                .as_ref()
                .expect("watch result")
                .metadata
                .deletion_timestamp
                .is_some(),
            "deletion timestamp changes produce a watch trigger"
        );
        assert_eq!(
            updates
                .get(3)
                .expect("spec update")
                .as_ref()
                .expect("watch result")
                .metadata
                .generation,
            Some(2),
            "spec generation changes still produce watch triggers"
        );
    }

    #[tokio::test]
    async fn grid_network_rollup_filter_tracks_only_gateway_rejection_condition_changes() {
        let network = |resource_version, sequence, status, reason, message| -> GridNetwork {
            serde_json::from_value(serde_json::json!({
                "apiVersion": "grid.praxis.fast/v1alpha1",
                "kind": "GridNetwork",
                "metadata": { "name": "net", "generation": 1, "resourceVersion": resource_version },
                "spec": { "seeds": [], "gridId": "grid" },
                "status": {
                    "gatewayAgeReports": [{
                        "replica": "gateway",
                        "epoch": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "sequence": sequence,
                        "skew": 1,
                        "rejected": true,
                        "reportedRejected": true,
                        "receivedAt": "2026-01-01T00:00:00Z"
                    }],
                    "conditions": [{
                        "type": "GatewayAgesRejected",
                        "status": status,
                        "reason": reason,
                        "message": message,
                        "lastTransitionTime": "2026-01-01T00:00:00Z"
                    }]
                }
            }))
            .expect("GridNetwork fixture")
        };
        let updates = Box::pin(
            crate::network_watch::rollup_updates(
                futures::stream::iter([
                    Ok::<_, watcher::Error>(network("1", 1, "True", "SkewRejected", "gateway age rejected")),
                    Ok(network("2", 2, "True", "SkewRejected", "gateway age rejected")),
                    Ok(network("3", 2, "False", "Recovered", "gateway age recovered")),
                ])
                .map(|result| result.map(watcher::Event::Apply)),
            )
            .collect::<Vec<_>>(),
        )
        .await;
        assert_eq!(
            updates.len(),
            2,
            "gateway report churn is filtered but condition transitions pass"
        );
        assert_eq!(
            updates
                .get(1)
                .expect("condition transition")
                .as_ref()
                .expect("watch result")
                .status
                .as_ref()
                .and_then(|status| status.conditions.first())
                .map(|condition| condition.status),
            Some(ConditionStatus::False),
            "the recovered gateway rejection reaches roll-up handling"
        );
    }

    fn queue_status(code: u16, as_event: bool) -> kube::runtime::controller::Error<std::io::Error, watcher::Error> {
        let mut status = kube::core::Status::failure("gone", "Expired");
        status.code = code;
        let status = Box::new(status);
        kube::runtime::controller::Error::QueueError(if as_event {
            watcher::Error::WatchError(status)
        } else {
            watcher::Error::WatchFailed(kube::Error::Api(status))
        })
    }

    #[test]
    fn only_an_expired_watch_is_routine() {
        let cases = [
            ("watch event 410", queue_status(410, true), true),
            ("watch stream 410", queue_status(410, false), true),
            ("watch event 500", queue_status(500, true), false),
            (
                "no resource version",
                kube::runtime::controller::Error::QueueError(watcher::Error::NoResourceVersion),
                false,
            ),
        ];
        for (label, error, want) in cases {
            assert_eq!(watch_expired(&error), want, "{label}");
        }
    }
}
