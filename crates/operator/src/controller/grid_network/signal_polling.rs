//! Poll-mode signal collection and publication
//!
//! Provider scraping, readiness conditions, peer signal publication, and gossip signing for the `GridNetwork`
//! controller.

use super::*;

// ---------------------------------------------------------------------------
// Signals (poll mode)
// ---------------------------------------------------------------------------

/// Scrape this site's providers once, write their readiness conditions, and, in Poll mode,
/// publish the coarse signals observed.
///
/// Called from its own loop rather than from reconcile. Reconcile runs on an
/// interval sized for declarations, two orders of magnitude slower than these
/// values move; driving publication from it would leave a reader re-reading one
/// observation for minutes.
///
/// # Errors
///
/// Returns [`OperatorError`] when providers or sites cannot be listed.
pub async fn refresh_signals(ctx: &OperatorCtx, client: &Client, network_name: &str) -> Result<(), OperatorError> {
    // Under gossip, load travels the CRDT path, so this pass only judges readiness.
    let polling = ctx.signal_mode == SignalMode::Poll;
    let publisher = ctx.publisher().filter(|_| polling);
    let Some(_pass) = signal_pass(ctx, network_name, publisher) else {
        return Ok(());
    };
    let collected_at = Instant::now();
    let providers = list_all_inference_providers(client).await?;
    if polling {
        ctx.signals.set_access(signal_access(&providers));
        Box::pin(register_peers(ctx, client)).await?;
    }
    let invalid_sources = Box::pin(scrape_providers(ctx, client, &providers, network_name)).await;
    let mut collected = resolve_readiness(ctx, client, &providers, network_name);
    if polling && !ctx.signal_fenced.load(std::sync::atomic::Ordering::Relaxed) {
        if let Some(publisher) = publisher {
            let Some((epoch, sequence)) = publication_order(ctx, client, publisher).await? else {
                return Ok(());
            };
            crate::provider_revision::qualify(
                &mut collected,
                &providers,
                network_name,
                epoch,
                sequence,
                &invalid_sources,
            );
        }
        publish_signals(ctx, collected, collected_at);
    }
    Ok(())
}

/// Scrape `providers` once into the readiness store and record how long the pass took.
pub(super) async fn scrape_providers(
    ctx: &OperatorCtx,
    client: &Client,
    providers: &[InferenceProvider],
    network_name: &str,
) -> BTreeSet<String> {
    let scrape_started = Instant::now();
    let invalid_sources = Box::pin(provider_metrics::collect_provider_signals(
        network_name,
        providers,
        Some(client),
        &ctx.readiness,
    ))
    .await;
    ctx.record_scrape_pass(network_name, scrape_started.elapsed());
    invalid_sources
}

/// Serialize collection and bind ordered publication to one network.
pub(super) fn signal_pass<'context>(
    ctx: &'context OperatorCtx,
    network: &str,
    publisher: Option<&Publisher>,
) -> Option<tokio::sync::SemaphorePermit<'context>> {
    let pass = ctx.signal_pass.try_acquire().ok()?;
    if publisher.is_some() && ctx.signal_network.get_or_init(|| network.to_owned()) != network {
        tracing::warn!(network, "skipping signals for a different GridNetwork");
        return None;
    }
    Some(pass)
}

/// Allocate a publication order only while the pre-collection publisher still owns its fence.
pub(super) async fn publication_order(
    ctx: &OperatorCtx,
    client: &Client,
    publisher: &Publisher,
) -> Result<Option<(u64, u64)>, OperatorError> {
    let (epoch, high) = publisher.reservation;
    let running = ctx.swim().is_none_or(|swim| swim.is_running());
    if !running || !crate::provider_revision::holds_fence(client, &publisher.site, high).await? {
        if !ctx.signal_fenced.swap(true, std::sync::atomic::Ordering::Relaxed) {
            tracing::error!(
                site = publisher.site,
                epoch,
                "signals publisher lost its reservation; publication is fenced until restart"
            );
        }
        return Ok(None);
    }
    Ok(ctx
        .signal_sequence
        .fetch_update(
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
            |value| value.checked_add(1),
        )
        .ok()
        .map(|previous| (epoch, previous.saturating_add(1))))
}

/// Resolve each provider's readiness, write its `Ready` condition, and return what to publish.
pub(super) fn resolve_readiness(
    ctx: &OperatorCtx,
    client: &Client,
    providers: &[InferenceProvider],
    network_name: &str,
) -> HashMap<String, Vec<signals::Observation>> {
    ctx.readiness.retain(
        &providers
            .iter()
            .filter(|p| provider_metrics::signal_scrape_plan(p).is_some())
            .filter_map(|p| {
                p.metadata
                    .name
                    .as_deref()
                    .map(|name| readiness::key(&p.spec.grid_network_ref, name))
            })
            .collect(),
    );
    let now = Instant::now();
    let mut collected: HashMap<String, Vec<signals::Observation>> = HashMap::new();
    let mut writes = Vec::new();
    for provider in providers.iter().filter(|p| p.spec.grid_network_ref == network_name) {
        let Some(entry) = readiness_entry(ctx, provider, now) else {
            continue;
        };
        writes.push((provider.clone(), entry.verdict));
        if let Some(published) = entry.published {
            publish_strictest(&mut collected, entry.identity, published);
        }
    }
    write_ready_conditions(client.clone(), writes);
    collected
}

/// Keep one entry per routing identity: the stricter verdict wins, so one provider
/// reporting no endpoints is not hidden by another's ready behind the same cluster.
pub(super) fn publish_strictest(
    collected: &mut HashMap<String, Vec<signals::Observation>>,
    identity: &str,
    published: Vec<signals::Observation>,
) {
    match collected.entry(identity.to_owned()) {
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(published);
        },
        std::collections::hash_map::Entry::Occupied(mut slot) => {
            if excludes(&published) && !excludes(slot.get()) {
                slot.insert(published);
            }
        },
    }
}

/// Whether a published entry carries a not-ready verdict.
pub(super) fn excludes(published: &[signals::Observation]) -> bool {
    published
        .iter()
        .any(|o| o.metric == readiness::READY_SIGNAL && o.value < 1.0)
}

/// How long one `Ready` condition write may take before it is abandoned.
pub(super) const READY_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// One condition-write pass at a time.
///
/// Each pass can take a deadline per provider, so a stalled apiserver would otherwise let a
/// pass per scrape interval pile up, each holding a clone of every provider it writes. Worse,
/// overlapping passes have no order: an older one could apply its stale verdict after a newer
/// one. Skipping a pass costs nothing, because the next derives every verdict again.
pub(super) static WRITE_SLOT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

/// Write each provider's `Ready` condition off the publication path, each under a deadline,
/// so a stalled status PATCH (the default client has no read timeout) cannot hold every
/// provider's signals from publishing and let them expire.
pub(super) fn write_ready_conditions(client: Client, writes: Vec<(InferenceProvider, readiness::Verdict)>) {
    if writes.is_empty() {
        return;
    }
    let Ok(slot) = WRITE_SLOT.try_acquire() else {
        tracing::debug!("a Ready condition pass is still running; this one is skipped");
        return;
    };
    tokio::spawn(async move {
        // Moved in, so the slot frees when the pass ends however it ends.
        let _slot = slot;
        for (provider, verdict) in writes {
            let name = provider.metadata.name.as_deref().unwrap_or("?");
            match timeout(
                READY_WRITE_TIMEOUT,
                Box::pin(apply_ready_condition(&client, &provider, &verdict)),
            )
            .await
            {
                Ok(Ok(())) => {},
                Ok(Err(error)) => tracing::warn!(provider = name, %error, "provider Ready condition not written"),
                Err(_elapsed) => tracing::warn!(provider = name, "provider Ready condition write timed out"),
            }
        }
    });
}

/// One provider's readiness and the signals to publish for it.
pub(super) struct ReadinessEntry<'provider> {
    /// Routing identity.
    pub(super) identity: &'provider str,
    /// The verdict.
    pub(super) verdict: readiness::Verdict,
    /// Signals to publish, `None` for a provider without metrics: absent reads as ready.
    published: Option<Vec<signals::Observation>>,
}

/// A provider's readiness entry, `None` for no identity or not yet judged.
///
/// A provider not scraped for readiness, with no metrics config or no usable
/// endpoint, is `Unknown` and publishes nothing: absent reads as ready.
pub(super) fn readiness_entry<'provider>(
    ctx: &OperatorCtx,
    provider: &'provider InferenceProvider,
    now: Instant,
) -> Option<ReadinessEntry<'provider>> {
    let identity = routing_overlay::routing_identity(provider)?;
    let key = readiness::key(&provider.spec.grid_network_ref, provider.metadata.name.as_deref()?);
    if provider_metrics::signal_scrape_plan(provider).is_none() {
        return Some(ReadinessEntry {
            identity,
            verdict: readiness::Verdict {
                reason: readiness::Reason::MetricsNotConfigured,
                message: "metrics.endpoint is not set".to_owned(),
            },
            published: None,
        });
    }
    let verdict = provider_readiness(ctx, provider, now)?;
    let ready = ready_sample(&verdict);
    let endpoints = ctx.readiness.ready_endpoints(&key).map(|count| signals::Observation {
        metric: readiness::READY_ENDPOINTS_SIGNAL.to_owned(),
        labels: BTreeMap::new(),
        value: count,
        timestamp_ms: None,
        age: Duration::ZERO,
    });
    // A fresh scrape republishes with the verdict. Without one, the last published
    // entry ages on its own, unless the verdict turned not ready.
    let fresh = ctx.readiness.take_fresh(&key);
    Some(ReadinessEntry {
        identity,
        published: published_signals(fresh, ready, endpoints, verdict.reason.excludes()),
        verdict,
    })
}

/// What to publish for a scraped provider: a fresh scrape with the verdict, or the
/// verdict alone when it is not ready. Without either, the last entry ages on its own.
pub(super) fn published_signals(
    fresh: Option<Vec<signals::Observation>>,
    ready: signals::Observation,
    endpoints: Option<signals::Observation>,
    excluded: bool,
) -> Option<Vec<signals::Observation>> {
    match fresh {
        Some(mut held) => {
            held.push(ready);
            held.extend(endpoints);
            Some(held)
        },
        None if excluded => Some(std::iter::once(ready).chain(endpoints).collect()),
        None => None,
    }
}

/// The `grid_provider_ready` sample for `verdict`: 1 when it serves, 0 when not.
pub(super) fn ready_sample(verdict: &readiness::Verdict) -> signals::Observation {
    signals::Observation {
        metric: readiness::READY_SIGNAL.to_owned(),
        labels: BTreeMap::new(),
        value: if verdict.reason.excludes() { 0.0 } else { 1.0 },
        timestamp_ms: None,
        age: Duration::ZERO,
    }
}

/// How long a provider's last good scrape stands.
///
/// `staleMetricsSeconds`, else half the signal TTL. The floor is one scrape
/// interval plus the larger of one interval or the latest measured pass, so a
/// slow pass does not make providers queued behind it stale before the next pass.
pub(super) fn readiness_stale_after(ctx: &OperatorCtx, provider: &InferenceProvider) -> Duration {
    let interval = ctx.scrape_interval;
    let pass = ctx.last_scrape_pass(&provider.spec.grid_network_ref);
    let floor = interval.saturating_add(interval.max(pass));
    provider
        .spec
        .metrics_config
        .as_ref()
        .and_then(|mc| mc.stale_metrics_seconds)
        .filter(|secs| *secs > 0)
        .map_or_else(|| ctx.site_signals_ttl / 2, |secs| Duration::from_secs(secs.into()))
        .max(floor)
}

/// The provider's readiness verdict, `None` when it is not scraped for readiness or not yet judged.
pub(crate) fn provider_readiness(
    ctx: &OperatorCtx,
    provider: &InferenceProvider,
    now: Instant,
) -> Option<readiness::Verdict> {
    provider_metrics::signal_scrape_plan(provider)?;
    let unavailable = provider
        .status
        .as_ref()
        .is_some_and(|status| status.phase == crate::crd::inference_provider::ProviderPhase::Unavailable);
    ctx.readiness.verdict(
        &readiness::key(&provider.spec.grid_network_ref, provider.metadata.name.as_deref()?),
        unavailable,
        readiness_stale_after(ctx, provider),
        now,
    )
}

/// Write the provider's `Ready` condition when its status or reason changed.
pub(super) async fn apply_ready_condition(
    client: &Client,
    provider: &InferenceProvider,
    verdict: &readiness::Verdict,
) -> Result<(), OperatorError> {
    let Some((name, patch)) = ready_condition_patch(provider, verdict) else {
        return Ok(());
    };
    let api: Api<InferenceProvider> = Api::all(client.clone());
    Box::pin(api.patch_status(
        name,
        &PatchParams::apply(READINESS_FIELD_MANAGER).force(),
        &Patch::Apply(patch),
    ))
    .await?;
    // A turn away from Ready warns; a return to Ready or a wait is informational.
    if verdict.reason.excludes() {
        tracing::warn!(
            provider = name,
            status = %verdict.reason.status(),
            reason = verdict.reason.as_str(),
            message = %verdict.message,
            "provider readiness changed"
        );
    } else {
        tracing::info!(
            provider = name,
            status = %verdict.reason.status(),
            reason = verdict.reason.as_str(),
            message = %verdict.message,
            "provider readiness changed"
        );
    }
    Ok(())
}

/// The status patch carrying the conditions the readiness pass owns, `None` when none changed.
/// Every one is sent, since an apply that leaves one out removes it.
pub(super) fn ready_condition_patch<'provider>(
    provider: &'provider InferenceProvider,
    verdict: &readiness::Verdict,
) -> Option<(&'provider str, Value)> {
    let name = provider.metadata.name.as_deref()?;
    let now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .ok()?;
    let conditions = readiness_conditions(provider, verdict, &now)?;
    Some((
        name,
        serde_json::json!({
            "apiVersion": "grid.praxis.fast/v1alpha1",
            "kind": "InferenceProvider",
            "metadata": { "name": name },
            "status": { "conditions": conditions }
        }),
    ))
}

/// `Ready`, `MetricsAvailable`, `EndpointLive` and `MetricsReachable` for `verdict`, `None`
/// when the live status already says them.
pub(super) fn readiness_conditions(
    provider: &InferenceProvider,
    verdict: &readiness::Verdict,
    now: &str,
) -> Option<Vec<Condition>> {
    let current = provider
        .status
        .as_ref()
        .map_or(&[][..], |status| status.conditions.as_slice());
    let generation = provider.metadata.generation;
    let stamp = rollup::Stamp { generation, now };
    let ready = readiness::ready_condition(current, verdict, now, generation);
    let metrics = readiness::metrics_condition(current, verdict, now, generation);
    let live = readiness::endpoint_live(verdict, liveness_fallback(provider));
    let live = rollup::condition(current, readiness::ENDPOINT_LIVE_CONDITION, live, stamp);
    let reachable = readiness::metrics_reachable(verdict)
        .map(|state| rollup::condition(current, readiness::METRICS_REACHABLE_CONDITION, state, stamp));
    let held = |type_: &str| current.iter().find(|c| c.type_ == type_).cloned();
    // Left out of the apply, a held MetricsReachable is removed once no endpoint is set.
    let reachable_moved = reachable.as_ref().map_or_else(
        || held(readiness::METRICS_REACHABLE_CONDITION).is_some(),
        |reachable| rollup::differs(current, std::slice::from_ref(reachable)),
    );
    let live_moved = rollup::differs(current, std::slice::from_ref(&live));
    if ready.is_none() && metrics.is_none() && !reachable_moved && !live_moved {
        return None;
    }
    let conditions = [
        ready.or_else(|| held(readiness::READY_CONDITION)),
        metrics.or_else(|| held(readiness::METRICS_CONDITION)),
        Some(live),
        reachable,
    ];
    Some(conditions.into_iter().flatten().collect())
}

/// What stands in for metrics when judging a provider's liveness.
pub(super) fn liveness_fallback(provider: &InferenceProvider) -> readiness::Fallback {
    let unavailable = provider
        .status
        .as_ref()
        .is_some_and(|status| status.phase == crate::crd::inference_provider::ProviderPhase::Unavailable);
    if unavailable {
        readiness::Fallback::Unavailable
    } else if provider.spec.health_check.is_some() {
        readiness::Fallback::HealthChecked
    } else {
        readiness::Fallback::Unchecked
    }
}

/// Server-side apply manager for the `Ready` condition, apart from provider reconciliation.
pub(super) const READINESS_FIELD_MANAGER: &str = "grid-operator-readiness";

/// Poll this site's providers once and hold the models they serve.
///
/// Called from its own loop rather than from reconcile, like
/// [`refresh_signals`]: a served set must expire on its own cadence, not wait
/// for a declaration change.
///
/// # Errors
///
/// Returns [`OperatorError`] when providers cannot be listed.
pub async fn refresh_served_models(
    ctx: &OperatorCtx,
    client: &Client,
    config: &served_models::DiscoveryConfig,
) -> Result<(), OperatorError> {
    served_models::discover(&ctx.served_models, client, config).await?;
    publish_discovered_model_inventories(ctx, client).await
}

/// Publish complete signed inventories for enforcing grids after each discovery round.
pub(super) async fn publish_discovered_model_inventories(
    ctx: &OperatorCtx,
    client: &Client,
) -> Result<(), OperatorError> {
    let Some(swim) = ctx.swim() else {
        return Ok(());
    };
    let networks: Api<GridNetwork> = Api::all(client.clone());
    let networks = Box::pin(networks.list(&ListParams::default())).await?.items;
    let providers: Api<InferenceProvider> = Api::all(client.clone());
    let providers = Box::pin(providers.list(&ListParams::default())).await?.items;
    let publish_deadline = tokio::time::Instant::now() + INVENTORY_PUBLISH_TIMEOUT;
    'networks: for network in networks
        .iter()
        .filter(|network| signed_state_mode(network) == SignedStateMode::Enforce)
    {
        let (Some(network_name), Some(grid_id)) = (network.metadata.name.as_deref(), persisted_grid_id(network)) else {
            continue;
        };
        let inventories = providers
            .iter()
            .filter(|provider| provider.spec.grid_network_ref == network_name)
            .filter_map(|provider| ctx.served_models.select_for_gossip(provider, swim.site_name(), grid_id))
            .collect::<Vec<_>>();
        if !inventories.is_empty()
            && let Some(signing_key) = Box::pin(load_gossip_signing_identity(network, client, swim.site_name())).await
        {
            for inventory in inventories {
                match timeout_at(
                    publish_deadline,
                    publish_model_inventory_frames(swim, &inventory, signing_key.as_slice()),
                )
                .await
                {
                    Ok(Ok(())) => {},
                    Ok(Err(error)) => {
                        tracing::warn!(provider = %inventory.provider_id, %error, "local model inventory publication failed");
                    },
                    Err(_elapsed) => {
                        tracing::warn!(
                            timeout_secs = INVENTORY_PUBLISH_TIMEOUT.as_secs(),
                            "model inventory publication round timed out"
                        );
                        break 'networks;
                    },
                }
            }
        }
    }
    Ok(())
}

/// Bound the total time a discovery round waits for SWIM queue capacity.
pub(super) const INVENTORY_PUBLISH_TIMEOUT: Duration = Duration::from_secs(30);

/// Queue every signed frame of one inventory, waiting for bounded queue capacity.
pub(super) async fn publish_model_inventory_frames(
    swim: &SwimHandle,
    inventory: &swim::ModelInventory,
    signing_key: &[u8],
) -> Result<(), ModelInventoryPublicationError> {
    for broadcast in sign_model_inventory_frames(inventory, signing_key, gossip_wall_clock_millis())? {
        swim.publish_model_inventory_frame(broadcast).await?;
    }
    Ok(())
}

/// Current Unix time in milliseconds for signed gossip frames.
pub(super) fn gossip_wall_clock_millis() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

/// Sign every frame of one complete provider inventory for its origin and grid.
pub(super) fn sign_model_inventory_frames(
    inventory: &swim::ModelInventory,
    signing_key: &[u8],
    signed_at_ms: u64,
) -> Result<Vec<swim::ModelInventoryBroadcast>, ModelInventorySigningError> {
    inventory
        .frames()?
        .into_iter()
        .map(|frame| {
            let signed = frame.sign(&inventory.origin_site, &inventory.grid_id, signing_key, signed_at_ms)?;
            Ok(swim::ModelInventoryBroadcast::new(
                inventory.origin_site.clone(),
                inventory.grid_id.clone(),
                signed,
            ))
        })
        .collect()
}

/// Failure while validating or signing a complete local inventory.
#[derive(Debug, thiserror::Error)]
pub(super) enum ModelInventorySigningError {
    /// The inventory could not be split into valid wire frames.
    #[error(transparent)]
    Frames(#[from] swim::InventoryFrameError),

    /// A wire frame could not be signed for its origin and grid.
    #[error(transparent)]
    Signing(#[from] swim::FrameSigningError),
}

/// Failure while validating, signing, or queueing a complete discovered inventory.
#[derive(Debug, thiserror::Error)]
pub(super) enum ModelInventoryPublicationError {
    /// The inventory could not be validated or signed.
    #[error(transparent)]
    Signing(#[from] ModelInventorySigningError),

    /// The runtime exited before a frame could be queued.
    #[error(transparent)]
    Runtime(#[from] crate::swim_runtime::BroadcastError),
}

/// Refresh who may read from the currently approved sites.
pub(super) async fn register_peers(ctx: &OperatorCtx, client: &Client) -> Result<Vec<GridSite>, OperatorError> {
    let sites = list_all_grid_sites(client).await?;
    let identities = peer_identities(&sites, ctx.peer_settings.trust, derived_signals(ctx));
    // The overlay's ceiling is shared among the declared peers, this site left out.
    let own = ctx.site_name();
    let peers = identities.keys().filter(|site| own != Some(site.as_str())).count();
    ctx.peer_providers.declare(peers);
    ctx.peer_identities.set(identities);
    Ok(sites)
}

/// Each of `network`'s sites' zone, from its own `GridSite` objects, ranked as trust ranks them.
pub(super) fn network_zones(
    sites: &[GridSite],
    network: &str,
    trust: PeerTrustMode,
    signals_at: SignalsAt,
) -> BTreeMap<String, String> {
    let own: Vec<GridSite> = sites
        .iter()
        .filter(|site| site.spec.grid_network_ref == network)
        .cloned()
        .collect();
    peer_identities(&own, trust, signals_at)
        .into_iter()
        .filter_map(|(site, record)| Some((site, record.sovereignty_zone?)))
        .collect()
}

/// Where a peer's signals are polled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SignalsAt {
    /// Where SWIM says the peer serves them.
    Advertised,
    /// At the endpoint derived from its `GridSite`, at this port or the gateway's.
    Derived(Option<u16>),
}

/// Where this site polls its peers' signals: derived under Local membership, advertised under Swim.
pub(super) fn derived_signals(ctx: &OperatorCtx) -> SignalsAt {
    if ctx.membership() == crate::cli::Membership::Local {
        SignalsAt::Derived(ctx.peer_settings.signals_port)
    } else {
        SignalsAt::Advertised
    }
}

/// What this site holds about each peer it knows.
///
/// Keyed by the bare `site_id` both poll and serve look a peer up by, which an
/// auto-discovered object's `{network}-{site_id}` name is not. When two objects
/// name one site, a pinned record outranks an unpinned one, then an enrolled
/// object outranks a discovered stub. `status` is deliberately not read: it is
/// populated from gossip, and a member could advertise its own certificate under
/// another site's name. The labels are the local object's for the same reason.
pub(super) fn peer_identities(
    sites: &[GridSite],
    trust: PeerTrustMode,
    signals_at: SignalsAt,
) -> BTreeMap<String, signals::PeerRecord> {
    let pinned = trust == PeerTrustMode::Pin;
    let mut ranked = BTreeMap::<String, ((bool, bool), signals::PeerRecord)>::new();
    for site in sites {
        let Some((key, enrolled)) = peer_site_key(site) else {
            continue;
        };
        // Under Local membership nothing discovers a peer, so a stub left from Swim names
        // no member and is not counted.
        if matches!(signals_at, SignalsAt::Derived(_)) && !enrolled {
            continue;
        }
        let record = signals::PeerRecord {
            labels: site.metadata.labels.clone().unwrap_or_default(),
            pins: site_pins(site, pinned),
            // A stub never gets here under Local, and under Swim a peer is polled where SWIM says.
            signals: match signals_at {
                SignalsAt::Derived(signals_port) => declared_signals(site, &key, signals_port),
                SignalsAt::Advertised => None,
            },
            sovereignty_zone: site.spec.sovereignty_zone.as_deref().and_then(|zone| {
                let normalized = grid_signals::zone::sovereignty_zone(zone);
                if normalized.is_none() {
                    tracing::warn!(site = %key, zone, "GridSite sovereigntyZone is not a valid zone; the site is in none");
                }
                normalized
            }),
        };
        let rank = (!record.pins.is_empty(), enrolled);
        if ranked.get(&key).is_none_or(|(held, _)| rank > *held) {
            ranked.insert(key, (rank, record));
        }
    }
    ranked.into_iter().map(|(key, (_, record))| (key, record)).collect()
}

/// The fingerprints `site` is pinned to under pin trust, normalised; none under SPIFFE trust.
pub(super) fn site_pins(site: &GridSite, pinned: bool) -> Vec<String> {
    site.spec
        .trust
        .as_ref()
        .filter(|_| pinned)
        .and_then(|site_trust| site_trust.canonical_fingerprints.as_deref())
        .unwrap_or_default()
        .iter()
        .map(|fp| signals::canonical_fingerprint(fp))
        .collect()
}

/// The cluster names this site owns: its providers' routing identities and the clusters its
/// gateways name explicitly, none of which a peer's record may claim.
pub(super) fn reserved_clusters(
    network: &GridNetwork,
    providers: &[InferenceProvider],
) -> std::collections::HashSet<String> {
    let explicit = network
        .spec
        .consumer_gateways
        .iter()
        .filter_map(|gateway| gateway.praxis_config.as_ref())
        .flat_map(|config| config.cluster_endpoints.iter().map(|entry| entry.cluster.clone()));
    providers
        .iter()
        .filter_map(|provider| routing_overlay::routing_identity(provider).map(str::to_owned))
        .chain(explicit)
        .collect()
}

/// Each provider-hop cluster this site's gateways declare, bound to the site its SNI names, the
/// only peer whose records may route through it.
pub(super) fn hop_sites(network: &GridNetwork) -> site_providers::ClusterSites {
    network
        .spec
        .consumer_gateways
        .iter()
        .flat_map(|gateway| gateway.provider_hop_endpoints.iter())
        .filter_map(|hop| {
            let sni = hop.transport.sni.as_deref()?.trim().to_ascii_lowercase();
            let site = sni.strip_suffix(&format!(".{}", certs::SPIFFE_TRUST_DOMAIN))?;
            Some((hop.cluster.clone(), site.to_owned()))
        })
        .collect()
}

/// Where `site` serves signals, as its `spec.signalsEndpoint` says or derived from its gateway.
pub(super) fn declared_signals(
    site: &GridSite,
    name: &str,
    signals_port: Option<u16>,
) -> Option<signals::DeclaredSignals> {
    Some(signals::DeclaredSignals {
        endpoint: site.signals_endpoint(signals_port)?,
        server_name: Some(site.signals_server_name(name)),
    })
}

/// The bare `site_id` a peer is keyed by, and whether the object is enrolled
/// rather than a discovered stub carrying [`ANNOTATION_SITE_ID`].
pub(crate) fn peer_site_key(site: &GridSite) -> Option<(String, bool)> {
    let discovered = !crate::controller::grid_site::is_declared(site);
    // Only discovery's own stubs speak for another id; any other object is its name.
    site.metadata
        .annotations
        .as_ref()
        .filter(|_| discovered)
        .and_then(|annotations| annotations.get(ANNOTATION_SITE_ID))
        .filter(|id| !id.trim().is_empty())
        .map(|id| (id.clone(), false))
        .or_else(|| site.metadata.name.clone().map(|name| (name, true)))
}

/// What a reader must satisfy to be served each provider's signals.
///
/// `accessPolicy.siteSelector` says who may route to a provider, and reading
/// its load is not a wider right than using it, so the same selector bounds
/// both.
pub(super) fn signal_access(providers: &[InferenceProvider]) -> signals::AccessMap {
    providers
        .iter()
        .filter_map(|provider| {
            let target = routing_overlay::routing_identity(provider)?.to_owned();
            let required = provider.spec.access_policy.site_selector.match_labels.clone();
            (!required.is_empty()).then_some((target, vec![required]))
        })
        .collect()
}

/// Attribute this cycle's observations to this site and publish them.
///
/// The site label is applied here because this is where the membership identity
/// is known. A provider that set it itself keeps its value under an exported
/// name, so what a reader sees as the origin is what this site says it is.
pub(super) fn publish_signals(
    ctx: &OperatorCtx,
    collected: HashMap<String, Vec<signals::Observation>>,
    collected_at: Instant,
) {
    let site = ctx.site_name().unwrap_or_default();
    let age = collected_at.elapsed();
    let attributed = collected
        .into_iter()
        .map(|(provider, mut observations)| {
            for observation in &mut observations {
                observation.age = observation.age.max(age);
            }
            let attributed = signals::attribute(observations, site, &provider);
            (provider, attributed)
        })
        .collect();
    ctx.signals.refresh(attributed, ctx.site_signals_ttl);
}

/// Client TLS for polling peer operators, built from the network's own trust.
///
/// The same CA and site identity the gateways already use between sites, so a
/// peer proves which site it is rather than only that it holds a key the mesh
/// shares.
///
/// # Errors
///
/// `Ok(None)` when the network declares no TLS. `Err` when the referenced
/// Secrets are declared but missing or unusable, so a caller can fail closed
/// rather than poll in plaintext.
pub async fn peer_tls_config(
    network: &GridNetwork,
    client: &Client,
) -> Result<Option<Arc<signals::PeerTlsMaterial>>, String> {
    let (Some(ca), Some(site)) = (&network.spec.tls.ca_secret_ref, &network.spec.tls.site_secret_ref) else {
        return Ok(None);
    };
    let ca_pem = read_signals_pem(client, ca, "ca.crt").await?;
    let cert_pem = read_signals_pem(client, site, "tls.crt").await?;
    let key_pem = read_signals_pem(client, site, "tls.key").await?;
    Ok(Some(Arc::new(signals::PeerTlsMaterial {
        ca: ca_pem,
        identity: Some(signals::PeerClientIdentity {
            cert: cert_pem,
            key: zeroize::Zeroizing::new(key_pem),
        }),
    })))
}

/// TLS for the signals listener, from the same material peers dial with.
///
/// Client auth is optional on purpose: the co-located gateway connects with
/// this site's own certificate and a peer presents its own, and that difference
/// is what the scope rule reads.
///
/// # Errors
///
/// `Ok(None)` when the network declares no TLS. `Err` when the configured
/// material cannot be read or parsed, so the listener fails closed rather than
/// serving every caller unauthenticated.
pub async fn signals_server_config(network: &GridNetwork, client: &Client) -> Result<Option<ServerTlsConfig>, String> {
    let (Some(ca), Some(site)) = (&network.spec.tls.ca_secret_ref, &network.spec.tls.site_secret_ref) else {
        return Ok(None);
    };
    let ca_pem = read_signals_pem(client, ca, "ca.crt").await?;
    let cert_pem = read_signals_pem(client, site, "tls.crt").await?;
    let key_pem = read_signals_pem(client, site, "tls.key").await?;
    crate::metrics::set_signals_ca(&ca_pem, SystemTime::now());
    crate::resources::tls_backend::build_server_config(&ca_pem, &cert_pem, &key_pem).map(Some)
}

/// This site's own leaf, as its co-located gateway presents it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnLeaf {
    /// SHA-256 of the leaf DER.
    pub fingerprint: String,
    /// The leaf's grid SPIFFE ID, when it carries one.
    pub spiffe: Option<String>,
    /// SHA-256 of the leaf a renewal replaced, while it is still valid.
    pub previous: Option<String>,
    /// SHA-256 of the grid CA bundle it is served and verified under, so a CA change alone
    /// rebuilds what holds the material.
    pub anchors: Option<[u8; 32]>,
}

impl OwnLeaf {
    /// Whether `fingerprint` is this site's current or still-valid previous leaf.
    #[must_use]
    pub fn is_own(&self, fingerprint: &str) -> bool {
        self.fingerprint == fingerprint || self.previous.as_deref() == Some(fingerprint)
    }
}

/// This site's own leaf, for recognising its own workloads, `None` without TLS.
///
/// # Errors
///
/// Returns a message when the configured material cannot be read or parsed.
pub async fn own_leaf_identity(network: &GridNetwork, client: &Client) -> Result<Option<OwnLeaf>, String> {
    let Some(site) = &network.spec.tls.site_secret_ref else {
        return Ok(None);
    };
    let cert_pem = Box::pin(read_signals_pem(client, site, "tls.crt")).await?;
    let pem = std::str::from_utf8(&cert_pem).map_err(|_e| "signals TLS: certificate is not valid UTF-8".to_owned())?;
    let der = crate::resources::tls_backend::first_cert_der_from_pem(pem).map_err(str::to_owned)?;
    // The co-located gateway may present the replaced leaf until it reloads.
    let previous = Box::pin(read_signals_pem(client, site, crate::enroll::renew::PREVIOUS_CERT))
        .await
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .filter(|replaced| certs::cert_expires_within(replaced, time::Duration::ZERO) == Ok(false))
        .and_then(|replaced| crate::resources::tls_backend::first_cert_der_from_pem(&replaced).ok())
        .map(|replaced| signals::leaf_fingerprint(&replaced));
    let anchors = match &network.spec.tls.ca_secret_ref {
        Some(ca) => Some(certs::sha256(&Box::pin(read_signals_pem(client, ca, "ca.crt")).await?)),
        None => None,
    };
    Ok(Some(OwnLeaf {
        fingerprint: signals::leaf_fingerprint(&der),
        spiffe: certs::leaf_spiffe_id(&der),
        previous,
        anchors,
    }))
}

/// Read one PEM value out of a Secret.
///
/// The structured `TlsFailureReason` is dropped deliberately: every signals
/// consumer only logs the message and fails closed, none sets a CRD
/// `status.reason`. Return `OperatorError`/`TlsFailureReason` instead the day a
/// consumer needs to branch on the cause.
pub(super) async fn read_signals_pem(
    client: &Client,
    secret: &crate::crd::grid_network::SecretRef,
    key: &str,
) -> Result<Vec<u8>, String> {
    crate::resources::endpoint_tls::read_secret_bytes_for_tls(client, secret, key, "signals", "signals TLS")
        .await
        .map_err(|(_, message)| message)
}

/// Load the local join-issued leaf and return its validated P-256 signing key.
pub(super) async fn load_gossip_signing_key(
    network: &GridNetwork,
    client: &Client,
    site: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let ca_ref = network
        .spec
        .tls
        .ca_secret_ref
        .as_ref()
        .ok_or_else(|| "Grid CA Secret is not configured".to_owned())?;
    let site_ref = network
        .spec
        .tls
        .site_secret_ref
        .as_ref()
        .ok_or_else(|| "site identity Secret is not configured".to_owned())?;
    let ca = Box::pin(read_signals_pem(client, ca_ref, "ca.crt")).await?;
    let cert = Box::pin(read_signals_pem(client, site_ref, "tls.crt")).await?;
    let key = zeroize::Zeroizing::new(Box::pin(read_signals_pem(client, site_ref, "tls.key")).await?);
    validated_gossip_key(&ca, &cert, &key, site)
}

/// PEM tag of a PKCS8 private key.
pub(super) const PKCS8_PEM_TAG: &str = "PRIVATE KEY";

/// Length of an uncompressed SEC1 P-256 point: a tag, then two 32-byte coordinates.
pub(super) const P256_POINT_LEN: usize = 65;

/// SEC1 tag of an uncompressed point.
pub(super) const SEC1_UNCOMPRESSED_TAG: u8 = 0x04;

/// Whether `public_key` has the shape of an uncompressed P-256 point.
///
/// The curve itself is enforced when a signature verifies against it.
pub(super) fn is_p256_point(public_key: &[u8]) -> bool {
    public_key.len() == P256_POINT_LEN && public_key.first() == Some(&SEC1_UNCOMPRESSED_TAG)
}

/// Validate the site-bound leaf and its matching P-256 PKCS8 key, returning the key DER.
pub(super) fn validated_gossip_key(
    ca: &[u8],
    cert: &[u8],
    key: &[u8],
    site: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let ca = std::str::from_utf8(ca).map_err(|_error| "Grid CA certificate is not UTF-8".to_owned())?;
    let cert = std::str::from_utf8(cert).map_err(|_error| "site certificate is not UTF-8".to_owned())?;
    if trust_bundle::check_cert_pem(cert) != CertPemStatus::ValidStructure {
        return Err("site certificate is not public certificate PEM".to_owned());
    }
    let key_pem = std::str::from_utf8(key).map_err(|_error| "site private key is not UTF-8".to_owned())?;
    let public_key = certs::verify_site_cert(ca, cert, site).map_err(|error| error.to_string())?;

    let block = pem::parse(key_pem).map_err(|_error| "site private key is not PEM".to_owned())?;
    if block.tag() != PKCS8_PEM_TAG {
        return Err("site private key is not PKCS8".to_owned());
    }
    let der = zeroize::Zeroizing::new(block.into_contents());

    // Loading the key as the runtime will checks its curve and proves it matches the leaf.
    let derived = swim::signing::public_key_ecdsa_p256(&der)
        .map_err(|_error| "site private key is not a P-256 PKCS8 key".to_owned())?;
    if derived != public_key {
        return Err("site private key does not match its certificate".to_owned());
    }
    Ok(der)
}

/// Load and validate this site's signed-gossip identity.
pub(super) async fn load_gossip_signing_identity(
    network: &GridNetwork,
    client: &Client,
    site: &str,
) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    match load_gossip_signing_key(network, client, site).await {
        Ok(key) => Some(key),
        Err(reason) => {
            tracing::warn!(%reason, "signed gossip disabled: local site identity is unusable");
            None
        },
    }
}

/// A trusted signing key and its certificate's authenticated issuance ordering.
pub(super) struct VerifiedPeerGossipKey {
    /// Uncompressed P-256 public key.
    pub(super) key: Vec<u8>,
    /// Certificate start time used to prefer newer rotation identities.
    pub(super) not_before: time::OffsetDateTime,
}

/// Validate one peer certificate against this `GridNetwork`'s CA and trust mode.
pub(super) fn verified_peer_gossip_key(
    site: &GridSite,
    ca_pem: &str,
    trust: PeerTrustMode,
) -> Result<Option<VerifiedPeerGossipKey>, String> {
    let Some((site_name, _)) = peer_site_key(site) else {
        return Ok(None);
    };
    let Some(cert_pem) = site
        .status
        .as_ref()
        .and_then(|status| status.public_cert_pem.as_deref())
    else {
        return Ok(None);
    };
    if trust_bundle::check_cert_pem(cert_pem) != CertPemStatus::ValidStructure {
        return Err("peer certificate is not public certificate PEM".to_owned());
    }
    let public_key = certs::verify_site_cert(ca_pem, cert_pem, &site_name).map_err(|error| error.to_string())?;
    if !is_p256_point(&public_key) {
        return Err("peer certificate does not carry an uncompressed P-256 key".to_owned());
    }
    if trust == PeerTrustMode::Pin
        && !peer_has_declared_fingerprint(
            site,
            &certs::canonical_fingerprint(cert_pem).map_err(|error| error.to_string())?,
        )
    {
        return Err("peer certificate does not match a declared canonical fingerprint".to_owned());
    }
    let (not_before, _) = certs::cert_validity(cert_pem).map_err(|error| error.to_string())?;
    Ok(Some(VerifiedPeerGossipKey {
        key: public_key,
        not_before,
    }))
}

/// Whether `site` declares this certificate's canonical SHA-256 fingerprint.
pub(super) fn peer_has_declared_fingerprint(site: &GridSite, fingerprint: &str) -> bool {
    site.spec
        .trust
        .as_ref()
        .and_then(|policy| policy.canonical_fingerprints.as_ref())
        .is_some_and(|pins| {
            pins.iter()
                .any(|pin| signals::canonical_fingerprint(pin) == fingerprint)
        })
}

/// This grid's signed-state mode, `off` when `peerTrust` is absent.
pub(super) fn signed_state_mode(network: &GridNetwork) -> SignedStateMode {
    network
        .spec
        .peer_trust
        .as_ref()
        .map_or_else(SignedStateMode::default, |trust| trust.signed_state)
}

/// Apply this grid's signed-state mode to the SWIM runtime.
///
/// `off` drops any trust installed while enforcing, so state flows unsigned
/// again. `enforce` installs the local signer and verified peer pins.
/// Returns whether this site can sign its grid-scoped state.
pub(super) async fn apply_signed_state(
    network: &GridNetwork,
    ctx: &OperatorCtx,
    swim: &SwimHandle,
    grid_id: &str,
    signed_state: SignedStateMode,
) -> Result<bool, OperatorError> {
    if signed_state == SignedStateMode::Off {
        swim.relax_grid_trust(grid_id.to_owned())
            .map_err(|error| OperatorError::InvalidResource(error.to_string()))?;
        return Ok(false);
    }

    let client = &ctx.client;

    // Failed verification preserves cached pins only while the provider-network binding is unchanged.
    let peer_pins = match collect_gossip_peer_pins(network, client, swim.site_name()).await {
        Ok(peer_pins) => Some(peer_pins),
        Err(error) => {
            tracing::warn!(%grid_id, %error, "SWIM peer pins could not be re-verified; retaining pins only for an unchanged provider-network binding");
            None
        },
    };
    let local_signing_key = load_gossip_signing_identity(network, client, swim.site_name()).await;
    let signing_ready = local_signing_key.is_some();
    swim.set_grid_trust_snapshot(
        grid_id.to_owned(),
        grid_network_name(network)?.to_owned(),
        local_signing_key,
        peer_pins,
    )
    .map_err(|error| OperatorError::InvalidResource(error.to_string()))?;
    Ok(signing_ready)
}

/// Apply this grid's signed-state mode, then publish the certificate bootstrap it allows.
pub(super) async fn sign_grid_state(
    network: &GridNetwork,
    ctx: &OperatorCtx,
    swim: &SwimHandle,
    name: &str,
) -> Result<(), OperatorError> {
    let signed_state = signed_state_mode(network);
    let Some(grid_id) = persisted_grid_id(network) else {
        // Enrollment owns grid IDs. Reconciliation waits for `spec.grid_id`
        // rather than minting a local fallback.
        return Ok(());
    };
    let signing_ready = Box::pin(apply_signed_state(network, ctx, swim, grid_id, signed_state)).await?;

    match signed_state {
        SignedStateMode::Off => Box::pin(publish_site_cert(network, &ctx.client, swim, name)).await,
        SignedStateMode::Enforce if signing_ready => {
            Box::pin(publish_signed_site_cert(network, &ctx.client, swim, grid_id, name)).await;
        },
        // An unusable local identity cannot sign; stay silent rather than send unsigned.
        SignedStateMode::Enforce => {},
    }
    Ok(())
}

/// Empty-state broadcast carrying this site's public certificate PEM.
pub(super) fn site_cert_broadcast(swim: &SwimHandle, cert_pem: String) -> swim::StateBroadcast {
    swim::StateBroadcast::new(
        swim.site_name().to_owned(),
        cert_broadcast_revision(),
        crdt::GridStateSnapshot::new(swim.site_name().to_owned()),
        None,
    )
    .with_cert(Some(cert_pem))
}

/// Broadcast this site's public certificate, unsigned, on every reconcile.
///
/// Remote peers populate `GridSite.status.publicCertPem` from it. Only the
/// public cert is read; the private key (`tls.key`) is never accessed here.
pub(super) async fn publish_site_cert(network: &GridNetwork, client: &Client, swim: &SwimHandle, name: &str) {
    let Ok(Some(cert_pem)) = secret::read_site_cert_pem(client, network.spec.tls.site_secret_ref.as_ref()).await else {
        return;
    };
    if let Err(error) = swim.publish_state_broadcast(site_cert_broadcast(swim, cert_pem)) {
        tracing::warn!(network = name, %error, "failed to publish site cert broadcast");
    }
}

/// Publish this site's grid-scoped certificate bootstrap on every reconcile.
///
/// The runtime signs it; peers validate the certificate, then pin its key.
/// Republishing reaches peers that joined, restarted, or evicted it since.
pub(super) async fn publish_signed_site_cert(
    network: &GridNetwork,
    client: &Client,
    swim: &SwimHandle,
    grid_id: &str,
    name: &str,
) {
    let Ok(Some(cert_pem)) = secret::read_site_cert_pem(client, network.spec.tls.site_secret_ref.as_ref()).await else {
        return;
    };
    let broadcast = site_cert_broadcast(swim, cert_pem).with_grid_id(Some(grid_id.to_owned()));
    if let Err(error) = swim.publish_state_broadcast(broadcast) {
        tracing::warn!(network = name, %error, "failed to publish site cert broadcast");
    }
}

/// Collect the currently verified peer certificates as a complete trust snapshot.
///
/// Prefer the newest verified certificates by `notBefore`, breaking ties by
/// public key bytes, up to SWIM's pin limit. Excess certificates cannot exclude
/// a peer and resource iteration order cannot change the selected keys.
pub(super) async fn collect_gossip_peer_pins(
    network: &GridNetwork,
    client: &Client,
    local_site_name: &str,
) -> Result<PeerPins, OperatorError> {
    let Some(ca_ref) = network.spec.tls.ca_secret_ref.as_ref() else {
        return Ok(BTreeMap::new());
    };
    let ca = read_signals_pem(client, ca_ref, "ca.crt")
        .await
        .map_err(OperatorError::InvalidResource)?;
    let ca = std::str::from_utf8(&ca)
        .map_err(|_error| OperatorError::InvalidResource("Grid CA certificate is not UTF-8".to_owned()))?;
    let network_name = network.metadata.name.as_deref().unwrap_or_default();
    // The declared mode, not the startup one: a trust change under gossip does not restart.
    let trust = GridModes::of(network, MembershipMode::Swim).trust;
    let mut verified = BTreeMap::<String, BTreeMap<Vec<u8>, time::OffsetDateTime>>::new();
    for site in list_all_grid_sites(client)
        .await?
        .iter()
        .filter(|site| site.spec.grid_network_ref == network_name)
    {
        let Some((site_name, _)) = peer_site_key(site) else {
            continue;
        };
        if site_name == local_site_name {
            continue;
        }
        match verified_peer_gossip_key(site, ca, trust) {
            Ok(Some(key)) => {
                let keys = verified.entry(site_name).or_default();
                keys.entry(key.key)
                    .and_modify(|not_before| *not_before = (*not_before).max(key.not_before))
                    .or_insert(key.not_before);
            },
            Ok(None) => {},
            Err(reason) => tracing::warn!(site = %site_name, %reason, "peer gossip signing pin refused"),
        }
    }
    Ok(verified
        .into_iter()
        .map(|(site, keys)| {
            let mut keys: Vec<_> = keys.into_iter().collect();
            keys.sort_by(|(key_a, date_a), (key_b, date_b)| date_b.cmp(date_a).then_with(|| key_a.cmp(key_b)));
            let limit = swim::MAX_PINNED_KEYS_PER_ORIGIN;
            if keys.len() > limit {
                tracing::warn!(
                    network = network_name,
                    %site,
                    dropped = keys.len() - limit,
                    limit,
                    "peer gossip key limit exceeded; keeping newest certificates, clean up extra GridSites"
                );
            }
            (site, keys.into_iter().take(limit).map(|(key, _)| key).collect())
        })
        .collect())
}
