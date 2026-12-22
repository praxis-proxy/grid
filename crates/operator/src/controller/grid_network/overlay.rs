//! Routing overlay rendering and application
//!
//! Consumer-config, serving-config, mount-reconciliation, and routing-overlay `ConfigMaps` for a `GridNetwork`.

use super::*;

/// Retain each gateway's prior empty state so repeated reconciles do not repeat no-route warnings.
pub(super) fn should_warn_empty_overlay(logged: &ChangeLog, key: &str, no_candidates: bool) -> bool {
    let changed = logged.changed(key, no_candidates.to_string());
    changed && no_candidates
}

/// Requeue after a failed serving config apply.
pub(super) const SERVING_RETRY_REQUEUE: Duration = Duration::from_secs(30);
// ---------------------------------------------------------------------------
// Routing Overlay
// ---------------------------------------------------------------------------

/// Publish each site's phase as `grid_site_phase`.
pub(super) fn publish_site_phases(sites: &[GridSite]) {
    crate::metrics::set_site_phases(site_phases(sites));
}

/// Each site's name and the phase its printer column shows. No status yet is Pending,
/// the phase a new `GridSite` starts in.
pub(super) fn site_phases(sites: &[GridSite]) -> impl Iterator<Item = (&str, GridSitePhase)> {
    sites.iter().filter_map(|site| {
        let phase = site
            .status
            .as_ref()
            .map_or(GridSitePhase::Pending, |status| status.phase.clone());
        Some((site.metadata.name.as_deref()?, phase))
    })
}

/// Reconcile routing overlay `ConfigMap`s for a [`GridNetwork`].
///
/// Lists all [`InferenceProvider`]s and [`GridSite`]s cluster-wide, then
/// renders one overlay `ConfigMap` per `consumerGateways` entry.  Each gateway may
/// declare its own `siteName` -- the `local_site` in the overlay for
/// gateway G is `G.siteName ?? network_name`.  This ensures that in a
/// multi-gateway network each gateway's overlay identifies the correct local
/// site.  A network with no `consumerGateways` is a no-op.
///
/// Changes to [`InferenceProvider`] and [`GridSite`] resources trigger a
/// [`GridNetwork`] reconcile via cross-resource watches in the controller
/// (see [`network_refs_from_inference_provider`] and
/// [`network_refs_from_grid_site`]).  Overlays stay consistent with provider
/// availability and site membership without waiting for the next periodic
/// requeue.
///
/// [`GridSite`]: crate::crd::grid_site::GridSite
#[expect(
    clippy::large_stack_frames,
    reason = "async future with kube API types and overlay data"
)]
#[expect(
    clippy::too_many_lines,
    reason = "sequential reconcile steps: metrics collection, overlay render, ConfigMap apply"
)]
/// Reconcile routing overlay `ConfigMap`s using pre-fetched provider and metrics data.
///
/// Receives the provider list, remote CRDT providers, and metrics map from
/// [`reconcile`] so both the routing overlay and the CRDT state broadcast share
/// a single kube API fetch.  Remote CRDT providers are passed through to
/// [`routing_overlay::render_routing_overlay`] so cross-site candidates appear
/// in the overlay.
#[expect(
    clippy::cognitive_complexity,
    reason = "sequential overlay render loop with per-gateway eligibility filter, consumer config, and status; splitting obscures the pipeline"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "scoring weights and served-model state are threaded through overlay rendering without hiding their use"
)]
pub(super) async fn reconcile_routing_overlay_inner(
    network: &GridNetwork,
    grid_id: &str,
    logged: &ChangeLog,
    client: &Client,
    providers: &[InferenceProvider],
    tool_providers: &[AgentToolProvider],
    remote_crdt_providers: &[crdt::ProviderState],
    remote_model_inventories: &[swim::ModelInventory],
    served_model_store: &served_models::ServedModelStore,
    raw_metrics: &HashMap<String, scoring::BackendMetrics>,
    scoring_weights: &scoring::ScoringWeights,
    admission_states: &HashMap<String, crate::resources::geography::AdmissionState>,
    serving: Option<&ServingSource<'_>>,
    owning_site: Option<&str>,
    member_catalogs: bool,
) -> Result<OverlayOutcome, OperatorError> {
    let network_name = grid_network_name(network)?;
    let signal = GridModes::of(network, MembershipMode::Swim).signal;

    // Every reconcile lists the sites, so the phase gauge follows each status change and deletion.
    let sites = list_all_grid_sites(client)
        .await
        .inspect_err(|_error| crate::metrics::clear_site_phases())?;
    publish_site_phases(&sites);

    let metrics_by_str: HashMap<&str, scoring::BackendMetrics> =
        raw_metrics.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    let metrics_arg = if metrics_by_str.is_empty() {
        None
    } else {
        Some(&metrics_by_str)
    };

    let observed_generation = network.metadata.generation.unwrap_or(0);
    let mut consumer_statuses: Vec<ConsumerConfigStatus> = Vec::new();
    let mut mount_statuses: Vec<MountReconciliationStatus> = Vec::new();
    let mut overlay_statuses: Vec<OverlayRevisionStatus> = Vec::new();
    let empty_overlay_prefix = format!("empty-overlay/{network_name}/");
    let mut logged_empty_overlays = StdHashSet::new();
    let mut serving_retry: Option<Duration> = None;
    let mut inventory_expiry_deadline: Option<time::OffsetDateTime> = None;
    let eligible_remote_owned: Vec<crdt::ProviderState> =
        filter_eligible_remote_crdt_providers(network_name, &sites, remote_crdt_providers, signal)
            .into_iter()
            .cloned()
            .collect();
    let filtered_count = remote_crdt_providers.len() - eligible_remote_owned.len();
    if filtered_count > 0 {
        tracing::debug!(
            network = network_name,
            total_remote = remote_crdt_providers.len(),
            filtered = filtered_count,
            eligible = eligible_remote_owned.len(),
            "filtered remote CRDT providers: source GridSite not Active"
        );
    }

    // Peer records are the same for every gateway; only Local reads them from verified peers.
    let peer_catalog = member_catalogs.then(|| derived_topology::peer_catalog(&eligible_remote_owned));

    for gw_ref in &network.spec.consumer_gateways {
        let empty_overlay_key = format!("{}{}/{}", empty_overlay_prefix, gw_ref.namespace, gw_ref.name);
        logged_empty_overlays.insert(empty_overlay_key.clone());
        // Each gateway identifies its own local site.  Fall back to the
        // network name for single-site deployments where the two are equal.
        let local_site = gw_ref.site_name.as_deref().unwrap_or(network_name);
        let admitted = provider_config::admitted_sites(&sites, network_name, local_site);
        // Before anything that can skip this gateway, so a removed site never outlives a failed render.
        if serving.is_some() {
            revoke_provider_admission(network_name, gw_ref, &admitted, client).await;
        }

        let timestamp = rfc3339_now();
        let rendered_overlay = match routing_overlay::render_routing_overlay_with_admission_evidence(
            network,
            &sites,
            providers,
            tool_providers,
            &eligible_remote_owned,
            remote_model_inventories,
            grid_id,
            local_site,
            Some(gw_ref),
            owning_site,
            metrics_arg,
            timestamp.as_deref(),
            scoring_weights,
            Some(admission_states),
            served_model_store,
            if gw_ref.supports_model_discovery_contract() {
                routing_overlay::CandidateExpirySupport::Supported
            } else {
                routing_overlay::CandidateExpirySupport::Unsupported
            },
        ) {
            Ok(rendered) => rendered,
            Err(error) => {
                tracing::warn!(
                    network = network_name,
                    gateway = %gw_ref.name,
                    error = %error,
                    "routing overlay render failed; retaining any previously distributed revision"
                );
                overlay_statuses.push(retained_overlay_status(
                    network,
                    gw_ref,
                    observed_generation,
                    None,
                    "RoutingMapRenderFailed",
                    "overlay render failed",
                ));
                continue;
            },
        };
        let regional_policy_removed_all_candidates = rendered_overlay.regional_policy_removed_all_candidates;
        let mut overlay = rendered_overlay.overlay;
        if let Some(deadline) = next_discovered_model_expiry(&overlay) {
            inventory_expiry_deadline =
                Some(inventory_expiry_deadline.map_or(deadline, |current| current.min(deadline)));
        }
        let declarations = derived_topology::Declarations {
            providers,
            sites: &sites,
            local_site,
            network_name,
            from_providers: &[],
            transport: None,
            signal,
            peer_catalog: peer_catalog.as_ref(),
        };
        let (cluster_endpoints, derived_summary, refused) =
            gateway_cluster_endpoints(gw_ref, &overlay.candidates, &declarations);
        if !refused.is_empty() {
            tracing::warn!(
                network = network_name,
                gateway = %gw_ref.name,
                refused = refused.len(),
                "derivation refused candidates; withdrawing them from this gateway"
            );
        }
        withdraw_refused(&mut overlay, &refused);
        let dials = serving.as_ref().map_or_else(BTreeMap::new, |source| {
            let (dials, undialable) = gateway_dials(gw_ref, &overlay, &declarations);
            let key = format!("{network_name}/{}/{}", gw_ref.namespace, gw_ref.name);
            if serving_config::refusal_changed(&key, &undialable, source.refused_dials) && !undialable.is_empty() {
                tracing::warn!(network = network_name, gateway = %gw_ref.name, refused = ?undialable, "dial file: refusing clusters the gateway must not dial");
            }
            dials
        });
        if let Some(source) = serving.as_ref() {
            let provider =
                provider_config::render_provider(&overlay, &dials, admitted.clone(), &restricted_clusters(providers));
            let key = format!("provider:{network_name}/{}/{}", gw_ref.namespace, gw_ref.name);
            provider_config::warn_dropped(&overlay, &provider, &key, source.refused_dials);
            apply_provider_file(network_name, gw_ref, &provider, client).await;
        }
        let site_route = gw_ref
            .praxis_config
            .as_ref()
            .filter(|cc| cc.generate && cc.site_router == SiteRouter::GridSiteRoute);
        let hops = site_route.map_or(HopSource::Declared, |_| HopSource::Rendered(&cluster_endpoints));
        if let Some(cc) = site_route
            && let Some(missing) = site_route_unmet(gw_ref, cc, serving.is_some())
        {
            let error = OperatorError::ConsumerConfigRender(ConsumerConfigError::SiteRouteUnsupported(missing));
            tracing::warn!(network = network_name, gateway = %gw_ref.name, %error, "consumer Praxis config not rendered");
            consumer_statuses.push(consumer_config_status_error(gw_ref, cc, &error, observed_generation));
            overlay_statuses.push(retained_overlay_status(
                network,
                gw_ref,
                observed_generation,
                None,
                "SiteRouteUnsupported",
                &missing.to_string(),
            ));
            continue;
        }
        let render = match render_overlay_for_gateway(&overlay, network, gw_ref) {
            Ok(r) => r,
            Err(error) => {
                tracing::warn!(
                    network = network_name,
                    gateway = %gw_ref.name,
                    error = %error,
                    "overlay envelope build failed; retaining any previously distributed revision"
                );
                overlay_statuses.push(retained_overlay_status(
                    network,
                    gw_ref,
                    observed_generation,
                    None,
                    "RoutingMapRenderFailed",
                    "overlay envelope build failed",
                ));
                continue;
            },
        };
        let no_candidates = overlay.candidates.is_empty();
        if should_warn_empty_overlay(logged, &empty_overlay_key, no_candidates) {
            tracing::warn!(
                network = network_name,
                gateway = %gw_ref.name,
                "routing overlay has no candidates; distributing authoritative no-route state"
            );
        }
        let credential_bearing = overlay
            .candidates
            .iter()
            .any(|candidate| candidate.credential.is_some());
        if credential_bearing
            && let Some(cc) = gw_ref.praxis_config.as_ref().filter(|cc| cc.generate)
            && !cc.enable_projected_credentials
        {
            let error = OperatorError::ConsumerConfigRender(ConsumerConfigError::ProjectedCredentialsUnsupported);
            consumer_statuses.push(consumer_config_status_error(gw_ref, cc, &error, observed_generation));
            overlay_statuses.push(retained_overlay_status(
                network,
                gw_ref,
                observed_generation,
                Some(&render),
                "ProjectedCredentialsUnsupported",
                "credential-bearing overlay requires a rolled-out projected credential filter and mounted Secrets",
            ));
            continue;
        }
        // For delegated gateways, make the generated config and all of its
        // Secret mounts available before publishing candidates that can use
        // them. A pending or failed mount/config rollout retains the previous
        // routing overlay. An empty overlay is published first so a mount or
        // config failure cannot retain a previously serving route.
        let mut delegated_mount_reconciled = false;
        let mut awaiting_rollout = false;
        if !no_candidates
            && let Some(cc) = gw_ref
                .praxis_config
                .as_ref()
                .filter(|cc| cc.generate && cc.mount_reconciliation.as_ref().is_some_and(|mounts| mounts.enabled))
        {
            match Box::pin(apply_consumer_config_for_gateway(
                &overlay,
                network_name,
                gw_ref,
                cc,
                &cluster_endpoints,
                &network.spec.tls,
                observed_generation,
                client,
            ))
            .await
            {
                Ok(outcome) => {
                    if outcome.config_applied && (!credential_bearing || cc.supports_projected_credentials) {
                        consumer_statuses.push(consumer_config_status_rendered(
                            gw_ref,
                            cc,
                            observed_generation,
                            &derived_summary,
                        ));
                    }
                    if let Some(status) = outcome.mount_status {
                        delegated_mount_reconciled = !status.applied_revision.is_empty();
                        awaiting_rollout = status.phase == MountReconciliationPhase::WaitingForRollout;
                        mount_statuses.push(status);
                    }
                },
                Err(error) => {
                    tracing::warn!(
                        network = network_name,
                        gateway = %gw_ref.name,
                        namespace = %gw_ref.namespace,
                        error = %error,
                        "delegated gateway mounts are not ready; retaining the previously distributed routing overlay"
                    );
                    consumer_statuses.push(consumer_config_status_error(gw_ref, cc, &error, observed_generation));
                    let delegation = cc.mount_reconciliation.as_ref().filter(|mounts| mounts.enabled);
                    mount_statuses.push(mount_reconciliation_status_error(
                        gw_ref,
                        delegation,
                        &error,
                        observed_generation,
                    ));
                },
            }
            if !delegated_mount_reconciled {
                // A serving file no pod has started on serves nothing, and the gateway cannot
                // start, nor its rollout finish, without one, so a missing one is written now.
                if let Some(source) = serving.filter(|_| awaiting_rollout) {
                    let target = ServingTarget {
                        gw_ref,
                        hops,
                        dials: &dials,
                        bootstrap: true,
                    };
                    let written = apply_serving_config(&overlay, source, network_name, target, client).await;
                    fold_serving_write(&mut serving_retry, written, network_name, gw_ref);
                }
                overlay_statuses.push(retained_overlay_status(
                    network,
                    gw_ref,
                    observed_generation,
                    Some(&render),
                    "GatewayMountsNotReady",
                    "routing overlay publication is waiting for mounted Secrets and a ready gateway rollout",
                ));
                continue;
            }
        }

        if credential_bearing
            && let Some(cc) = gw_ref.praxis_config.as_ref().filter(|cc| cc.generate)
            && !cc.supports_projected_credentials
        {
            let error = OperatorError::ConsumerConfigRender(ConsumerConfigError::ProjectedCredentialsUnsupported);
            consumer_statuses.push(consumer_config_status_error(gw_ref, cc, &error, observed_generation));
            overlay_statuses.push(retained_overlay_status(
                network,
                gw_ref,
                observed_generation,
                Some(&render),
                "ProjectedCredentialsUnsupported",
                "credential-bearing overlay requires a rolled-out projected credential filter and mounted Secrets",
            ));
            continue;
        }

        let resource_version = match distribute_overlay_configmap(&overlay, &render, network_name, gw_ref, client).await
        {
            Ok(rv) => rv,
            Err(error) => {
                tracing::warn!(
                    network = network_name,
                    gateway = %gw_ref.name,
                    error = %error,
                    "routing overlay distribution failed; retaining any previously distributed revision"
                );
                overlay_statuses.push(retained_overlay_status(
                    network,
                    gw_ref,
                    observed_generation,
                    Some(&render),
                    "RoutingMapApplyFailed",
                    "overlay ConfigMap apply failed",
                ));
                continue;
            },
        };
        let (reason, message) =
            regional_policy_empty_overlay_status(gw_ref, no_candidates, regional_policy_removed_all_candidates);
        overlay_statuses.push(OverlayRevisionStatus {
            gateway_name: gw_ref.name.clone(),
            namespace: gw_ref.namespace.clone(),
            config_map_name: render.config_map_name,
            schema_version: render.schema_version,
            rendered_revision: render.revision_hex.clone(),
            distributed_revision: render.revision_hex.clone(),
            content_digest: render.revision_hex,
            config_map_resource_version: resource_version,
            rendered_at: render.rendered_at,
            candidate_count: render.candidate_count,
            phase: OverlayPhase::Distributed,
            reason,
            message,
            observed_generation,
        });

        // The embedded gateway watches valid serving revisions independently.
        if let Some(source) = serving {
            let target = ServingTarget {
                gw_ref,
                hops,
                dials: &dials,
                bootstrap: false,
            };
            let written = apply_serving_config(&overlay, source, network_name, target, client).await;
            fold_serving_write(&mut serving_retry, written, network_name, gw_ref);
        }

        // Gateways with praxisConfig.generate=false get a Disabled entry.
        // Gateways without a praxisConfig block are omitted from status.
        if !delegated_mount_reconciled && let Some(cc) = gw_ref.praxis_config.as_ref().filter(|cc| cc.generate) {
            match Box::pin(apply_consumer_config_for_gateway(
                &overlay,
                network_name,
                gw_ref,
                cc,
                &cluster_endpoints,
                &network.spec.tls,
                observed_generation,
                client,
            ))
            .await
            {
                Ok(outcome) => {
                    if outcome.config_applied && (!credential_bearing || cc.supports_projected_credentials) {
                        consumer_statuses.push(consumer_config_status_rendered(
                            gw_ref,
                            cc,
                            observed_generation,
                            &derived_summary,
                        ));
                    }
                    if let Some(status) = outcome.mount_status {
                        mount_statuses.push(status);
                    }
                },
                Err(e) => {
                    tracing::warn!(
                        network = network_name,
                        gateway = %gw_ref.name,
                        namespace = %gw_ref.namespace,
                        error = %e,
                        "consumer Praxis config render/apply failed; recorded in status"
                    );
                    consumer_statuses.push(with_derived_summary(
                        consumer_config_status_error(gw_ref, cc, &e, observed_generation),
                        &derived_summary,
                    ));
                    let delegation = cc.mount_reconciliation.as_ref().filter(|mounts| mounts.enabled);
                    mount_statuses.push(mount_reconciliation_status_error(
                        gw_ref,
                        delegation,
                        &e,
                        observed_generation,
                    ));
                },
            }
        } else if let Some(cc) = gw_ref.praxis_config.as_ref().filter(|cc| !cc.generate) {
            consumer_statuses.push(consumer_config_status_disabled(gw_ref, cc, observed_generation));
        }
    }
    logged.retain_under(&empty_overlay_prefix, &logged_empty_overlays);
    Ok(OverlayOutcome {
        consumer_statuses,
        mount_statuses,
        overlay_statuses,
        serving_retry,
        inventory_expiry_deadline,
    })
}

/// Status reason for an authoritative regional-policy no-route overlay.
pub(super) const REGIONAL_POLICY_NO_ELIGIBLE_CANDIDATES_REASON: &str = "RegionalPolicyNoEligibleCandidates";

/// Event reason for a regional-policy recovery that restores eligible candidates.
pub(super) const REGIONAL_POLICY_RECOVERED_REASON: &str = "RegionalPolicyRecovered";

/// Bounded status evidence for an authoritative no-route overlay under an
/// active regional policy.
///
/// A valid policy that permits no candidates is intentionally distributed; it
/// is not an invalid update and must not retain a prior cross-region route.
pub(super) fn regional_policy_empty_overlay_status(
    gw_ref: &GatewayRef,
    no_candidates: bool,
    regional_policy_removed_all_candidates: bool,
) -> (String, String) {
    if no_candidates && gw_ref.regional_policy.is_some() && regional_policy_removed_all_candidates {
        (
            REGIONAL_POLICY_NO_ELIGIBLE_CANDIDATES_REASON.to_owned(),
            "regional policy permits no eligible candidates; authoritative empty overlay distributed".to_owned(),
        )
    } else {
        (String::new(), String::new())
    }
}

/// A bounded, transition-only Kubernetes Event for regional-policy serving state.
pub(super) struct RegionalPolicyEvent {
    /// Kubernetes severity for the transition.
    pub(super) type_: EventType,
    /// Stable reason users and automation can match.
    pub(super) reason: &'static str,
    /// Static note: policy values and inventory identifiers belong in status/logs, not Events.
    pub(super) note: &'static str,
}

/// Report entry into, and recovery from, an authoritative no-route policy revision.
///
/// The current `GridNetwork` object contains the status from the prior
/// reconcile, so comparing it with the newly rendered statuses makes Events
/// transition-only instead of emitting one on every periodic reconcile.
pub(super) fn regional_policy_transition_events(
    network: &GridNetwork,
    current: &[OverlayRevisionStatus],
) -> Vec<RegionalPolicyEvent> {
    // A GatewayRef is namespaced. Keep the namespace in the transition key so
    // two gateways with the same name cannot suppress each other's Events.
    let policy_gateways: BTreeSet<(&str, &str)> = network
        .spec
        .consumer_gateways
        .iter()
        .filter(|gateway| gateway.regional_policy.is_some())
        .map(|gateway| (gateway.namespace.as_str(), gateway.name.as_str()))
        .collect();
    if policy_gateways.is_empty() {
        return Vec::new();
    }

    let prior_empty: BTreeSet<(&str, &str)> = network.status.as_ref().map_or_else(BTreeSet::new, |status| {
        status
            .routing_map_status
            .iter()
            .filter(|entry| entry.reason == REGIONAL_POLICY_NO_ELIGIBLE_CANDIDATES_REASON)
            .map(|entry| (entry.namespace.as_str(), entry.gateway_name.as_str()))
            .collect()
    });
    let current_by_gateway: BTreeMap<(&str, &str), &OverlayRevisionStatus> = current
        .iter()
        .map(|entry| ((entry.namespace.as_str(), entry.gateway_name.as_str()), entry))
        .collect();

    policy_gateways
        .iter()
        .filter_map(|gateway| {
            let was_empty = prior_empty.contains(gateway);
            let current_status = current_by_gateway.get(gateway).copied();
            let is_empty =
                current_status.is_some_and(|entry| entry.reason == REGIONAL_POLICY_NO_ELIGIBLE_CANDIDATES_REASON);
            let recovered = current_status
                .is_some_and(|entry| entry.phase == OverlayPhase::Distributed && entry.candidate_count > 0);
            match (was_empty, is_empty, recovered) {
                (false, true, _) => Some(RegionalPolicyEvent {
                    type_: EventType::Warning,
                    reason: REGIONAL_POLICY_NO_ELIGIBLE_CANDIDATES_REASON,
                    note: "regional policy distributed an authoritative no-route revision",
                }),
                (true, false, true) => Some(RegionalPolicyEvent {
                    type_: EventType::Normal,
                    reason: REGIONAL_POLICY_RECOVERED_REASON,
                    note: "regional policy distributed a revision with eligible candidates",
                }),
                _ => None,
            }
        })
        .collect()
}

/// Publish bounded, transition-only policy Events without failing a reconcile.
pub(super) async fn publish_regional_policy_events(
    recorder: &Recorder,
    object_ref: &ObjectReference,
    events: Vec<RegionalPolicyEvent>,
) {
    for event in events {
        if let Err(error) = recorder
            .publish(
                &Event {
                    type_: event.type_,
                    reason: event.reason.to_owned(),
                    note: Some(event.note.to_owned()),
                    action: "Reconcile".to_owned(),
                    secondary: None,
                },
                object_ref,
            )
            .await
        {
            tracing::warn!(%error, reason = event.reason, "failed to publish GridNetwork regional-policy Event");
        }
    }
}

/// What one routing overlay pass produced, per gateway.
pub(super) struct OverlayOutcome {
    /// Consumer config render and apply results.
    pub(super) consumer_statuses: Vec<ConsumerConfigStatus>,
    /// Delegated gateway Secret mount outcomes.
    pub(super) mount_statuses: Vec<MountReconciliationStatus>,
    /// Overlay distribution results.
    pub(super) overlay_statuses: Vec<OverlayRevisionStatus>,
    /// Soonest a deferred serving config write can land.
    pub(super) serving_retry: Option<Duration>,
    /// Soonest a discovered model inventory expires.
    pub(super) inventory_expiry_deadline: Option<time::OffsetDateTime>,
}

/// What the serving config renders from, present only under poll.
pub(super) struct ServingSource<'src> {
    /// Write coalescing state.
    pub(super) gate: &'src WriteGate,
    /// Peer addressing resolved at startup.
    pub(super) settings: &'src PeerSettings,
    /// How often this operator scrapes its providers.
    pub(super) scrape_interval: Duration,
    /// Sites each network's serving config last refused.
    pub(super) refused: &'src serving_config::RefusedSites,
    /// Clusters each gateway's dial file last refused.
    pub(super) refused_dials: &'src serving_config::RefusedSites,
    /// Peer providers the poller has heard load for.
    pub(super) load_heard: &'src signals::LoadHeard,
    /// This site's provider clusters with no metrics to scrape.
    pub(super) quiet_local: BTreeSet<String>,
    /// Each of the network's sites' `sovereigntyZone`, read this reconcile.
    pub(super) zones: BTreeMap<String, String>,
}

/// Build the serving source, `None` outside poll mode.
pub(super) fn serving_source<'ctx>(
    ctx: &'ctx OperatorCtx,
    providers: &[InferenceProvider],
    zones: BTreeMap<String, String>,
) -> Option<ServingSource<'ctx>> {
    if ctx.signal_mode != SignalMode::Poll {
        return None;
    }
    let quiet_local = providers
        .iter()
        // The same plan signal publication scrapes by, so a provider it cannot scrape publishes none.
        .filter(|provider| provider_metrics::signal_scrape_plan(provider).is_none())
        .filter_map(|provider| routing_overlay::routing_identity(provider))
        .map(str::to_owned)
        .collect();
    Some(ServingSource {
        gate: &ctx.serving_writes,
        settings: &ctx.peer_settings,
        scrape_interval: ctx.scrape_interval,
        refused: &ctx.refused_sites,
        refused_dials: &ctx.refused_dials,
        load_heard: &ctx.load_heard,
        quiet_local,
        zones,
    })
}

/// The first `grid_site_route` prerequisite this gateway does not meet.
pub(super) fn site_route_unmet(
    gw_ref: &GatewayRef,
    cc: &ConsumerConfig,
    polling: bool,
) -> Option<SiteRoutePrerequisite> {
    if !polling {
        Some(SiteRoutePrerequisite::PollTransport)
    } else if !cc.mount_reconciliation.as_ref().is_some_and(|mounts| mounts.enabled) {
        Some(SiteRoutePrerequisite::MountReconciliation)
    } else if !gw_ref.provider_hop_endpoints.is_empty() {
        Some(SiteRoutePrerequisite::DeclaredProviderHops)
    } else {
        None
    }
}

/// The dials derivation admits for one gateway, and each cluster refused, with why.
///
/// Produced for any gateway with `gridServing` whose derivation admits clusters, whether or
/// not it generates its praxis config. Only derived clusters: a typed `clusterEndpoints`
/// entry stays a praxis cluster and no derived dial shadows it. A local dial carries its
/// provider endpoint's path and the bearer token its candidates name.
pub(super) fn gateway_dials(
    gw_ref: &GatewayRef,
    overlay: &routing_overlay::RoutingOverlay,
    declarations: &derived_topology::Declarations<'_>,
) -> (BTreeMap<String, serving_config::DialSpec>, BTreeSet<String>) {
    let cc = gw_ref.praxis_config.as_ref();
    let derive = cc.and_then(|cc| cc.derive_topology.as_ref());
    let resolve_with = derived_topology::Declarations {
        from_providers: derive.map_or(&[][..], |derive| derive.from_providers.as_slice()),
        transport: derive.and_then(|derive| derive.transport.as_ref()),
        ..*declarations
    };
    let typed = cc.map_or(&[][..], |cc| cc.cluster_endpoints.as_slice());
    let mut resolution = derived_topology::resolve(&overlay.candidates, typed, &resolve_with);
    resolution
        .resolved
        .retain(|_, entry| entry.origin != derived_topology::Origin::Explicit);
    derived_topology::refuse_undialable(&mut resolution, &resolve_with);
    let mut refused: BTreeSet<String> = resolution
        .refused
        .iter()
        .filter(|refused| {
            matches!(
                refused.reason,
                derived_topology::Refusal::SiteNotEnrolled
                    | derived_topology::Refusal::PlaintextOffSite
                    | derived_topology::Refusal::ServerNameNotSite
                    | derived_topology::Refusal::NoServerName
            )
        })
        .map(|refused| format!("{}: {}", refused.cluster, refused.reason.as_str()))
        .collect();
    let paths: BTreeMap<String, Option<String>> = resolution
        .resolved
        .iter()
        .map(|(cluster, entry)| (cluster.clone(), entry.endpoint_path.clone()))
        .collect();
    let identified: BTreeSet<String> = resolution
        .resolved
        .iter()
        .filter(|(_, entry)| entry.present_identity)
        .map(|(cluster, _)| cluster.clone())
        .collect();
    let endpoints: Vec<ClusterEndpointConfig> = resolution.resolved.into_values().map(|entry| entry.endpoint).collect();
    let sites: BTreeMap<&str, &str> = overlay
        .candidates
        .iter()
        .filter(|candidate| candidate.kind == routing_overlay::CandidateKind::InferenceModel)
        .map(|candidate| (candidate.cluster.as_str(), candidate.site.as_str()))
        .collect();
    let (mut dials, unrendered) = consumer_config::dial_specs(&endpoints, &sites, &overlay.local_site);
    refused.extend(unrendered.iter().map(|(cluster, error)| format!("{cluster}: {error}")));
    dials.retain(|cluster, dial| {
        if let serving_config::DialTransport::Tls { present_identity, .. } = &mut dial.transport {
            *present_identity = identified.contains(cluster);
        }
        // The gateway refuses the whole dial file for one such entry, so drop it here.
        if presents_identity_to_grid_name(dial) {
            refused.insert(format!("{cluster}: presents the grid identity to a grid name"));
            return false;
        }
        let path = paths.get(cluster).and_then(Option::as_deref);
        match dial_request_shape(cluster, dial, path, overlay, gw_ref) {
            Ok((base_path, credential)) => {
                dial.base_path = base_path;
                dial.credential = credential;
                true
            },
            Err(reason) => {
                refused.insert(format!("{cluster}: {reason}"));
                false
            },
        }
    });
    (dials, refused)
}

/// Whether `dial` presents the grid certificate to a grid name, which the gateway's dial
/// validation refuses.
pub(super) fn presents_identity_to_grid_name(dial: &serving_config::DialSpec) -> bool {
    matches!(
        dial.transport,
        serving_config::DialTransport::Tls {
            present_identity: true,
            ..
        }
    ) && (dial.transport.sni().is_some_and(certs::is_grid_name)
        || certs::is_grid_name(grid_client::address_host(&dial.address)))
}

/// The base path and credential `dial` sends for `cluster`, or why it cannot be dialed.
pub(super) fn dial_request_shape(
    cluster: &str,
    dial: &serving_config::DialSpec,
    endpoint_path: Option<&str>,
    overlay: &routing_overlay::RoutingOverlay,
    gw_ref: &GatewayRef,
) -> Result<(Option<String>, Option<serving_config::DialCredential>), &'static str> {
    let credential_mount = gw_ref
        .praxis_config
        .as_ref()
        .map_or(serving_config::DIAL_CREDENTIAL_BASE, |cc| {
            cc.credential_mount_path.as_str()
        });
    let base_path = endpoint_path.map(serving_config::dial_base_path).transpose()?.flatten();
    let mut credentials = overlay
        .candidates
        .iter()
        .filter(|candidate| candidate.cluster == cluster)
        .filter_map(|candidate| candidate.credential.as_ref());
    let Some(credential) = credentials.next() else {
        return Ok((base_path, None));
    };
    if dial.site != overlay.local_site || matches!(dial.transport, serving_config::DialTransport::MutualTls { .. }) {
        return Err("a credential is never sent off this site");
    }
    if credentials.any(|other| other != credential) {
        return Err("its candidates name different credentials");
    }
    if credential.strategy != "bearer_token" {
        return Err("only a bearer_token credential is dialed");
    }
    if credential.secret_ref.namespace != gw_ref.namespace {
        return Err("the credential Secret is not in the gateway's namespace");
    }
    if credential_mount != serving_config::DIAL_CREDENTIAL_BASE {
        return Err("credentialMountPath is not the gateway's credential mount");
    }
    let path = consumer_config::credential_file_path(
        credential_mount,
        &credential.secret_ref.name,
        &credential.secret_ref.key,
    );
    Ok((
        base_path,
        Some(serving_config::DialCredential {
            path,
            strategy: "bearer_token",
        }),
    ))
}

/// Clusters whose local provider limits which sites may route to it, which a provider file
/// never serves to an admitted peer.
pub(super) fn restricted_clusters(providers: &[InferenceProvider]) -> BTreeSet<&str> {
    providers
        .iter()
        .filter(|provider| !provider.spec.access_policy.site_selector.match_labels.is_empty())
        .filter_map(routing_overlay::routing_identity)
        .collect()
}

/// Rewrite `gw_ref`'s stored provider file at once when it admits a site `admitted` does not.
pub(super) async fn revoke_provider_admission(
    network_name: &str,
    gw_ref: &GatewayRef,
    admitted: &[String],
    client: &Client,
) {
    let (api, name) = provider_api(network_name, gw_ref, client);
    let stored = match api.get_opt(&name).await {
        Ok(existing) => stored_provider(existing),
        Err(error) => {
            tracing::warn!(network = network_name, gateway = %gw_ref.name, %error, "provider file: cannot read the stored admission");
            return;
        },
    };
    if let Some(revoked) = stored
        .as_deref()
        .and_then(|stored| provider_config::revoked(stored, admitted))
    {
        apply_provider_text(&api, network_name, gw_ref, &revoked).await;
    }
}

/// Apply `provider` as `gw_ref`'s provider file when it differs from what is stored.
///
/// Its own field manager and key, so it is written whatever happens to the serving config.
pub(super) async fn apply_provider_file(
    network_name: &str,
    gw_ref: &GatewayRef,
    provider: &provider_config::ProviderConfig,
    client: &Client,
) {
    let Ok(text) = serving_config::to_text(provider) else {
        tracing::warn!(network = network_name, gateway = %gw_ref.name, "provider file: render failed");
        return;
    };
    let (api, name) = provider_api(network_name, gw_ref, client);
    let stored = api.get_opt(&name).await.ok().flatten();
    if stored_provider(stored).as_deref() != Some(text.as_str()) {
        apply_provider_text(&api, network_name, gw_ref, &text).await;
    }
}

/// The `ConfigMap` API and name `gw_ref`'s provider file lives in.
pub(super) fn provider_api(network_name: &str, gw_ref: &GatewayRef, client: &Client) -> (Api<ConfigMap>, String) {
    (
        Api::namespaced(client.clone(), &gw_ref.namespace),
        serving_config::configmap_name(network_name, &gw_ref.name),
    )
}

/// The provider file `existing` holds.
pub(super) fn stored_provider(existing: Option<ConfigMap>) -> Option<String> {
    existing
        .and_then(|cm| cm.data)
        .and_then(|mut data| data.remove(provider_config::PROVIDER_KEY))
}

/// Apply `text` as the provider file under its own field manager, logging the outcome.
pub(super) async fn apply_provider_text(api: &Api<ConfigMap>, network_name: &str, gw_ref: &GatewayRef, text: &str) {
    let cm = provider_config::build_configmap(text, network_name, &gw_ref.name, &gw_ref.namespace);
    let name = serving_config::configmap_name(network_name, &gw_ref.name);
    match api
        .patch(
            &name,
            &PatchParams::apply(provider_config::FIELD_MANAGER).force(),
            &Patch::Apply(&cm),
        )
        .await
    {
        Ok(_) => info!(cm_name = %name, digest = %serving_config::digest(text), "applied provider file"),
        Err(error) => {
            tracing::warn!(network = network_name, gateway = %gw_ref.name, %error, "provider file apply failed");
        },
    }
}

/// Render the serving config for one gateway, including authoritative no-route state.
pub(super) fn render_serving_config(
    overlay: &routing_overlay::RoutingOverlay,
    source: &ServingSource<'_>,
    gw_ref: &GatewayRef,
    hops: HopSource<'_>,
) -> Result<serving_config::ServingConfig, OperatorError> {
    let tls_mount = gw_ref
        .praxis_config
        .as_ref()
        .map_or(crate::crd::grid_network::DEFAULT_TLS_CERT_MOUNT_PATH, |cc| {
            cc.tls_cert_mount_path.as_str()
        });
    let provider_hop_sni = serving_hop_sni(overlay, gw_ref, hops)?;
    let provider_hop_clusters: BTreeSet<String> = provider_hop_sni.keys().cloned().collect();
    let heard = |site: &str, cluster: &str| source.load_heard.heard(site, cluster);
    let inputs = ServingInputs {
        provider_hop_clusters: &provider_hop_clusters,
        provider_hop_sni: &provider_hop_sni,
        tls_mount,
        local_signals_addr: source.settings.local_signals_addr.as_deref(),
        scrape_interval: source.scrape_interval,
        peer_interval: source.settings.peer_interval,
        peer_budget: source.settings.peer_budget,
        heard: &heard,
        quiet_local: &source.quiet_local,
        zones: &source.zones,
        inject_local_credentials: matches!(hops, HopSource::Rendered(_)),
    };
    Ok(serving_config::render(overlay, &inputs))
}

/// Where a gateway's serving config takes its provider hops from.
#[derive(Clone, Copy)]
pub(super) enum HopSource<'endpoints> {
    /// The declared `providerHopEndpoints`.
    Declared,
    /// The mutual TLS endpoints a generated `grid_site_route` config renders, so the gateway
    /// can bind each one. Its local credentials ride along for the router to select.
    Rendered(&'endpoints [ClusterEndpointConfig]),
}

/// The serving config's provider hops, each with the SNI its backend verifies.
pub(super) fn serving_hop_sni(
    overlay: &routing_overlay::RoutingOverlay,
    gw_ref: &GatewayRef,
    hops: HopSource<'_>,
) -> Result<BTreeMap<String, String>, OperatorError> {
    match hops {
        HopSource::Rendered(endpoints) if !overlay.candidates.is_empty() => {
            consumer_config::provider_hops(endpoints).map_err(OperatorError::ConsumerConfigRender)
        },
        HopSource::Rendered(_) => Ok(BTreeMap::new()),
        HopSource::Declared => serving_provider_hop_sni_for_overlay(overlay, gw_ref),
    }
}

/// No candidate can receive hop context after an authoritative withdrawal.
pub(super) fn serving_provider_hop_sni_for_overlay(
    overlay: &routing_overlay::RoutingOverlay,
    gw_ref: &GatewayRef,
) -> Result<BTreeMap<String, String>, OperatorError> {
    if overlay.candidates.is_empty() {
        if let Err(error) = serving_provider_hop_clusters(gw_ref) {
            tracing::warn!(gateway = %gw_ref.name, %error,
                "invalid provider-hop declaration ignored for empty serving revision");
        }
        Ok(BTreeMap::new())
    } else {
        serving_provider_hop_clusters(gw_ref)?;
        Ok(gw_ref
            .provider_hop_endpoints
            .iter()
            .map(|endpoint| {
                (
                    endpoint.cluster.clone(),
                    endpoint.transport.sni.clone().unwrap_or_default(),
                )
            })
            .collect())
    }
}

/// Resolve embedded-gateway provider hops from their dedicated `GatewayRef`
/// contract, not from the optional generated consumer Praxis config.
pub(super) fn serving_provider_hop_clusters(gw_ref: &GatewayRef) -> Result<BTreeSet<String>, OperatorError> {
    let mut clusters = BTreeSet::new();
    for endpoint in &gw_ref.provider_hop_endpoints {
        if endpoint.cluster.trim().is_empty() {
            return Err(OperatorError::InvalidResource(
                "providerHopEndpoints cluster must not be blank".to_owned(),
            ));
        }
        if !clusters.insert(endpoint.cluster.clone()) {
            return Err(OperatorError::InvalidResource(format!(
                "providerHopEndpoints contains duplicate cluster {:?}",
                endpoint.cluster
            )));
        }
        if endpoint.transport.mode != TransportMode::MutualTls {
            return Err(OperatorError::InvalidResource(format!(
                "providerHopEndpoints cluster {:?} must use mutual_tls",
                endpoint.cluster
            )));
        }
        if endpoint
            .transport
            .sni
            .as_deref()
            .is_none_or(|sni| sni.trim().is_empty())
        {
            return Err(OperatorError::InvalidResource(format!(
                "providerHopEndpoints cluster {:?} requires a nonblank SNI",
                endpoint.cluster
            )));
        }
    }
    Ok(clusters)
}

/// One gateway's serving config write.
#[derive(Clone, Copy)]
pub(super) struct ServingTarget<'target> {
    /// The gateway it is written for.
    pub(super) gw_ref: &'target GatewayRef,
    /// Where its provider hops come from.
    pub(super) hops: HopSource<'target>,
    /// What the dial file may carry, before the gateway's own checks.
    pub(super) dials: &'target BTreeMap<String, serving_config::DialSpec>,
    /// Write only a missing one, for a gateway whose first pod needs it to start.
    pub(super) bootstrap: bool,
}

/// Fold one serving write into the soonest retry, requeueing a failed one.
pub(super) fn fold_serving_write(
    retry: &mut Option<Duration>,
    written: Result<Option<Duration>, OperatorError>,
    network_name: &str,
    gw_ref: &GatewayRef,
) {
    let next = written.unwrap_or_else(|error| {
        tracing::warn!(network = network_name, gateway = %gw_ref.name, %error, "serving config apply failed");
        Some(SERVING_RETRY_REQUEUE)
    });
    *retry = retry.iter().copied().chain(next).min();
}

/// Apply the serving config `ConfigMap` when changed, returning when to retry a deferred write.
pub(super) async fn apply_serving_config(
    overlay: &routing_overlay::RoutingOverlay,
    source: &ServingSource<'_>,
    network_name: &str,
    target: ServingTarget<'_>,
    client: &Client,
) -> Result<Option<Duration>, OperatorError> {
    let ServingTarget {
        gw_ref,
        hops,
        dials,
        bootstrap,
    } = target;
    serving_config::warn_refused_sites(overlay, network_name, source.refused);
    let config = render_serving_config(overlay, source, gw_ref, hops)?;
    let text = serving_config::to_text(&config).map_err(OperatorError::Json)?;
    let dial = serving_config::to_text(&serving_config::render_dials(&config, dials)).map_err(OperatorError::Json)?;
    let name = serving_config::configmap_name(network_name, &gw_ref.name);
    let api: Api<ConfigMap> = Api::namespaced(client.clone(), &gw_ref.namespace);
    let existing = api.get_opt(&name).await?;
    let data = existing.as_ref().and_then(|cm| cm.data.as_ref());
    // One decision for both keys, so a dial change alone is written too.
    let stored = data
        .and_then(|data| data.get(serving_config::SERVING_CONFIG_KEY))
        .map(|stored_text| {
            let stored_dial = data.and_then(|data| data.get(serving_config::DIAL_KEY));
            format!("{stored_text}\0{}", stored_dial.map_or("", String::as_str))
        });
    let stored = stored.as_deref();
    let desired = format!("{text}\0{dial}");
    let key = format!("{}/{name}", gw_ref.namespace);
    let now = Instant::now();
    // The provider file may have created the ConfigMap, so only a stored serving config holds.
    let decision = if bootstrap && stored.is_some() {
        WriteDecision::Unchanged
    } else if overlay.candidates.is_empty() {
        serving_config::decide_empty_withdrawal(stored, &desired)
    } else {
        serving_config::decide_write(stored, &desired, source.gate.last(&key), now)
    };
    match decision {
        WriteDecision::Unchanged => return Ok(None),
        WriteDecision::Deferred(wait) => return Ok(Some(wait)),
        WriteDecision::Write => {},
    }
    let cm = serving_config::build_configmap(&text, &dial, network_name, &gw_ref.name, &gw_ref.namespace);
    api.patch(&name, &PatchParams::apply(FIELD_MANAGER).force(), &Patch::Apply(&cm))
        .await?;
    source.gate.record(&key, now);
    info!(cm_name = %name, digest = %serving_config::digest(&text), "applied grid serving config");
    Ok(None)
}

/// Find the last successfully distributed overlay status for a gateway.
pub(super) fn find_prior_overlay<'net>(
    network: &'net GridNetwork,
    gw_ref: &GatewayRef,
) -> Option<&'net OverlayRevisionStatus> {
    network.status.as_ref().and_then(|status| {
        status
            .routing_map_status
            .iter()
            .find(|e| e.gateway_name == gw_ref.name && e.namespace == gw_ref.namespace)
            .filter(|e| !e.distributed_revision.is_empty())
    })
}

/// Keep each prior `rendered_at` when only timestamps changed, so a status write never retriggers reconcile.
pub(super) fn keep_rendered_at(
    current: Option<&GridNetworkStatus>,
    desired: Vec<OverlayRevisionStatus>,
) -> Vec<OverlayRevisionStatus> {
    let prior = current.map_or(&[][..], |status| status.routing_map_status.as_slice());
    desired
        .into_iter()
        .map(|mut entry| {
            if let Some(p) = prior
                .iter()
                .find(|p| p.gateway_name == entry.gateway_name && p.namespace == entry.namespace)
                && same_rendered_content(p, &entry)
            {
                entry.rendered_at.clone_from(&p.rendered_at);
            }
            entry
        })
        .collect()
}

/// Keep last applied consumer status for gateways whose empty candidate set
/// deliberately retained their previous working config.
pub(super) fn keep_consumer_config_status_at(
    network: &GridNetwork,
    desired: &[ConsumerConfigStatus],
) -> Vec<ConsumerConfigStatus> {
    let prior = network
        .status
        .as_ref()
        .map_or(&[][..], |status| status.praxis_config_status.as_slice());
    let mut kept = Vec::new();
    for gw_ref in &network.spec.consumer_gateways {
        let Some(cc) = gw_ref.praxis_config.as_ref() else {
            continue;
        };
        if !cc.generate {
            kept.push(consumer_config_status_disabled(
                gw_ref,
                cc,
                network.metadata.generation.unwrap_or(0),
            ));
            continue;
        }
        if let Some(status) = desired
            .iter()
            .find(|status| status.gateway_name == gw_ref.name && status.namespace == gw_ref.namespace)
            .or_else(|| {
                prior.iter().find(|status| {
                    status.gateway_name == gw_ref.name
                        && status.namespace == gw_ref.namespace
                        && status.phase != ConsumerConfigPhase::Disabled
                })
            })
        {
            kept.push(status.clone());
        }
    }
    kept
}

/// Keep the last requirements/readiness evidence while an empty overlay
/// intentionally retains the corresponding last working consumer config.
pub(super) fn keep_mount_reconciliation_status_at(
    network: &GridNetwork,
    desired: &[MountReconciliationStatus],
) -> Vec<MountReconciliationStatus> {
    let prior = network
        .status
        .as_ref()
        .map_or(&[][..], |status| status.mount_reconciliation_status.as_slice());
    let mut kept = Vec::new();
    for gw_ref in &network.spec.consumer_gateways {
        let Some(cc) = gw_ref.praxis_config.as_ref().filter(|cc| cc.generate) else {
            continue;
        };
        let expected_deployment = cc
            .mount_reconciliation
            .as_ref()
            .filter(|mounts| mounts.enabled)
            .and_then(|mounts| mounts.deployment_name.as_deref());
        if let Some(status) = desired
            .iter()
            .find(|status| status.gateway_name == gw_ref.name && status.namespace == gw_ref.namespace)
            .or_else(|| {
                prior.iter().find(|status| {
                    status.gateway_name == gw_ref.name
                        && status.namespace == gw_ref.namespace
                        && status.deployment_name.as_deref() == expected_deployment
                })
            })
        {
            kept.push(status.clone());
        }
    }
    kept
}

/// Whether two entries differ at most in `rendered_at` and `observed_generation`.
pub(super) fn same_rendered_content(prior: &OverlayRevisionStatus, desired: &OverlayRevisionStatus) -> bool {
    let normalized = OverlayRevisionStatus {
        rendered_at: desired.rendered_at.clone(),
        observed_generation: desired.observed_generation,
        ..prior.clone()
    };
    normalized == *desired
}

/// Resolve rendered-side evidence from render result, prior status, or defaults.
pub(super) fn resolve_overlay_evidence(
    render: Option<&OverlayRenderResult>,
    prior: Option<&OverlayRevisionStatus>,
    fallback_cm_name: String,
) -> OverlayRevisionStatus {
    let r = |rf: fn(&OverlayRenderResult) -> &str, pf: fn(&OverlayRevisionStatus) -> &str| {
        render.map_or_else(
            || prior.map_or_else(String::new, |p| pf(p).to_owned()),
            |v| rf(v).to_owned(),
        )
    };
    OverlayRevisionStatus {
        gateway_name: String::new(),
        namespace: String::new(),
        config_map_name: render
            .map(|v| v.config_map_name.clone())
            .or_else(|| prior.map(|p| p.config_map_name.clone()))
            .unwrap_or(fallback_cm_name),
        schema_version: r(|v| &v.schema_version, |p| &p.schema_version),
        rendered_revision: r(|v| &v.revision_hex, |p| &p.rendered_revision),
        distributed_revision: prior.map_or_else(String::new, |p| p.distributed_revision.clone()),
        content_digest: r(|v| &v.revision_hex, |p| &p.content_digest),
        config_map_resource_version: prior.map_or_else(String::new, |p| p.config_map_resource_version.clone()),
        rendered_at: r(|v| &v.rendered_at, |p| &p.rendered_at),
        candidate_count: render.map_or_else(|| prior.map_or(0, |p| p.candidate_count), |v| v.candidate_count),
        phase: OverlayPhase::default(),
        reason: String::new(),
        message: String::new(),
        observed_generation: 0,
    }
}

/// Build status for a failed overlay update without discarding evidence of
/// the last successfully distributed revision.
///
/// When `render` is `Some`, rendered-side fields (revision, digest,
/// timestamp, count) reflect the new render; distributed-side fields are
/// taken from any prior successful distribution. When `render` is `None`
/// (render failure), all evidence is taken from the prior status.
#[expect(
    clippy::too_many_arguments,
    reason = "failure context requires render result, reason, and message alongside lookup params"
)]
pub(super) fn retained_overlay_status(
    network: &GridNetwork,
    gw_ref: &GatewayRef,
    observed_generation: i64,
    render: Option<&OverlayRenderResult>,
    reason: &str,
    failure_message: &str,
) -> OverlayRevisionStatus {
    let prior = find_prior_overlay(network, gw_ref);
    let has_prior = prior.is_some();
    // A retained status keeps the previous distributed revision. Preserve the
    // regional-policy no-route marker while that authoritative empty revision
    // remains the serving revision, so a later successful distribution can
    // emit the corresponding recovery Event.
    let retains_regional_policy_no_route = prior.is_some_and(|entry| {
        entry.reason == REGIONAL_POLICY_NO_ELIGIBLE_CANDIDATES_REASON
            && matches!(entry.phase, OverlayPhase::Distributed | OverlayPhase::Retained)
    });
    let fallback_cm =
        routing_overlay::overlay_configmap_name(network.metadata.name.as_deref().unwrap_or("unknown"), &gw_ref.name);
    let mut status = resolve_overlay_evidence(render, prior, fallback_cm);
    status.gateway_name.clone_from(&gw_ref.name);
    status.namespace.clone_from(&gw_ref.namespace);
    status.observed_generation = observed_generation;
    if retains_regional_policy_no_route {
        REGIONAL_POLICY_NO_ELIGIBLE_CANDIDATES_REASON.clone_into(&mut status.reason);
    } else {
        reason.clone_into(&mut status.reason);
    }
    status.phase = if has_prior {
        OverlayPhase::Retained
    } else {
        OverlayPhase::Error
    };
    status.message = if retains_regional_policy_no_route {
        format!("{failure_message}; authoritative regional-policy no-route revision retained")
    } else if has_prior {
        format!("{failure_message}; previous valid overlay retained")
    } else {
        format!("{failure_message}; no valid overlay has been distributed")
    };
    status
}

/// List all [`InferenceProvider`] resources cluster-wide.
pub(super) async fn list_all_inference_providers(client: &Client) -> Result<Vec<InferenceProvider>, OperatorError> {
    let api: Api<InferenceProvider> = Api::all(client.clone());
    let list = api.list(&ListParams::default()).await?;
    Ok(list.items)
}

/// List all [`AgentToolProvider`] resources cluster-wide.
pub(super) async fn list_all_agent_tool_providers(client: &Client) -> Result<Vec<AgentToolProvider>, OperatorError> {
    let api: Api<AgentToolProvider> = Api::all(client.clone());
    let list = api.list(&ListParams::default()).await?;
    Ok(list.items)
}

/// List all [`GridSite`] resources cluster-wide.
///
/// [`GridSite`]: crate::crd::grid_site::GridSite
pub(super) async fn list_all_grid_sites(client: &Client) -> Result<Vec<GridSite>, OperatorError> {
    let api: Api<GridSite> = Api::all(client.clone());
    let list = api.list(&ListParams::default()).await?;
    Ok(list.items)
}

/// Outcome of rendering and optionally reconciling a consumer gateway.
pub(super) struct ConsumerApplyOutcome {
    /// Whether the generated Praxis `ConfigMap` was applied in this pass.
    pub(super) config_applied: bool,
    /// Mount lifecycle status when explicit Deployment delegation is enabled.
    pub(super) mount_status: Option<MountReconciliationStatus>,
}

/// Annotation domain the operator writes, the same as the CRD group.
pub(super) const ANNOTATION_DOMAIN: &str = "grid.praxis.fast/";
/// Earlier annotation domain, read as an alias of [`ANNOTATION_DOMAIN`] and never written.
pub(super) const LEGACY_ANNOTATION_DOMAIN: &str = "grid.praxis-proxy.io/";
/// Explicit opt-in annotation required on a delegated Deployment.
pub(super) const MOUNT_OPT_IN_ANNOTATION: &str = "grid.praxis.fast/mount-reconciliation";
/// `GridNetwork` identity annotation required on a delegated Deployment.
pub(super) const MOUNT_NETWORK_ANNOTATION: &str = "grid.praxis.fast/network";
/// `GatewayRef` identity annotation required on a delegated Deployment.
pub(super) const MOUNT_GATEWAY_ANNOTATION: &str = "grid.praxis.fast/gateway";
/// Chart marker for the Grid-serving TLS projection that remains Helm-owned.
pub(super) const GRID_SERVING_TLS_ANNOTATION: &str = "grid.praxis.fast/grid-serving-tls";
/// Fixed path read by the Grid-serving peer pollers.
pub(super) const GRID_SERVING_TLS_MOUNT_PATH: &str = "/etc/praxis/tls";
/// Annotation recording the volume names currently owned by Grid.
pub(super) const OWNED_MOUNTS_ANNOTATION: &str = "grid.praxis.fast/owned-mounts";
/// Pod-template annotation recording the desired mount-requirement revision.
pub(super) const MOUNT_REVISION_ANNOTATION: &str = "grid.praxis.fast/mount-revision";
/// Pod-template annotation recording the rendered Praxis config revision.
pub(super) const CONFIG_REVISION_ANNOTATION: &str = "grid.praxis.fast/config-revision";
/// Pod-template annotation recording the hashed Secret revision.
pub(super) const SECRET_REVISION_ANNOTATION: &str = "grid.praxis.fast/secret-revision";
/// Deployment annotation recording Secret resource versions, without Secret data.
pub(super) const SECRET_RESOURCE_VERSIONS_ANNOTATION: &str = "grid.praxis.fast/secret-resource-versions";
/// Reserved prefix for projected volume names owned by Grid.
pub(super) const GRID_MOUNT_PREFIX: &str = "grid-mount-";

/// The [`LEGACY_ANNOTATION_DOMAIN`] alias of a Grid annotation key.
pub(super) fn legacy_annotation_key(key: &str) -> Option<String> {
    key.strip_prefix(ANNOTATION_DOMAIN)
        .map(|name| format!("{LEGACY_ANNOTATION_DOMAIN}{name}"))
}

/// Read a Grid annotation, falling back to its [`LEGACY_ANNOTATION_DOMAIN`] alias.
///
/// The `grid.praxis.fast` key wins when both are present.
pub(super) fn grid_annotation<'annotations>(
    annotations: &'annotations BTreeMap<String, String>,
    key: &str,
) -> Option<&'annotations String> {
    annotations
        .get(key)
        .or_else(|| annotations.get(&legacy_annotation_key(key)?))
}

/// Add a null for the legacy alias of each Grid annotation in a patch.
///
/// A strategic merge patch that writes a `grid.praxis.fast` annotation then
/// also drops the `grid.praxis-proxy.io` key the operator wrote before, so the
/// object keeps one copy of the state. Annotations the operator only reads and
/// never writes — such as [`GRID_SERVING_TLS_ANNOTATION`], which is set by the
/// Helm chart — are not in the patch and so their legacy aliases are not cleaned
/// by this function.
pub(super) fn drop_legacy_annotation_aliases(annotations: &Value) -> Value {
    let Some(entries) = annotations.as_object() else {
        return annotations.clone();
    };
    let mut patched = entries.clone();
    for key in entries.keys() {
        if let Some(legacy) = legacy_annotation_key(key) {
            patched.insert(legacy, Value::Null);
        }
    }
    Value::Object(patched)
}

/// The 503 config a delegated gateway's first pod starts on.
pub(super) fn bootstrap_config_map(
    name: &str,
    cc: &ConsumerConfig,
    network_name: &str,
    gw_ref: &GatewayRef,
) -> ConfigMap {
    consumer_config::build_consumer_config_map(
        &consumer_config::bootstrap_praxis_config(cc.listener_port),
        name,
        &gw_ref.namespace,
        network_name,
        &gw_ref.name,
    )
}

/// Create the bootstrap config, keeping one another writer created first.
pub(super) async fn create_bootstrap_config(
    api: &Api<ConfigMap>,
    name: &str,
    cc: &ConsumerConfig,
    network_name: &str,
    gw_ref: &GatewayRef,
) -> Result<(), OperatorError> {
    match api
        .create(
            &kube::api::PostParams::default(),
            &bootstrap_config_map(name, cc, network_name, gw_ref),
        )
        .await
    {
        Ok(_) => info!(config_map = %name, "bootstrapped the gateway's first Praxis config"),
        Err(kube::Error::Api(response)) if response.code == 409 => {},
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

/// Replace a bootstrap left in the chart's own slot after the first flip, so a revert to that
/// slot serves `config_yaml` rather than 503.
pub(super) async fn retire_bootstrap_slot(
    api: &Api<ConfigMap>,
    cc: &ConsumerConfig,
    config_yaml: &str,
    network_name: &str,
    gw_ref: &GatewayRef,
) -> Result<(), OperatorError> {
    let base = &cc.config_map_name;
    let bootstrap = bootstrap_config_map(base, cc, network_name, gw_ref);
    if api
        .get_opt(base)
        .await?
        .is_some_and(|current| current.data == bootstrap.data)
    {
        let cm = consumer_config::build_consumer_config_map(
            config_yaml,
            base,
            &gw_ref.namespace,
            network_name,
            &gw_ref.name,
        );
        api.patch(base, &PatchParams::apply(FIELD_MANAGER).force(), &Patch::Apply(&cm))
            .await?;
        info!(config_map = %base, "replaced the retired bootstrap Praxis config");
    }
    Ok(())
}

/// A second, bounded config slot lets old and new Pod revisions retain their matching files.
pub(super) fn alternate_consumer_config_map_name(base: &str) -> String {
    let digest = gateway_mounts::config_revision(base);
    format!("grid-consumer-config-{}", digest.chars().take(16).collect::<String>())
}

/// Reuse only a config slot that the completed Deployment rollout no longer mounts.
pub(super) fn inactive_consumer_config_map_name(base: &str, active: &str) -> String {
    if active == base {
        alternate_consumer_config_map_name(base)
    } else {
        base.to_owned()
    }
}

/// Render Praxis config and requirements, optionally reconciling a delegated gateway.
#[expect(
    clippy::too_many_arguments,
    reason = "the exact GridNetwork/gateway inputs define this immutable render"
)]
#[expect(
    clippy::large_stack_frames,
    reason = "render result crosses the optional delegated async boundary"
)]
pub(super) async fn apply_consumer_config_for_gateway(
    overlay: &routing_overlay::RoutingOverlay,
    network_name: &str,
    gw_ref: &GatewayRef,
    cc: &ConsumerConfig,
    cluster_endpoints: &[ClusterEndpointConfig],
    tls: &crate::crd::grid_network::TlsConfig,
    observed_generation: i64,
    client: &Client,
) -> Result<ConsumerApplyOutcome, OperatorError> {
    let rendered = consumer_config::render_consumer_config_with_projected(
        overlay,
        &cc.credential_mount_path,
        cluster_endpoints,
        &cc.tls_cert_mount_path,
        cc.listener_port,
        tls,
        &gw_ref.name,
        &gw_ref.namespace,
        cc.telemetry.as_ref(),
        cc.enable_projected_credentials,
        cc.mount_reconciliation.as_ref().is_some_and(|mounts| mounts.enabled),
        cc.site_router,
        cc.sovereignty.as_ref(),
    )?;
    if let Some(mounts) = cc.mount_reconciliation.as_ref().filter(|mounts| mounts.enabled) {
        let mut attempts = 0;
        let (status, config_applied) = loop {
            let result = Box::pin(reconcile_delegated_gateway(
                &rendered,
                network_name,
                gw_ref,
                cc,
                mounts,
                tls,
                observed_generation,
                client,
            ))
            .await;
            if result.as_ref().is_err_and(OperatorError::is_conflict) && attempts < 2 {
                attempts += 1;
                continue;
            }
            break result?;
        };
        return Ok(ConsumerApplyOutcome {
            config_applied,
            mount_status: Some(status),
        });
    }

    let requirements = mount_requirements_document(&rendered, network_name, gw_ref);
    let requirements_revision = gateway_mounts::requirements_revision(&requirements)?;
    apply_mount_requirements_document(&requirements, network_name, gw_ref, cc, client).await?;
    apply_consumer_config_map(&rendered.config_yaml, network_name, gw_ref, cc, client).await?;
    Ok(ConsumerApplyOutcome {
        config_applied: true,
        mount_status: Some(requirements_rendered_status(
            gw_ref,
            requirements_revision,
            observed_generation,
        )),
    })
}

/// Assemble the identity and reference-only input for projected mounts.
pub(super) fn mount_requirements_document(
    rendered: &consumer_config::ConsumerRenderResult,
    network_name: &str,
    gw_ref: &GatewayRef,
) -> consumer_config::MountRequirementsDocument {
    consumer_config::MountRequirementsDocument {
        schema_version: "v1".to_owned(),
        network: network_name.to_owned(),
        gateway: consumer_config::RequirementGateway {
            name: gw_ref.name.clone(),
            namespace: gw_ref.namespace.clone(),
        },
        requirements: rendered.requirements.clone(),
    }
}

/// Add the chart-owned Grid-serving TLS projection to delegated requirements.
///
/// The chart keeps this projection when `gridServing` is enabled. Recording its
/// references still validates the files and Secret revisions, while the
/// `GridServingTls` purpose prevents the operator from claiming the chart mount.
#[expect(
    clippy::too_many_arguments,
    reason = "the helper combines one render with its exact owner configuration"
)]
pub(super) fn delegated_mount_requirements_document(
    rendered: &consumer_config::ConsumerRenderResult,
    network_name: &str,
    gw_ref: &GatewayRef,
    cc: &ConsumerConfig,
    tls: &crate::crd::grid_network::TlsConfig,
    chart_managed_serving_tls: bool,
) -> Result<consumer_config::MountRequirementsDocument, OperatorError> {
    let mut document = mount_requirements_document(rendered, network_name, gw_ref);
    if !chart_managed_serving_tls {
        return Ok(document);
    }
    if cc.tls_cert_mount_path != GRID_SERVING_TLS_MOUNT_PATH {
        return Err(mount_failure(
            "GridServingTlsPathMismatch",
            format!("gridServing requires praxisConfig.tlsCertMountPath={GRID_SERVING_TLS_MOUNT_PATH:?}"),
        )
        .into());
    }
    let ca_ref = tls.ca_secret_ref.as_ref().ok_or_else(|| {
        mount_failure(
            "GridServingTlsReferenceMissing",
            "Grid serving requires tls.caSecretRef",
        )
    })?;
    let site_ref = tls.site_secret_ref.as_ref().ok_or_else(|| {
        mount_failure(
            "GridServingTlsReferenceMissing",
            "Grid serving requires tls.siteSecretRef",
        )
    })?;

    for requirement in &mut document.requirements {
        if matches!(
            requirement.purpose,
            consumer_config::MountPurpose::GridPeerCa | consumer_config::MountPurpose::GridSiteIdentity
        ) {
            requirement.purpose = consumer_config::MountPurpose::GridServingTls;
        }
    }
    add_chart_serving_tls_item(&mut document, gw_ref, &ca_ref.namespace, &ca_ref.name, "ca.crt");
    for key in ["tls.crt", "tls.key"] {
        add_chart_serving_tls_item(&mut document, gw_ref, &site_ref.namespace, &site_ref.name, key);
    }
    for requirement in &mut document.requirements {
        requirement.items.sort();
        requirement.items.dedup();
    }
    document.requirements.sort_by(|left, right| {
        (
            &left.purpose,
            &left.final_hop,
            &left.secret.namespace,
            &left.secret.name,
        )
            .cmp(&(
                &right.purpose,
                &right.final_hop,
                &right.secret.namespace,
                &right.secret.name,
            ))
    });
    Ok(document)
}

/// Merge one chart-owned serving TLS key into the stable requirements list.
pub(super) fn add_chart_serving_tls_item(
    document: &mut consumer_config::MountRequirementsDocument,
    gw_ref: &GatewayRef,
    namespace: &str,
    name: &str,
    key: &str,
) {
    let item = consumer_config::RequirementItem {
        key: key.to_owned(),
        path: format!("{GRID_SERVING_TLS_MOUNT_PATH}/{key}"),
    };
    if let Some(requirement) = document.requirements.iter_mut().find(|requirement| {
        requirement.purpose == consumer_config::MountPurpose::GridServingTls
            && requirement.secret.namespace == namespace
            && requirement.secret.name == name
    }) {
        if !requirement.items.contains(&item) {
            requirement.items.push(item);
        }
        return;
    }
    document.requirements.push(consumer_config::MountRequirement {
        purpose: consumer_config::MountPurpose::GridServingTls,
        final_hop: gw_ref.name.clone(),
        secret: consumer_config::RequirementSecret {
            namespace: namespace.to_owned(),
            name: name.to_owned(),
        },
        items: vec![item],
    });
}

/// Confirm that the chart's read-only TLS mount supplies each serving file.
pub(super) fn validate_chart_managed_serving_tls(
    requirements: &consumer_config::MountRequirementsDocument,
    deployment: &Deployment,
    delegation: &MountReconciliation,
) -> Result<(), OperatorError> {
    let template = deployment
        .spec
        .as_ref()
        .and_then(|spec| spec.template.spec.as_ref())
        .ok_or_else(|| mount_failure("DeploymentInvalid", "the delegated Deployment has no pod spec"))?;
    let container = template
        .containers
        .iter()
        .find(|container| container.name == delegation.container_name)
        .ok_or_else(|| mount_failure("ContainerMissing", "the named Praxis container is absent"))?;
    let volumes = template.volumes.as_deref().unwrap_or_default();
    let mounts = container.volume_mounts.as_deref().unwrap_or_default();

    for requirement in requirements
        .requirements
        .iter()
        .filter(|requirement| requirement.purpose == consumer_config::MountPurpose::GridServingTls)
    {
        for item in &requirement.items {
            let path = Path::new(&item.path);
            let parent = path.parent().and_then(Path::to_str).unwrap_or_default();
            let relative = path
                .strip_prefix(parent)
                .ok()
                .and_then(Path::to_str)
                .unwrap_or_default();
            let mount = mounts
                .iter()
                .find(|mount| mount.mount_path == parent && mount.read_only == Some(true));
            let supplied = mount
                .and_then(|mount| volumes.iter().find(|volume| volume.name == mount.name))
                .and_then(|volume| serde_json::to_value(volume).ok())
                .is_some_and(|volume| {
                    volume_projects_secret_key(&volume, &requirement.secret.name, &item.key, relative)
                });
            if parent != GRID_SERVING_TLS_MOUNT_PATH || !supplied {
                return Err(mount_failure(
                    "ChartTlsMountMissing",
                    format!(
                        "the chart-managed TLS mount does not provide {}/{} at {:?}",
                        requirement.secret.name, item.key, item.path
                    ),
                )
                .into());
            }
        }
    }
    Ok(())
}

/// Check a serialized Secret or projected volume for one key-to-file mapping.
pub(super) fn volume_projects_secret_key(volume: &Value, secret_name: &str, key: &str, path: &str) -> bool {
    let matches_source = |source: &Value, name_field: &str| {
        if source.get(name_field).and_then(Value::as_str) != Some(secret_name) {
            return false;
        }
        let Some(items) = source.get("items").and_then(Value::as_array) else {
            return path == key;
        };
        items.iter().any(|item| {
            item.get("key").and_then(Value::as_str) == Some(key)
                && item.get("path").and_then(Value::as_str) == Some(path)
        })
    };

    if volume
        .get("secret")
        .is_some_and(|source| matches_source(source, "secretName"))
    {
        return true;
    }
    volume
        .pointer("/projected/sources")
        .and_then(Value::as_array)
        .is_some_and(|sources| {
            sources
                .iter()
                .filter_map(|source| source.get("secret"))
                .any(|source| matches_source(source, "name"))
        })
}

/// Publish the reference-only requirements document as a `ConfigMap`.
pub(super) async fn apply_mount_requirements_document(
    requirements: &consumer_config::MountRequirementsDocument,
    network_name: &str,
    gw_ref: &GatewayRef,
    cc: &ConsumerConfig,
    client: &Client,
) -> Result<(), OperatorError> {
    let requirements_config_map_name = gateway_mounts::requirements_config_map_name(&cc.config_map_name);
    let config_map = consumer_config::build_mount_requirements_config_map(
        requirements,
        &requirements_config_map_name,
        &gw_ref.namespace,
        network_name,
        &gw_ref.name,
    )?;
    let config_maps: Api<ConfigMap> = Api::namespaced(client.clone(), &gw_ref.namespace);
    config_maps
        .patch(
            &requirements_config_map_name,
            &PatchParams::apply(FIELD_MANAGER),
            &Patch::Apply(&config_map),
        )
        .await
        .map_err(|_error| {
            mount_failure(
                "RequirementsApplyFailed",
                "could not apply the reference-only requirements ConfigMap",
            )
        })?;
    Ok(())
}

/// Build status for requirements published without Deployment delegation.
pub(super) fn requirements_rendered_status(
    gw_ref: &GatewayRef,
    requirements_revision: String,
    observed_generation: i64,
) -> MountReconciliationStatus {
    MountReconciliationStatus {
        gateway_name: gw_ref.name.clone(),
        namespace: gw_ref.namespace.clone(),
        deployment_name: None,
        phase: MountReconciliationPhase::RequirementsRendered,
        requirements_revision,
        applied_revision: String::new(),
        reason: String::new(),
        message: "reference-only mount requirements were published; Deployment remains owner-managed".to_owned(),
        observed_generation,
        deployment_generation: 0,
    }
}

/// Apply the operator-owned Praxis config `ConfigMap` after mounts are staged.
pub(super) async fn apply_consumer_config_map(
    config_yaml: &str,
    network_name: &str,
    gw_ref: &GatewayRef,
    cc: &ConsumerConfig,
    client: &Client,
) -> Result<(), OperatorError> {
    apply_consumer_config_map_named(config_yaml, network_name, gw_ref, &cc.config_map_name, client).await
}

/// Publish a config into a selected slot before switching the delegated Pod template to it.
pub(super) async fn apply_consumer_config_map_named(
    config_yaml: &str,
    network_name: &str,
    gw_ref: &GatewayRef,
    config_map_name: &str,
    client: &Client,
) -> Result<(), OperatorError> {
    let cm = consumer_config::build_consumer_config_map(
        config_yaml,
        config_map_name,
        &gw_ref.namespace,
        network_name,
        &gw_ref.name,
    );
    let api: Api<ConfigMap> = Api::namespaced(client.clone(), &gw_ref.namespace);
    if Box::pin(config_map_current(&api, config_map_name, &cm)).await? {
        return Ok(());
    }
    api.patch(
        config_map_name,
        &PatchParams::apply(FIELD_MANAGER).force(),
        &Patch::Apply(&cm),
    )
    .await?;
    info!(
        config_map = %config_map_name,
        namespace = %gw_ref.namespace,
        "applied consumer Praxis config ConfigMap"
    );
    Ok(())
}

/// Whether `name` already holds `desired`'s data, so applying it would change nothing.
pub(super) async fn config_map_current(
    api: &Api<ConfigMap>,
    name: &str,
    desired: &ConfigMap,
) -> Result<bool, OperatorError> {
    let current = api
        .get_opt(name)
        .await?
        .is_some_and(|current| current.data == desired.data);
    if current {
        tracing::debug!(config_map = %name, "consumer Praxis config unchanged");
    }
    Ok(current)
}

/// Keep a strategic patch tied to the Deployment version used to compute mount ownership.
pub(super) fn guarded_deployment_patch(mut patch: Value, deployment: &Deployment) -> Result<Value, OperatorError> {
    let version = deployment
        .metadata
        .resource_version
        .as_deref()
        .ok_or_else(|| mount_failure("DeploymentInvalid", "the delegated Deployment has no resourceVersion"))?;
    let metadata = patch
        .get_mut("metadata")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| mount_failure("DeploymentInvalid", "the Deployment patch has no metadata"))?;
    metadata.insert("resourceVersion".to_owned(), json!(version));
    Ok(patch)
}

/// Map an apiserver error on the delegated Deployment to what it means for the mount status.
///
/// A conflict stays a kube error so the caller re-reads and retries. A 403 preserves the
/// apiserver refusal so authorization and admission denials remain distinguishable.
/// Anything else is `fallback`.
pub(super) fn delegated_deployment_failure(
    error: kube::Error,
    verb: &'static str,
    fallback: crate::error::GatewayMountFailure,
) -> OperatorError {
    if matches!(&error, kube::Error::Api(status) if status.code == 409) {
        return error.into();
    }
    if matches!(&error, kube::Error::Api(status) if status.code == 403) {
        return mount_failure(
            "DeploymentForbidden",
            format!(
                "the apiserver refused {verb} on the delegated Deployment: {error}. Inspect the refusal for \
                 authorization or admission-policy denial. If RBAC denied access, verify the operator's \
                 ServiceAccount has get and patch on that one Deployment (the praxis-gateway chart renders \
                 the Role when mountReconciliation is enabled; otherwise create one in the gateway namespace), \
                 and check that deploymentName is included in the name-restricted grant"
            ),
        )
        .into();
    }
    fallback.into()
}

/// Preserve conflict errors so the caller can retry from a fresh Deployment read.
pub(super) async fn patch_delegated_deployment(
    deployments: &Api<Deployment>,
    name: &str,
    deployment: &Deployment,
    patch: Value,
    failure_message: &'static str,
) -> Result<(), OperatorError> {
    let patch = guarded_deployment_patch(patch, deployment)?;
    deployments
        .patch(name, &PatchParams::default(), &Patch::Strategic(patch))
        .await
        .map(drop)
        .map_err(|error| {
            delegated_deployment_failure(error, "patch", mount_failure("DeploymentPatchFailed", failure_message))
        })
}

/// Switch config source, Secret projections, and their revisions in one Pod-template update.
#[expect(
    clippy::too_many_arguments,
    reason = "the staged patch keeps config, mounts, and revisions in one write"
)]
pub(super) fn staged_config_mount_patch(
    mut volume_mutations: Vec<Value>,
    mount_additions: &[Value],
    config_volume_name: &str,
    next_config_name: &str,
    container_name: &str,
    deployment_annotations: &Value,
    template_annotations: &Value,
) -> Value {
    volume_mutations.push(json!({"name": config_volume_name, "configMap": {"name": next_config_name}}));
    let mut pod_spec_patch = serde_json::Map::new();
    pod_spec_patch.insert("volumes".to_owned(), Value::Array(volume_mutations));
    if !mount_additions.is_empty() {
        pod_spec_patch.insert(
            "containers".to_owned(),
            json!([{"name": container_name, "volumeMounts": mount_additions}]),
        );
    }
    json!({
        "metadata": {"annotations": drop_legacy_annotation_aliases(deployment_annotations)},
        "spec": {"template": {
            "metadata": {"annotations": drop_legacy_annotation_aliases(template_annotations)},
            "spec": pod_spec_patch
        }}
    })
}

/// Validate and reconcile one explicitly delegated gateway Deployment.
#[expect(
    clippy::too_many_lines,
    reason = "the ordered mount, config, rollout, and prune steps are one lifecycle state machine"
)]
#[expect(
    clippy::large_stack_frames,
    reason = "Kubernetes Deployment state and strategic patch payloads cross async API calls"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "the lifecycle uses exact render, ownership, rollout, and API inputs"
)]
pub(super) async fn reconcile_delegated_gateway(
    rendered: &consumer_config::ConsumerRenderResult,
    network_name: &str,
    gw_ref: &GatewayRef,
    cc: &ConsumerConfig,
    delegation: &MountReconciliation,
    tls: &crate::crd::grid_network::TlsConfig,
    observed_generation: i64,
    client: &Client,
) -> Result<(MountReconciliationStatus, bool), OperatorError> {
    let Some(deployment_name) = delegation
        .deployment_name
        .as_deref()
        .filter(|name| !name.trim().is_empty())
    else {
        return Err(mount_failure(
            "InvalidDelegation",
            "deploymentName is required when mount reconciliation is enabled",
        )
        .into());
    };
    if delegation.container_name.trim().is_empty() {
        return Err(mount_failure(
            "InvalidDelegation",
            "containerName is required when mount reconciliation is enabled",
        )
        .into());
    }
    let deployments: Api<Deployment> = Api::namespaced(client.clone(), &gw_ref.namespace);
    let deployment = deployments
        .get_opt(deployment_name)
        .await
        .map_err(|error| {
            let fallback = mount_failure(
                "DeploymentReadFailed",
                format!("could not read the delegated Deployment: {error}"),
            );
            delegated_deployment_failure(error, "get", fallback)
        })?
        .ok_or_else(|| mount_failure("DeploymentMissing", "the delegated Deployment does not exist"))?;
    let chart_managed_serving_tls =
        validate_deployment_delegation(&deployment, network_name, gw_ref, delegation, &cc.config_map_name)?;
    let requirements =
        delegated_mount_requirements_document(rendered, network_name, gw_ref, cc, tls, chart_managed_serving_tls)?;
    let requirements_revision = gateway_mounts::requirements_revision(&requirements)?;
    let resource_versions = validate_required_secrets(&requirements, &gw_ref.namespace, client).await?;
    if chart_managed_serving_tls {
        validate_chart_managed_serving_tls(&requirements, &deployment, delegation)?;
    }
    apply_mount_requirements_document(&requirements, network_name, gw_ref, cc, client).await?;
    let secret_revision = gateway_mounts::secret_revision(&resource_versions)?;
    let desired_mounts = gateway_mounts::desired_mounts(&requirements)?;
    let pod_template = deployment
        .spec
        .as_ref()
        .map(|spec| &spec.template)
        .ok_or_else(|| mount_failure("DeploymentInvalid", "the delegated Deployment has no pod template"))?;
    let template = pod_template
        .spec
        .as_ref()
        .ok_or_else(|| mount_failure("DeploymentInvalid", "the delegated Deployment has no pod spec"))?;
    let target_container = template
        .containers
        .iter()
        .find(|container| container.name == delegation.container_name)
        .ok_or_else(|| mount_failure("ContainerMissing", "the named Praxis container is absent"))?;
    let volumes = template.volumes.as_deref().unwrap_or_default();
    let target_mounts = target_container.volume_mounts.as_deref().unwrap_or_default();
    let config_volume_name = target_mounts
        .iter()
        .find(|mount| mount.mount_path == "/etc/praxis")
        .map(|mount| mount.name.as_str())
        .ok_or_else(|| mount_failure("ConfigSourceMismatch", "the Praxis config mount is absent"))?;
    let active_config_name = volumes
        .iter()
        .find(|volume| volume.name == config_volume_name)
        .and_then(|volume| volume.config_map.as_ref())
        .map(|source| source.name.as_str())
        .ok_or_else(|| mount_failure("ConfigSourceMismatch", "the Praxis config source is absent"))?;
    let mut owned_mounts = read_owned_mounts(&deployment)?;
    let expected_names: BTreeSet<String> = desired_mounts.iter().map(|mount| mount.volume_name.clone()).collect();
    let mut additions = Vec::new();
    let mut mount_additions = Vec::new();
    for desired in &desired_mounts {
        let desired_volume = &desired.volume;
        let desired_mount = &desired.volume_mount;
        let current_volume = volumes.iter().find(|volume| volume.name == desired.volume_name);
        let current_mount = target_mounts
            .iter()
            .find(|mount| mount.mount_path == desired.mount_path);
        if current_volume.is_some() && !owned_mounts.contains(&desired.volume_name) {
            return Err(mount_failure(
                "OwnershipConflict",
                format!(
                    "reserved volume name {:?} is already used outside Grid ownership",
                    desired.volume_name
                ),
            )
            .into());
        }
        if current_mount.is_some() && !owned_mounts.contains(&desired.volume_name) {
            return Err(mount_failure(
                "OwnershipConflict",
                format!(
                    "mount path {:?} is already used outside Grid ownership",
                    desired.mount_path
                ),
            )
            .into());
        }
        if let Some(volume) = current_volume {
            if serde_json::to_value(volume)? != *desired_volume {
                // The owned volume name is derived from its mount path. When a
                // Secret reference changes at that same path (for example the
                // Grid CA reference), replace only the Grid-owned volume entry.
                additions.extend(owned_volume_mutation_patch(
                    template,
                    &delegation.container_name,
                    &desired.volume_name,
                    Some(desired_volume),
                )?);
            }
        } else {
            additions.push(desired_volume.clone());
        }
        if let Some(volume_mount) = current_mount {
            if serde_json::to_value(volume_mount)? != *desired_mount {
                return Err(mount_failure(
                    "OwnershipConflict",
                    format!("Grid-owned mount path {:?} has unexpected settings", desired.mount_path),
                )
                .into());
            }
        } else {
            if target_mounts.iter().any(|mount| mount.name == desired.volume_name) {
                return Err(mount_failure(
                    "OwnershipConflict",
                    format!(
                        "reserved volume name {:?} is mounted at another path",
                        desired.volume_name
                    ),
                )
                .into());
            }
            mount_additions.push(desired_mount.clone());
        }
        owned_mounts.insert(desired.volume_name.clone());
    }
    if volumes
        .iter()
        .any(|volume| volume.name.starts_with(GRID_MOUNT_PREFIX) && !owned_mounts.contains(&volume.name))
    {
        return Err(mount_failure(
            "OwnershipConflict",
            "a reserved Grid mount volume is present without Grid ownership state",
        )
        .into());
    }

    let template_annotations = pod_template
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.annotations.as_ref())
        .cloned()
        .unwrap_or_default();
    let has_mount_revision = grid_annotation(&template_annotations, MOUNT_REVISION_ANNOTATION)
        .is_some_and(|revision| revision == &requirements_revision);
    let config_revision = gateway_mounts::config_revision(&rendered.config_yaml);
    let resource_versions_json = serde_json::to_string(&resource_versions)?;
    let owned_mounts_json = serde_json::to_string(&owned_mounts.iter().collect::<Vec<_>>())?;
    let current_owned_mounts_json = deployment
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| grid_annotation(annotations, OWNED_MOUNTS_ANNOTATION));
    let active_cm = consumer_config::build_consumer_config_map(
        &rendered.config_yaml,
        active_config_name,
        &gw_ref.namespace,
        network_name,
        &gw_ref.name,
    );
    let config_api: Api<ConfigMap> = Api::namespaced(client.clone(), &gw_ref.namespace);
    let active = config_api.get_opt(active_config_name).await?;
    if active.is_none() && grid_annotation(&template_annotations, CONFIG_REVISION_ANNOTATION).is_none() {
        // Never staged, so no pod serves a config yet, and the first cannot start, nor the
        // rollout finish, without one.
        create_bootstrap_config(&config_api, active_config_name, cc, network_name, gw_ref).await?;
    }
    let active_config_current = active.is_some_and(|current| current.data == active_cm.data);
    let needs_revision_rollout = !additions.is_empty()
        || !mount_additions.is_empty()
        || !has_mount_revision
        || current_owned_mounts_json != Some(&owned_mounts_json)
        || grid_annotation(&template_annotations, CONFIG_REVISION_ANNOTATION) != Some(&config_revision)
        || grid_annotation(&template_annotations, SECRET_REVISION_ANNOTATION) != Some(&secret_revision)
        || deployment
            .metadata
            .annotations
            .as_ref()
            .and_then(|values| grid_annotation(values, SECRET_RESOURCE_VERSIONS_ANNOTATION))
            != Some(&resource_versions_json)
        || !active_config_current;
    if !deployment_rollout_ready(&deployment) {
        return Ok((
            mount_status(
                gw_ref,
                Some(delegation),
                MountReconciliationPhase::WaitingForRollout,
                &requirements_revision,
                "",
                "waiting for the previous Deployment revision to finish before changing config and mounts",
                "",
                observed_generation,
                deployment.metadata.generation.unwrap_or(0),
            ),
            false,
        ));
    }
    if needs_revision_rollout {
        let next_config_name = inactive_consumer_config_map_name(&cc.config_map_name, active_config_name);
        let config_shared = template
            .containers
            .iter()
            .filter(|container| container.name != delegation.container_name)
            .any(|container| {
                container
                    .volume_mounts
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .any(|mount| mount.name == config_volume_name)
            })
            || template
                .init_containers
                .as_deref()
                .unwrap_or_default()
                .iter()
                .any(|container| {
                    container
                        .volume_mounts
                        .as_deref()
                        .unwrap_or_default()
                        .iter()
                        .any(|mount| mount.name == config_volume_name)
                });
        if config_shared {
            return Err(mount_failure(
                "OwnershipConflict",
                "the delegated Praxis config volume is also mounted outside the target container",
            )
            .into());
        }
        apply_consumer_config_map_named(&rendered.config_yaml, network_name, gw_ref, &next_config_name, client).await?;
        let patch = staged_config_mount_patch(
            additions,
            &mount_additions,
            config_volume_name,
            &next_config_name,
            &delegation.container_name,
            &json!({
                OWNED_MOUNTS_ANNOTATION: owned_mounts_json,
                SECRET_RESOURCE_VERSIONS_ANNOTATION: resource_versions_json
            }),
            &json!({
                MOUNT_REVISION_ANNOTATION: requirements_revision,
                CONFIG_REVISION_ANNOTATION: config_revision,
                SECRET_REVISION_ANNOTATION: secret_revision
            }),
        );
        patch_delegated_deployment(
            &deployments,
            deployment_name,
            &deployment,
            patch,
            "could not stage the matching Praxis config and Secret mounts",
        )
        .await?;
        return Ok((
            mount_status(
                gw_ref,
                Some(delegation),
                MountReconciliationPhase::WaitingForRollout,
                &requirements_revision,
                "",
                "the matching Praxis config and Secret mounts were staged; waiting for the Deployment rollout",
                "",
                observed_generation,
                deployment.metadata.generation.unwrap_or(0),
            ),
            true,
        ));
    }

    let stale_names: BTreeSet<String> = owned_mounts.difference(&expected_names).cloned().collect();
    let mut mount_deletions = Vec::new();
    let mut volume_deletions = Vec::new();
    for name in &stale_names {
        for volume_mount in target_mounts.iter().filter(|mount| &mount.name == name) {
            mount_deletions.push(json!({
                "name": volume_mount.name,
                "mountPath": volume_mount.mount_path,
                "$patch": "delete"
            }));
        }
        if volumes.iter().any(|volume| &volume.name == name) {
            volume_deletions.extend(owned_volume_mutation_patch(
                template,
                &delegation.container_name,
                name,
                None,
            )?);
        }
    }
    if !stale_names.is_empty() {
        let owned_json = serde_json::to_string(&expected_names.iter().collect::<Vec<_>>())?;
        let mut pod_spec_patch = serde_json::Map::new();
        if !volume_deletions.is_empty() {
            pod_spec_patch.insert("volumes".to_owned(), Value::Array(volume_deletions));
        }
        if !mount_deletions.is_empty() {
            pod_spec_patch.insert(
                "containers".to_owned(),
                json!([{"name": delegation.container_name, "volumeMounts": mount_deletions}]),
            );
        }
        let patch = json!({
            "metadata": {"annotations": drop_legacy_annotation_aliases(&json!({OWNED_MOUNTS_ANNOTATION: owned_json}))},
            "spec": {"template": {"spec": pod_spec_patch}}
        });
        patch_delegated_deployment(
            &deployments,
            deployment_name,
            &deployment,
            patch,
            "could not remove obsolete Grid-owned mounts",
        )
        .await?;
        return Ok((
            mount_status(
                gw_ref,
                Some(delegation),
                MountReconciliationPhase::MountsReconciling,
                &requirements_revision,
                &config_revision,
                "the config rollout is available; obsolete Grid-owned mounts were removed",
                "",
                observed_generation,
                deployment.metadata.generation.unwrap_or(0),
            ),
            true,
        ));
    }

    if active_config_name != cc.config_map_name {
        retire_bootstrap_slot(&config_api, cc, &rendered.config_yaml, network_name, gw_ref).await?;
    }
    Ok((
        mount_status(
            gw_ref,
            Some(delegation),
            MountReconciliationPhase::Ready,
            &requirements_revision,
            &config_revision,
            "required Secret files are mounted in available pods with the matching config revision",
            "",
            observed_generation,
            deployment.metadata.generation.unwrap_or(0),
        ),
        true,
    ))
}

/// Build a Grid-owned volume replacement or deletion patch after checking all
/// consumers outside the target container.
pub(super) fn owned_volume_mutation_patch(
    pod_spec: &k8s_openapi::api::core::v1::PodSpec,
    target_container_name: &str,
    volume_name: &str,
    replacement: Option<&Value>,
) -> Result<Vec<Value>, OperatorError> {
    let mounts_volume = |container: &k8s_openapi::api::core::v1::Container| {
        container
            .volume_mounts
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|mount| mount.name == volume_name)
    };
    let shared_regular = pod_spec
        .containers
        .iter()
        .filter(|container| container.name != target_container_name)
        .any(&mounts_volume);
    let shared_init = pod_spec
        .init_containers
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(mounts_volume);
    if shared_regular || shared_init {
        return Err(mount_failure(
            "OwnershipConflict",
            format!("Grid-owned volume {volume_name:?} is also mounted outside the target container"),
        )
        .into());
    }

    match replacement {
        Some(volume) if volume.is_object() => {
            Ok(vec![json!({"name": volume_name, "$patch": "delete"}), volume.clone()])
        },
        Some(_) => Err(mount_failure("DeploymentInvalid", "desired volume was not an object").into()),
        None => Ok(vec![json!({"name": volume_name, "$patch": "delete"})]),
    }
}

/// Confirm the Deployment's explicit opt-in and selected container identity.
pub(super) fn validate_deployment_delegation(
    deployment: &Deployment,
    network_name: &str,
    gw_ref: &GatewayRef,
    delegation: &MountReconciliation,
    config_map_name: &str,
) -> Result<bool, OperatorError> {
    let annotations = deployment.metadata.annotations.as_ref();
    let owns = annotations.is_some_and(|annotations| {
        grid_annotation(annotations, MOUNT_OPT_IN_ANNOTATION).is_some_and(|value| value == "enabled")
            && grid_annotation(annotations, MOUNT_NETWORK_ANNOTATION).is_some_and(|value| value == network_name)
            && grid_annotation(annotations, MOUNT_GATEWAY_ANNOTATION).is_some_and(|value| value == &gw_ref.name)
    });
    if !owns {
        return Err(mount_failure(
            "OwnershipMismatch",
            "Deployment opt-in annotations do not name this GridNetwork and gatewayRef",
        )
        .into());
    }
    let pod_spec = deployment
        .spec
        .as_ref()
        .and_then(|spec| spec.template.spec.as_ref())
        .ok_or_else(|| mount_failure("DeploymentInvalid", "the delegated Deployment has no pod spec"))?;
    let container = pod_spec
        .containers
        .iter()
        .find(|container| container.name == delegation.container_name)
        .ok_or_else(|| mount_failure("ContainerMissing", "the named Praxis container is absent"))?;
    validate_deployment_config_source(pod_spec, container, config_map_name)?;
    Ok(annotations.is_some_and(|annotations| {
        grid_annotation(annotations, GRID_SERVING_TLS_ANNOTATION).is_some_and(|value| value == "chart-managed")
    }))
}

/// Verify that the selected container receives Grid's generated praxis.yaml.
pub(super) fn validate_deployment_config_source(
    pod_spec: &k8s_openapi::api::core::v1::PodSpec,
    container: &k8s_openapi::api::core::v1::Container,
    config_map_name: &str,
) -> Result<(), OperatorError> {
    let mut config_mounts = container
        .volume_mounts
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter(|mount| mount.mount_path == "/etc/praxis");
    let config_mount = config_mounts.next().ok_or_else(|| {
        mount_failure(
            "ConfigSourceMismatch",
            "the Praxis container has no /etc/praxis config mount",
        )
    })?;
    if config_mounts.next().is_some()
        || config_mount.sub_path.is_some()
        || config_mount.sub_path_expr.is_some()
        || container
            .volume_mounts
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|mount| mount.mount_path == "/etc/praxis/praxis.yaml")
    {
        return Err(mount_failure(
            "ConfigSourceMismatch",
            "the Praxis config mount is ambiguous or shadowed",
        )
        .into());
    }
    let config_map = pod_spec
        .volumes
        .as_deref()
        .unwrap_or_default()
        .iter()
        .find(|volume| volume.name == config_mount.name)
        .and_then(|volume| volume.config_map.as_ref())
        .ok_or_else(|| {
            mount_failure(
                "ConfigSourceMismatch",
                "the Praxis config mount is not a ConfigMap volume",
            )
        })?;
    let projects_config = config_map.items.as_deref().is_none_or(|items| {
        items.is_empty()
            || items
                .iter()
                .any(|item| item.key == "praxis.yaml" && item.path == "praxis.yaml")
    });
    let valid_name =
        config_map.name == config_map_name || config_map.name == alternate_consumer_config_map_name(config_map_name);
    if !valid_name || config_map.optional == Some(true) || !projects_config {
        return Err(mount_failure(
            "ConfigSourceMismatch",
            "the Praxis config mount does not project the generated praxis.yaml",
        )
        .into());
    }
    Ok(())
}

/// Read only Secret key presence and resource versions for a requirements document.
pub(super) async fn validate_required_secrets(
    document: &consumer_config::MountRequirementsDocument,
    gateway_namespace: &str,
    client: &Client,
) -> Result<BTreeMap<String, String>, OperatorError> {
    let mut required = BTreeMap::<(String, String), BTreeSet<String>>::new();
    for requirement in &document.requirements {
        if requirement.secret.namespace != gateway_namespace {
            return Err(mount_failure(
                "SecretNamespaceMismatch",
                format!(
                    "Secret {}/{} is outside gateway namespace {gateway_namespace:?}",
                    requirement.secret.namespace, requirement.secret.name
                ),
            )
            .into());
        }
        for item in &requirement.items {
            required
                .entry((requirement.secret.namespace.clone(), requirement.secret.name.clone()))
                .or_default()
                .insert(item.key.clone());
        }
    }
    let mut resource_versions = BTreeMap::new();
    for ((namespace, name), keys) in required {
        let api: Api<Secret> = Api::namespaced(client.clone(), &namespace);
        let secret = api
            .get_opt(&name)
            .await
            .map_err(|error| {
                mount_failure(
                    "SecretReadFailed",
                    format!("could not read Secret {namespace}/{name}: {error}"),
                )
            })?
            .ok_or_else(|| mount_failure("MissingSecret", format!("Secret {namespace}/{name} does not exist")))?;
        for key in keys {
            if secret
                .data
                .as_ref()
                .and_then(|data| data.get(&key))
                .is_none_or(|bytes| bytes.0.is_empty())
            {
                return Err(mount_failure(
                    "MissingSecretKey",
                    format!("Secret {namespace}/{name} has no nonempty key {key:?}"),
                )
                .into());
            }
        }
        let resource_version = secret.metadata.resource_version.ok_or_else(|| {
            mount_failure(
                "SecretReadFailed",
                format!("Secret {namespace}/{name} has no resourceVersion"),
            )
        })?;
        resource_versions.insert(format!("{namespace}/{name}"), resource_version);
    }
    Ok(resource_versions)
}

/// Parse the exact set of Grid-owned volumes persisted on the Deployment.
pub(super) fn read_owned_mounts(deployment: &Deployment) -> Result<BTreeSet<String>, OperatorError> {
    let Some(encoded) = deployment
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| grid_annotation(annotations, OWNED_MOUNTS_ANNOTATION))
    else {
        return Ok(BTreeSet::new());
    };
    let names: Vec<String> = serde_json::from_str(encoded).map_err(|_error| {
        mount_failure(
            "OwnershipConflict",
            "Grid-owned mount state annotation is not valid JSON",
        )
    })?;
    if names.iter().any(|name| !name.starts_with(GRID_MOUNT_PREFIX)) {
        return Err(mount_failure(
            "OwnershipConflict",
            "Grid-owned mount state contains an unreserved volume name",
        )
        .into());
    }
    Ok(names.into_iter().collect())
}

/// Check whether the current Deployment generation has fully replaced old replicas.
pub(super) fn deployment_rollout_ready(deployment: &Deployment) -> bool {
    let replicas = deployment.spec.as_ref().and_then(|spec| spec.replicas).unwrap_or(1);
    let generation = deployment.metadata.generation.unwrap_or(0);
    deployment.status.as_ref().is_some_and(|status| {
        replicas > 0
            && status.observed_generation.unwrap_or(0) >= generation
            && status.updated_replicas.unwrap_or(0) == replicas
            && status.available_replicas.unwrap_or(0) >= replicas
            && status.replicas.unwrap_or(0) == replicas
            && status.unavailable_replicas.unwrap_or(0) == 0
    })
}

/// Build one per-gateway mount status with no Secret payload data.
#[expect(
    clippy::too_many_arguments,
    reason = "status fields are assembled explicitly to keep lifecycle facts visible"
)]
pub(super) fn mount_status(
    gw_ref: &GatewayRef,
    delegation: Option<&MountReconciliation>,
    phase: MountReconciliationPhase,
    requirements_revision: &str,
    applied_revision: &str,
    message: &str,
    reason: &str,
    observed_generation: i64,
    deployment_generation: i64,
) -> MountReconciliationStatus {
    MountReconciliationStatus {
        gateway_name: gw_ref.name.clone(),
        namespace: gw_ref.namespace.clone(),
        deployment_name: delegation.and_then(|mounts| mounts.deployment_name.clone()),
        phase,
        requirements_revision: requirements_revision.to_owned(),
        applied_revision: applied_revision.to_owned(),
        reason: reason.to_owned(),
        message: message.to_owned(),
        observed_generation,
        deployment_generation,
    }
}

/// Create a mount error whose message is safe to surface in status and logs.
pub(super) fn mount_failure(reason: &'static str, message: impl Into<String>) -> crate::error::GatewayMountFailure {
    crate::error::GatewayMountFailure::new(reason, message)
}

/// Build a sanitized status entry after mount reconciliation failed.
pub(super) fn mount_reconciliation_status_error(
    gw_ref: &GatewayRef,
    delegation: Option<&MountReconciliation>,
    err: &OperatorError,
    observed_generation: i64,
) -> MountReconciliationStatus {
    let (reason, message) = match err {
        OperatorError::MountReconciliation(failure) => (failure.reason, failure.message.clone()),
        OperatorError::ConsumerConfigRender(ConsumerConfigError::MountPathConflict { .. }) => {
            ("MountPathConflict", err.to_string())
        },
        OperatorError::ConsumerConfigRender(ConsumerConfigError::InvalidMountPath { .. }) => {
            ("InvalidMountPath", err.to_string())
        },
        OperatorError::Certificate(_)
        | OperatorError::Kube(_)
        | OperatorError::Json(_)
        | OperatorError::NotFound(_)
        | OperatorError::OverlayRender(_)
        | OperatorError::ConsumerConfigRender(_)
        | OperatorError::SwimKeyConfig(_)
        | OperatorError::InvalidResource(_) => (
            "MountReconciliationFailed",
            "gateway mount reconciliation failed".to_owned(),
        ),
    };
    let phase = if matches!(reason, "MissingSecret" | "MissingSecretKey") {
        MountReconciliationPhase::WaitingForSecret
    } else {
        MountReconciliationPhase::Error
    };
    mount_status(
        gw_ref,
        delegation,
        phase,
        "",
        "",
        &message,
        reason,
        observed_generation,
        0,
    )
}

/// Result of applying one routing overlay `ConfigMap` for a single gateway.
/// Result of rendering an overlay envelope before distribution.
pub(crate) struct OverlayRenderResult {
    /// `ConfigMap` name.
    pub(crate) config_map_name: String,
    /// Semantic revision hex from the envelope.
    pub(crate) revision_hex: String,
    /// Schema version from the envelope.
    pub(crate) schema_version: String,
    /// RFC 3339 timestamp when the overlay was rendered.
    pub(crate) rendered_at: String,
    /// Number of candidates in the overlay.
    pub(crate) candidate_count: u32,
    /// The built envelope, carried forward for distribution.
    pub(crate) envelope: overlay_envelope::OverlayEnvelope,
}

/// Build the overlay envelope without distributing it.
pub(super) fn render_overlay_for_gateway(
    overlay: &routing_overlay::RoutingOverlay,
    network: &GridNetwork,
    gw_ref: &GatewayRef,
) -> Result<OverlayRenderResult, OperatorError> {
    let network_name = grid_network_name(network)?;
    let network_uid = network.metadata.uid.as_deref().unwrap_or("");
    let network_generation = network.metadata.generation.unwrap_or(0);
    let rendered_at = overlay.generated_at.as_deref().unwrap_or("");

    let build_result = overlay_envelope::build_overlay_envelope(
        overlay,
        &gw_ref.name,
        &gw_ref.namespace,
        network_uid,
        network_generation,
        rendered_at,
    )
    .map_err(OperatorError::Json)?;

    #[expect(
        clippy::cast_possible_truncation,
        reason = "candidate count is bounded by provider count; u32 overflow is unreachable"
    )]
    let candidate_count = overlay.candidates.len() as u32;

    Ok(OverlayRenderResult {
        config_map_name: routing_overlay::overlay_configmap_name(network_name, &gw_ref.name),
        revision_hex: build_result.revision_hex,
        schema_version: build_result.envelope.schema_version.clone(),
        rendered_at: build_result.envelope.provenance.rendered_at.clone(),
        candidate_count,
        envelope: build_result.envelope,
    })
}

/// True when the existing overlay has the expected semantic content and scope.
///
/// Provenance and timestamps are intentionally ignored: they explain when and
/// where an overlay was rendered, but do not change request routing. The
/// semantic digest and parsed payload still protect against a corrupted or
/// partially modified `ConfigMap` retaining an old revision annotation.
pub(super) fn overlay_configmap_matches(existing: &ConfigMap, desired: &ConfigMap, revision: &str) -> bool {
    configmap_revision_matches(existing, desired, revision)
        && overlay_envelope_payload_matches(existing, desired, revision)
        && legacy_overlay_payload_matches(existing, desired, revision)
}

/// Check all content-addressed annotations before parsing the stored payload.
pub(super) fn configmap_revision_matches(existing: &ConfigMap, desired: &ConfigMap, revision: &str) -> bool {
    let (Some(existing_annotations), Some(desired_annotations)) = (
        existing.metadata.annotations.as_ref(),
        desired.metadata.annotations.as_ref(),
    ) else {
        return false;
    };
    let annotation_matches = |key: &str| {
        existing_annotations
            .get(key)
            .zip(desired_annotations.get(key))
            .is_some_and(|(cm_existing, cm_desired)| cm_existing == cm_desired)
    };

    annotation_matches(overlay_envelope::ANNOTATION_SCHEMA_VERSION)
        && annotation_matches(overlay_envelope::ANNOTATION_REVISION)
        && annotation_matches(overlay_envelope::ANNOTATION_CONTENT_DIGEST)
        && desired_annotations
            .get(overlay_envelope::ANNOTATION_REVISION)
            .is_some_and(|value| value == revision)
        && desired_annotations
            .get(overlay_envelope::ANNOTATION_CONTENT_DIGEST)
            .is_some_and(|value| value == revision)
}

/// Parse the content-addressed envelope stored in a routing `ConfigMap`.
pub(super) fn overlay_envelope_from_configmap(configmap: &ConfigMap) -> Option<overlay_envelope::OverlayEnvelope> {
    configmap
        .data
        .as_ref()
        .and_then(|data| data.get(overlay_envelope::ENVELOPE_KEY))
        .and_then(|payload| serde_json::from_str(payload).ok())
}

/// Parse the compatibility routing payload stored in a routing `ConfigMap`.
pub(super) fn routing_overlay_from_configmap(configmap: &ConfigMap) -> Option<routing_overlay::RoutingOverlay> {
    configmap
        .data
        .as_ref()
        .and_then(|data| data.get("routing-config.json"))
        .and_then(|payload| serde_json::from_str(payload).ok())
}

/// Validate the semantic envelope and its gateway scope.
pub(super) fn overlay_envelope_payload_matches(existing: &ConfigMap, desired: &ConfigMap, revision: &str) -> bool {
    let (Some(existing_envelope), Some(desired_envelope)) = (
        overlay_envelope_from_configmap(existing),
        overlay_envelope_from_configmap(desired),
    ) else {
        return false;
    };

    existing_envelope.schema_version == desired_envelope.schema_version
        && existing_envelope.revision.kind == desired_envelope.revision.kind
        && existing_envelope.revision.algorithm == desired_envelope.revision.algorithm
        && existing_envelope.content_digest.algorithm == desired_envelope.content_digest.algorithm
        && existing_envelope.revision.value == revision
        && existing_envelope.content_digest.value == revision
        && existing_envelope.scope.network == desired_envelope.scope.network
        && existing_envelope.scope.gateway == desired_envelope.scope.gateway
        && existing_envelope.scope.namespace == desired_envelope.scope.namespace
        && existing_envelope.scope.local_site == desired_envelope.scope.local_site
        && overlay_envelope::compute_semantic_digest(&existing_envelope.overlay)
            .ok()
            .as_deref()
            == Some(revision)
}

/// Validate the compatibility routing payload and its semantic digest.
pub(super) fn legacy_overlay_payload_matches(existing: &ConfigMap, desired: &ConfigMap, revision: &str) -> bool {
    let (Some(existing_overlay), Some(desired_overlay)) = (
        routing_overlay_from_configmap(existing),
        routing_overlay_from_configmap(desired),
    ) else {
        return false;
    };

    existing_overlay.network == desired_overlay.network
        && existing_overlay.local_site == desired_overlay.local_site
        && overlay_envelope::compute_semantic_digest(&existing_overlay)
            .ok()
            .as_deref()
            == Some(revision)
}

/// Server-side apply a pre-rendered overlay `ConfigMap` for a single gateway,
/// skipping the apply when [`overlay_configmap_matches`] says it would be a
/// no-op.
///
/// Returns the Kubernetes `resourceVersion` of the (applied or pre-existing)
/// `ConfigMap`.
pub(super) async fn distribute_overlay_configmap(
    overlay: &routing_overlay::RoutingOverlay,
    render: &OverlayRenderResult,
    network_name: &str,
    gw_ref: &GatewayRef,
    client: &Client,
) -> Result<String, OperatorError> {
    let cm = routing_overlay::build_overlay_configmap(
        overlay,
        Some(&render.envelope),
        network_name,
        &gw_ref.name,
        &gw_ref.namespace,
    )
    .map_err(OperatorError::Json)?;

    let api: Api<ConfigMap> = Api::namespaced(client.clone(), &gw_ref.namespace);

    if let Ok(existing) = api.get(&render.config_map_name).await
        && overlay_configmap_matches(&existing, &cm, &render.revision_hex)
    {
        tracing::debug!(
            cm_name = %render.config_map_name,
            revision = %render.revision_hex,
            "routing overlay ConfigMap already at this revision; skipping no-op apply"
        );
        return Ok(existing.metadata.resource_version.unwrap_or_default());
    }

    let applied = api
        .patch(
            &render.config_map_name,
            &PatchParams::apply(FIELD_MANAGER).force(),
            &Patch::Apply(&cm),
        )
        .await?;

    let resource_version = applied.metadata.resource_version.unwrap_or_default();

    info!(
        cm_name = %render.config_map_name,
        revision = %render.revision_hex,
        resource_version = %resource_version,
        "applied routing overlay ConfigMap with envelope"
    );

    Ok(resource_version)
}

// ---------------------------------------------------------------------------
// Consumer config status builders
// ---------------------------------------------------------------------------

/// One gateway's endpoint topology, status note, and refusals.
pub(super) fn gateway_cluster_endpoints<'gw>(
    gw_ref: &'gw GatewayRef,
    candidates: &[routing_overlay::RoutingCandidate],
    declarations: &derived_topology::Declarations<'_>,
) -> (
    Cow<'gw, [ClusterEndpointConfig]>,
    String,
    Vec<derived_topology::Refused>,
) {
    // A disabled block renders nothing, so its gateway's overlay is not ours to withdraw from.
    let Some(cc) = gw_ref.praxis_config.as_ref().filter(|cc| cc.generate) else {
        return (Cow::Borrowed(&[]), String::new(), Vec::new());
    };
    // Resolve even with nothing allowlisted, so a revoked derivation is withdrawn, not kept stale.
    let derive = cc.derive_topology.as_ref();
    let resolution = derived_topology::resolve(
        candidates,
        &cc.cluster_endpoints,
        &derived_topology::Declarations {
            from_providers: derive.map_or(&[][..], |derive| derive.from_providers.as_slice()),
            transport: derive.and_then(|derive| derive.transport.as_ref()),
            ..*declarations
        },
    );
    let summary = derived_topology::derived_summary(&resolution);
    let derived_topology::Resolution { resolved, refused } = resolution;
    let mut derived = resolved
        .into_values()
        .filter(|entry| entry.origin != derived_topology::Origin::Explicit)
        .map(|entry| entry.endpoint)
        .peekable();
    // Typed entries pass through whole, including ones no candidate names yet.
    let endpoints = if derived.peek().is_none() {
        Cow::Borrowed(cc.cluster_endpoints.as_slice())
    } else {
        Cow::Owned(cc.cluster_endpoints.iter().cloned().chain(derived).collect())
    };
    (endpoints, summary, refused)
}

/// Move refused candidates to `excluded` so one refusal does not fail the whole render.
pub(super) fn withdraw_refused(overlay: &mut routing_overlay::RoutingOverlay, refused: &[derived_topology::Refused]) {
    if refused.is_empty() {
        return;
    }
    let (withdrawn, kept): (Vec<_>, Vec<_>) = overlay.candidates.drain(..).partition(|candidate| {
        candidate.kind == routing_overlay::CandidateKind::InferenceModel
            && refused
                .iter()
                .any(|refusal| refusal.cluster == candidate.cluster && refusal.site == candidate.site)
    });
    overlay.candidates = kept;
    overlay.excluded.extend(withdrawn);
}

/// Append what derivation resolved and withdrew, so a failed render says which clusters and why.
pub(super) fn with_derived_summary(mut status: ConsumerConfigStatus, derived_summary: &str) -> ConsumerConfigStatus {
    if !derived_summary.is_empty() {
        status.message = format!("{}; {derived_summary}", status.message);
    }
    status
}

/// Build a `Rendered` [`ConsumerConfigStatus`] for a successfully applied consumer config.
pub(crate) fn consumer_config_status_rendered(
    gw_ref: &GatewayRef,
    cc: &ConsumerConfig,
    observed_generation: i64,
    derived_summary: &str,
) -> ConsumerConfigStatus {
    ConsumerConfigStatus {
        gateway_name: gw_ref.name.clone(),
        namespace: gw_ref.namespace.clone(),
        config_map_name: cc.config_map_name.clone(),
        phase: ConsumerConfigPhase::Rendered,
        reason: String::new(),
        message: if derived_summary.is_empty() {
            format!(
                "consumer config rendered and applied to {}/{}",
                gw_ref.namespace, cc.config_map_name
            )
        } else {
            format!(
                "consumer config rendered and applied to {}/{}; {derived_summary}",
                gw_ref.namespace, cc.config_map_name
            )
        },
        observed_generation,
    }
}

/// Build a `Disabled` [`ConsumerConfigStatus`] for a gateway whose
/// `praxisConfig.generate` is `false`.
pub(crate) fn consumer_config_status_disabled(
    gw_ref: &GatewayRef,
    cc: &ConsumerConfig,
    observed_generation: i64,
) -> ConsumerConfigStatus {
    ConsumerConfigStatus {
        gateway_name: gw_ref.name.clone(),
        namespace: gw_ref.namespace.clone(),
        config_map_name: cc.config_map_name.clone(),
        phase: ConsumerConfigPhase::Disabled,
        reason: "PraxisConfigDisabled".to_owned(),
        message: "praxisConfig.generate is false; no ConfigMap generated".to_owned(),
        observed_generation,
    }
}

/// Build an `Error` [`ConsumerConfigStatus`] from a render or apply failure.
///
/// # Security
///
/// `message` is derived from the `OperatorError` `Display` impl only.  That
/// impl never includes credential token bytes; error messages describe
/// structural failures (blank fields, JSON errors, Kubernetes API errors).
pub(crate) fn consumer_config_status_error(
    gw_ref: &GatewayRef,
    cc: &ConsumerConfig,
    err: &OperatorError,
    observed_generation: i64,
) -> ConsumerConfigStatus {
    let reason = match err {
        OperatorError::ConsumerConfigRender(ConsumerConfigError::MissingClusterEndpoint { .. }) => {
            "MissingClusterEndpoint"
        },
        OperatorError::ConsumerConfigRender(ConsumerConfigError::MissingTransport { .. }) => "MissingTransport",
        OperatorError::ConsumerConfigRender(ConsumerConfigError::MissingSni { .. }) => "MissingSni",
        OperatorError::ConsumerConfigRender(ConsumerConfigError::PlaintextWithSni { .. }) => "PlaintextWithSni",
        OperatorError::ConsumerConfigRender(ConsumerConfigError::NoInferenceCandidates) => "NoInferenceCandidates",
        OperatorError::ConsumerConfigRender(ConsumerConfigError::ProjectedCredentialsUnsupported) => {
            "ProjectedCredentialsUnsupported"
        },
        OperatorError::ConsumerConfigRender(ConsumerConfigError::SiteRouteUnsupported(_)) => "SiteRouteUnsupported",
        OperatorError::ConsumerConfigRender(ConsumerConfigError::SovereigntyWithoutGridSiteRoute) => {
            "SovereigntyWithoutGridSiteRoute"
        },
        OperatorError::ConsumerConfigRender(_) => "PraxisConfigRenderFailed",
        OperatorError::MountReconciliation(failure) => failure.reason,
        OperatorError::Kube(_) => "PraxisConfigApplyFailed",
        OperatorError::Certificate(_)
        | OperatorError::Json(_)
        | OperatorError::NotFound(_)
        | OperatorError::OverlayRender(_)
        | OperatorError::SwimKeyConfig(_)
        | OperatorError::InvalidResource(_) => "PraxisConfigError",
    };
    ConsumerConfigStatus {
        gateway_name: gw_ref.name.clone(),
        namespace: gw_ref.namespace.clone(),
        config_map_name: cc.config_map_name.clone(),
        phase: ConsumerConfigPhase::Error,
        reason: reason.to_owned(),
        message: format!("{err}"),
        observed_generation,
    }
}
