//! Provider state and routing eligibility
//!
//! Mapping Kubernetes inference and tool providers into CRDT provider records, and deciding which remote records are
//! routing-eligible.

use super::*;

// ---------------------------------------------------------------------------
// Provider -> CRDT state mapping
// ---------------------------------------------------------------------------

/// Map a Kubernetes `ProviderPhase` to the CRDT `ProviderPhase`.
///
/// All variants are preserved so remote sites know about unavailable providers
/// and can avoid routing to them.  Absent status (not yet reconciled) maps to
/// `Pending`.
pub(super) fn crdt_phase_from_provider(
    status: Option<&InferenceProviderStatus>,
    generation: i64,
) -> crdt::ProviderPhase {
    use crate::crd::inference_provider::ProviderPhase as Op;
    if status.is_some_and(|status| {
        status.phase == Op::Pending
            && status.reason.as_deref() == Some("NoMatchingSites")
            && status.observed_generation == generation
    }) {
        // The provider controller has observed this generation and confirmed
        // that its selector matches no known site. Preserve that withdrawal in
        // the CRDT instead of publishing Pending as routable capacity.
        return crdt::ProviderPhase::Unavailable;
    }
    match status.map(|status| &status.phase) {
        Some(Op::Available) => crdt::ProviderPhase::Available,
        Some(Op::Degraded) => crdt::ProviderPhase::Degraded,
        Some(Op::Unavailable) => crdt::ProviderPhase::Unavailable,
        Some(Op::Pending) | None => crdt::ProviderPhase::Pending,
    }
}

/// Convert a [`scoring::BackendMetrics`] to a CRDT [`crdt::ProviderMetricsSnapshot`].
///
/// When `metrics` is `None` (no live scrape configured or scrape failed) all
/// fields default to `None` so remote sites apply neutral scoring.
pub(super) fn metrics_to_crdt(metrics: Option<scoring::BackendMetrics>) -> crdt::ProviderMetricsSnapshot {
    metrics.map_or_else(crdt::ProviderMetricsSnapshot::default, |m| {
        crdt::ProviderMetricsSnapshot {
            queue_depth: Some(m.queue_depth),
            kv_cache_utilization: Some(m.kv_cache_utilization),
            latency_p99_ms: Some(m.latency_p99_ms),
            prefix_cache_hit_ratio: Some(m.prefix_cache_hit_ratio),
            error_rate: Some(m.error_rate),
            healthy: Some(m.healthy),
        }
    })
}

/// Convert an operator `AccessPolicy` to a CRDT `ProviderAccessPolicy`.
pub(super) fn access_policy_to_crdt(access_policy: &crate::crd::auth::AccessPolicy) -> crdt::ProviderAccessPolicy {
    crdt::ProviderAccessPolicy {
        match_labels: access_policy.site_selector.match_labels.clone(),
    }
}

/// The capacity weight a provider publishes: its declared weight when valid, else the minimum.
pub(super) fn effective_capacity_weight(provider: &InferenceProvider) -> u32 {
    provider
        .spec
        .capacity_weight
        .filter(|weight| crdt::is_valid_capacity_weight(*weight))
        .unwrap_or(crdt::MIN_CAPACITY_WEIGHT)
}

/// Log at INFO each of `network`'s providers whose published capacity is new or changed.
pub(super) fn log_capacity_changes(logged: &ChangeLog, network: &str, providers: &[InferenceProvider]) {
    let prefix = format!("capacity/{network}/");
    let mut current = std::collections::HashSet::new();
    for provider in providers.iter().filter(|p| p.spec.grid_network_ref == network) {
        let Some(provider_id) = provider.metadata.name.as_deref() else {
            continue;
        };
        let weight = effective_capacity_weight(provider);
        let key = format!("{prefix}{provider_id}");
        let changed = logged.changed(&key, weight.to_string());
        current.insert(key);
        if changed {
            info!(
                network,
                provider_id,
                capacity_weight = weight,
                "published local provider CRDT capacity"
            );
        }
    }
    logged.retain_under(&prefix, &current);
}

/// Map one Kubernetes [`InferenceProvider`] to a CRDT [`crdt::ProviderState`].
///
/// Returns `None` when the provider has no metadata name (invalid resource).
///
/// **Revision strategy**: prefers Kubernetes `metadata.resourceVersion`, which
/// advances on spec and status writes, and falls back to `metadata.generation`
/// when no parseable resource version is present.  Equal revisions break ties
/// via `writer_id`, which is the advertising SWIM site identity.
pub(crate) fn provider_state_from_kube(
    provider: &InferenceProvider,
    network_id: &str,
    site_id: &str,
    metrics: Option<scoring::BackendMetrics>,
    served_model_store: &served_models::ServedModelStore,
) -> Option<crdt::ProviderState> {
    let provider_id = provider.metadata.name.as_deref()?;
    let routing_cluster = routing_overlay::routing_identity(provider)?.to_owned();
    let models = match served_model_store.select_for(provider) {
        // FIXME: we are currently only wiring static config, even if we support discovery.
        Some(inventory) if inventory.is_static() => inventory.models().to_vec(),
        _ => Vec::new(),
    };
    let phase = crdt_phase_from_provider(
        provider.status.as_ref(),
        provider.metadata.generation.unwrap_or_default(),
    );
    let revision = provider_revision(&provider.metadata);
    let capacity_weight = effective_capacity_weight(provider);
    Some(crdt::ProviderState {
        network_id: network_id.to_owned(),
        site_id: site_id.to_owned(),
        provider_id: provider_id.to_owned(),
        routing_cluster,
        models,
        tools: Vec::new(),
        backend_kind: provider.spec.backend_kind.clone(),
        capacity_weight,
        phase,
        metrics: metrics_to_crdt(metrics),
        access_policy: access_policy_to_crdt(&provider.spec.access_policy),
        revision,
        writer_id: site_id.to_owned(),
    })
}

/// Return the monotonic-ish Kubernetes revision used for CRDT provider records.
///
/// `resourceVersion` is preferred because it advances for status changes and
/// metrics-bearing reconciles, not only spec changes.  Unit tests and malformed
/// fixtures may lack a parseable resource version, so fall back to generation.
///
/// Accepts `&ObjectMeta` so it works for both `InferenceProvider` and
/// `AgentToolProvider` resources.
pub(super) fn provider_revision(meta: &kube::api::ObjectMeta) -> u64 {
    meta.resource_version
        .as_deref()
        .and_then(|rv| rv.parse::<u64>().ok())
        .or_else(|| meta.generation.and_then(|g| u64::try_from(g).ok()))
        .unwrap_or(0)
}

/// Convert an [`AgentToolProvider`] into a [`crdt::ProviderState`] for SWIM broadcast.
///
/// Returns `None` when the provider lacks a `metadata.name` (shouldn't happen
/// for server-generated resources).
///
/// Tool providers carry no models and no metrics.  `backend_kind` is empty
/// because `AgentToolProvider` has no `spec.backendKind` field.
/// The `tools` field is populated only from a current, available
/// `status.discoveredTools` result. `spec.tools` is an allowlist, not a source
/// of unverified routing data.
pub(super) fn tool_provider_state_from_kube(
    provider: &AgentToolProvider,
    network_id: &str,
    site_id: &str,
) -> Option<crdt::ProviderState> {
    let name = provider.metadata.name.as_deref()?;
    let tools = tool_names_from_agent_tool_provider(provider);
    let phase = provider
        .status
        .as_ref()
        .map_or(crdt::ProviderPhase::Pending, |status| match status.phase {
            crate::crd::inference_provider::ProviderPhase::Available => crdt::ProviderPhase::Available,
            crate::crd::inference_provider::ProviderPhase::Degraded => crdt::ProviderPhase::Degraded,
            crate::crd::inference_provider::ProviderPhase::Unavailable => crdt::ProviderPhase::Unavailable,
            crate::crd::inference_provider::ProviderPhase::Pending => crdt::ProviderPhase::Pending,
        });
    let revision = provider_revision(&provider.metadata);
    // Prefix with "tool/" to distinguish from InferenceProvider names in the
    // CRDT key (network/site/provider_id). Without this, an InferenceProvider
    // and AgentToolProvider with the same name would collide, and one record
    // would silently displace the other.
    let provider_id = routing_overlay::tool_routing_cluster(name);
    Some(crdt::ProviderState {
        network_id: network_id.to_owned(),
        site_id: site_id.to_owned(),
        provider_id: provider_id.clone(),
        routing_cluster: provider_id,
        models: Vec::new(),
        tools,
        backend_kind: String::new(),
        capacity_weight: crdt::MIN_CAPACITY_WEIGHT,
        phase,
        metrics: crdt::ProviderMetricsSnapshot::default(),
        access_policy: access_policy_to_crdt(&provider.spec.access_policy),
        revision,
        writer_id: site_id.to_owned(),
    })
}

/// Maximum encoded length of one MCP tool name accepted by the routing path.
pub(super) const MAX_TOOL_NAME_LEN: usize = 256;

/// Return the current available discovery status, if routing may consume it.
pub(super) fn current_tool_status(
    provider: &AgentToolProvider,
) -> Option<&crate::crd::agent_tool_provider::AgentToolProviderStatus> {
    let status = provider.status.as_ref()?;
    let generation = provider.metadata.generation.unwrap_or(0);
    (status.phase == crate::crd::inference_provider::ProviderPhase::Available
        && status.observed_generation == generation)
        .then_some(status)
}

/// Extract tool names from an [`AgentToolProvider`].
///
/// Tools are emitted only from a current-generation `Available` status. If
/// `spec.tools` is non-empty it acts as an allowlist over live discovery.
/// A successful probe that discovers zero tools is authoritative and remains
/// empty; spec entries are never treated as unverified routing data.
///
/// Results are capped at [`MAX_TOOLS_PER_PROVIDER`] to bound SWIM byte
/// budget and overlay size.
pub(crate) fn tool_names_from_agent_tool_provider(provider: &AgentToolProvider) -> Vec<String> {
    let mut tools = routable_tool_names(provider);
    tools.truncate(MAX_TOOLS_PER_PROVIDER);
    tools
}

/// Shared filter for discovered tool names that pass the allowlist and name constraints.
///
/// Yields borrowed `&str` slices without cloning, letting callers either count
/// (for the cap check) or collect into owned [`String`]s (for routing).
pub(super) fn routable_names_filter<'parts>(
    spec_tools: &'parts [crate::crd::agent_tool_provider::ToolInfo],
    discovered: &'parts [String],
) -> impl Iterator<Item = &'parts str> + 'parts {
    let allowed: std::collections::HashSet<&'parts str> = spec_tools.iter().map(|t| t.name.as_str()).collect();
    let mut seen: std::collections::HashSet<&'parts str> = std::collections::HashSet::new();
    discovered.iter().filter_map(move |tool| {
        let s = tool.as_str();
        (!s.trim().is_empty()
            && s.len() <= MAX_TOOL_NAME_LEN
            && (allowed.is_empty() || allowed.contains(s))
            && seen.insert(s))
        .then_some(s)
    })
}

/// Discovered tools that pass the allowlist and name checks, before the per-provider cap.
pub(super) fn routable_tool_names(provider: &AgentToolProvider) -> Vec<String> {
    let Some(status) = current_tool_status(provider) else {
        return Vec::new();
    };
    routable_tool_names_from_parts(&provider.spec.tools, &status.discovered_tools)
}

/// Collects the names that pass [`routable_names_filter`] into an owned [`Vec`].
///
/// Only callers that need the actual names for routing should use this.
/// For counting alone, use [`routable_tools_and_cut`] or
/// [`routable_tools_and_cut_from_parts`].
pub(super) fn routable_tool_names_from_parts(
    spec_tools: &[crate::crd::agent_tool_provider::ToolInfo],
    discovered: &[String],
) -> Vec<String> {
    routable_names_filter(spec_tools, discovered)
        .map(str::to_owned)
        .collect()
}

/// Total routable tools and how many the cap leaves out.
///
/// Both values are derived from the same filter so they are always consistent.
/// `cut` is zero when every tool fits.
pub(crate) fn routable_tools_and_cut(provider: &AgentToolProvider) -> (usize, usize) {
    let Some(status) = current_tool_status(provider) else {
        return (0, 0);
    };
    let total = routable_names_filter(&provider.spec.tools, &status.discovered_tools).count();
    (total, total.saturating_sub(MAX_TOOLS_PER_PROVIDER))
}

/// Like [`routable_tools_and_cut`] but reads from slices rather than a full provider.
///
/// Used by `agent_tool_provider::tools_cut_condition` where the status being written differs
/// from the one the provider currently holds, avoiding a full-provider clone just to swap
/// the status field.
pub(crate) fn routable_tools_and_cut_from_parts(
    spec_tools: &[crate::crd::agent_tool_provider::ToolInfo],
    discovered: &[String],
) -> (usize, usize) {
    let total = routable_names_filter(spec_tools, discovered).count();
    (total, total.saturating_sub(MAX_TOOLS_PER_PROVIDER))
}

/// Count each provider's tools the cap leaves out, dropping the series of providers gone from the list.
pub(crate) fn record_tool_cuts(tool_providers: &[AgentToolProvider]) {
    crate::metrics::set_agent_tool_provider_tools_cut(tool_cuts(tool_providers));
}

/// Each provider's namespace, name, and the tools the cap leaves out of routing.
pub(crate) fn tool_cuts(tool_providers: &[AgentToolProvider]) -> Vec<(String, String, usize)> {
    tool_providers
        .iter()
        .map(|provider| {
            let (total, cut) = routable_tools_and_cut(provider);
            if cut > 0 {
                tracing::warn!(
                    provider = provider.metadata.name.as_deref().unwrap_or("?"),
                    total,
                    cap = MAX_TOOLS_PER_PROVIDER,
                    "tool provider exceeds per-provider tool cap; truncating"
                );
            }
            (
                provider.metadata.namespace.clone().unwrap_or_default(),
                provider.metadata.name.clone().unwrap_or_default(),
                cut,
            )
        })
        .collect()
}

/// Publish real provider records as a CRDT state broadcast over SWIM.
///
/// Builds a [`crdt::GridStateSnapshot`] from all [`InferenceProvider`] and
/// [`AgentToolProvider`] resources belonging to `network_name`, attaches
/// live metrics where configured (inference only), and sends the snapshot
/// to SWIM peers via [`SwimHandle::publish_state_broadcast`]. An empty
/// provider snapshot is still sent as an authoritative withdrawal so peers
/// remove any retained provider records for this site.
///
/// Providers are included regardless of their phase (even `Unavailable`) so
/// remote sites can learn which providers exist and avoid routing to unhealthy
/// ones.  The routing overlay layer already filters `Unavailable` providers
/// from local routing decisions.
///
/// `grid_id` (the caller's declared grid identity) is attached to
/// the broadcast so a signature over this `GridNetwork`'s state cannot be
/// replayed as valid for a different `GridNetwork` sharing the same
/// cluster's `SwimHandle`; see [`swim::StateBroadcast::grid_id`].
/// Upsert a CRDT provider state, registering model capabilities and advancing
/// `max_revision`. Tool names remain only on the provider record.
pub(super) fn upsert_provider_with_capabilities(
    snap: &mut crdt::GridStateSnapshot,
    max_revision: &mut u64,
    state: crdt::ProviderState,
) {
    *max_revision = (*max_revision).max(state.revision);
    for model in &state.models {
        if !model.is_empty() {
            snap.add_capability(crdt::Capability::Model(model.clone()));
        }
    }
    // Tool names are NOT registered as Capability::Tool in the OR-set.
    // They travel in the versioned provider-state extension and are
    // stored directly on the ProviderState. Duplicating them as capabilities
    // would bloat the SWIM byte budget for providers with large tool catalogs.
    snap.upsert_provider(state);
}

/// Append one tool only when the resulting broadcast remains transport-safe.
pub(super) fn append_tool_within_budget(
    broadcast: &mut swim::StateBroadcast,
    provider_key: &str,
    tool: String,
    byte_budget: usize,
) -> bool {
    let Some(provider) = broadcast.snapshot.providers.get_mut(provider_key) else {
        return false;
    };
    provider.tools.push(tool);
    if broadcast.encode().is_ok_and(|encoded| encoded.len() <= byte_budget) {
        return true;
    }
    if let Some(oversized_provider) = broadcast.snapshot.providers.get_mut(provider_key) {
        oversized_provider.tools.pop();
    }
    false
}

/// One tool-provider record temporarily removed while fitting the transport.
pub(super) struct ToolCatalog {
    /// Snapshot map key for the provider.
    pub(super) key: String,
    /// Provider metadata, with `tools` cleared while detached.
    pub(super) provider: crdt::ProviderState,
    /// Offered tool names in their discovery order.
    pub(super) tools: Vec<String>,
}

/// Detach tool-provider records so inference state forms the immutable baseline.
pub(super) fn detach_tool_catalogs(broadcast: &mut swim::StateBroadcast) -> Vec<ToolCatalog> {
    let keys: Vec<String> = broadcast
        .snapshot
        .providers
        .iter()
        .filter(|(_, provider)| provider.provider_id.starts_with("tool/") && provider.models.is_empty())
        .map(|(key, _)| key.clone())
        .collect();
    keys.into_iter()
        .filter_map(|key| {
            let mut provider = broadcast.snapshot.providers.remove(&key)?;
            let tools = std::mem::take(&mut provider.tools);
            Some(ToolCatalog { key, provider, tools })
        })
        .collect()
}

/// Reinsert catalog entries round-robin while each encoded snapshot still fits.
///
/// Exits early once a full round produces no new retained tools, since further
/// rounds cannot fit either (inference baseline is fixed, only tools grow).
pub(super) fn retain_tool_catalogs_within_budget(
    broadcast: &mut swim::StateBroadcast,
    catalogs: &[ToolCatalog],
    byte_budget: usize,
) -> usize {
    let rounds = catalogs.iter().map(|catalog| catalog.tools.len()).max().unwrap_or(0);
    let mut retained = 0_usize;
    for tool_index in 0..rounds {
        let round_start = retained;
        for catalog in catalogs {
            let Some(tool) = catalog.tools.get(tool_index) else {
                continue;
            };
            if tool_index == 0 {
                broadcast
                    .snapshot
                    .providers
                    .insert(catalog.key.clone(), catalog.provider.clone());
            }
            if append_tool_within_budget(broadcast, &catalog.key, tool.clone(), byte_budget) {
                retained = retained.saturating_add(1);
            } else if tool_index == 0 {
                broadcast.snapshot.providers.remove(&catalog.key);
            }
        }
        // If no tools were added this round, no future round can fit either.
        if retained == round_start {
            break;
        }
    }
    retained
}

/// Maximum DER-encoded ECDSA P-256 signature size.
pub(super) const MAX_P256_DER_SIGNATURE_BYTES: usize = 72;

/// Retain whole provider UID records only while the inference snapshot remains transport-safe.
///
/// UID values are identity tokens and are never truncated. Providers whose UID metadata does not
/// fit still remain in the provider snapshot; their discovered inventories will be ignored until
/// a later snapshot can carry the matching UID.
pub(super) fn fit_provider_uids_to_swim_budget(broadcast: &mut swim::StateBroadcast, byte_budget: usize) -> usize {
    let mut offered = std::mem::take(&mut broadcast.provider_uids);
    offered.sort_by(|left, right| left.identity.cmp(&right.identity));
    let mut dropped = 0_usize;
    for provider_uid in offered {
        broadcast.provider_uids.push(provider_uid);
        if !broadcast.encode().is_ok_and(|encoded| encoded.len() <= byte_budget)
            && broadcast.provider_uids.pop().is_some()
        {
            dropped = dropped.saturating_add(1);
        }
    }
    dropped
}

/// Deterministically trim tool catalogs until the encoded state fits SWIM.
///
/// Inference provider records and capabilities are never removed. Tool
/// providers are added back round-robin only when their provider record and at
/// least one tool fit. If the inference-only baseline already exceeds the
/// transport budget, all tool providers remain omitted and the runtime reports
/// the oversized inference snapshot.
pub(super) fn fit_provider_tools_to_swim_budget(broadcast: &mut swim::StateBroadcast) {
    let Some(byte_budget) = provider_tool_byte_budget(broadcast) else {
        return;
    };

    let catalogs = detach_tool_catalogs(broadcast);
    let providers_offered = catalogs.len();
    let offered = catalogs.iter().map(|catalog| catalog.tools.len()).sum::<usize>();
    let provider_uids_dropped = fit_provider_uids_to_swim_budget(broadcast, byte_budget);
    let baseline_fits = broadcast.encode().is_ok_and(|encoded| encoded.len() <= byte_budget);
    let retained = if baseline_fits {
        retain_tool_catalogs_within_budget(broadcast, &catalogs, byte_budget)
    } else {
        tracing::warn!(
            byte_budget,
            "inference provider snapshot exceeds the SWIM broadcast budget"
        );
        0
    };
    if broadcast.snapshot.providers.is_empty() {
        broadcast.authoritative_provider_state = true;
    }
    let providers_retained = catalogs
        .iter()
        .filter(|catalog| broadcast.snapshot.providers.contains_key(&catalog.key))
        .count();
    tracing::warn!(
        providers_offered,
        providers_retained,
        providers_dropped = providers_offered.saturating_sub(providers_retained),
        offered,
        retained,
        dropped = offered.saturating_sub(retained),
        provider_uids_dropped,
        byte_budget,
        "trimmed provider UID metadata and MCP tool catalogs to fit the SWIM broadcast budget"
    );
}

/// Returns the payload budget when this broadcast needs its provider tools trimmed.
pub(super) fn provider_tool_byte_budget(broadcast: &swim::StateBroadcast) -> Option<usize> {
    // The runtime's advertised address may be IPv6, so preflight against the
    // largest valid source identity for this site name. This cannot exceed the
    // runtime's real transport budget.
    let local_id = worst_case_swim_identity(&broadcast.origin_site);
    let Ok(maximum_bytes) = swim::node::state_broadcast_byte_budget(&local_id) else {
        tracing::warn!("failed to calculate SWIM state-broadcast byte budget");
        return None;
    };
    // The runtime replaces the CRD-derived revision with a leased transport
    // revision. Fit against the largest bincode representation so that rewrite
    // cannot push an edge-sized snapshot over the node's byte limit.
    // P-256 ECDSA signatures use DER encoding, whose largest valid signature is
    // 72 bytes. Include the maximum signature and timestamp representation when
    // measuring so the runtime's later signing step cannot exceed foca's limit.
    let mut maximum_signed = broadcast.clone();
    maximum_signed.revision = u64::MAX;
    maximum_signed.signature = Some(vec![0; MAX_P256_DER_SIGNATURE_BYTES]);
    maximum_signed.signed_at_ms = Some(u64::MAX);
    let Ok(current_len) = broadcast.encode().map(|encoded| encoded.len()) else {
        tracing::warn!("failed to encode SWIM state broadcast for size preflight");
        return None;
    };
    let Ok(signed_maximum_len) = maximum_signed.encode().map(|encoded| encoded.len()) else {
        tracing::warn!("failed to encode maximum signed SWIM state broadcast for size preflight");
        return None;
    };
    if signed_maximum_len <= maximum_bytes {
        return None;
    }
    // Covers both leased-revision growth and the signature fields.
    let signing_overhead = signed_maximum_len.saturating_sub(current_len);
    Some(maximum_bytes.saturating_sub(signing_overhead))
}

/// Return the largest valid local SWIM identity for `site_name`.
///
/// Tool-catalog fitting occurs before the operator can inspect the runtime's
/// private foca identity. Using IPv6 and the largest generation makes the
/// resulting payload budget safe for either IPv4 or IPv6 runtime addresses.
pub(super) fn worst_case_swim_identity(site_name: &str) -> swim::NodeId {
    let address = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, u16::MAX, u32::MAX, u32::MAX));
    swim::NodeId::with_generation(site_name.to_owned(), address, u64::MAX)
}

/// Build an authoritative provider snapshot, including an explicit empty marker.
pub(super) fn provider_state_broadcast(
    site_name: &str,
    grid_id: &str,
    revision: u64,
    snap: crdt::GridStateSnapshot,
    gateway_address: Option<String>,
) -> swim::StateBroadcast {
    let authoritative_empty = snap.providers.is_empty();
    let broadcast = swim::StateBroadcast::new(site_name.to_owned(), revision, snap, gateway_address)
        .with_grid_id(Some(grid_id.to_owned()));
    if authoritative_empty {
        broadcast.with_authoritative_provider_state()
    } else {
        broadcast
    }
}

/// Publish provider records as a CRDT state broadcast over SWIM.
///
/// Builds a [`crdt::GridStateSnapshot`] from all [`InferenceProvider`] and
/// [`AgentToolProvider`] resources belonging to `network_name`, attaches
/// live metrics where configured (inference only), and sends the snapshot
/// to SWIM peers via [`SwimHandle::publish_state_broadcast`].
#[expect(
    clippy::too_many_arguments,
    reason = "tool providers and served-model state are distinct inputs alongside existing inference parameters"
)]
pub(super) fn publish_real_provider_state(
    swim: &SwimHandle,
    network_name: &str,
    grid_id: &str,
    providers: &[InferenceProvider],
    tool_providers: &[AgentToolProvider],
    raw_metrics: &HashMap<String, scoring::BackendMetrics>,
    served_model_store: &served_models::ServedModelStore,
) {
    let site_name = swim.site_name();
    let mut snap = crdt::GridStateSnapshot::new(site_name.to_owned());
    let mut max_revision: u64 = 0;
    let mut provider_uids = Vec::new();

    for provider in providers {
        if provider.spec.grid_network_ref != network_name {
            continue;
        }
        let routing_id = routing_overlay::routing_identity(provider).unwrap_or("");
        let metrics = raw_metrics.get(routing_id).copied();
        let provider_state = provider_state_from_kube(provider, network_name, site_name, metrics, served_model_store);
        if let Some(state) = provider_state {
            if provider.spec.model_discovery.is_some()
                && let Some(uid) = provider.metadata.uid.as_deref()
            {
                provider_uids.push(provider_uid_from_state(uid.to_owned(), &state));
            }
            upsert_provider_with_capabilities(&mut snap, &mut max_revision, state);
        }
    }

    for tool_provider in tool_providers {
        if tool_provider.spec.grid_network_ref != network_name {
            continue;
        }
        if let Some(state) = tool_provider_state_from_kube(tool_provider, network_name, site_name)
            && !state.tools.is_empty()
        {
            upsert_provider_with_capabilities(&mut snap, &mut max_revision, state);
        }
    }

    let mut bc = provider_state_broadcast(site_name, grid_id, max_revision, snap, swim.gateway_address())
        .with_provider_uids(provider_uids);
    fit_provider_tools_to_swim_budget(&mut bc);
    if let Err(e) = swim.publish_state_broadcast(bc) {
        tracing::debug!(error = %e, "CRDT broadcast channel unavailable (runtime not yet receiving)");
    }
}

/// This site's providers in `network_name`, with the models discovered on them, as served
/// to peers on the providers path.
pub(super) fn local_wire_providers(
    network_name: &str,
    providers: &[InferenceProvider],
    tool_providers: &[AgentToolProvider],
    served_model_store: &served_models::ServedModelStore,
) -> Vec<site_providers::WireProvider> {
    let inference = providers
        .iter()
        .filter(|provider| provider.spec.grid_network_ref == network_name)
        .filter_map(|provider| {
            let state = provider_state_from_kube(provider, network_name, "", None, served_model_store)?;
            let wire = site_providers::WireProvider::from(state);
            Some(
                match (
                    provider_admission_rank(&provider.metadata),
                    provider_spec_generation(&provider.metadata),
                ) {
                    (Some(rank), Some(generation)) => wire.ranked(rank).with_spec_generation(generation),
                    _ => wire,
                },
            )
        });
    let tools = tool_providers
        .iter()
        .filter(|provider| provider.spec.grid_network_ref == network_name)
        .filter_map(|provider| {
            let state = tool_provider_state_from_kube(provider, network_name, "")?;
            let wire = site_providers::WireProvider::from(state);
            Some(
                match (
                    provider_admission_rank(&provider.metadata),
                    provider_spec_generation(&provider.metadata),
                ) {
                    (Some(rank), Some(generation)) => wire.ranked(rank).with_spec_generation(generation),
                    _ if wire.tools.is_empty() => return None,
                    _ => wire,
                },
            )
        });
    inference.chain(tools).collect()
}

/// Immutable rank for a persisted Kubernetes provider identity, absent before it is stored.
pub(super) fn provider_admission_rank(
    metadata: &k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta,
) -> Option<site_providers::AdmissionRank> {
    let uid = metadata.uid.as_ref().filter(|uid| !uid.trim().is_empty())?.clone();
    let created_at_ns = metadata.creation_timestamp.as_ref()?.0.as_nanosecond();
    Some(site_providers::AdmissionRank { created_at_ns, uid })
}

/// Spec generation carried by a source-ranked provider, absent when its revision is unsupported.
pub(super) fn provider_spec_generation(
    metadata: &k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta,
) -> Option<u64> {
    let generation = u64::try_from(metadata.generation?).ok()?;
    (generation > 0 && generation <= grid_signals::revision::MAX_GENERATION).then_some(generation)
}

/// Associate a Kubernetes provider UID with the identity published in CRDT state.
pub(super) fn provider_uid_from_state(uid: String, state: &crdt::ProviderState) -> swim::ProviderUid {
    let identity = swim::ProviderIdentity {
        network: state.network_id.clone(),
        site: state.site_id.clone(),
        provider: state.provider_id.clone(),
    };
    swim::ProviderUid { identity, uid }
}

/// Count provider records learned from remote sites through distributed state.
pub(super) fn count_remote_provider_records(swim: &SwimHandle, network_name: &str) -> u32 {
    count_remote_provider_records_in_snapshot(swim.site_name(), network_name, &swim.state_snapshot())
}

/// Collect remote CRDT provider records from the SWIM state snapshot.
///
/// Filters to providers that:
/// - have `network_id == network_name` (belong to this [`GridNetwork`]);
/// - have `site_id != swim.site_name()` (originate from a remote site).
///
/// [`crdt::ProviderPhase::Unavailable`] providers are retained here;
/// [`routing_overlay::crdt_phase_to_fresh`] applies phase-based exclusion
/// during candidate generation, keeping the boundary clear between collection
/// and rendering.
///
/// [`GridNetwork`]: crate::crd::grid_network::GridNetwork
pub(crate) fn collect_remote_crdt_providers(swim: &SwimHandle, network_name: &str) -> Vec<crdt::ProviderState> {
    collect_remote_providers_from_snapshot(swim.site_name(), network_name, &swim.state_snapshot())
}

/// Pure filtering logic for remote CRDT provider records.
///
/// Extracts [`crdt::ProviderState`] entries from `snapshot` whose
/// `network_id` matches `network_name` and `site_id` differs from
/// `local_site`.  Designed as a separately-testable inner function
/// following the same pattern as [`count_remote_provider_records_in_snapshot`].
pub(super) fn collect_remote_providers_from_snapshot(
    local_site: &str,
    network_name: &str,
    snapshot: &crdt::GridStateSnapshot,
) -> Vec<crdt::ProviderState> {
    snapshot
        .providers
        .values()
        .filter(|p| p.network_id == network_name && p.site_id != local_site)
        .cloned()
        .collect()
}

/// Count provider records whose owner differs from the local site.
pub(super) fn count_remote_provider_records_in_snapshot(
    local_site: &str,
    network_name: &str,
    snapshot: &crdt::GridStateSnapshot,
) -> u32 {
    let count = snapshot
        .providers
        .values()
        .filter(|provider| provider.network_id == network_name && provider.site_id != local_site)
        .count();
    u32::try_from(count).unwrap_or(u32::MAX)
}

/// Apply SWIM liveness to remote providers under gossip only.
///
/// Under poll the gateway reads liveness from signal staleness, so a membership change
/// must not rewrite the serving config.
pub(super) fn membership_staleness(
    network: &GridNetwork,
    providers: Vec<crdt::ProviderState>,
    membership: Option<&MembershipSnapshot>,
) -> Vec<crdt::ProviderState> {
    if GridModes::of(network, MembershipMode::Swim).signal == SignalMode::Poll {
        return providers;
    }
    // Dead or Suspect members' providers go Degraded, so their candidates render fresh=false.
    let providers = apply_swim_staleness_override(&providers, membership);
    let stale_policy = routing_overlay::stale_policy_from_spec(network.spec.stale_candidate_ttl_seconds);
    routing_overlay::apply_stale_gc_filter(&providers, membership, &stale_policy)
}

/// Override CRDT provider phases based on current SWIM membership status.
///
/// Available or pending providers from `Dead` or `Suspect` SWIM members are
/// downgraded to [`crdt::ProviderPhase::Degraded`] so the routing overlay emits
/// them with `fresh = false`. Explicitly unavailable providers remain
/// unavailable; membership staleness must never make a failed provider routable.
///
/// Providers from `Alive` members, or from sites absent from the membership
/// snapshot (e.g. seed-only peers not yet tracked), are returned unchanged.
/// When `membership` is `None` (SWIM not configured), all providers are returned
/// unchanged.
pub(crate) fn apply_swim_staleness_override(
    providers: &[crdt::ProviderState],
    membership: Option<&MembershipSnapshot>,
) -> Vec<crdt::ProviderState> {
    let Some(snapshot) = membership else {
        return providers.to_vec();
    };
    providers
        .iter()
        .map(|p| {
            let is_degraded = snapshot
                .members
                .iter()
                .any(|m| m.site_id == p.site_id && matches!(m.status, MemberStatus::Dead | MemberStatus::Suspect));
            if is_degraded && p.phase != crdt::ProviderPhase::Unavailable {
                crdt::ProviderState {
                    phase: crdt::ProviderPhase::Degraded,
                    ..p.clone()
                }
            } else {
                p.clone()
            }
        })
        .collect()
}

/// Patch the `GridNetwork` status subresource.
///
/// `connected_sites` is derived from `membership`: count of peers with
/// [`Alive`] status.  `remote_provider_count` reflects providers received via
/// CRDT state broadcasts.  Both are `0` when SWIM is disabled.
/// `consumer_config_statuses` holds per-gateway render/apply outcomes for
/// gateways with `praxisConfig.generate: true`; empty when no gateways opted in.
/// `budget_statuses` holds per-tenant spend status derived from
/// `spec.budgetPolicy` and merged CRDT spend state; empty when `budgetPolicy`
/// is absent.
///
/// [`Alive`]: MemberStatus::Alive
#[expect(
    clippy::too_many_arguments,
    reason = "all arguments are distinct status fields; a wrapper struct would obscure the data flow"
)]
pub(super) async fn update_status(
    network: &GridNetwork,
    client: &Client,
    grid_id: &str,
    phase: &GridNetworkPhase,
    membership: Option<&MembershipSnapshot>,
    remote_provider_count: u32,
    consumer_config_statuses: Vec<ConsumerConfigStatus>,
    mount_reconciliation_statuses: Vec<MountReconciliationStatus>,
    overlay_statuses: Vec<OverlayRevisionStatus>,
    budget_statuses: Vec<TenantBudgetStatus>,
) -> Result<(), OperatorError> {
    let name = grid_network_name(network)?;

    let api: Api<GridNetwork> = Api::all(client.clone());
    let status = GridNetworkStatus {
        // None: each condition type belongs to its own field manager.
        conditions: Vec::new(),
        gateway_age_reports: Vec::new(),
        gateway_age_report_overflow: false,
        connected_sites: membership.map_or(0, MembershipSnapshot::connected_count),
        remote_provider_count,
        grid_id: grid_id.to_owned(),
        observed_generation: network.metadata.generation.unwrap_or(0),
        phase: phase.clone(),
        praxis_config_status: keep_consumer_config_status_at(network, &consumer_config_statuses),
        mount_reconciliation_status: keep_mount_reconciliation_status_at(network, &mount_reconciliation_statuses),
        routing_map_status: keep_rendered_at(network.status.as_ref(), overlay_statuses),
        budget_status: budget_statuses,
    };

    if !grid_network_status_needs_update(network.status.as_ref(), &status) {
        return Ok(());
    }

    let patch = serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "status": status
    });

    api.patch_status(name, &PatchParams::apply(FIELD_MANAGER).force(), &Patch::Apply(patch))
        .await?;

    Ok(())
}

/// Return whether reconciliation-owned status differs from the desired status.
/// Ignore conditions and gateway evidence managed by the signal publishers.
pub(super) fn grid_network_status_needs_update(
    current: Option<&GridNetworkStatus>,
    desired: &GridNetworkStatus,
) -> bool {
    current.is_none_or(|current| {
        rollup::differs(&current.conditions, &desired.conditions)
            || *desired
                != GridNetworkStatus {
                    conditions: desired.conditions.clone(),
                    gateway_age_reports: desired.gateway_age_reports.clone(),
                    gateway_age_report_overflow: desired.gateway_age_report_overflow,
                    ..current.clone()
                }
    })
}

// ---------------------------------------------------------------------------
// Routing eligibility: CRDT provider -> GridSite phase
// ---------------------------------------------------------------------------

/// Filter remote CRDT provider records to those whose source `GridSite` is
/// routing-eligible.
///
/// A remote provider is eligible when a `GridSite` with:
/// - resource name matching `discovered_site_k8s_name(provider.network_id, provider.site_id)`
/// - `spec.gridNetworkRef == network_name`
/// - `status.phase == Active`
///
/// exists in `sites`.
///
/// Local providers (`provider.site_id == local_site`) are excluded from this
/// function's input by the caller; they are always eligible and use a separate
/// rendering path.
///
/// Providers with no matching `GridSite`, a `GridSite` in any phase other than
/// `Active`, or a `GridSite` in a different network are excluded.  This is the
/// fail-closed contract: a SWIM-discovered site must not become routable solely
/// because it gossiped.
pub(crate) fn filter_eligible_remote_crdt_providers<'ctx>(
    network_name: &str,
    sites: &[GridSite],
    remote_providers: &'ctx [crdt::ProviderState],
    signal: SignalMode,
) -> Vec<&'ctx crdt::ProviderState> {
    remote_providers
        .iter()
        .filter(|p| is_crdt_provider_routing_eligible(network_name, sites, p, signal))
        .collect()
}

/// Return `true` when the `GridSite` corresponding to `provider` is routing-eligible.
///
/// Eligibility requires a routable `GridSite` keyed by the provider's site, as
/// [`peer_site_key`] keys it: a declared object by name, a discovered stub by its
/// annotation. All other outcomes (missing `GridSite`, wrong network, wrong phase)
/// are ineligible.
///
/// This is a pure function with no I/O, suitable for unit testing.
pub(crate) fn is_crdt_provider_routing_eligible(
    network_name: &str,
    sites: &[GridSite],
    provider: &crdt::ProviderState,
    signal: SignalMode,
) -> bool {
    if provider.network_id != network_name {
        return false;
    }
    sites.iter().any(|s| {
        peer_site_key(s).is_some_and(|(key, _)| key == provider.site_id)
            && s.spec.grid_network_ref == network_name
            && s.status.as_ref().is_some_and(|st| st.phase.routes(signal))
    })
}
