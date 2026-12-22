//! Automatic `GridSite` discovery
//!
//! Creating and garbage-collecting `GridSite` records from SWIM membership for opted-in `GridNetworks`.

use super::*;

// ---------------------------------------------------------------------------
// Automatic GridSite discovery
// ---------------------------------------------------------------------------

/// A [`GridSite`] that the operator should auto-create or update from SWIM membership.
///
/// Produced by [`discovered_sites_from_swim`] and consumed by
/// [`reconcile_discovered_sites`].  Using a named struct instead of a tuple
/// makes unit tests and the reconcile loop unambiguous.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiscoveredSite {
    /// Kubernetes resource name derived deterministically from the SWIM `site_id`.
    pub name: String,
    /// Bare SWIM `site_id`, stamped as an annotation so the poll path can key by it.
    ///
    /// The name is `{network}-{site_id}`, so it is not the key the poller uses.
    pub site_id: String,
    /// The `GridNetwork` this site belongs to.
    pub grid_network_ref: String,
    /// Data-plane gateway address for egress connectivity.
    ///
    /// When the remote peer advertises a gateway address via a SWIM state broadcast,
    /// this field carries that address.  Otherwise it is empty and the `egress`
    /// section should be omitted from the `GridSite` spec to allow the `GridSite`
    /// controller to hold the site in `Discovered` until a gateway address arrives.
    pub egress_address: String,
    /// Public site certificate PEM received from this peer via SWIM broadcast.
    ///
    /// Contains only the public certificate, never a private key.
    /// `None` when the remote peer has not yet broadcast its certificate.
    pub site_cert_pem: Option<String>,
}

/// Derive the set of remote [`GridSite`]s the operator should maintain from the SWIM snapshot.
///
/// Returns one [`DiscoveredSite`] per remote Alive SWIM member.  The local site
/// and non-Alive (Suspect, Dead) members are excluded; only confirmed Alive
/// peers should produce a `Discovered` record.
///
/// Name derivation is deterministic: the SWIM `site_id` is sanitised to a valid
/// Kubernetes resource name.
///
/// This is a **pure function** (no Kubernetes API calls) and is
/// suitable for unit testing in isolation.
pub(crate) fn discovered_sites_from_swim(
    network_name: &str,
    local_site: &str,
    snapshot: &MembershipSnapshot,
) -> Vec<DiscoveredSite> {
    snapshot
        .members
        .iter()
        .filter(|m| m.status == MemberStatus::Alive && m.site_id != local_site)
        // Only a name the grid CA could have issued, so one gossiped id cannot fail the apply or collide.
        .filter(|m| certs::validate_site_name(&m.site_id).is_ok())
        .map(|m| DiscoveredSite {
            name: discovered_site_k8s_name(network_name, &m.site_id),
            site_id: m.site_id.clone(),
            grid_network_ref: network_name.to_owned(),
            egress_address: m.gateway_address.clone().unwrap_or_default(),
            site_cert_pem: m.site_cert_pem.clone(),
        })
        .collect()
}

/// Most `GridSite` objects auto discovery creates for one network, bounding what a gossiping peer can mint.
pub(super) const MAX_AUTO_CREATED_SITES: usize = 256;

/// The auto-discovered `GridSite` objects among `sites` that belong to `network_name`.
pub(super) fn auto_discovered_stubs(sites: &[GridSite], network_name: &str) -> Vec<GridSite> {
    sites
        .iter()
        // A label is not ownership: only discovery's own objects for this network.
        .filter(|site| {
            site.metadata.labels.as_ref().is_some_and(|labels| {
                labels
                    .get("grid.praxis.fast/network")
                    .is_some_and(|n| n == network_name)
            }) && site.spec.grid_network_ref == network_name
                && is_stub(site)
        })
        .cloned()
        .collect()
}

/// Whether `site` is a stub discovery wrote: labeled auto-discovered and keyed by its site-id annotation.
pub(super) fn is_stub(site: &GridSite) -> bool {
    peer_site_key(site).is_some_and(|(_, enrolled)| !enrolled)
}

/// How long a departed stub is kept, independent of overlay pruning so a short
/// `staleCandidateTtlSeconds` never deletes a `GridSite`.
pub(super) const STUB_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// A gossiped record's lifetime without a refresh.
pub(super) const GOSSIP_RECORD_EXPIRY: Duration = Duration::from_secs(600);

/// Time for membership to converge once records can expire.
pub(super) const GOSSIP_CONVERGENCE: Duration = Duration::from_secs(120);

/// Uptime before discovery judges any site absent: one full verification window.
pub(super) const STUB_GC_WARMUP: Duration = GOSSIP_RECORD_EXPIRY.saturating_add(GOSSIP_CONVERGENCE);

/// Whether gossip vouches for one site this pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Vouch {
    /// Gossip vouches for it.
    Vouched,
    /// Gossip has had a full window to vouch for it and has not.
    Absent,
    /// Too soon after a start to tell, so it is neither marked nor collected.
    Unchecked,
}

/// Who gossip vouches for this pass.
pub(super) struct Vouching<'snap> {
    /// Every member not `Dead`.
    pub(super) vouched: std::collections::HashSet<&'snap str>,
    /// Whether the operator has been up a full [`STUB_GC_WARMUP`].
    pub(super) settled: bool,
}

impl Vouching<'_> {
    /// Whether gossip vouches for `site`.
    pub(super) fn of(&self, site: &str) -> Vouch {
        if self.vouched.contains(site) {
            Vouch::Vouched
        } else if self.settled {
            Vouch::Absent
        } else {
            Vouch::Unchecked
        }
    }
}

/// Who gossip vouches for after `uptime`.
///
/// The one place absence is judged, so per-origin verified-record times can replace SWIM liveness here.
pub(super) fn vouched_sites(snapshot: &MembershipSnapshot, uptime: Duration) -> Vouching<'_> {
    Vouching {
        vouched: snapshot
            .members
            .iter()
            .filter(|member| member.status != MemberStatus::Dead)
            .map(|member| member.site_id.as_str())
            .collect(),
        settled: uptime >= STUB_GC_WARMUP,
    }
}

/// What the collection pass does with one stub.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum StubGc {
    /// Nothing to write; it counts against the cap.
    Keep,
    /// Gossip stopped vouching for it; start the clock.
    MarkAbsent,
    /// Its site is back; stop the clock.
    ClearAbsent,
    /// Gone past the TTL; delete it. It no longer counts against the cap.
    Collect,
}

/// Decide what to do with stub `site` given whether gossip vouches for it.
pub(super) fn stub_gc(site: &GridSite, vouch: Vouch, ttl: Duration, now: time::OffsetDateTime) -> StubGc {
    let absent_since = site.status.as_ref().and_then(|status| status.absent_since.as_deref());
    match (vouch, absent_since) {
        (Vouch::Vouched, None) | (Vouch::Unchecked, _) => StubGc::Keep,
        (Vouch::Vouched, Some(_)) => StubGc::ClearAbsent,
        (Vouch::Absent, None) => StubGc::MarkAbsent,
        (Vouch::Absent, Some(since)) => {
            match time::OffsetDateTime::parse(since, &time::format_description::well_known::Rfc3339) {
                Ok(since) if now - since >= ttl => StubGc::Collect,
                Ok(_) => StubGc::Keep,
                // An unreadable clock restarts rather than collects.
                Err(_) => StubGc::MarkAbsent,
            }
        },
    }
}

/// Each named stub with what the collection pass does to it.
pub(super) fn plan_stub_gc<'stub>(
    stubs: &'stub [GridSite],
    vouching: &Vouching<'_>,
    ttl: Duration,
    now: time::OffsetDateTime,
) -> Vec<(&'stub GridSite, &'stub str, StubGc)> {
    let mut plan: Vec<_> = stubs
        .iter()
        .filter_map(|stub| {
            let name = stub.metadata.name.as_deref()?;
            let (site_id, _) = peer_site_key(stub)?;
            Some((stub, name, stub_gc(stub, vouching.of(&site_id), ttl, now)))
        })
        .collect();
    brake(&mut plan);
    plan
}

/// Collections a pass may always make, however few stubs there are.
pub(super) const COLLECT_BRAKE_FLOOR: usize = 8;

/// Hold every collection in `plan` when it would delete more than half the stubs past the
/// floor, or every stub of several.
///
/// A partition or a bug looks like mass departure; the held stubs are judged again next pass.
pub(super) fn brake(plan: &mut [(&GridSite, &str, StubGc)]) -> bool {
    let collect = plan.iter().filter(|(_, _, gc)| *gc == StubGc::Collect).count();
    let most = collect > COLLECT_BRAKE_FLOOR && collect.saturating_mul(2) > plan.len();
    let all = plan.len() > 1 && collect == plan.len();
    let braked = most || all;
    if braked {
        tracing::warn!(
            collect,
            stubs = plan.len(),
            "refusing to collect most auto-discovered GridSites at once"
        );
        for (_, _, gc) in plan.iter_mut().filter(|(_, _, gc)| *gc == StubGc::Collect) {
            *gc = StubGc::Keep;
        }
    }
    braked
}

/// The stubs that count against [`MAX_AUTO_CREATED_SITES`]: every one not past the TTL.
pub(super) fn counted_stubs(plan: &[(&GridSite, &str, StubGc)]) -> BTreeSet<String> {
    plan.iter()
        .filter(|(_, _, gc)| *gc != StubGc::Collect)
        .map(|(_, name, _)| (*name).to_owned())
        .collect()
}

/// Collect stubs gone past `ttl` and track absence on the rest; returns the names that count against the cap.
///
/// Absence lives in status, written only on a transition, so a restart keeps the clock and an
/// unchanged stub writes nothing.
pub(super) async fn collect_stale_stubs(
    api: &Api<GridSite>,
    network_name: &str,
    vouching: &Vouching<'_>,
    ttl: Duration,
    stubs: &[GridSite],
) -> Result<BTreeSet<String>, OperatorError> {
    let plan = plan_stub_gc(stubs, vouching, ttl, time::OffsetDateTime::now_utc());
    for (stub, name, gc) in &plan {
        let since = match gc {
            StubGc::Keep => continue,
            StubGc::Collect => {
                if delete_unchanged_stub(api, stub, name).await? {
                    tracing::info!(
                        name,
                        network = network_name,
                        "collected departed auto-discovered GridSite"
                    );
                }
                continue;
            },
            StubGc::MarkAbsent => rfc3339_now(),
            StubGc::ClearAbsent => None,
        };
        let patch = serde_json::json!({ "status": { "absentSince": since } });
        api.patch_status(name, &PatchParams::default(), &Patch::Merge(&patch))
            .await?;
    }
    Ok(counted_stubs(&plan))
}

/// Delete `stub` only if it is still the object judged stale, leaving finalizers to the API server.
///
/// Discovery re-applying a returning site bumps the resourceVersion, so the precondition fails and
/// the stub survives instead of being deleted under it.
pub(super) async fn delete_unchanged_stub(
    api: &Api<GridSite>,
    stub: &GridSite,
    name: &str,
) -> Result<bool, OperatorError> {
    if stub.metadata.deletion_timestamp.is_some() {
        return Ok(false);
    }
    let params = DeleteParams::default().preconditions(Preconditions {
        resource_version: stub.metadata.resource_version.clone(),
        uid: stub.metadata.uid.clone(),
    });
    match api.delete(name, &params).await {
        Ok(_) => Ok(true),
        Err(kube::Error::Api(error)) if error.code == 404 || error.code == 409 => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Log the members [`admit_stub`] left out this round.
pub(super) fn warn_capped(network_name: &str, capped: usize) {
    if capped > 0 {
        tracing::warn!(
            network = %network_name,
            capped,
            "SWIM members not adopted: {MAX_AUTO_CREATED_SITES} auto-discovered GridSites reached"
        );
    }
}

/// Whether discovery may apply `name`: an existing stub always, a new one only under [`MAX_AUTO_CREATED_SITES`].
pub(super) fn admit_stub(stubs: &mut BTreeSet<String>, name: &str) -> bool {
    if stubs.contains(name) {
        return true;
    }
    if stubs.len() >= MAX_AUTO_CREATED_SITES {
        return false;
    }
    stubs.insert(name.to_owned())
}

/// Log a reconciled stub at INFO when `noteworthy`, else at debug.
pub(super) fn log_stub(site: &DiscoveredSite, network_name: &str, noteworthy: bool) {
    if noteworthy {
        tracing::info!(
            name = %site.name,
            network = %network_name,
            egress = %site.egress_address,
            cert = site.site_cert_pem.is_some(),
            "reconciled auto-discovered GridSite from SWIM Alive member"
        );
    } else {
        tracing::debug!(name = %site.name, network = %network_name, "auto-discovered GridSite unchanged");
    }
}

/// Whether applying `site` creates its stub or changes the gateway endpoint or certificate the stub carries.
pub(super) fn stub_changed(existing: Option<&GridSite>, site: &DiscoveredSite) -> bool {
    let Some(existing) = existing else {
        return true;
    };
    let gateway_endpoint = existing
        .spec
        .gateway_endpoint
        .as_ref()
        .map_or("", |endpoint| endpoint.address.as_str());
    let cert = existing
        .status
        .as_ref()
        .and_then(|status| status.public_cert_pem.as_deref());
    gateway_endpoint != site.egress_address || (site.site_cert_pem.is_some() && cert != site.site_cert_pem.as_deref())
}

/// Derive a Kubernetes resource name for an auto-discovered `GridSite`.
///
/// The name is `"{network}-{site_id}"` (both sanitised).  Using the composite
/// `(network, site_id)` key avoids name collisions when the same SWIM peer
/// appears as a member across multiple `GridNetwork` objects.  Each
/// `(network, site)` pair gets its own distinct `GridSite` resource.
///
/// Rules: lowercase, non-alphanumeric characters replaced with `-`,
/// leading/trailing hyphens stripped, truncated at 253 characters.
pub(crate) fn discovered_site_k8s_name(network_name: &str, site_id: &str) -> String {
    let sanitise = |s: &str| -> String {
        let raw: String = s
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        raw.trim_matches('-').to_owned()
    };

    let net = sanitise(network_name);
    let site = sanitise(site_id);

    let candidate = match (net.is_empty(), site.is_empty()) {
        (false, false) => format!("{net}-{site}"),
        (false, true) => net,
        (true, false) => site,
        (true, true) => "discovered-site".to_owned(),
    };
    candidate.chars().take(253).collect()
}

/// Whether auto-discovered remote `GridSite` egress should use plaintext.
///
/// Explicit `consumerGateways[].praxisConfig.clusterEndpoints[].transport.mode`
/// declarations are the source of truth when present.  If any endpoint is
/// declared plaintext, auto-discovered `GridSite` egress is plaintext for this
/// network.  This supports local/dev GLB demos where provider gateways are
/// intentionally plain HTTP.
///
/// When no explicit plaintext endpoint exists, fall back to the top-level grid
/// TLS references: a network with no CA or site certificate refs is treated as
/// plaintext, while a network with either TLS ref keeps mutual TLS.
pub(super) fn network_uses_plaintext_egress(network: &GridNetwork) -> bool {
    let has_plaintext_endpoint = network.spec.consumer_gateways.iter().any(|gw| {
        gw.praxis_config.as_ref().is_some_and(|cc| {
            cc.cluster_endpoints.iter().any(|ep| {
                ep.transport
                    .as_ref()
                    .is_some_and(|transport| transport.mode == TransportMode::Plaintext)
            })
        })
    });

    has_plaintext_endpoint || (network.spec.tls.ca_secret_ref.is_none() && network.spec.tls.site_secret_ref.is_none())
}

/// `GridSite.status.reason` recorded for every cert-PEM validation failure.
///
/// Single source of truth for both [`decide_cert_pem_write`]'s write (via
/// [`reconcile_site_cert_pem`]) and [`already_recorded_invalid`]'s read, so
/// the two can never drift apart the way a hand-duplicated literal could.
pub(super) const REASON_TRUST_MATERIAL_INVALID: &str = "TrustMaterialInvalid";

/// Diagnostic message for [`CertPemStatus::ContainsPrivateKey`].
pub(super) const CERT_PEM_MSG_CONTAINS_PRIVATE_KEY: &str =
    "received trust material from remote site contained private-key markers; discarded";

/// Diagnostic message for [`CertPemStatus::NotACertificate`].
pub(super) const CERT_PEM_MSG_NOT_A_CERTIFICATE: &str = "received cert PEM from remote site is not a valid certificate; check \
                                               GRID_TLS_SITE_SECRET_REF configuration on the remote operator";

/// Diagnostic message for [`CertPemStatus::TooLarge`].
pub(super) const CERT_PEM_MSG_TOO_LARGE: &str = "received cert PEM from remote site exceeds the configured size bound";

/// What (if anything) [`reconcile_site_cert_pem`] should write to `GridSite`
/// status for a received site cert PEM.
///
/// Produced by the pure [`decide_cert_pem_write`] so the branching logic is
/// unit-testable without a live Kubernetes API; see grid#42, where writing
/// unconditionally on every branch turned a stable, unchanged site into an
/// infinite reconcile hot-loop.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum CertPemWrite {
    /// `existing_status` already reflects this outcome; nothing to do.
    NoOp,
    /// Store the structurally-valid cert PEM.
    StoreValid,
    /// Reject with `TrustMaterialInvalid`, recording this diagnostic message.
    RejectInvalid {
        /// Diagnostic message to record in `status.message`.
        message: &'static str,
        /// Selects `error!` (private-key leak) vs `warn!` (malformed or
        /// oversized) logging in the caller.
        security_violation: bool,
    },
}

/// Pure decision: given the current `GridSite` status and a freshly-checked
/// [`CertPemStatus`], decide what (if anything) to write.
///
/// Never itself touches the Kubernetes API; see [`CertPemWrite`].
pub(super) fn decide_cert_pem_write(
    existing_status: Option<&GridSiteStatus>,
    cert_pem: &str,
    check: &CertPemStatus,
) -> CertPemWrite {
    match check {
        CertPemStatus::ValidStructure => {
            if existing_status.and_then(|s| s.public_cert_pem.as_deref()) == Some(cert_pem) {
                CertPemWrite::NoOp
            } else {
                CertPemWrite::StoreValid
            }
        },
        CertPemStatus::ContainsPrivateKey => {
            decide_reject_invalid(existing_status, CERT_PEM_MSG_CONTAINS_PRIVATE_KEY, true)
        },
        CertPemStatus::NotACertificate => decide_reject_invalid(existing_status, CERT_PEM_MSG_NOT_A_CERTIFICATE, false),
        CertPemStatus::TooLarge => decide_reject_invalid(existing_status, CERT_PEM_MSG_TOO_LARGE, false),
    }
}

/// Shared decision logic for the three invalid-cert-PEM outcomes: skip when
/// `existing_status` already records this exact `message`, otherwise reject.
pub(super) fn decide_reject_invalid(
    existing_status: Option<&GridSiteStatus>,
    message: &'static str,
    security_violation: bool,
) -> CertPemWrite {
    if already_recorded_invalid(existing_status, message) {
        CertPemWrite::NoOp
    } else {
        CertPemWrite::RejectInvalid {
            message,
            security_violation,
        }
    }
}

/// True when `existing` already records the given invalid-cert `message` with
/// no stored `publicCertPem`, meaning a re-patch with the same content would
/// be a redundant write.
pub(super) fn already_recorded_invalid(existing: Option<&GridSiteStatus>, message: &str) -> bool {
    existing.is_some_and(|s| {
        s.public_cert_pem.is_none() && s.reason == REASON_TRUST_MATERIAL_INVALID && s.message == message
    })
}

/// Validate a received site cert PEM and store (or reject) it in `GridSite`
/// status, per [`decide_cert_pem_write`]. Purely an imperative shell around
/// that pure decision: no branching logic lives here, only I/O and logging.
#[expect(
    clippy::cognitive_complexity,
    reason = "three sequential match arms, each a distinct security invariant (store/reject/security-log); splitting further would fragment cohesive I/O steps rather than reduce complexity"
)]
#[expect(
    clippy::large_stack_frames,
    reason = "async future over Kubernetes API types with serde_json values"
)]
pub(super) async fn reconcile_site_cert_pem(
    api: &Api<GridSite>,
    site_name: &str,
    existing_status: Option<&GridSiteStatus>,
    cert_pem: &str,
) -> Result<(), OperatorError> {
    match decide_cert_pem_write(existing_status, cert_pem, &trust_bundle::check_cert_pem(cert_pem)) {
        CertPemWrite::NoOp => {
            tracing::debug!(name = %site_name, "cert PEM status already up to date; skipping no-op status patch");
        },
        CertPemWrite::StoreValid => {
            // Use strategic merge patch (not SSA) so only publicCertPem is
            // updated; SSA with a partial payload would clear other status
            // fields managed by "grid-operator" (e.g., reason, message).
            let cert_merge = serde_json::json!({ "status": { "publicCertPem": cert_pem } });
            api.patch_status(site_name, &PatchParams::default(), &Patch::Merge(&cert_merge))
                .await?;
            tracing::info!(
                name = %site_name,
                "received and stored public site certificate PEM (structure valid; not chain-verified)"
            );
        },
        CertPemWrite::RejectInvalid {
            message,
            security_violation,
        } => {
            // Write a status marker so operators can see the invalid material.
            // Do not store the raw PEM; record only the invalid status.
            let invalid_status_doc = serde_json::json!({
                "apiVersion": "grid.praxis.fast/v1alpha1",
                "kind": "GridSite",
                "status": {
                    "publicCertPem": null,
                    "reason": REASON_TRUST_MATERIAL_INVALID,
                    "message": message
                }
            });
            api.patch_status(site_name, &PatchParams::default(), &Patch::Merge(&invalid_status_doc))
                .await?;
            if security_violation {
                tracing::error!(
                    name = %site_name,
                    "SECURITY: received cert PEM contains private key markers from remote SWIM peer; \
                     discarding: private keys must never appear in SWIM broadcasts"
                );
            } else {
                tracing::warn!(name = %site_name, %message, "rejected invalid cert PEM from remote site");
            }
        },
    }
    Ok(())
}

/// The applied `GridSite` for a discovered peer, named for the identity the probe verifies.
pub(super) fn discovered_site_spec(site: &DiscoveredSite, network_name: &str, plaintext: bool) -> Value {
    let mut spec = serde_json::json!({ "gridNetworkRef": site.grid_network_ref });
    if !site.egress_address.is_empty()
        && let Some(fields) = spec.as_object_mut()
    {
        let tls = if plaintext {
            serde_json::json!({ "mode": "Plaintext" })
        } else {
            serde_json::json!({
                "mode": "Mutual",
                "serverName": format!("{}.{}", site.site_id, certs::SPIFFE_TRUST_DOMAIN),
            })
        };
        fields.insert(
            "gatewayEndpoint".to_owned(),
            serde_json::json!({ "address": site.egress_address, "tls": tls }),
        );
    }
    serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridSite",
        "metadata": {
            "name": site.name,
            "labels": {
                "grid.praxis.fast/network": network_name,
                LABEL_AUTO_DISCOVERED: "true"
            },
            "annotations": { ANNOTATION_SITE_ID: site.site_id }
        },
        "spec": spec,
    })
}

/// Create or update `GridSite` resources for remote Alive SWIM members.
///
/// Uses server-side apply, so the call is idempotent: applying an already-existing
/// `GridSite` with the same spec is a no-op.  After the spec is applied, the
/// `status.phase` is set to `Discovered` **only if the current phase is `Pending`**,
/// preventing this controller from regressing a site that the `GridSite` controller
/// has already advanced to `Connecting` or beyond.
///
/// Phase ownership:
/// - Pending -> Discovered: this function (`GridNetwork` controller), based on SWIM Alive
/// - Discovered -> Connecting: `GridSite` controller, based on data-plane gateway address presence.
/// - Connecting -> Active: only an identity-verified TLS probe can promote a site. Plaintext probes report reachability
///   but remain in Connecting.
#[expect(
    clippy::large_stack_frames,
    reason = "async future over Kubernetes API types with serde_json values"
)]
pub(super) async fn reconcile_discovered_sites(
    ctx: &OperatorCtx,
    network: &GridNetwork,
    network_name: &str,
    local_site: &str,
    snapshot: &MembershipSnapshot,
) -> Result<(), OperatorError> {
    let client = &ctx.client;
    let plaintext = network_uses_plaintext_egress(network);
    let ttl = STUB_TTL;
    let api: Api<GridSite> = Api::all(client.clone());
    let all = api.list(&ListParams::default()).await?.items;
    let present = auto_discovered_stubs(&all, network_name);
    let vouching = vouched_sites(snapshot, ctx.started.elapsed());
    let mut stubs = collect_stale_stubs(&api, network_name, &vouching, ttl, &present).await?;

    let sites = discovered_sites_from_swim(network_name, local_site, snapshot);
    let mut capped = 0_usize;

    // Discovery runs only under Swim, where the chart names a declared peer as discovery does,
    // so it advances that object rather than a stub beside it.
    for site in &sites {
        if !admit_stub(&mut stubs, &site.name) {
            capped += 1;
            continue;
        }
        // Server-side apply the spec.  Creating on first call; updating on subsequent
        // calls is a no-op when the spec has not changed.
        let spec_doc = discovered_site_spec(site, network_name, plaintext);
        // Read before the apply, which writes only spec, so status is the same either side of it.
        let existing = api.get_opt(&site.name).await?;
        let noteworthy = stub_changed(existing.as_ref(), site);

        if existing.is_some() && !site.egress_address.is_empty() {
            let clear_legacy_endpoint = serde_json::json!({"spec": {"egress": null}});
            api.patch(
                &site.name,
                &PatchParams::default(),
                &Patch::Merge(&clear_legacy_endpoint),
            )
            .await?;
        }

        api.patch(
            &site.name,
            &PatchParams::apply(FIELD_MANAGER).force(),
            &Patch::Apply(&spec_doc),
        )
        .await?;

        // Fetch current status once and reuse it below for every write in this
        // iteration. Every status patch bumps the GridSite's resourceVersion,
        // which fires a watch event that re-triggers a GridNetwork reconcile
        // (related object updated), re-entering this same loop. Writing
        // unconditionally therefore turns a stable, unchanged site into an
        // infinite reconcile hot-loop; checking against current state first
        // makes each write idempotent in practice, not just in intent (see
        // grid#42).
        let existing_status = existing.and_then(|s| s.status);

        // Only write Discovered when the current phase is Pending.
        // If the GridSite controller has already advanced the phase (e.g. to
        // Connecting), we must not regress it.
        let should_write_discovered = matches!(
            existing_status.as_ref().map(|s| &s.phase),
            None | Some(GridSitePhase::Pending)
        );

        if should_write_discovered {
            let status_doc = serde_json::json!({
                "apiVersion": "grid.praxis.fast/v1alpha1",
                "kind": "GridSite",
                "status": {
                    "phase": "Discovered",
                    "reason": "SWIMDiscovered",
                    "message": "site observed as Alive SWIM member"
                }
            });

            api.patch_status(
                &site.name,
                &PatchParams::apply(FIELD_MANAGER).force(),
                &Patch::Apply(&status_doc),
            )
            .await?;
        }

        // Write received public cert PEM to status after structure validation.
        // Private key material must never be written to status; invalid PEM is
        // also rejected and recorded as TrustMaterialInvalid. Skips any patch
        // that would be a no-op given `existing_status`; otherwise every
        // reconcile re-issues an unconditional write, which (per the comment
        // above `existing_status`) becomes an infinite reconcile hot-loop even
        // when the remote site's cert hasn't changed (grid#42).
        if let Some(cert_pem) = &site.site_cert_pem {
            reconcile_site_cert_pem(&api, &site.name, existing_status.as_ref(), cert_pem).await?;
        }

        log_stub(site, network_name, noteworthy);
    }

    warn_capped(network_name, capped);
    Ok(())
}
