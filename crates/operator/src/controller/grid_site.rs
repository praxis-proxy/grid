//! [`GridSite`] controller.
//!
//! Reconciles [`GridSite`] resources: validates the grid network
//! reference, manages lifecycle phase transitions, and maintains
//! the trust bundle secret.
//!
//! [`GridSite`]: crate::crd::grid_site::GridSite

use std::{borrow::Cow, sync::Arc};

use k8s_openapi::api::core::v1::ObjectReference;
use kube::{
    Client, Resource as _,
    api::{Api, Patch, PatchParams},
    runtime::{
        controller::Action,
        events::{Event, EventType, Recorder, Reporter},
    },
};
use tokio::time::Duration;
use zeroize::Zeroizing;

use crate::{
    controller::grid_network,
    crd::{
        grid_network::{GridNetwork, PeerTrustMode},
        grid_site::{EgressConfig, EgressTls, EgressTlsMode, GridSite, GridSitePhase, GridSiteStatus},
        inference_provider::ConditionStatus,
    },
    error::OperatorError,
    resources::{
        gateway_probe::{
            CanonicalFingerprint, GatewayProbeOutcome, probe_transition, validate_canonical_pins, validate_server_name,
        },
        secret::read_secret_bytes,
        tls_probe::{
            PeerIdentity, build_tls_config, first_cert_der_from_pem, parse_ca_roots, parse_client_certs,
            parse_private_key, probe_gateway,
        },
    },
    rollup,
};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Requeue interval after a successful reconciliation.
///
/// Kept at 60 s so that Secret or trust-policy rotation is observed
/// within one minute without requiring a dedicated Secret watch.
const REQUEUE_INTERVAL: Duration = Duration::from_secs(60);

/// TCP connect timeout for plaintext gateway reachability probes.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------
// Reconcile
// ---------------------------------------------------------------------------

/// The event reference for a cluster-scoped site, placed in `namespace`.
fn event_reference(site: &GridSite, namespace: &str) -> ObjectReference {
    ObjectReference {
        namespace: Some(namespace.to_owned()),
        ..site.object_ref(&())
    }
}

/// What the `GridSite` controller reconciles with.
#[derive(Clone)]
pub struct SiteContext {
    /// Kubernetes API client.
    pub client: Arc<Client>,
    /// How this site learns its members; declared sites leave `Pending` without discovery only under Local.
    pub membership: crate::cli::Membership,
    /// This operator's site name, when it has an identity.
    pub site_name: Option<String>,
    /// The configured or discovered address for this operator's gateway.
    pub gateway_address: tokio::sync::watch::Receiver<Option<String>>,
}

/// Reconcile a [`GridSite`] resource.
///
/// # Errors
///
/// Returns [`OperatorError`] on Kubernetes API failures.
pub async fn reconcile(site: Arc<GridSite>, ctx: Arc<SiteContext>) -> Result<Action, OperatorError> {
    let client = Arc::clone(&ctx.client);
    let name = site.metadata.name.as_deref().unwrap_or_else(|| std::process::abort());

    let reporter = Reporter {
        controller: "grid-site-controller".into(),
        instance: None,
    };
    let object_ref = event_reference(&site, client.default_namespace());
    let recorder = Recorder::new(client.as_ref().clone(), reporter);

    tracing::debug!(name, "reconciling GridSite");

    let address = ctx.gateway_address.borrow().clone();
    let (probe_site, gateway_source) = apply_local_gateway_address(&site, ctx.site_name.as_deref(), address.as_deref());

    let network = match fetch_network(&site, client.as_ref()).await {
        Ok(network) => network,
        // A declared site can precede its GridNetwork, as this cluster's own does while it enrolls.
        Err(error @ OperatorError::NotFound(_)) => {
            tracing::debug!(name, %error, "GridSite has no GridNetwork yet");
            return Ok(Action::requeue(REQUEUE_INTERVAL));
        },
        Err(error) => return Err(error),
    };
    let current_phase = site.status.as_ref().map_or(&GridSitePhase::Pending, |s| &s.phase);

    let outcome = if needs_probe(current_phase) {
        let start = std::time::Instant::now();
        let result = evaluate_gateway(&probe_site, client.as_ref(), &network).await;
        let tls_mode = if is_plaintext_transport(&probe_site) {
            crate::metrics::ProbeTlsMode::Plaintext
        } else {
            crate::metrics::ProbeTlsMode::Mutual
        };
        crate::metrics::record_probe(&result, tls_mode, start.elapsed());
        Some(result)
    } else {
        None
    };

    let probed = outcome.is_some();
    let (next_phase, reason, message) = site_phase_for_gateway(
        current_phase,
        &probe_site,
        outcome.as_ref(),
        ctx.membership,
        gateway_source,
    );
    Box::pin(update_status(
        &site,
        client.as_ref(),
        &next_phase,
        &reason,
        &message,
        probed,
        &recorder,
        &object_ref,
    ))
    .await?;
    Box::pin(apply_conditions(&site, client.as_ref(), &reason, &message)).await?;

    Ok(Action::requeue(REQUEUE_INTERVAL))
}

/// Error policy for the [`GridSite`] controller.
pub fn error_policy(_site: Arc<GridSite>, error: &OperatorError, _ctx: Arc<SiteContext>) -> Action {
    tracing::error!(%error, "GridSite reconciliation failed");
    Action::requeue(Duration::from_secs(30))
}

// ---------------------------------------------------------------------------
// Network lookup
// ---------------------------------------------------------------------------

/// Fetch the referenced [`GridNetwork`].
async fn fetch_network(site: &GridSite, client: &Client) -> Result<GridNetwork, OperatorError> {
    let api: Api<GridNetwork> = Api::all(client.clone());
    let network_name = &site.spec.grid_network_ref;
    api.get(network_name)
        .await
        .map_err(|error| network_fetch_error(network_name, error))
}

/// A 404 is `NotFound`, which a local site requeues on quietly. Anything else stays a kube
/// error, so a denial or an apiserver fault is logged and retried as a failure.
fn network_fetch_error(network_name: &str, error: kube::Error) -> OperatorError {
    if matches!(&error, kube::Error::Api(status) if status.code == 404) {
        return OperatorError::NotFound(format!("GridNetwork {network_name}: {error}"));
    }
    OperatorError::Kube(error)
}

/// Whether the current phase requires a gateway probe.
fn needs_probe(phase: &GridSitePhase) -> bool {
    matches!(
        phase,
        GridSitePhase::Connecting | GridSitePhase::Active | GridSitePhase::Unreachable
    )
}

// ---------------------------------------------------------------------------
// Phase Determination
// ---------------------------------------------------------------------------

/// How the own site's gateway endpoint was supplied for reconciliation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GatewayAddressSource {
    /// The `GridSite` declares a usable gateway endpoint or operator settings supplied one.
    Available,
    /// This is a peer `GridSite`; the local gateway setting does not apply.
    Peer,
    /// The own `GridSite` has no declared or resolved gateway address.
    Undeclared,
}

/// Add this operator's resolved address to a reconciliation copy of its own `GridSite`.
fn apply_local_gateway_address<'site>(
    site: &'site GridSite,
    local_site: Option<&str>,
    address: Option<&str>,
) -> (Cow<'site, GridSite>, GatewayAddressSource) {
    let Some(name) = site.metadata.name.as_deref() else {
        return (Cow::Borrowed(site), GatewayAddressSource::Peer);
    };
    if local_site != Some(name) {
        return (Cow::Borrowed(site), GatewayAddressSource::Peer);
    }
    if site
        .spec
        .gateway_endpoint
        .as_ref()
        .is_some_and(|endpoint| !endpoint.address.trim().is_empty())
    {
        return (Cow::Borrowed(site), GatewayAddressSource::Available);
    }
    if let Some(address) = address.map(str::trim).filter(|address| !address.is_empty()) {
        let mut reconciled = site.clone();
        reconciled.spec.gateway_endpoint = Some(EgressConfig {
            address: address.to_owned(),
            tls: EgressTls {
                server_name: Some(crate::signals::gateway_server_name(name)),
                ..EgressTls::default()
            },
        });
        return (Cow::Owned(reconciled), GatewayAddressSource::Available);
    }
    (Cow::Borrowed(site), GatewayAddressSource::Undeclared)
}

/// Advance a site's phase, giving the own site an actionable reason when its endpoint is absent.
fn site_phase_for_gateway(
    current: &GridSitePhase,
    site: &GridSite,
    outcome: Option<&GatewayProbeOutcome>,
    membership: crate::cli::Membership,
    gateway_source: GatewayAddressSource,
) -> (GridSitePhase, String, String) {
    let (phase, reason, message) =
        site_phase_under(current, site, outcome, membership == crate::cli::Membership::Local);
    if gateway_source == GatewayAddressSource::Undeclared && phase != GridSitePhase::Left {
        return (
            phase,
            "GatewayAddressMissing".to_owned(),
            "this site's gateway address is not declared or discoverable; set gateway.address in the operator configuration"
                .to_owned(),
        );
    }
    (phase, reason, message)
}

/// The next lifecycle phase under Swim membership, as [`site_phase_under`] with `declared` false.
#[cfg(test)]
pub(crate) fn site_phase_next(
    current: &GridSitePhase,
    site: &GridSite,
    outcome: Option<&GatewayProbeOutcome>,
) -> (GridSitePhase, String, String) {
    site_phase_under(current, site, outcome, false)
}

/// Determine the next lifecycle phase for a [`GridSite`].
///
/// Pure function: the caller supplies the probe `outcome` (from
/// [`evaluate_gateway`]) for phases that require it.  Phases that do
/// not need a probe (`Pending`, `Discovered`, `Left`) ignore `outcome`.
/// Under `declared` membership a declared site with a dialable gateway endpoint leaves
/// `Pending` without discovery.
///
/// Returns `(next_phase, reason, message)`.  `reason` is machine-readable;
/// `message` is human-readable and never contains private material.
pub(crate) fn site_phase_under(
    current: &GridSitePhase,
    site: &GridSite,
    outcome: Option<&GatewayProbeOutcome>,
    declared: bool,
) -> (GridSitePhase, String, String) {
    let has_egress_address = site
        .spec
        .gateway_endpoint
        .as_ref()
        .is_some_and(|e| !e.address.trim().is_empty());

    match current {
        GridSitePhase::Pending
            if declared && has_egress_address && is_declared(site) && site.signals_endpoint(None).is_some() =>
        {
            (
                GridSitePhase::Connecting,
                "EndpointsDeclared".to_owned(),
                "gateway and signals endpoints declared; awaiting control-plane trust verification".to_owned(),
            )
        },
        GridSitePhase::Pending if declared && is_declared(site) && !has_egress_address => (
            GridSitePhase::Pending,
            "GatewayAddressMissing".to_owned(),
            "no gateway endpoint declared; set spec.gatewayEndpoint.address".to_owned(),
        ),
        GridSitePhase::Pending if declared && is_declared(site) => (
            GridSitePhase::Pending,
            "SignalsAddressMissing".to_owned(),
            "no dialable signals endpoint; set spec.signalsEndpoint or a dialable spec.gatewayEndpoint.address"
                .to_owned(),
        ),
        GridSitePhase::Pending => (
            GridSitePhase::Pending,
            "AwaitingDiscovery".to_owned(),
            "site record created; waiting for SWIM discovery to advance to Discovered".to_owned(),
        ),
        GridSitePhase::Discovered | GridSitePhase::Connecting | GridSitePhase::Active | GridSitePhase::Unreachable
            if gossip_address_refused(site) =>
        {
            (
                GridSitePhase::Discovered,
                "GossipedAddressRefused".to_owned(),
                "gossiped address is not a dialable literal IP:port; set spec.gatewayEndpoint.address".to_owned(),
            )
        },
        GridSitePhase::Discovered => {
            if has_egress_address {
                (
                    GridSitePhase::Connecting,
                    "GatewayAddressKnown".to_owned(),
                    "gateway address present; awaiting control-plane trust verification".to_owned(),
                )
            } else {
                (
                    GridSitePhase::Discovered,
                    "GatewayAddressMissing".to_owned(),
                    "gateway address not yet available; cannot advance to Connecting".to_owned(),
                )
            }
        },
        GridSitePhase::Left => (
            GridSitePhase::Left,
            "Left".to_owned(),
            "site has left the grid".to_owned(),
        ),
        GridSitePhase::Connecting | GridSitePhase::Active | GridSitePhase::Unreachable => {
            let outcome = outcome.unwrap_or(&GatewayProbeOutcome::AddressMissing);
            let t = probe_transition(current, outcome);
            // Unreachable keeps a verified spec routable under poll, so an edit no probe has
            // verified cannot hold it.
            let edited = site
                .status
                .as_ref()
                .is_some_and(|status| status.observed_generation != site.metadata.generation.unwrap_or(0));
            if edited && t.phase == GridSitePhase::Unreachable {
                return (
                    GridSitePhase::Connecting,
                    "SpecUnverified".to_owned(),
                    "gateway endpoint changed and no probe has verified it".to_owned(),
                );
            }
            (t.phase, t.reason.to_owned(), t.message)
        },
    }
}

/// Whether `site` was declared rather than created by SWIM discovery.
pub(crate) fn is_declared(site: &GridSite) -> bool {
    site.metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(grid_network::LABEL_AUTO_DISCOVERED))
        .is_none_or(|value| value != "true")
}

// ---------------------------------------------------------------------------
// Gateway evaluation
// ---------------------------------------------------------------------------

/// Evaluate the gateway health of a [`GridSite`].
///
/// For plaintext transport, performs a bounded TCP probe for diagnostics.
/// Plaintext reachability never makes a site routing-eligible.
/// For TLS transport, loads trust material from Kubernetes Secrets
/// and performs a bounded TLS handshake with certificate verification.
///
/// Never leaks private key material in the returned outcome.
async fn evaluate_gateway(site: &GridSite, client: &Client, network: &GridNetwork) -> GatewayProbeOutcome {
    let probe_addr = site.spec.gateway_endpoint.as_ref().and_then(|e| {
        if e.address.trim().is_empty() {
            None
        } else {
            Some(e.address.as_str())
        }
    });

    let Some(addr) = probe_addr else {
        return GatewayProbeOutcome::AddressMissing;
    };
    // Never dial a gossiped address the guard refuses.
    if gossip_address_refused(site) {
        return GatewayProbeOutcome::AddressMissing;
    }

    if is_plaintext_transport(site) {
        return if tcp_probe(addr).await {
            GatewayProbeOutcome::PlaintextReachable
        } else {
            GatewayProbeOutcome::PlaintextUnreachable
        };
    }

    match build_probe_config_from_secrets(site, addr, client, network).await {
        Ok(config) => probe_gateway(&config).await,
        Err(outcome) => outcome,
    }
}

/// Whether a gossiped address is a literal `IP:port` off loopback, link-local, unspecified, and metadata.
fn is_dialable_gossip(addr: &str) -> bool {
    addr.parse::<std::net::SocketAddr>()
        .is_ok_and(|socket| socket.port() != 0 && crate::signals::is_dialable_ip(socket.ip()))
}

/// Whether this is a discovered stub whose gossiped address the dial guard refuses.
///
/// A declared `GridSite` may name a host; a stub's address is copied from gossip.
fn gossip_address_refused(site: &GridSite) -> bool {
    let stub = grid_network::peer_site_key(site).is_some_and(|(_, enrolled)| !enrolled);
    stub && site
        .spec
        .gateway_endpoint
        .as_ref()
        .map(|egress| egress.address.as_str())
        .is_some_and(|addr| !addr.trim().is_empty() && !is_dialable_gossip(addr))
}

/// SWIM-advertised leaf DER, or `None` when absent or unparseable.
///
/// Gossiped, so unparseable is ignored: an `Err` would skip the authenticating handshake.
fn advertised_leaf_der(site: &GridSite) -> Option<Vec<u8>> {
    site.status
        .as_ref()
        .and_then(|s| s.public_cert_pem.as_ref())
        .and_then(|pem| match first_cert_der_from_pem(pem) {
            Ok(der) => Some(der),
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    site = site.metadata.name.as_deref().unwrap_or_default(),
                    "ignoring unparseable advertised certificate"
                );
                None
            },
        })
}

/// Build a `ProbeConfig` by loading trust material from Kubernetes
/// Secrets referenced by the `GridNetwork`.
///
/// Returns a `GatewayProbeOutcome` on failure so the caller can
/// report the precise failure mode.
async fn build_probe_config_from_secrets(
    site: &GridSite,
    addr: &str,
    client: &Client,
    network: &GridNetwork,
) -> Result<crate::resources::tls_probe::ProbeConfig, GatewayProbeOutcome> {
    use GatewayProbeOutcome as O;

    let ca_ref = network.spec.tls.ca_secret_ref.as_ref().ok_or(O::TrustMaterialMissing)?;
    let ca_bytes = read_secret_bytes(client, ca_ref, "ca.crt")
        .await
        .map_err(|_err| O::TrustMaterialMissing)?
        .into_bytes()
        .ok_or(O::TrustMaterialMissing)?;
    let roots = parse_ca_roots(&ca_bytes).map_err(|_err| O::TrustMaterialInvalid)?;

    let secret_ref = network
        .spec
        .tls
        .site_secret_ref
        .as_ref()
        .ok_or(O::TrustMaterialMissing)?;
    let cert_bytes = read_secret_bytes(client, secret_ref, "tls.crt")
        .await
        .map_err(|_err| O::TrustMaterialMissing)?
        .into_bytes()
        .ok_or(O::TrustMaterialMissing)?;
    let key_bytes = Zeroizing::new(
        read_secret_bytes(client, secret_ref, "tls.key")
            .await
            .map_err(|_err| O::TrustMaterialMissing)?
            .into_bytes()
            .ok_or(O::TrustMaterialMissing)?,
    );
    let client_certs = parse_client_certs(&cert_bytes).map_err(|_err| O::TrustMaterialInvalid)?;
    let client_key = parse_private_key(&key_bytes).map_err(|_err| O::TrustMaterialInvalid)?;

    let tls_config =
        build_tls_config(roots, Some(client_certs), Some(client_key)).map_err(|_err| O::TrustMaterialInvalid)?;

    let server_name_str = site
        .spec
        .gateway_endpoint
        .as_ref()
        .and_then(|e| e.tls.server_name.as_deref())
        .ok_or(O::TrustMaterialMissing)?;
    validate_server_name(server_name_str).map_err(|_err| O::TrustMaterialInvalid)?;
    // The site's leaf carries only its own name, so any other would verify a different site.
    if let Some((site_id, _)) = grid_network::peer_site_key(site)
        && !server_name_str
            .trim()
            .eq_ignore_ascii_case(&crate::signals::gateway_server_name(&site_id))
    {
        tracing::warn!(
            site = %site_id,
            server_name = server_name_str,
            "gateway serverName is not the site's own name; refusing to probe"
        );
        return Err(O::TrustMaterialInvalid);
    }
    let server_name =
        crate::resources::tls_backend::parse_server_name(server_name_str).map_err(|_err| O::TrustMaterialInvalid)?;

    let identity = match network
        .spec
        .peer_trust
        .as_ref()
        .map(|trust| trust.mode)
        .unwrap_or_default()
    {
        PeerTrustMode::Pin => PeerIdentity::Pins(resolve_pins(site)?),
        PeerTrustMode::Spiffe => {
            let (site_id, _) = grid_network::peer_site_key(site).ok_or(O::TrustMaterialMissing)?;
            PeerIdentity::Spiffe(certs::spiffe_id(&site_id))
        },
    };

    Ok(crate::resources::tls_probe::ProbeConfig {
        address: addr.to_owned(),
        tls_config,
        server_name,
        identity,
        advertised_leaf_der: advertised_leaf_der(site),
    })
}

/// Resolve the canonical fingerprint pins from the [`GridSite`] trust policy.
///
/// Enforces mutual exclusion between `certFingerprint` (legacy) and
/// `canonicalFingerprints` (canonical).  When only the legacy field is set,
/// the probe fails closed; migration to canonical format is required.
///
/// Missing pin policy is reported separately from malformed pin policy so
/// operators can distinguish incomplete bootstrap from invalid configuration.
fn resolve_pins(site: &GridSite) -> Result<Vec<CanonicalFingerprint>, GatewayProbeOutcome> {
    use GatewayProbeOutcome as O;

    let Some(trust) = site.spec.trust.as_ref() else {
        return Err(O::TrustMaterialMissing);
    };

    let has_legacy = trust.cert_fingerprint.is_some();
    let has_canonical = trust.canonical_fingerprints.as_ref().is_some_and(|v| !v.is_empty());

    if has_legacy && has_canonical {
        tracing::warn!("certFingerprint and canonicalFingerprints are mutually exclusive");
        return Err(O::TrustMaterialInvalid);
    }

    if has_legacy {
        tracing::warn!("certFingerprint is deprecated; migrate to canonicalFingerprints");
        return Err(O::TrustMaterialInvalid);
    }

    match trust.canonical_fingerprints.as_ref() {
        Some(fps) => validate_canonical_pins(fps).map_err(|e| {
            tracing::warn!(error = %e, "canonical pin validation failed");
            O::TrustMaterialInvalid
        }),
        None => Err(O::TrustMaterialMissing),
    }
}

/// Whether the site's egress transport is plaintext (no TLS).
fn is_plaintext_transport(site: &GridSite) -> bool {
    site.spec
        .gateway_endpoint
        .as_ref()
        .is_some_and(|e| e.tls.mode == EgressTlsMode::Plaintext)
}

/// Attempt a TCP connection to `addr` with [`PROBE_TIMEOUT`].
///
/// Returns `true` if the connection succeeds within the timeout, `false`
/// otherwise.  Used only for plaintext transport probes.
async fn tcp_probe(addr: &str) -> bool {
    tokio::time::timeout(PROBE_TIMEOUT, tokio::net::TcpStream::connect(addr))
        .await
        .is_ok_and(|r| r.is_ok())
}

// ---------------------------------------------------------------------------
// Status Update
// ---------------------------------------------------------------------------

/// Patch the `GridSite` status subresource.
///
/// Patches only fields owned by this controller. `capabilities` and
/// `public_cert_pem` are owned by SWIM reconciliation and are deliberately
/// omitted. Updates `last_probe_time` when a probe was executed and
/// `last_transition_time` when the phase changes.
#[expect(
    clippy::too_many_arguments,
    clippy::cognitive_complexity,
    reason = "status patch requires phase, reason, message, and probe flag from the reconcile caller; \
              CAS conflict handling + mutation detection adds branches"
)]
async fn update_status(
    site: &GridSite,
    client: &Client,
    phase: &GridSitePhase,
    reason: &str,
    message: &str,
    probed: bool,
    recorder: &Recorder,
    object_ref: &ObjectReference,
) -> Result<(), OperatorError> {
    let name = site.metadata.name.as_deref().unwrap_or_else(|| std::process::abort());

    let existing = site.status.as_ref();
    let current_phase = existing.map(|s| &s.phase);
    let phase_changed = current_phase != Some(phase);

    let now = rfc3339_now();
    let probe_time = if probed {
        now.clone()
    } else {
        existing.and_then(|s| s.last_probe_time.clone())
    };
    let transition_time = if phase_changed {
        now
    } else {
        existing.and_then(|s| s.last_transition_time.clone())
    };

    let api: Api<GridSite> = Api::all(client.clone());
    let status = GridSiteStatus {
        phase: phase.clone(),
        observed_generation: site.metadata.generation.unwrap_or(0),
        reason: reason.to_owned(),
        message: message.to_owned(),
        capabilities: existing.map_or_else(Default::default, |s| s.capabilities.clone()),
        conditions: existing.map_or_else(Vec::new, |s| s.conditions.clone()),
        last_probe_time: probe_time,
        last_transition_time: transition_time,
        public_cert_pem: existing.and_then(|s| s.public_cert_pem.clone()),
        absent_since: existing.and_then(|s| s.absent_since.clone()),
    };

    if !grid_site_status_needs_update(existing, &status) {
        return Ok(());
    }

    // Patch only fields owned by this controller. The GridNetwork controller
    // updates capabilities and publicCertPem independently; replacing the
    // complete status object here could overwrite a newer SWIM observation.
    //
    // Include metadata.resourceVersion as a CAS precondition so the API
    // server returns 409 Conflict if another replica already wrote a newer
    // version. On conflict we yield silently; the informer will deliver
    // the updated object on the next reconcile.
    let rv = site.metadata.resource_version.as_deref();
    let patch = grid_site_owned_status_patch(&status, rv);

    let patched = match api
        .patch_status(name, &PatchParams::default(), &Patch::Merge(patch))
        .await
    {
        Ok(p) => p,
        Err(kube::Error::Api(e)) if e.code == 409 => {
            tracing::debug!(
                grid_site = name,
                "status patch conflict; another replica won the CAS race"
            );
            return Ok(());
        },
        Err(e) => return Err(e.into()),
    };

    // Mutation detection: compare resourceVersion before/after to gate
    // Event emission and metric recording.
    let patched_rv = patched.metadata.resource_version.as_deref();
    let patch_caused_mutation = rv != patched_rv;

    let reason_changed = existing.is_none_or(|current| current.reason != reason);
    if patch_caused_mutation && (phase_changed || reason_changed) {
        tracing::info!(
            grid_site = name,
            previous_phase = ?current_phase,
            phase = ?phase,
            reason,
            "GridSite gateway health state changed"
        );

        let event_type = event_type_for_reason(reason);
        let event_note = truncate_event_note(message);
        if let Err(e) = recorder
            .publish(
                &Event {
                    type_: event_type,
                    reason: reason.to_owned(),
                    note: Some(event_note),
                    action: "GatewayProbe".to_owned(),
                    secondary: None,
                },
                object_ref,
            )
            .await
        {
            tracing::warn!(error = %e, "failed to publish GridSite event");
        }

        crate::metrics::record_phase_transition(current_phase, phase, reason);
    }

    Ok(())
}

/// Server-side apply manager for `Connected`.
pub(crate) const PROBE_FIELD_MANAGER: &str = "grid-operator-probe";

/// Server-side apply manager for the roll-up. Not `grid-operator`, whose discovery applies
/// on this status omit conditions and would remove them.
pub(crate) const ROLLUP_FIELD_MANAGER: &str = "grid-operator-site";

/// The condition type for a verified gateway.
pub(crate) const CONNECTED: &str = "Connected";

/// `Connected` from the phase step's `reason` and `message`, and the change moving without a
/// person, if any.
fn connected_verdict<'step>(
    reason: &str,
    message: &'step str,
) -> ((ConditionStatus, String, String), Option<rollup::Cause<'step>>) {
    let probing = Some(("Probing", message));
    let (status, reason, moving) = match reason {
        "TlsVerified" | "AdvertisedCertMismatch" => {
            return ((ConditionStatus::True, CONNECTED.to_owned(), String::new()), None);
        },
        "GatewayAddressKnown" => (ConditionStatus::Unknown, "AwaitingFirstCheck", probing),
        // The probe on the edited address failed to connect, and the next probe retries it.
        "SpecUnverified" => (ConditionStatus::False, "Unreachable", probing),
        "GatewayAddressMissing" => (ConditionStatus::False, "AddressMissing", None),
        "GossipedAddressRefused" => (ConditionStatus::False, "AddressRefused", None),
        "ConnectTimeout" | "ConnectionFailed" | "PlaintextUnreachable" => (ConditionStatus::False, "Unreachable", None),
        "HandshakeTimeout" | "TlsProtocolError" => (ConditionStatus::False, "TLSProtocolError", None),
        other => (ConditionStatus::False, other, None),
    };
    ((status, reason.to_owned(), message.to_owned()), moving)
}

/// What degrades a peer without gating it: this site's view of its signals, then of its
/// catalog, as (reason, message) with the message naming the condition. `Unknown`, absent, or
/// an egress-only peer, which declares no signals to read, degrades nothing.
fn peer_concern(held: &[crate::crd::inference_provider::Condition]) -> Option<(String, String)> {
    [
        crate::peer_reach::SIGNALS_REACHABLE,
        crate::peer_reach::CATALOG_ACCEPTED,
    ]
    .iter()
    .find_map(|type_| {
        held.iter().find(|held| {
            held.type_ == *type_
                && held.status == ConditionStatus::False
                && held.reason != crate::peer_reach::EGRESS_ONLY
        })
    })
    .map(|bad| (bad.reason.clone(), format!("{}: {}", bad.type_, bad.message)))
}

/// Write `Connected` and the roll-up when either changed.
async fn apply_conditions(site: &GridSite, client: &Client, reason: &str, message: &str) -> Result<(), OperatorError> {
    let name = site.metadata.name.as_deref().unwrap_or_else(|| std::process::abort());
    let held = site
        .status
        .as_ref()
        .map_or(&[][..], |status| status.conditions.as_slice());
    let generation = site.metadata.generation;
    let Some(now) = rfc3339_now() else {
        return Ok(());
    };
    let ((status, reason, message), moving) = connected_verdict(reason, message);
    let stamp = rollup::Stamp { generation, now: &now };
    let connected = rollup::condition(held, CONNECTED, (status, reason.as_str(), message), stamp);
    let concern = peer_concern(held);
    let degraded = concern.as_ref().map(|(why, detail)| (why.as_str(), detail.as_str()));
    let trio = rollup::trio(held, &[&connected], (degraded, moving), stamp);
    let api: Api<GridSite> = Api::all(client.clone());
    for (manager, conditions) in [
        (PROBE_FIELD_MANAGER, std::slice::from_ref(&connected)),
        (ROLLUP_FIELD_MANAGER, trio.as_slice()),
    ] {
        if rollup::differs(held, conditions) {
            let patch = Patch::Apply(conditions_patch(conditions));
            Box::pin(api.patch_status(name, &PatchParams::apply(manager).force(), &patch)).await?;
        }
    }
    Ok(())
}

/// A status apply carrying `conditions` alone.
fn conditions_patch(conditions: &[crate::crd::inference_provider::Condition]) -> serde_json::Value {
    serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridSite",
        "status": { "conditions": conditions }
    })
}

/// Map a status reason to a Kubernetes [`EventType`].
///
/// [`Normal`] for successful lifecycle progressions and expected states;
/// [`Warning`] for trust, identity, and connectivity failures.
///
/// [`Normal`]: EventType::Normal
/// [`Warning`]: EventType::Warning
fn event_type_for_reason(reason: &str) -> EventType {
    match reason {
        // AdvertisedCertMismatch is a success path, so Warning would be false alarm.
        "TlsVerified" | "AwaitingDiscovery" | "GatewayAddressKnown" | "Left" | "AdvertisedCertMismatch" => {
            EventType::Normal
        },
        _ => EventType::Warning,
    }
}

/// Truncate an event note to a bounded length.
///
/// Reuses [`MAX_STATUS_MESSAGE_LEN`](crate::resources::gateway_probe::MAX_STATUS_MESSAGE_LEN)
/// from [`gateway_probe`](crate::resources::gateway_probe) to keep
/// Event notes well within the Kubernetes soft 1 KB limit and prevent
/// accidental PEM or key leakage.
fn truncate_event_note(message: &str) -> String {
    use crate::resources::gateway_probe::MAX_STATUS_MESSAGE_LEN;
    if message.chars().count() <= MAX_STATUS_MESSAGE_LEN {
        message.to_owned()
    } else {
        let mut s: String = message.chars().take(MAX_STATUS_MESSAGE_LEN - 3).collect();
        s.push_str("...");
        s
    }
}

/// Whether the controller-owned status fields differ.
///
/// `last_probe_time` and `last_transition_time` are rewritten every probed
/// reconcile, so comparing them would re-patch each pass into a hot loop.
/// `capabilities` and `public_cert_pem` are SWIM-owned and not patched here.
fn grid_site_status_needs_update(current: Option<&GridSiteStatus>, desired: &GridSiteStatus) -> bool {
    let Some(current) = current else {
        return true;
    };
    current.phase != desired.phase
        || current.reason != desired.reason
        || current.message != desired.message
        || current.observed_generation != desired.observed_generation
}

/// Build a merge patch containing only fields owned by the `GridSite`
/// controller, with `metadata.resourceVersion` as a CAS precondition.
fn grid_site_owned_status_patch(status: &GridSiteStatus, resource_version: Option<&str>) -> serde_json::Value {
    serde_json::json!({
        "metadata": {
            "resourceVersion": resource_version
        },
        "status": {
            "phase": status.phase,
            "observedGeneration": status.observed_generation,
            "reason": status.reason,
            "message": status.message,
            "lastProbeTime": status.last_probe_time,
            "lastTransitionTime": status.last_transition_time
        }
    })
}

/// Current UTC time as an RFC 3339 string.
///
/// Returns `None` on format failure rather than panicking.
fn rfc3339_now() -> Option<String> {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .ok()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::{
        convert::Infallible,
        future::ready,
        sync::atomic::{AtomicBool, Ordering},
    };

    use super::*;

    #[test]
    fn an_egress_only_peer_is_not_degraded_but_a_refused_catalog_still_is() {
        let held = |reason: &str| crate::crd::inference_provider::Condition {
            type_: crate::peer_reach::SIGNALS_REACHABLE.to_owned(),
            status: ConditionStatus::False,
            reason: reason.to_owned(),
            message: "m".to_owned(),
            last_transition_time: "t".to_owned(),
            observed_generation: None,
        };
        assert_eq!(peer_concern(&[held(crate::peer_reach::EGRESS_ONLY)]), None);
        assert_eq!(
            peer_concern(&[held("Timeout")]).map(|(reason, _)| reason).as_deref(),
            Some("Timeout")
        );
    }

    /// An apiserver status with `code`, as `error::tests` scripts one.
    fn api(code: u16) -> kube::Error {
        kube::Error::Api(Box::new(kube::core::Status::failure("scripted", "r").with_code(code)))
    }

    /// Only a missing `GridNetwork` takes the local site's quiet requeue. A denial or an
    /// apiserver fault must surface through the error policy.
    #[test]
    fn only_a_missing_grid_network_is_not_found() {
        assert!(
            matches!(network_fetch_error("net", api(404)), OperatorError::NotFound(_)),
            "404 is a GridNetwork not yet applied"
        );
        assert!(
            matches!(network_fetch_error("net", api(403)), OperatorError::Kube(_)),
            "a denial is not a missing GridNetwork"
        );
        assert!(
            matches!(network_fetch_error("net", api(503)), OperatorError::Kube(_)),
            "an apiserver fault is not a missing GridNetwork"
        );
    }

    #[tokio::test]
    async fn reconcile_requeues_without_writes_when_grid_network_is_missing() -> Result<(), Box<dyn std::error::Error>>
    {
        let not_found =
            serde_json::to_vec(&kube::core::Status::failure("GridNetwork not found", "NotFound").with_code(404))?;
        let requested = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&requested);
        let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
            assert_eq!(
                request.method(),
                http::Method::GET,
                "a missing network must not trigger a write"
            );
            assert_eq!(
                request.uri().path(),
                "/apis/grid.praxis.fast/v1alpha1/gridnetworks/test-net",
                "reconcile must look up the referenced GridNetwork"
            );
            assert!(!observed.swap(true, Ordering::Relaxed), "only one lookup is expected");

            let mut response = http::Response::new(kube::client::Body::from(not_found.clone()));
            *response.status_mut() = http::StatusCode::NOT_FOUND;
            ready(Ok::<_, Infallible>(response))
        });
        let (_sender, gateway_address) = tokio::sync::watch::channel(None);
        let ctx = SiteContext {
            client: Arc::new(Client::new(service, "default")),
            membership: crate::cli::Membership::Local,
            site_name: Some("test-site".to_owned()),
            gateway_address,
        };

        let action = Box::pin(reconcile(Arc::new(site_no_egress(None)), Arc::new(ctx))).await?;
        assert!(
            requested.load(Ordering::Relaxed),
            "reconcile must observe the API's 404"
        );
        assert_eq!(
            action,
            Action::requeue(REQUEUE_INTERVAL),
            "the site must retry when its network is missing"
        );
        Ok(())
    }

    #[test]
    fn grid_site_status_update_is_skipped_when_semantically_unchanged() {
        let baseline = GridSiteStatus {
            phase: GridSitePhase::Active,
            observed_generation: 2,
            reason: "Ready".to_owned(),
            message: "gateway reachable".to_owned(),
            ..GridSiteStatus::default()
        };
        assert!(!grid_site_status_needs_update(Some(&baseline), &baseline));

        let changed = GridSiteStatus {
            phase: GridSitePhase::Unreachable,
            ..baseline.clone()
        };
        assert!(grid_site_status_needs_update(Some(&baseline), &changed));
        assert!(grid_site_status_needs_update(None, &baseline));
    }

    #[test]
    fn grid_site_status_update_is_skipped_when_only_the_probe_timestamp_changed() {
        let baseline = GridSiteStatus {
            phase: GridSitePhase::Active,
            observed_generation: 2,
            reason: "Ready".to_owned(),
            message: "gateway reachable".to_owned(),
            last_probe_time: Some("2026-01-01T00:00:00Z".to_owned()),
            last_transition_time: Some("2026-01-01T00:00:00Z".to_owned()),
            ..GridSiteStatus::default()
        };
        // A probe that changed nothing still rewrites the timestamps, which the guard must ignore.
        let probed_again = GridSiteStatus {
            last_probe_time: Some("2026-01-01T00:00:30Z".to_owned()),
            last_transition_time: Some("2026-01-01T00:00:30Z".to_owned()),
            ..baseline.clone()
        };
        assert!(
            !grid_site_status_needs_update(Some(&baseline), &probed_again),
            "a timestamp-only change must not trigger a status write"
        );
    }

    #[test]
    fn status_patch_does_not_claim_swim_owned_fields() {
        let status = GridSiteStatus {
            capabilities: crate::crd::grid_site::SiteCapabilities {
                inference: true,
                ..Default::default()
            },
            public_cert_pem: Some("sentinel-public-cert".to_owned()),
            phase: GridSitePhase::Active,
            reason: "TlsVerified".to_owned(),
            ..Default::default()
        };
        let patch = grid_site_owned_status_patch(&status, Some("12345"));
        let owned = patch
            .get("status")
            .and_then(serde_json::Value::as_object)
            .unwrap_or_else(|| std::process::abort());
        assert!(!owned.contains_key("capabilities"));
        assert!(!owned.contains_key("publicCertPem"));
    }

    /// `Connected` status, reason and in-flight reason for a phase step's `reason`.
    fn connected_for(reason: &str) -> (&'static str, String, Option<&'static str>) {
        let ((status, connected, _), moving) = connected_verdict(reason, "detail");
        (
            status.as_str(),
            connected,
            moving.map(|(probing, _)| if probing == "Probing" { "Probing" } else { "other" }),
        )
    }

    /// Checks that Connected status preserves each lifecycle reason and its verdict.
    #[test]
    fn connected_names_the_cause() {
        let cases = [
            ("TlsVerified", ("True", CONNECTED, None)),
            ("AdvertisedCertMismatch", ("True", CONNECTED, None)),
            ("ConnectTimeout", ("False", "Unreachable", None)),
            ("PlaintextUnreachable", ("False", "Unreachable", None)),
            ("HandshakeTimeout", ("False", "TLSProtocolError", None)),
            ("GatewayAddressMissing", ("False", "AddressMissing", None)),
            ("GossipedAddressRefused", ("False", "AddressRefused", None)),
            ("UntrustedIssuer", ("False", "UntrustedIssuer", None)),
        ];
        for (reason, expected) in cases {
            let (status, connected, moving) = connected_for(reason);
            assert_eq!((status, connected.as_str(), moving), expected);
        }
    }

    #[test]
    fn probing_moves_without_a_person() {
        let awaiting = connected_for("GatewayAddressKnown");
        assert_eq!(awaiting, ("Unknown", "AwaitingFirstCheck".to_owned(), Some("Probing")));
        assert_eq!(
            connected_for("SpecUnverified"),
            ("False", "Unreachable".to_owned(), Some("Probing"))
        );
    }

    #[test]
    fn status_patch_includes_resource_version_as_cas_precondition() {
        let status = GridSiteStatus {
            phase: GridSitePhase::Connecting,
            reason: "PinMismatch".to_owned(),
            ..Default::default()
        };
        let patch = grid_site_owned_status_patch(&status, Some("99887"));
        let rv = patch
            .get("metadata")
            .and_then(|m| m.get("resourceVersion"))
            .and_then(serde_json::Value::as_str);
        assert_eq!(rv, Some("99887"), "patch must carry resourceVersion for CAS");
    }

    #[test]
    fn status_patch_carries_null_resource_version_when_absent() {
        let status = GridSiteStatus::default();
        let patch = grid_site_owned_status_patch(&status, None);
        let rv = patch.get("metadata").and_then(|m| m.get("resourceVersion"));
        assert!(
            rv.is_some_and(serde_json::Value::is_null),
            "patch should carry null resourceVersion when not set"
        );
    }
    use crate::crd::grid_site::GridSiteSpec;

    fn site_with_egress(phase: Option<GridSitePhase>, egress: &str) -> GridSite {
        GridSite {
            metadata: kube::api::ObjectMeta {
                name: Some("test-site".to_owned()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GridSiteSpec {
                grid_network_ref: "test-net".to_owned(),
                gateway_endpoint: Some(EgressConfig {
                    address: egress.to_owned(),
                    tls: EgressTls::default(),
                }),
                region: None,
                sovereignty_zone: None,
                zone: None,
                trust: None,
                signals_endpoint: None,
            },
            status: phase.map(|p| GridSiteStatus {
                phase: p,
                observed_generation: 1,
                ..Default::default()
            }),
        }
    }

    #[test]
    fn site_events_go_to_the_operator_namespace() {
        let reference = event_reference(&site_no_egress(None), "grid");
        assert_eq!(reference.namespace.as_deref(), Some("grid"), "not default");
        assert_eq!(reference.name.as_deref(), Some("test-site"), "still names the site");
        assert_eq!(reference.kind.as_deref(), Some("GridSite"), "references a GridSite");
    }

    fn site_no_egress(phase: Option<GridSitePhase>) -> GridSite {
        GridSite {
            metadata: kube::api::ObjectMeta {
                name: Some("test-site".to_owned()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GridSiteSpec {
                grid_network_ref: "test-net".to_owned(),
                gateway_endpoint: None,
                region: None,
                sovereignty_zone: None,
                zone: None,
                trust: None,
                signals_endpoint: None,
            },
            status: phase.map(|p| GridSiteStatus {
                phase: p,
                observed_generation: 1,
                ..Default::default()
            }),
        }
    }

    // -----------------------------------------------------------------------
    // site_phase_next: non-probe phases (outcome = None)
    // -----------------------------------------------------------------------

    fn declared_at(address: &str) -> GridSite {
        site_with_egress(Some(GridSitePhase::Pending), address)
    }

    #[test]
    fn under_swim_a_declared_site_still_waits_for_discovery() {
        let site = declared_at("peer.example.com:443");
        let (next, reason, _msg) = site_phase_next(&GridSitePhase::Pending, &site, None);
        assert_eq!(
            next,
            GridSitePhase::Pending,
            "Swim keeps the discovery-driven lifecycle"
        );
        assert_eq!(reason, "AwaitingDiscovery");
    }

    #[test]
    fn pending_declared_with_both_endpoints_advances_to_connecting() {
        let site = declared_at("peer.example.com:443");
        let (next, reason, _msg) = site_phase_under(&GridSitePhase::Pending, &site, None, true);
        assert_eq!(next, GridSitePhase::Connecting, "declared endpoints need no discovery");
        assert_eq!(reason, "EndpointsDeclared");
    }

    /// Checks the missing-address reason for an own site with no declared endpoint.
    #[test]
    fn pending_declared_without_a_gateway_reports_missing() {
        let mut site = declared_at("peer.example.com:443");
        site.spec.gateway_endpoint = None;
        let (site, source) = apply_local_gateway_address(&site, Some("test-site"), None);
        let (next, reason, message) = site_phase_for_gateway(
            &GridSitePhase::Pending,
            &site,
            None,
            crate::cli::Membership::Local,
            source,
        );
        assert_eq!(next, GridSitePhase::Pending, "no gateway, no endpoints");
        assert_eq!(reason, "GatewayAddressMissing");
        assert!(
            message.contains("gateway.address"),
            "message names the configuration setting"
        );
    }

    /// Checks that a resolved operator address advances its own site without changing the API spec.
    #[test]
    fn local_gateway_override_advances_the_own_site_without_mutating_its_spec() {
        let site = site_no_egress(Some(GridSitePhase::Pending));
        let (reconciled, source) = apply_local_gateway_address(&site, Some("test-site"), Some("gateway.test:8443"));
        let endpoint = reconciled
            .spec
            .gateway_endpoint
            .as_ref()
            .unwrap_or_else(|| std::process::abort());
        assert_eq!(source, GatewayAddressSource::Available);
        assert_eq!(endpoint.address, "gateway.test:8443");
        assert_eq!(endpoint.tls.server_name.as_deref(), Some("test-site.grid.internal"));
        assert!(site.spec.gateway_endpoint.is_none(), "the API object remains unchanged");
        let (next, reason, _) = site_phase_for_gateway(
            &GridSitePhase::Pending,
            &reconciled,
            None,
            crate::cli::Membership::Local,
            source,
        );
        assert_eq!(
            next,
            GridSitePhase::Connecting,
            "the override supplies the own gateway endpoint"
        );
        assert_eq!(reason, "EndpointsDeclared");
    }

    /// Checks declared-endpoint precedence and keeps the local override off peer sites.
    #[test]
    fn declared_own_endpoint_wins_and_the_local_override_does_not_apply_to_peers() {
        let own_site = site_with_egress(Some(GridSitePhase::Pending), "declared.test:8443");
        let (own_site, own_source) =
            apply_local_gateway_address(&own_site, Some("test-site"), Some("gateway.test:9443"));
        assert_eq!(own_source, GatewayAddressSource::Available);
        assert_eq!(
            own_site
                .spec
                .gateway_endpoint
                .as_ref()
                .map(|endpoint| endpoint.address.as_str()),
            Some("declared.test:8443"),
            "the declared endpoint takes precedence over the local setting"
        );

        let peer = site_no_egress(Some(GridSitePhase::Pending));
        let (peer, peer_source) = apply_local_gateway_address(&peer, Some("another-site"), Some("gateway.test:9443"));
        assert_eq!(peer_source, GatewayAddressSource::Peer);
        assert!(
            peer.spec.gateway_endpoint.is_none(),
            "the local override stays on this site's record"
        );
    }

    #[test]
    fn pending_declared_with_an_undialable_gateway_endpoint_stays_pending() {
        for address in ["127.0.0.1:443", "169.254.169.254:80", "https://peer:443", "peer"] {
            let site = declared_at(address);
            let (next, reason, _msg) = site_phase_under(&GridSitePhase::Pending, &site, None, true);
            assert_eq!(
                next,
                GridSitePhase::Pending,
                "{address} derives no signals endpoint to advance on"
            );
            assert_eq!(
                reason, "SignalsAddressMissing",
                "{address} names the missing signals endpoint"
            );
        }
    }

    #[test]
    fn pending_declared_peer_without_a_gateway_reports_missing_under_local() {
        let site = site_no_egress(Some(GridSitePhase::Pending));
        let (next, reason, message) = site_phase_under(&GridSitePhase::Pending, &site, None, true);
        assert_eq!(next, GridSitePhase::Pending, "nothing declared to advance on");
        assert_eq!(reason, "GatewayAddressMissing");
        assert!(
            message.contains("spec.gatewayEndpoint.address"),
            "message names the field to set"
        );
    }

    #[test]
    fn under_swim_a_site_without_endpoints_still_waits_for_discovery() {
        let site = site_no_egress(Some(GridSitePhase::Pending));
        let (next, reason, _msg) = site_phase_under(&GridSitePhase::Pending, &site, None, false);
        assert_eq!(next, GridSitePhase::Pending, "discovery advances it");
        assert_eq!(reason, "AwaitingDiscovery");
    }

    #[test]
    fn pending_auto_discovered_stub_waits_for_discovery_despite_endpoints() {
        let mut site = declared_at("peer.example.com:443");
        site.metadata.labels = Some(std::collections::BTreeMap::from([(
            grid_network::LABEL_AUTO_DISCOVERED.to_owned(),
            "true".to_owned(),
        )]));
        let (next, reason, _msg) = site_phase_under(&GridSitePhase::Pending, &site, None, true);
        assert_eq!(next, GridSitePhase::Pending, "discovery owns a stub's lifecycle");
        assert_eq!(reason, "AwaitingDiscovery");
    }

    #[test]
    fn discovered_with_egress_advances_to_connecting() {
        let site = site_with_egress(Some(GridSitePhase::Discovered), "10.0.0.1:7946");
        let (next, reason, _msg) = site_phase_next(&GridSitePhase::Discovered, &site, None);
        assert_eq!(
            next,
            GridSitePhase::Connecting,
            "Discovered + gateway address must advance to Connecting"
        );
        assert_eq!(reason, "GatewayAddressKnown");
    }

    #[test]
    fn discovered_without_egress_stays_discovered() {
        let site = site_no_egress(Some(GridSitePhase::Discovered));
        let (next, reason, _msg) = site_phase_next(&GridSitePhase::Discovered, &site, None);
        assert_eq!(
            next,
            GridSitePhase::Discovered,
            "Discovered + no gateway address must stay Discovered"
        );
        assert_eq!(reason, "GatewayAddressMissing");
    }

    #[test]
    fn discovered_with_empty_egress_stays_discovered() {
        let site = site_with_egress(Some(GridSitePhase::Discovered), "");
        let (next, reason, _msg) = site_phase_next(&GridSitePhase::Discovered, &site, None);
        assert_eq!(next, GridSitePhase::Discovered);
        assert_eq!(reason, "GatewayAddressMissing");
    }

    #[test]
    fn left_is_preserved() {
        let site = site_no_egress(Some(GridSitePhase::Left));
        let (next, reason, _msg) = site_phase_next(&GridSitePhase::Left, &site, None);
        assert_eq!(next, GridSitePhase::Left, "Left must be preserved");
        assert_eq!(reason, "Left");
    }

    #[test]
    fn left_remains_terminal() {
        let site = site_with_plaintext_egress(Some(GridSitePhase::Left), "10.0.0.1:8443");
        let (phase, reason, _msg) = site_phase_next(&GridSitePhase::Left, &site, None);
        assert_eq!(phase, GridSitePhase::Left, "Left must remain terminal");
        assert_eq!(reason, "Left");
    }

    #[test]
    fn discovered_with_gateway_address_advances_to_connecting() {
        let site = site_with_egress(Some(GridSitePhase::Discovered), "10.0.0.1:19080");
        let (next, reason, _msg) = site_phase_next(&GridSitePhase::Discovered, &site, None);
        assert_eq!(next, GridSitePhase::Connecting);
        assert_eq!(reason, "GatewayAddressKnown");
    }

    #[test]
    fn discovered_without_gateway_address_stays_discovered() {
        let site = site_no_egress(Some(GridSitePhase::Discovered));
        let (next, reason, _msg) = site_phase_next(&GridSitePhase::Discovered, &site, None);
        assert_eq!(next, GridSitePhase::Discovered);
        assert_eq!(reason, "GatewayAddressMissing");
    }

    #[test]
    fn phase_reason_codes_are_deterministic() {
        let site = site_with_egress(Some(GridSitePhase::Discovered), "10.0.0.1:8443");
        let (_, r1, _) = site_phase_next(&GridSitePhase::Discovered, &site, None);
        let (_, r2, _) = site_phase_next(&GridSitePhase::Discovered, &site, None);
        assert_eq!(r1, r2, "reason must be deterministic for the same inputs");
    }

    // -----------------------------------------------------------------------
    // site_phase_next: probe outcome transitions
    // -----------------------------------------------------------------------

    #[test]
    fn connecting_with_connection_failure_stays_connecting() {
        let site = site_with_egress(Some(GridSitePhase::Connecting), "10.0.0.1:8443");
        let (next, reason, _msg) = site_phase_next(
            &GridSitePhase::Connecting,
            &site,
            Some(&GatewayProbeOutcome::ConnectionFailed),
        );
        assert_eq!(
            next,
            GridSitePhase::Connecting,
            "Connecting must stay on connection failure"
        );
        assert_eq!(reason, "ConnectionFailed");
    }

    #[test]
    fn connecting_with_verified_outcome_promotes_to_active() {
        let site = site_with_egress(Some(GridSitePhase::Connecting), "10.0.0.1:8443");
        let (next, reason, _msg) =
            site_phase_next(&GridSitePhase::Connecting, &site, Some(&GatewayProbeOutcome::Verified));
        assert_eq!(next, GridSitePhase::Active, "Verified must promote to Active");
        assert_eq!(reason, "TlsVerified");
    }

    #[test]
    fn an_edit_no_probe_verified_never_holds_unreachable() {
        for current in [GridSitePhase::Active, GridSitePhase::Unreachable] {
            let mut site = site_with_egress(Some(current.clone()), "10.0.0.2:8443");
            site.metadata.generation = Some(2);
            for failure in [
                GatewayProbeOutcome::ConnectionFailed,
                GatewayProbeOutcome::ConnectTimeout,
            ] {
                let (next, reason, _msg) = site_phase_next(&current, &site, Some(&failure));
                assert_eq!(next, GridSitePhase::Connecting, "{current:?} edited, then {failure:?}");
                assert_eq!(reason, "SpecUnverified");
            }
            let (next, ..) = site_phase_next(&current, &site, Some(&GatewayProbeOutcome::Verified));
            assert_eq!(next, GridSitePhase::Active, "a verified edit promotes");
        }
    }

    #[test]
    fn active_with_connection_failure_demotes_to_unreachable() {
        let site = site_with_egress(Some(GridSitePhase::Active), "10.0.0.1:8443");
        let (next, reason, _msg) = site_phase_next(
            &GridSitePhase::Active,
            &site,
            Some(&GatewayProbeOutcome::ConnectionFailed),
        );
        assert_eq!(
            next,
            GridSitePhase::Unreachable,
            "Active with connection failure must become Unreachable"
        );
        assert_eq!(reason, "ConnectionFailed");
    }

    #[test]
    fn active_with_address_missing_demotes_to_unreachable() {
        let site = site_no_egress(Some(GridSitePhase::Active));
        let (next, reason, _msg) = site_phase_next(
            &GridSitePhase::Active,
            &site,
            Some(&GatewayProbeOutcome::AddressMissing),
        );
        assert_eq!(
            next,
            GridSitePhase::Unreachable,
            "Active without egress cannot remain Active"
        );
        assert_eq!(reason, "GatewayAddressMissing");
    }

    #[test]
    fn active_with_verified_stays_active() {
        let site = site_with_egress(Some(GridSitePhase::Active), "10.0.0.1:8443");
        let (phase, reason, _msg) =
            site_phase_next(&GridSitePhase::Active, &site, Some(&GatewayProbeOutcome::Verified));
        assert_eq!(phase, GridSitePhase::Active);
        assert_eq!(reason, "TlsVerified");
    }

    #[test]
    fn unreachable_with_connection_failure_stays_unreachable() {
        let site = site_with_egress(Some(GridSitePhase::Unreachable), "10.0.0.1:8443");
        let (next, reason, _msg) = site_phase_next(
            &GridSitePhase::Unreachable,
            &site,
            Some(&GatewayProbeOutcome::ConnectionFailed),
        );
        assert_eq!(
            next,
            GridSitePhase::Unreachable,
            "Unreachable with failed probe must stay Unreachable"
        );
        assert_eq!(reason, "ConnectionFailed");
    }

    #[test]
    fn unreachable_with_address_missing_stays_unreachable() {
        let site = site_no_egress(Some(GridSitePhase::Unreachable));
        let (next, reason, _msg) = site_phase_next(
            &GridSitePhase::Unreachable,
            &site,
            Some(&GatewayProbeOutcome::AddressMissing),
        );
        assert_eq!(
            next,
            GridSitePhase::Unreachable,
            "Unreachable without gateway must stay Unreachable"
        );
        assert_eq!(reason, "GatewayAddressMissing");
    }

    #[test]
    fn unreachable_with_verified_recovers_to_active() {
        let site = site_with_egress(Some(GridSitePhase::Unreachable), "10.0.0.1:8443");
        let (phase, reason, _msg) =
            site_phase_next(&GridSitePhase::Unreachable, &site, Some(&GatewayProbeOutcome::Verified));
        assert_eq!(
            phase,
            GridSitePhase::Active,
            "Unreachable + verified must recover to Active"
        );
        assert_eq!(reason, "TlsVerified");
    }

    // -----------------------------------------------------------------------
    // Trust failure outcomes: always demote to Connecting
    // -----------------------------------------------------------------------

    #[test]
    fn trust_material_missing_stays_connecting() {
        let site = site_with_egress(Some(GridSitePhase::Connecting), "10.0.0.1:8443");
        let (phase, reason, _msg) = site_phase_next(
            &GridSitePhase::Connecting,
            &site,
            Some(&GatewayProbeOutcome::TrustMaterialMissing),
        );
        assert_eq!(phase, GridSitePhase::Connecting);
        assert_eq!(reason, "TrustMaterialMissing");
    }

    #[test]
    fn trust_material_invalid_stays_connecting() {
        let site = site_with_egress(Some(GridSitePhase::Connecting), "10.0.0.1:8443");
        let (phase, reason, _msg) = site_phase_next(
            &GridSitePhase::Connecting,
            &site,
            Some(&GatewayProbeOutcome::TrustMaterialInvalid),
        );
        assert_eq!(phase, GridSitePhase::Connecting);
        assert_eq!(reason, "TrustMaterialInvalid");
    }

    #[test]
    fn untrusted_issuer_demotes_active_to_connecting() {
        let site = site_with_egress(Some(GridSitePhase::Active), "10.0.0.1:8443");
        let (phase, reason, _msg) = site_phase_next(
            &GridSitePhase::Active,
            &site,
            Some(&GatewayProbeOutcome::UntrustedIssuer),
        );
        assert_eq!(
            phase,
            GridSitePhase::Connecting,
            "trust failure must demote to Connecting"
        );
        assert_eq!(reason, "UntrustedIssuer");
    }

    #[test]
    fn identity_mismatch_demotes_active_to_connecting() {
        let site = site_with_egress(Some(GridSitePhase::Active), "10.0.0.1:8443");
        let (phase, reason, _msg) = site_phase_next(
            &GridSitePhase::Active,
            &site,
            Some(&GatewayProbeOutcome::IdentityMismatch),
        );
        assert_eq!(phase, GridSitePhase::Connecting);
        assert_eq!(reason, "IdentityMismatch");
    }

    #[test]
    fn certificate_expired_demotes_active_to_connecting() {
        let site = site_with_egress(Some(GridSitePhase::Active), "10.0.0.1:8443");
        let (phase, reason, _msg) = site_phase_next(
            &GridSitePhase::Active,
            &site,
            Some(&GatewayProbeOutcome::CertificateExpired),
        );
        assert_eq!(phase, GridSitePhase::Connecting);
        assert_eq!(reason, "CertificateExpired");
    }

    #[test]
    fn pin_mismatch_demotes_active_to_connecting() {
        let site = site_with_egress(Some(GridSitePhase::Active), "10.0.0.1:8443");
        let (phase, reason, _msg) =
            site_phase_next(&GridSitePhase::Active, &site, Some(&GatewayProbeOutcome::PinMismatch));
        assert_eq!(phase, GridSitePhase::Connecting);
        assert_eq!(reason, "PinMismatch");
    }

    /// A site whose only relevant property is its advertised certificate.
    fn site_with_advertised(pem: Option<&str>) -> GridSite {
        GridSite {
            status: Some(GridSiteStatus {
                public_cert_pem: pem.map(ToOwned::to_owned),
                ..Default::default()
            }),
            ..site_no_egress(None)
        }
    }

    /// Absent advertised material yields no DER, and no error.
    #[test]
    fn advertised_leaf_absent_is_none() {
        assert!(advertised_leaf_der(&site_no_egress(None)).is_none(), "no status");
        assert!(
            advertised_leaf_der(&site_with_advertised(None)).is_none(),
            "status, no PEM"
        );
    }

    /// A real advertised certificate parses to the expected DER.
    #[test]
    fn advertised_leaf_valid_is_parsed() {
        let ca = certs::generate_ca("t").unwrap_or_else(|_| std::process::abort());
        let leaf = certs::generate_site_cert(&ca, "peer").unwrap_or_else(|_| std::process::abort());
        let want = first_cert_der_from_pem(&leaf.cert_pem).unwrap_or_else(|_| std::process::abort());
        assert_eq!(
            advertised_leaf_der(&site_with_advertised(Some(&leaf.cert_pem))),
            Some(want)
        );
    }

    /// A chain PEM yields the leaf, not an intermediate.
    #[test]
    fn advertised_leaf_of_chain_is_the_leaf() {
        let ca = certs::generate_ca("t").unwrap_or_else(|_| std::process::abort());
        let leaf = certs::generate_site_cert(&ca, "peer").unwrap_or_else(|_| std::process::abort());
        let chain = format!("{}{}", leaf.cert_pem, ca.cert_pem);
        let want = first_cert_der_from_pem(&leaf.cert_pem).unwrap_or_else(|_| std::process::abort());
        assert_eq!(advertised_leaf_der(&site_with_advertised(Some(&chain))), Some(want));
    }

    /// An unparseable advertised PEM is ignored, not surfaced as an error.
    #[test]
    fn unparseable_advertised_leaf_is_ignored() {
        let bad = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9\n-----END CERTIFICATE-----";
        assert!(
            first_cert_der_from_pem(bad).is_err(),
            "fixture must be the unparseable case this guards"
        );
        assert!(
            advertised_leaf_der(&site_with_advertised(Some(bad))).is_none(),
            "unparseable advertised material must be ignored, never surfaced as an error"
        );
    }

    #[test]
    fn advertised_cert_mismatch_promotes_connecting_to_active() {
        let site = site_with_egress(Some(GridSitePhase::Connecting), "10.0.0.1:8443");
        let (phase, reason, _msg) = site_phase_next(
            &GridSitePhase::Connecting,
            &site,
            Some(&GatewayProbeOutcome::AdvertisedCertificateMismatch),
        );
        assert_eq!(phase, GridSitePhase::Active);
        assert_eq!(reason, "AdvertisedCertMismatch");
    }

    #[test]
    fn advertised_cert_mismatch_recovers_unreachable_to_active() {
        let site = site_with_egress(Some(GridSitePhase::Unreachable), "10.0.0.1:8443");
        let (phase, reason, _msg) = site_phase_next(
            &GridSitePhase::Unreachable,
            &site,
            Some(&GatewayProbeOutcome::AdvertisedCertificateMismatch),
        );
        assert_eq!(phase, GridSitePhase::Active);
        assert_eq!(reason, "AdvertisedCertMismatch");
    }

    #[test]
    fn advertised_cert_mismatch_keeps_active() {
        let site = site_with_egress(Some(GridSitePhase::Active), "10.0.0.1:8443");
        let (phase, reason, _msg) = site_phase_next(
            &GridSitePhase::Active,
            &site,
            Some(&GatewayProbeOutcome::AdvertisedCertificateMismatch),
        );
        assert_eq!(phase, GridSitePhase::Active);
        assert_eq!(reason, "AdvertisedCertMismatch");
    }

    // -----------------------------------------------------------------------
    // Plaintext probe outcomes
    // -----------------------------------------------------------------------

    fn site_with_plaintext_egress(phase: Option<GridSitePhase>, egress: &str) -> GridSite {
        GridSite {
            metadata: kube::api::ObjectMeta {
                name: Some("test-site".to_owned()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GridSiteSpec {
                grid_network_ref: "test-net".to_owned(),
                gateway_endpoint: Some(EgressConfig {
                    address: egress.to_owned(),
                    tls: EgressTls {
                        mode: EgressTlsMode::Plaintext,
                        server_name: None,
                    },
                }),
                region: None,
                sovereignty_zone: None,
                zone: None,
                trust: None,
                signals_endpoint: None,
            },
            status: phase.map(|p| GridSiteStatus {
                phase: p,
                observed_generation: 1,
                ..Default::default()
            }),
        }
    }

    #[test]
    fn plaintext_connecting_remains_ineligible_when_reachable() {
        let site = site_with_plaintext_egress(Some(GridSitePhase::Connecting), "10.0.0.1:8443");
        let (phase, reason, _msg) = site_phase_next(
            &GridSitePhase::Connecting,
            &site,
            Some(&GatewayProbeOutcome::PlaintextReachable),
        );
        assert_eq!(
            phase,
            GridSitePhase::Connecting,
            "TCP reachability without verified identity must not promote to Active"
        );
        assert_eq!(reason, "IdentityVerificationRequired");
    }

    #[test]
    fn plaintext_connecting_stays_connecting_when_unreachable() {
        let site = site_with_plaintext_egress(Some(GridSitePhase::Connecting), "10.0.0.1:8443");
        let (phase, reason, _msg) = site_phase_next(
            &GridSitePhase::Connecting,
            &site,
            Some(&GatewayProbeOutcome::PlaintextUnreachable),
        );
        assert_eq!(
            phase,
            GridSitePhase::Connecting,
            "plaintext + unreachable must stay Connecting"
        );
        assert_eq!(reason, "PlaintextUnreachable");
    }

    #[test]
    fn plaintext_active_demotes_when_reachable_without_identity() {
        let site = site_with_plaintext_egress(Some(GridSitePhase::Active), "10.0.0.1:8443");
        let (phase, reason, _msg) = site_phase_next(
            &GridSitePhase::Active,
            &site,
            Some(&GatewayProbeOutcome::PlaintextReachable),
        );
        assert_eq!(
            phase,
            GridSitePhase::Connecting,
            "changing an Active site to plaintext must revoke routing eligibility"
        );
        assert_eq!(reason, "IdentityVerificationRequired");
    }

    #[test]
    fn plaintext_active_demotes_when_unreachable() {
        let site = site_with_plaintext_egress(Some(GridSitePhase::Active), "10.0.0.1:8443");
        let (phase, reason, _msg) = site_phase_next(
            &GridSitePhase::Active,
            &site,
            Some(&GatewayProbeOutcome::PlaintextUnreachable),
        );
        assert_eq!(
            phase,
            GridSitePhase::Unreachable,
            "plaintext Active + unreachable must demote"
        );
        assert_eq!(reason, "PlaintextUnreachable");
    }

    #[test]
    fn plaintext_unreachable_moves_to_connecting_when_reachable() {
        let site = site_with_plaintext_egress(Some(GridSitePhase::Unreachable), "10.0.0.1:8443");
        let (phase, reason, _msg) = site_phase_next(
            &GridSitePhase::Unreachable,
            &site,
            Some(&GatewayProbeOutcome::PlaintextReachable),
        );
        assert_eq!(
            phase,
            GridSitePhase::Connecting,
            "reachable plaintext cannot recover directly to Active"
        );
        assert_eq!(reason, "IdentityVerificationRequired");
    }

    // -----------------------------------------------------------------------
    // Message safety: no private material in probe transition messages
    // -----------------------------------------------------------------------

    #[test]
    fn phase_messages_do_not_contain_sentinel_token() {
        let sentinel = "sk-super-secret-token-do-not-emit";
        let non_probe = [GridSitePhase::Pending, GridSitePhase::Discovered, GridSitePhase::Left];
        for phase in &non_probe {
            let site = site_with_egress(Some(phase.clone()), "10.0.0.1:8443");
            let (_, reason, message) = site_phase_next(phase, &site, None);
            assert!(
                !reason.contains(sentinel),
                "reason for {phase:?} must not contain sentinel: {reason}"
            );
            assert!(
                !message.contains(sentinel),
                "message for {phase:?} must not contain sentinel: {message}"
            );
        }
        let outcomes = [
            GatewayProbeOutcome::Verified,
            GatewayProbeOutcome::ConnectionFailed,
            GatewayProbeOutcome::TrustMaterialMissing,
            GatewayProbeOutcome::PinMismatch,
            GatewayProbeOutcome::PlaintextReachable,
        ];
        for outcome in &outcomes {
            let site = site_with_egress(Some(GridSitePhase::Connecting), "10.0.0.1:8443");
            let (_, reason, message) = site_phase_next(&GridSitePhase::Connecting, &site, Some(outcome));
            assert!(!reason.contains(sentinel), "reason must not contain sentinel: {reason}");
            assert!(
                !message.contains(sentinel),
                "message must not contain sentinel: {message}"
            );
        }
    }

    #[test]
    fn probe_outcome_messages_never_contain_pem_or_key_markers() {
        let outcomes = [
            GatewayProbeOutcome::Verified,
            GatewayProbeOutcome::ConnectionFailed,
            GatewayProbeOutcome::ConnectTimeout,
            GatewayProbeOutcome::HandshakeTimeout,
            GatewayProbeOutcome::TrustMaterialMissing,
            GatewayProbeOutcome::TrustMaterialInvalid,
            GatewayProbeOutcome::UntrustedIssuer,
            GatewayProbeOutcome::IdentityMismatch,
            GatewayProbeOutcome::CertificateExpired,
            GatewayProbeOutcome::CertificateNotYetValid,
            GatewayProbeOutcome::PinMismatch,
            GatewayProbeOutcome::AdvertisedCertificateMismatch,
            GatewayProbeOutcome::PlaintextReachable,
            GatewayProbeOutcome::PlaintextUnreachable,
            GatewayProbeOutcome::AddressMissing,
            GatewayProbeOutcome::TlsProtocolError,
        ];
        for outcome in &outcomes {
            let site = site_with_egress(Some(GridSitePhase::Active), "10.0.0.1:8443");
            let (_, _, message) = site_phase_next(&GridSitePhase::Active, &site, Some(outcome));
            assert!(
                !message.contains("BEGIN CERTIFICATE"),
                "message must not include PEM: {message}"
            );
            assert!(
                !message.contains("PRIVATE KEY"),
                "message must not include key marker: {message}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Helper tests
    // -----------------------------------------------------------------------

    #[test]
    fn is_plaintext_transport_detects_mode() {
        let plaintext = site_with_plaintext_egress(Some(GridSitePhase::Connecting), "10.0.0.1:8080");
        assert!(is_plaintext_transport(&plaintext), "Plaintext mode must be detected");

        let mutual = site_with_egress(Some(GridSitePhase::Connecting), "10.0.0.1:8080");
        assert!(!is_plaintext_transport(&mutual), "Mutual mode must not be plaintext");

        let no_egress = site_no_egress(Some(GridSitePhase::Connecting));
        assert!(!is_plaintext_transport(&no_egress), "no egress must not be plaintext");
    }

    #[test]
    fn needs_probe_for_active_phases() {
        assert!(needs_probe(&GridSitePhase::Connecting), "Connecting needs probe");
        assert!(needs_probe(&GridSitePhase::Active), "Active needs probe");
        assert!(needs_probe(&GridSitePhase::Unreachable), "Unreachable needs probe");
        assert!(!needs_probe(&GridSitePhase::Pending), "Pending does not need probe");
        assert!(
            !needs_probe(&GridSitePhase::Discovered),
            "Discovered does not need probe"
        );
        assert!(!needs_probe(&GridSitePhase::Left), "Left does not need probe");
    }

    // -----------------------------------------------------------------------
    // Pin resolution: rotation and legacy compatibility
    // -----------------------------------------------------------------------

    use crate::crd::grid_site::GridSiteTrustPolicy;

    fn site_with_trust(phase: Option<GridSitePhase>, egress: &str, trust: Option<GridSiteTrustPolicy>) -> GridSite {
        GridSite {
            metadata: kube::api::ObjectMeta {
                name: Some("test-site".to_owned()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GridSiteSpec {
                grid_network_ref: "test-net".to_owned(),
                gateway_endpoint: Some(EgressConfig {
                    address: egress.to_owned(),
                    tls: EgressTls::default(),
                }),
                region: None,
                sovereignty_zone: None,
                zone: None,
                trust,
                signals_endpoint: None,
            },
            status: phase.map(|p| GridSiteStatus {
                phase: p,
                observed_generation: 1,
                ..Default::default()
            }),
        }
    }

    /// `site_with_egress`, as discovery writes it: an auto-discovered stub carrying the bare site id.
    fn discovered_stub(phase: Option<GridSitePhase>, egress: &str) -> GridSite {
        let mut site = site_with_egress(phase, egress);
        site.metadata.annotations = Some(std::collections::BTreeMap::from([(
            grid_network::ANNOTATION_SITE_ID.to_owned(),
            "test-site".to_owned(),
        )]));
        site.metadata.labels = Some(std::collections::BTreeMap::from([(
            grid_network::LABEL_AUTO_DISCOVERED.to_owned(),
            "true".to_owned(),
        )]));
        site
    }

    #[test]
    fn only_a_literal_remote_ip_port_is_dialable_gossip() {
        for (addr, ok) in [
            ("203.0.113.20:8443", true),
            ("[2001:db8::1]:8443", true),
            ("10.0.0.2:8443", true),
            ("127.0.0.1:8443", false),
            ("[::1]:8443", false),
            ("0.0.0.0:8443", false),
            ("169.254.169.254:80", false),
            ("[fe80::1]:8443", false),
            ("[fd00:ec2::254]:80", false),
            ("[fd20:ce::254]:80", false),
            ("[fd00:ec2::23]:80", false),
            ("[fd00:a9fe:a9fe::1]:80", false),
            ("[::ffff:127.0.0.1]:8443", false),
            ("203.0.113.20:0", false),
            ("gw.example.com:8443", false),
            ("kubernetes.default.svc:443", false),
        ] {
            assert_eq!(is_dialable_gossip(addr), ok, "{addr}");
        }
    }

    #[test]
    fn a_stub_with_an_undialable_gossiped_address_is_never_probed() {
        for phase in [
            GridSitePhase::Discovered,
            GridSitePhase::Connecting,
            GridSitePhase::Active,
            GridSitePhase::Unreachable,
        ] {
            let stub = discovered_stub(Some(phase.clone()), "169.254.169.254:80");
            assert!(gossip_address_refused(&stub));
            let (next, reason, _) = site_phase_next(&phase, &stub, Some(&GatewayProbeOutcome::Verified));
            assert_eq!(next, GridSitePhase::Discovered, "{phase:?}");
            assert_eq!(reason, "GossipedAddressRefused", "{phase:?}");
        }
    }

    #[test]
    fn a_declared_site_keeps_a_hostname_and_a_stub_a_dialable_ip() {
        assert!(!gossip_address_refused(&site_with_egress(None, "gw.example.com:8443")));
        assert!(!gossip_address_refused(&discovered_stub(None, "203.0.113.20:8443")));
        let (next, ..) = site_phase_next(
            &GridSitePhase::Discovered,
            &discovered_stub(None, "203.0.113.20:8443"),
            None,
        );
        assert_eq!(next, GridSitePhase::Connecting);
    }

    fn valid_pin() -> String {
        "a".repeat(64)
    }

    fn valid_pin_2() -> String {
        "b".repeat(64)
    }

    #[test]
    fn resolve_pins_no_trust_policy_fails_closed() {
        let site = site_with_trust(Some(GridSitePhase::Connecting), "10.0.0.1:8443", None);
        assert_eq!(
            resolve_pins(&site),
            Err(GatewayProbeOutcome::TrustMaterialMissing),
            "no trust policy must remain in bootstrap"
        );
    }

    #[test]
    fn resolve_pins_single_canonical_pin() {
        let trust = GridSiteTrustPolicy {
            cert_fingerprint: None,
            canonical_fingerprints: Some(vec![valid_pin()]),
        };
        let site = site_with_trust(Some(GridSitePhase::Connecting), "10.0.0.1:8443", Some(trust));
        let pins = resolve_pins(&site).unwrap_or_else(|_| std::process::abort());
        assert_eq!(pins.len(), 1, "single canonical pin");
    }

    #[test]
    fn resolve_pins_two_canonical_pins_for_rotation() {
        let trust = GridSiteTrustPolicy {
            cert_fingerprint: None,
            canonical_fingerprints: Some(vec![valid_pin(), valid_pin_2()]),
        };
        let site = site_with_trust(Some(GridSitePhase::Connecting), "10.0.0.1:8443", Some(trust));
        let pins = resolve_pins(&site).unwrap_or_else(|_| std::process::abort());
        assert_eq!(pins.len(), 2, "two canonical pins for rotation overlap");
    }

    #[test]
    fn resolve_pins_three_pins_rejected() {
        let trust = GridSiteTrustPolicy {
            cert_fingerprint: None,
            canonical_fingerprints: Some(vec![valid_pin(), valid_pin_2(), "c".repeat(64)]),
        };
        let site = site_with_trust(Some(GridSitePhase::Connecting), "10.0.0.1:8443", Some(trust));
        let result = resolve_pins(&site);
        assert_eq!(
            result,
            Err(GatewayProbeOutcome::TrustMaterialInvalid),
            "three pins must be rejected"
        );
    }

    #[test]
    fn resolve_pins_empty_pin_list_rejected() {
        let trust = GridSiteTrustPolicy {
            cert_fingerprint: None,
            canonical_fingerprints: Some(Vec::new()),
        };
        let site = site_with_trust(Some(GridSitePhase::Connecting), "10.0.0.1:8443", Some(trust));
        assert_eq!(
            resolve_pins(&site),
            Err(GatewayProbeOutcome::TrustMaterialInvalid),
            "present but empty pin policy is invalid"
        );
    }

    #[test]
    fn resolve_pins_invalid_pin_format_rejected() {
        let trust = GridSiteTrustPolicy {
            cert_fingerprint: None,
            canonical_fingerprints: Some(vec!["not-a-valid-hex-fingerprint".to_owned()]),
        };
        let site = site_with_trust(Some(GridSitePhase::Connecting), "10.0.0.1:8443", Some(trust));
        let result = resolve_pins(&site);
        assert_eq!(
            result,
            Err(GatewayProbeOutcome::TrustMaterialInvalid),
            "invalid pin format must be rejected"
        );
    }

    #[test]
    fn resolve_pins_legacy_fingerprint_only_rejected() {
        let trust = GridSiteTrustPolicy {
            cert_fingerprint: Some("ab:cd:ef:01:23".to_owned()),
            canonical_fingerprints: None,
        };
        let site = site_with_trust(Some(GridSitePhase::Connecting), "10.0.0.1:8443", Some(trust));
        let result = resolve_pins(&site);
        assert_eq!(
            result,
            Err(GatewayProbeOutcome::TrustMaterialInvalid),
            "legacy-only fingerprint must be rejected (migration required)"
        );
    }

    #[test]
    fn resolve_pins_both_legacy_and_canonical_rejected() {
        let trust = GridSiteTrustPolicy {
            cert_fingerprint: Some("ab:cd:ef:01:23".to_owned()),
            canonical_fingerprints: Some(vec![valid_pin()]),
        };
        let site = site_with_trust(Some(GridSitePhase::Connecting), "10.0.0.1:8443", Some(trust));
        let result = resolve_pins(&site);
        assert_eq!(
            result,
            Err(GatewayProbeOutcome::TrustMaterialInvalid),
            "both legacy and canonical must be rejected (mutually exclusive)"
        );
    }

    // -----------------------------------------------------------------------
    // Event helpers
    // -----------------------------------------------------------------------

    #[test]
    fn event_type_tls_verified_is_normal() {
        assert!(matches!(event_type_for_reason("TlsVerified"), EventType::Normal));
    }

    #[test]
    fn event_type_awaiting_discovery_is_normal() {
        assert!(matches!(event_type_for_reason("AwaitingDiscovery"), EventType::Normal));
    }

    #[test]
    fn event_type_gateway_address_known_is_normal() {
        assert!(matches!(
            event_type_for_reason("GatewayAddressKnown"),
            EventType::Normal
        ));
    }

    #[test]
    fn event_type_left_is_normal() {
        assert!(matches!(event_type_for_reason("Left"), EventType::Normal));
    }

    #[test]
    fn event_type_advertised_cert_mismatch_is_normal() {
        assert!(matches!(
            event_type_for_reason("AdvertisedCertMismatch"),
            EventType::Normal
        ));
    }

    #[test]
    fn event_type_pin_mismatch_is_warning() {
        assert!(matches!(event_type_for_reason("PinMismatch"), EventType::Warning));
    }

    #[test]
    fn event_type_connection_failed_is_warning() {
        assert!(matches!(event_type_for_reason("ConnectionFailed"), EventType::Warning));
    }

    #[test]
    fn event_type_certificate_expired_is_warning() {
        assert!(matches!(
            event_type_for_reason("CertificateExpired"),
            EventType::Warning
        ));
    }

    #[test]
    fn event_type_trust_material_missing_is_warning() {
        assert!(matches!(
            event_type_for_reason("TrustMaterialMissing"),
            EventType::Warning
        ));
    }

    #[test]
    fn event_type_identity_mismatch_is_warning() {
        assert!(matches!(event_type_for_reason("IdentityMismatch"), EventType::Warning));
    }

    #[test]
    fn truncate_event_note_short_message_unchanged() {
        let msg = "TLS handshake verified";
        assert_eq!(truncate_event_note(msg), msg);
    }

    #[test]
    fn truncate_event_note_long_message_truncated() {
        let msg = "a".repeat(300);
        let result = truncate_event_note(&msg);
        assert!(result.ends_with("..."), "long message should end with ...");
        assert!(
            result.chars().count() <= crate::resources::gateway_probe::MAX_STATUS_MESSAGE_LEN,
            "truncated message must not exceed MAX_STATUS_MESSAGE_LEN"
        );
    }
}
