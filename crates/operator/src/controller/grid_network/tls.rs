//! Grid TLS secret handling
//!
//! Self-signed CA and site identity creation for a `GridNetwork`, plus the site-name helpers the certificate path uses.

use super::*;

// ---------------------------------------------------------------------------
// TLS Secrets
// ---------------------------------------------------------------------------

/// What to do about the grid TLS Secrets a `GridNetwork` names.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum TlsSecrets {
    /// Both exist.
    Present,
    /// Neither exists: create a self-signed CA and a site certificate from it.
    Create,
    /// Only one exists. A new CA would replace the grid's, so nothing is written.
    Inconsistent,
    /// Neither exists, and the operator config names this site, so enrollment writes both.
    Enrolls,
}

/// Decide from which of the CA and site Secrets exist.
pub(super) fn tls_secrets_action(ca_exists: bool, site_exists: bool) -> TlsSecrets {
    match (ca_exists, site_exists) {
        (true, true) => TlsSecrets::Present,
        (false, false) => TlsSecrets::Create,
        _ => TlsSecrets::Inconsistent,
    }
}

/// How long a new `GridNetwork` waits before the operator self-signs for it, so an operator
/// config applied with it, naming this site, is seen first.
pub(super) const SELF_SIGN_GRACE: Duration = Duration::from_secs(30);

/// The wait left before self-signing for a `GridNetwork` created at `created_s`, `None` once
/// the grace has passed. Both in Unix seconds.
pub(super) fn self_sign_wait(created_s: Option<i64>, now_s: i64) -> Option<Duration> {
    let age = u64::try_from(now_s.saturating_sub(created_s?)).unwrap_or(0);
    SELF_SIGN_GRACE
        .checked_sub(Duration::from_secs(age))
        .filter(|left| !left.is_zero())
}

/// `action`, unless it would create Secrets enrollment writes: a placeholder would read
/// as enrolled, and the site would never enroll.
pub(super) const fn unless_enrolling(action: TlsSecrets, enrolls: bool) -> TlsSecrets {
    match action {
        TlsSecrets::Create if enrolls => TlsSecrets::Enrolls,
        held @ (TlsSecrets::Present | TlsSecrets::Create | TlsSecrets::Inconsistent | TlsSecrets::Enrolls) => held,
    }
}

/// Whether the operator config names this site, so enrollment writes its Secrets. A refused
/// config holds off too, and so does one that named the site earlier in this process: a
/// placeholder would read as enrolled once the config is fixed or restored.
pub(super) fn config_enrolls(config: &crate::operator_config::Snapshot) -> bool {
    config.site_seen
}

/// Create a self-signed CA and site certificate when neither Secret exists.
///
/// Generates both together so the CA is available for signing the site
/// certificate. Never replaces an existing CA: one that enrollment or bootstrap
/// wrote is the grid's, and a new one would split it.
#[expect(
    clippy::large_stack_frames,
    clippy::cognitive_complexity,
    reason = "decide, then create the CA and the identity it signs, as one step"
)]
pub(super) async fn ensure_tls_secrets(
    network: &GridNetwork,
    client: &Client,
    this_site: Option<&str>,
    enrolls: bool,
) -> Result<Option<Duration>, OperatorError> {
    let tls = &network.spec.tls;
    let (Some(ca_ref), Some(site_ref)) = (&tls.ca_secret_ref, &tls.site_secret_ref) else {
        return Ok(None);
    };

    let ca_api: Api<Secret> = Api::namespaced(client.clone(), &ca_ref.namespace);
    let site_api: Api<Secret> = Api::namespaced(client.clone(), &site_ref.namespace);

    let ca_exists = ca_api.get_opt(&ca_ref.name).await?.is_some();
    let site_exists = site_api.get_opt(&site_ref.name).await?.is_some();

    let mut action = tls_secrets_action(ca_exists, site_exists);
    if action == TlsSecrets::Create {
        let created = network.metadata.creation_timestamp.as_ref().map(|at| at.0.as_second());
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        if let Some(wait) = self_sign_wait(created, now) {
            tracing::debug!(
                wait_s = wait.as_secs(),
                "waiting for the operator config before self-signing"
            );
            return Ok(Some(wait));
        }
        // A request enrollment kept outlives a restart that lost the config, so it holds too.
        let enrolling = enrolls || crate::enroll::in_flight_for(&site_api, &site_ref.name).await?;
        action = unless_enrolling(action, enrolling);
    }
    if note_inconsistent(
        ObjectRef::new(&network_site_name(network)),
        action == TlsSecrets::Inconsistent,
    ) {
        tracing::warn!(
            ca = %ca_ref.name,
            site = %site_ref.name,
            "only one of the grid CA and site identity Secrets exists; not replacing the CA. Re-enroll \
             the site, or delete both to start a self-signed grid"
        );
    }
    if action != TlsSecrets::Create {
        return Ok(None);
    }

    let Some(site_name) = issued_site_name(network, this_site) else {
        // The network name is a Kubernetes object name, which may carry dots and run to 253
        // characters, so it is not always a site name. Self-signing is a convenience; refusing
        // it leaves the site to enroll rather than failing every later step in this reconcile.
        tracing::warn!(
            network = %network_site_name(network),
            "no valid site name for a self-signed identity; enroll this site instead"
        );
        return Ok(None);
    };
    let ca = certs::generate_ca("grid-ca")?;
    let site_cert = certs::generate_site_cert(&ca, &site_name)?;

    // Another writer, such as enrollment, stored its CA first: it is the grid's, and a
    // site identity from this one would not chain to it.
    if !create_secret(
        &ca_api,
        secret::build(&ca_ref.name, &ca_ref.namespace, secret::ca_secret_data(&ca)),
    )
    .await?
    {
        tracing::debug!(ca = %ca_ref.name, "another writer created the grid CA; not self-signing a site identity");
        return Ok(None);
    }
    let site = secret::build(
        &site_ref.name,
        &site_ref.namespace,
        secret::site_cert_secret_data(&site_cert),
    );
    if create_secret(&site_api, site).await? {
        info!(ca = %ca_ref.name, site = %site_ref.name, "created a self-signed grid CA and site identity");
    } else {
        tracing::warn!(
            ca = %ca_ref.name,
            site = %site_ref.name,
            "created a self-signed grid CA, but another writer created the site identity, which may not \
             chain to it"
        );
    }
    Ok(None)
}

/// Create `secret`, returning whether this call created it: a Secret another writer
/// created first is never overwritten.
pub(super) async fn create_secret(api: &Api<Secret>, secret: Secret) -> Result<bool, OperatorError> {
    match api.create(&kube::api::PostParams::default(), &secret).await {
        Ok(_) => Ok(true),
        Err(kube::Error::Api(response)) if response.code == 409 => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Networks whose TLS Secrets were last seen inconsistent, so the warning fires once
/// per transition rather than every reconcile.
pub(super) static INCONSISTENT_TLS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashSet<ObjectRef<GridNetwork>>>,
> = std::sync::LazyLock::new(Default::default);

/// Record whether `network`'s TLS Secrets are inconsistent, returning whether it just became so.
pub(super) fn note_inconsistent(network: ObjectRef<GridNetwork>, inconsistent: bool) -> bool {
    let mut seen = INCONSISTENT_TLS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if inconsistent {
        seen.insert(network)
    } else {
        seen.remove(&network);
        false
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// The site a self-issued certificate names: this site when known, else the network.
///
/// `None` when neither is a valid site name. The name becomes the certificate's SPIFFE
/// path segment and its subject organization, which a peer authorizes on, so a network
/// name carrying dots or exceeding a DNS label cannot stand in for it.
pub(super) fn issued_site_name(network: &GridNetwork, site: Option<&str>) -> Option<String> {
    let name = site.map_or_else(|| network_site_name(network), str::to_owned);
    certs::is_valid_site_name(&name).then_some(name)
}

/// Derive the site name from the `GridNetwork` metadata.
pub(super) fn network_site_name(network: &GridNetwork) -> String {
    network
        .metadata
        .name
        .clone()
        .unwrap_or_else(|| "unknown-site".to_owned())
}
