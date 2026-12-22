//! Peer identities, fingerprints, declared signals, and access selectors.

use std::{
    collections::BTreeMap,
    sync::{Arc, RwLock},
};

use super::endpoints::{PeerSite, SignalsEndpoint};
use crate::resources::tls_backend;

/// SHA-256 of a DER certificate, lowercase hex.
///
/// The key [`PeerIdentities`] is built on. Matches the canonical fingerprint the
/// gateway probe pins with, so a site is known by one hash everywhere.
#[must_use]
pub fn leaf_fingerprint(der: &[u8]) -> String {
    tls_backend::sha256(der).iter().map(|b| format!("{b:02x}")).collect()
}

/// Normalise a declared fingerprint to the form [`leaf_fingerprint`] emits.
///
/// Strips colons and lowercases so the raw-compare serve side agrees with the
/// separator-tolerant poll side.
#[must_use]
pub fn canonical_fingerprint(declared: &str) -> String {
    declared
        .chars()
        .filter(|c| *c != ':')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// What this site holds about one peer.
#[derive(Clone, Debug, Default)]
pub struct PeerRecord {
    /// Labels a policy is matched against.
    ///
    /// The local `GridSite` object's, never the peer's own claim: a peer that
    /// asserted its labels could assert past any policy written about it.
    pub labels: BTreeMap<String, String>,

    /// Leaf fingerprints that name this peer, from
    /// `spec.trust.canonicalFingerprints`.
    ///
    /// A pin is the identity: a caller is whoever presents one of these keys.
    /// Empty means unenrolled, and the serve and poll paths refuse it rather
    /// than falling back to a certificate name.
    pub pins: Vec<String>,

    /// Where this peer serves its signals, derived from the local object's gateway endpoint.
    pub signals: Option<DeclaredSignals>,

    /// The local object's `spec.sovereigntyZone`, normalized; `None` when unset or invalid.
    pub sovereignty_zone: Option<String>,
}

/// The server name `site`'s gateway is reached and verified under, the DNS name its leaf carries.
#[must_use]
pub fn gateway_server_name(site: &str) -> String {
    certs::site_dns_name(site)
}

/// The server name `site`'s signals listener is reached under, beside its gateway's own.
#[must_use]
pub fn signals_server_name(site: &str) -> String {
    format!("{site}-signals.{}", certs::SPIFFE_TRUST_DOMAIN)
}

/// Where a `GridSite` says its site serves signals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredSignals {
    /// Where to connect.
    pub endpoint: SignalsEndpoint,
    /// The TLS server name presented, when a router in front selects on one.
    pub server_name: Option<String>,
}

impl DeclaredSignals {
    /// The poll target for `name`: the endpoint, under the server name when one is declared.
    #[must_use]
    pub fn peer_site(&self, name: String) -> Option<PeerSite> {
        let (url, alias) = match &self.server_name {
            Some(server_name) => (
                SignalsEndpoint::url_at("https", &format!("{server_name}:{}", self.endpoint.port))?,
                Some((server_name.clone(), self.endpoint.host().into_owned())),
            ),
            None => (self.endpoint.url("https")?, None),
        };
        Some(PeerSite {
            name,
            url,
            pins: Vec::new(),
            answering: true,
            alias,
        })
    }
}

/// Who may read, keyed by site name.
///
/// The name is the map key; a record's pins are what authorize a caller. A
/// rotated key changes the pins, not the name, so the record survives renewal.
#[derive(Clone, Debug, Default)]
pub struct PeerIdentities {
    /// Site name to what is held for it.
    inner: Arc<RwLock<BTreeMap<String, PeerRecord>>>,
    /// Whether the peers have been read from the `GridSite` objects at least once.
    loaded: Arc<std::sync::atomic::AtomicBool>,
}

impl PeerIdentities {
    /// Create an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace what is known about every peer.
    pub fn set(&self, identities: BTreeMap<String, PeerRecord>) {
        if let Ok(mut guard) = self.inner.write() {
            *guard = identities;
        }
        self.loaded.store(true, std::sync::atomic::Ordering::Release);
    }

    /// Whether the peers have been read at least once, so an empty registry means none.
    #[must_use]
    pub fn loaded(&self) -> bool {
        self.loaded.load(std::sync::atomic::Ordering::Acquire)
    }

    /// How many peers are held.
    #[must_use]
    pub fn count(&self) -> usize {
        self.inner.read().map_or(0, |guard| guard.len())
    }

    /// How many peers are held besides `local_site`, whose own record is no peer.
    #[must_use]
    pub fn peers_besides(&self, local_site: &str) -> usize {
        self.inner
            .read()
            .map_or(0, |guard| guard.keys().filter(|site| *site != local_site).count())
    }

    /// Whether a record is held for `site`.
    #[must_use]
    pub fn knows(&self, site: &str) -> bool {
        self.inner.read().is_ok_and(|guard| guard.contains_key(site))
    }

    /// Fingerprints declared for `site`, empty when none are.
    #[must_use]
    pub fn pins_for(&self, site: &str) -> Vec<String> {
        let Ok(held) = self.inner.read() else {
            return Vec::new();
        };
        held.get(site).map(|record| record.pins.clone()).unwrap_or_default()
    }

    /// Whether this site refuses `site` outright: no record, or a record with no
    /// pins. Read before polling and before serving, so a refusal stops traffic
    /// both ways.
    #[must_use]
    pub fn refuses(&self, site: &str) -> bool {
        let Ok(held) = self.inner.read() else {
            return true;
        };
        held.get(site).is_none_or(|record| record.pins.is_empty())
    }

    /// Each known peer with no signals endpoint to poll it at, never `local_site`, whose own
    /// record this site is not a peer of.
    #[must_use]
    pub fn without_endpoint(&self, local_site: &str) -> Vec<String> {
        let Ok(held) = self.inner.read() else {
            return Vec::new();
        };
        held.iter()
            .filter(|(site, record)| record.signals.is_none() && *site != local_site)
            .map(|(site, _)| site.clone())
            .collect()
    }

    /// Each peer whose local object declares its signals endpoint.
    #[must_use]
    pub fn declared_endpoints(&self) -> Vec<(String, DeclaredSignals)> {
        let Ok(held) = self.inner.read() else {
            return Vec::new();
        };
        held.iter()
            .filter_map(|(site, record)| Some((site.clone(), record.signals.clone()?)))
            .collect()
    }

    /// Labels held for `site`, whether or not it declared pins.
    #[must_use]
    pub fn labels_for(&self, site: &str) -> Option<BTreeMap<String, String>> {
        self.inner.read().ok()?.get(site).map(|record| record.labels.clone())
    }

    /// Labels for a caller presenting `leaf_sha256`.
    ///
    /// A key nobody pinned names nobody, so an unknown peer is refused, not
    /// merely unprivileged. Preferred over reading a name from the certificate
    /// because a stolen CA can mint any name but not another site's key. Scans
    /// rather than indexes: a grid is sites, not endpoints.
    #[must_use]
    pub fn resolve_by_key(&self, leaf_sha256: &str) -> Option<BTreeMap<String, String>> {
        self.resolve_site_by_key(leaf_sha256).map(|(_, labels)| labels)
    }

    /// The site pinned to `leaf_sha256`, with its labels.
    #[must_use]
    pub fn resolve_site_by_key(&self, leaf_sha256: &str) -> Option<(String, BTreeMap<String, String>)> {
        let Ok(held) = self.inner.read() else {
            return None;
        };
        held.iter()
            .find(|(_, record)| record.pins.iter().any(|pin| pin == leaf_sha256))
            .map(|(site, record)| (site.clone(), record.labels.clone()))
    }
}

/// Selectors a reader must satisfy, all of them, to be served one target.
pub type Selectors = Vec<BTreeMap<String, String>>;

/// Access rules per target.
pub type AccessMap = BTreeMap<String, Selectors>;

/// Whether `have` carries every label `required` demands.
///
/// The one place this rule is written. `evaluate_access_policy` calls it too,
/// so an overlay decision and an endpoint decision cannot disagree.
#[must_use]
pub fn labels_satisfy(required: &BTreeMap<String, String>, have: &BTreeMap<String, String>) -> bool {
    required.iter().all(|(key, value)| have.get(key) == Some(value))
}

/// Whether a reader carrying `have` may be served a target.
///
/// Every selector applies. Fails closed: a restricted target is withheld from a
/// reader whose labels are unknown, which is what `AccessPolicyResult::Unknown`
/// means on the overlay.
#[must_use]
pub(super) fn permits(required: &Selectors, have: Option<&BTreeMap<String, String>>) -> bool {
    if required.iter().all(BTreeMap::is_empty) {
        return true;
    }
    have.is_some_and(|labels| required.iter().all(|selector| labels_satisfy(selector, labels)))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signals::test_support::*;

    #[test]
    fn the_own_record_is_no_peer() {
        let identities = PeerIdentities::new();
        let record = || PeerRecord {
            labels: BTreeMap::new(),
            pins: Vec::new(),
            signals: None,
            sovereignty_zone: None,
        };
        identities.set(BTreeMap::from([("site-a".to_owned(), record())]));
        assert_eq!(identities.peers_besides("site-a"), 0, "a lone site declares no peer");
        identities.set(BTreeMap::from([
            ("site-a".to_owned(), record()),
            ("site-b".to_owned(), record()),
        ]));
        assert_eq!(identities.peers_besides("site-a"), 1);
    }

    #[test]
    fn removing_the_declared_key_refuses_the_peer() {
        let identities = PeerIdentities::new();
        identities.set(BTreeMap::from([(
            "site-a".to_owned(),
            PeerRecord {
                labels: gold(),
                pins: Vec::new(),
                signals: None,
                sovereignty_zone: None,
            },
        )]));
        assert_eq!(
            identities.resolve_by_key(&"ab".repeat(32)),
            None,
            "a record declaring no key names nobody, whatever labels it carries"
        );
        assert!(identities.refuses("site-a"), "and it is not polled either");
    }

    #[test]
    fn a_peer_is_named_by_the_key_it_presents() {
        let identities = PeerIdentities::new();
        identities.set(BTreeMap::from([(
            "site-c".to_owned(),
            PeerRecord {
                labels: gold(),
                pins: vec!["ab".repeat(32)],
                signals: None,
                sovereignty_zone: None,
            },
        )]));
        assert_eq!(
            identities.resolve_by_key(&"ab".repeat(32)),
            Some(gold()),
            "a declared key carries the labels held for its site"
        );
        assert_eq!(
            identities.resolve_by_key(&"cd".repeat(32)),
            None,
            "a key nobody declared names nobody"
        );
    }

    #[test]
    fn site_b_is_refused_while_site_c_is_served() {
        let identities = PeerIdentities::new();
        identities.set(BTreeMap::from([
            (
                "site-c".to_owned(),
                PeerRecord {
                    labels: gold(),
                    pins: vec!["cc".repeat(32)],
                    signals: None,
                    sovereignty_zone: None,
                },
            ),
            (
                "site-b".to_owned(),
                PeerRecord {
                    labels: BTreeMap::from([("tier".to_owned(), "silver".to_owned())]),
                    pins: vec!["bb".repeat(32)],
                    signals: None,
                    sovereignty_zone: None,
                },
            ),
        ]));
        let store = restricted_store();

        let silver = identities.resolve_by_key(&"bb".repeat(32)).expect("site-b is declared");
        let denied = store.render(None, &[], Some(&silver), ClockReading::now()).0;
        assert!(
            !denied.contains("secret-pool"),
            "site-b is denied the restricted pool: {denied}"
        );

        let matching = identities.resolve_by_key(&"cc".repeat(32)).expect("site-c is declared");
        let served = store.render(None, &[], Some(&matching), ClockReading::now()).0;
        assert!(served.contains("secret-pool"), "site-c is served it: {served}");
    }

    #[test]
    fn rotating_a_key_needs_the_record_updated() {
        // Rotating a key means updating the record. Two pins let an overlap be
        // declared before the switch.
        let identities = PeerIdentities::new();
        identities.set(BTreeMap::from([(
            "site-c".to_owned(),
            PeerRecord {
                labels: gold(),
                pins: vec!["ab".repeat(32), "cd".repeat(32)],
                signals: None,
                sovereignty_zone: None,
            },
        )]));
        assert_eq!(identities.resolve_by_key(&"ab".repeat(32)), Some(gold()), "the old key");
        assert_eq!(
            identities.resolve_by_key(&"cd".repeat(32)),
            Some(gold()),
            "and the new one"
        );
        assert_eq!(
            identities.resolve_by_key(&"ef".repeat(32)),
            None,
            "an undeclared third is nobody"
        );
    }

    #[test]
    fn a_refusal_stops_traffic_in_both_directions() {
        let identities = PeerIdentities::new();
        identities.set(BTreeMap::from([
            (
                "site-b".to_owned(),
                PeerRecord {
                    labels: gold(),
                    pins: Vec::new(),
                    signals: None,
                    sovereignty_zone: None,
                },
            ),
            (
                "site-c".to_owned(),
                PeerRecord {
                    labels: gold(),
                    pins: vec!["cd".repeat(32)],
                    signals: None,
                    sovereignty_zone: None,
                },
            ),
        ]));

        assert!(identities.refuses("site-b"), "site-b is not polled");
        assert_eq!(
            identities.resolve_by_key(&"ab".repeat(32)),
            None,
            "and no key reaches it"
        );

        assert!(!identities.refuses("site-c"), "site-c is still polled");
        assert_eq!(
            identities.resolve_by_key(&"cd".repeat(32)),
            Some(gold()),
            "and its declared key is served"
        );
    }

    #[test]
    fn a_fingerprint_is_stable_and_distinguishing() {
        assert_eq!(leaf_fingerprint(b"a").len(), 64, "sha256 as lowercase hex");
        assert_eq!(leaf_fingerprint(b"a"), leaf_fingerprint(b"a"), "stable");
        assert_ne!(leaf_fingerprint(b"a"), leaf_fingerprint(b"b"), "distinguishing");
    }

    #[test]
    fn a_non_canonical_declared_fingerprint_authorizes_and_authenticates() {
        // A pin declared with uppercase hex and colons must both authorize (serve
        // side, raw compare) and authenticate (poll side) the same peer.
        let leaf = leaf_fingerprint(b"peer-leaf-der");
        let declared: String = leaf
            .char_indices()
            .flat_map(|(i, c)| {
                let upper = c.to_ascii_uppercase();
                if i > 0 && i.is_multiple_of(2) {
                    vec![':', upper]
                } else {
                    vec![upper]
                }
            })
            .collect();
        assert_ne!(declared, leaf);
        assert_eq!(canonical_fingerprint(&declared), leaf);

        let record = PeerRecord {
            labels: BTreeMap::from([("tier".to_owned(), "gold".to_owned())]),
            pins: vec![canonical_fingerprint(&declared)],
            signals: None,
            sovereignty_zone: None,
        };
        let identities = PeerIdentities::new();
        identities.set(BTreeMap::from([("peer".to_owned(), record)]));
        assert!(identities.resolve_by_key(&leaf).is_some());
        assert_eq!(identities.pins_for("peer"), vec![leaf]);
    }
}
