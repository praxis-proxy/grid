//! Peer sites, endpoint parsing, and dialability checks.

use std::{
    net::IpAddr,
    sync::{Mutex, PoisonError},
};

use super::SIGNALS_PATH;
use crate::{resources::endpoint_resolution, swim::MemberRecord};

/// A peer site to collect from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerSite {
    /// Site name, as used in membership.
    pub name: String,
    /// Where to read that site's signals.
    pub url: String,
    /// Fingerprints this site declared for that peer.
    ///
    /// The peer's certificate is verified against these, not the name in the
    /// URL: a pin asserts a known key, not merely that some authority signed a
    /// name (which need not match the advertised address anyway).
    pub pins: Vec<String>,

    /// Whether the site gets the full budget: it answered when last polled, has not been
    /// polled, or is due a full retry. Any other gets
    /// [`UNANSWERED_PEER_BUDGET`](super::poll::UNANSWERED_PEER_BUDGET), so a peer that cannot answer
    /// frees its slot quickly.
    pub answering: bool,

    /// `(server name, host)` when `url` names the TLS server name a router in front of the
    /// peer selects on and the host is what is dialled; `None` dials the host in `url`.
    pub alias: Option<(String, String)>,
}

impl PeerSite {
    /// The alias as borrowed parts.
    #[must_use]
    pub fn alias(&self) -> Option<(&str, &str)> {
        self.alias.as_ref().map(|(name, host)| (name.as_str(), host.as_str()))
    }
}

/// Members other than this site, addressed at their dialable signals endpoint.
pub fn peer_sites<'member, Members>(
    members: Members,
    local_site: &str,
    scheme: &str,
    fallback_port: u16,
) -> Vec<PeerSite>
where
    Members: Iterator<Item = &'member MemberRecord>,
{
    members
        .filter(|member| member.site_id != local_site)
        .filter_map(|member| {
            Some(PeerSite {
                name: member.site_id.clone(),
                url: dialable_signals_endpoint(member, fallback_port)?.url(scheme)?,
                pins: Vec::new(),
                answering: true,
                alias: None,
            })
        })
        .collect()
}

/// Signals port dialed for a peer that gossips no signals endpoint, unless configured.
pub const DEFAULT_PEER_PORT: u16 = 9091;

/// A peer signals endpoint: an IP literal or a DNS name, and a port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignalsEndpoint {
    /// Where to connect.
    host: EndpointHost,
    /// TCP port, never zero.
    pub(super) port: u16,
}

/// The host half of a [`SignalsEndpoint`].
#[derive(Clone, Debug, PartialEq, Eq)]
enum EndpointHost {
    /// An IP literal.
    Ip(IpAddr),
    /// A lowercase DNS name.
    Dns(String),
}

impl SignalsEndpoint {
    /// Parse `SocketAddr` text or `dns-name:port`, refusing anything that could carry a URL part.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if let Ok(addr) = text.parse::<std::net::SocketAddr>() {
            return (addr.port() != 0).then(|| Self {
                host: EndpointHost::Ip(addr.ip()),
                port: addr.port(),
            });
        }
        let (host, port) = text.rsplit_once(':')?;
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) || !is_dns_name(host) {
            return None;
        }
        let port = port.parse::<u16>().ok().filter(|port| *port != 0)?;
        Some(Self {
            host: EndpointHost::Dns(host.to_ascii_lowercase()),
            port,
        })
    }

    /// The same host on `port`.
    #[must_use]
    pub fn with_port(self, port: u16) -> Self {
        Self { port, ..self }
    }

    /// `host:port`, IPv6 bracketed.
    #[must_use]
    pub fn authority(&self) -> String {
        match &self.host {
            EndpointHost::Ip(ip) => std::net::SocketAddr::new(*ip, self.port).to_string(),
            EndpointHost::Dns(name) => format!("{name}:{}", self.port),
        }
    }

    /// Whether it stays off loopback, link-local, and cloud metadata addresses.
    #[must_use]
    pub fn is_dialable(&self) -> bool {
        match &self.host {
            EndpointHost::Ip(ip) => is_dialable_ip(*ip),
            EndpointHost::Dns(name) => !crate::resources::mcp_probe::is_blocked_hostname(name),
        }
    }

    /// The host half as text.
    #[must_use]
    pub fn host(&self) -> std::borrow::Cow<'_, str> {
        match &self.host {
            EndpointHost::Ip(ip) => std::borrow::Cow::Owned(ip.to_string()),
            EndpointHost::Dns(name) => std::borrow::Cow::Borrowed(name),
        }
    }

    /// The signals URL under `scheme`, built from validated parts.
    #[must_use]
    pub fn url(&self, scheme: &str) -> Option<String> {
        Self::url_at(scheme, &self.authority())
    }

    /// The signals URL under `scheme` at `authority`.
    pub(super) fn url_at(scheme: &str, authority: &str) -> Option<String> {
        http::Uri::builder()
            .scheme(scheme)
            .authority(authority)
            .path_and_query(SIGNALS_PATH)
            .build()
            .ok()
            .map(|uri| uri.to_string())
    }
}

/// A DNS name of letter, digit, and hyphen labels, not ending in an all-digit label.
pub(crate) fn is_dns_name(host: &str) -> bool {
    let label_ok = |label: &str| {
        (1..=63).contains(&label.len())
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    (1..=253).contains(&host.len())
        && host.split('.').all(label_ok)
        && !host
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit()))
}

/// A member's dialable signals endpoint, gossiped else its SWIM host on `fallback_port`, refusals warned once.
#[must_use]
pub fn dialable_signals_endpoint(member: &MemberRecord, fallback_port: u16) -> Option<SignalsEndpoint> {
    let (text, endpoint) = match &member.signals_address {
        Some(advertised) => (advertised.as_str(), SignalsEndpoint::parse(advertised)),
        None => (
            member.endpoint.as_str(),
            SignalsEndpoint::parse(&member.endpoint).map(|swim| swim.with_port(fallback_port)),
        ),
    };
    let endpoint = endpoint.filter(SignalsEndpoint::is_dialable);
    if endpoint.is_none() {
        warn_refused_once(&member.site_id, text);
    }
    endpoint
}

/// Refused `(site, endpoint)` pairs already warned, bounded.
static REFUSED_WARNED: std::sync::LazyLock<Mutex<std::collections::HashSet<(String, String)>>> =
    std::sync::LazyLock::new(Default::default);

/// Refused pairs remembered before the set starts over.
const REFUSED_WARNED_MAX: usize = 1_024;

/// Warn about a refused endpoint the first time a peer gossips it, `true` when warned.
fn warn_refused_once(site: &str, endpoint: &str) -> bool {
    let endpoint: String = endpoint.chars().take(128).collect();
    let mut warned = REFUSED_WARNED.lock().unwrap_or_else(PoisonError::into_inner);
    if warned.len() >= REFUSED_WARNED_MAX {
        warned.clear();
    }
    let first = warned.insert((site.to_owned(), endpoint.clone()));
    drop(warned);
    if first {
        tracing::warn!(site, endpoint, "refusing a peer's signals endpoint");
    } else {
        tracing::debug!(site, endpoint, "refusing a peer's signals endpoint");
    }
    first
}

/// Whether a peer IP may be dialed: anything but local and metadata addresses.
pub(crate) fn is_dialable_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            !(v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4 == endpoint_resolution::ALIBABA_CLOUD_METADATA_V4)
        },
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unicast_link_local()
                || v6 == endpoint_resolution::AWS_METADATA_V6
                || v6 == endpoint_resolution::GCP_METADATA_V6
                || v6 == endpoint_resolution::EKS_POD_IDENTITY_V6
                || v6 == endpoint_resolution::AKAMAI_METADATA_V6)
        },
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peers_are_dialed_at_a_dialable_signals_endpoint() {
        let member = |site: &str, endpoint: &str, signals: Option<&str>| MemberRecord {
            site_id: site.to_owned(),
            endpoint: endpoint.to_owned(),
            incarnation: 0,
            status: crate::swim::MemberStatus::Alive,
            age_secs: 0,
            gateway_address: None,
            site_cert_pem: None,
            signals_address: signals.map(str::to_owned),
        };
        let members = [
            member("hub", "10.0.0.1:7946", None),
            member("lb", "10.0.0.2:7946", Some("203.0.113.7:9443")),
            member("older", "[fd00::2]:7946", None),
            member("loop", "127.0.0.1:7946", None),
            member("meta", "10.0.0.3:7946", Some("[fd00:ec2::254]:9091")),
            member("named", "10.0.0.4:7946", Some("East.Example:9091")),
        ];
        let urls: Vec<String> = peer_sites(members.iter(), "hub", "https", 9191)
            .into_iter()
            .map(|site| site.url)
            .collect();
        assert_eq!(
            urls,
            [
                "https://203.0.113.7:9443/v1/site/signals",
                "https://[fd00::2]:9191/v1/site/signals",
                "https://east.example:9091/v1/site/signals"
            ]
        );
    }

    #[test]
    fn only_strict_endpoint_text_parses() {
        let cases = [
            ("ipv4", "10.0.0.1:9091", Some("10.0.0.1:9091")),
            ("bracketed ipv6", "[fd00::1]:9091", Some("[fd00::1]:9091")),
            ("dns name", "east.grid.example:9091", Some("east.grid.example:9091")),
            ("bare ipv6", "fd00::1", None),
            ("unbracketed ipv6 with a port", "fd00::1:9091", None),
            ("userinfo", "x@169.254.169.254:443", None),
            ("path and query", "evil.example/x?:9091", None),
            ("fragment", "evil.example#x:9091", None),
            ("percent", "evil%2eexample:9091", None),
            ("no port", "east.example", None),
            ("empty port", "east.example:", None),
            ("signed port", "east.example:+9091", None),
            ("port zero", "10.0.0.1:0", None),
            ("port overflow", "east.example:70000", None),
            ("leading hyphen", "-east.example:9091", None),
            ("ipv4-looking name", "999.1.1.1:9091", None),
            ("empty", "", None),
        ];
        for (label, text, want) in cases {
            let got = SignalsEndpoint::parse(text).map(|endpoint| endpoint.authority());
            assert_eq!(got.as_deref(), want, "{label}");
        }
    }

    #[test]
    fn refused_endpoints_are_warned_once_per_peer() {
        let (site, endpoint) = ("warn-once-site", "x@169.254.169.254:443");
        assert!(warn_refused_once(site, endpoint), "first refusal warns");
        assert!(!warn_refused_once(site, endpoint), "the same refusal is quiet");
        assert!(warn_refused_once(site, "127.0.0.1:9091"), "a new value warns");
    }
}
