//! Provider signals, collected by this operator and served for others to read.
//!
//! The operator already scrapes each provider to score it; this keeps what it
//! parsed and serves it, so a peer or gateway reads a provider's signals without
//! scraping it or holding its credentials. A multi-target exporter, not
//! Prometheus federation: `target` picks one provider, `collect[]` picks signals
//! by name. Held values expire rather than being marked stale, so absence marks
//! a stopped writer and no clock is compared against another's.

#![cfg_attr(test, expect(clippy::expect_used, reason = "tests"))]

pub use crate::crd::grid_network::PeerTrustMode;

mod admission;
mod endpoints;
mod identity;
mod parse;
mod poll;
mod render;
mod store;

#[cfg(test)]
mod test_support;

pub use admission::{MAX_PEER_PROVIDERS, PeerSlots, SourceRankedResult};
pub(crate) use admission::{PeerSignalRefusal, peer_signal_values_in_range};
pub use endpoints::{DEFAULT_PEER_PORT, PeerSite, SignalsEndpoint, dialable_signals_endpoint, peer_sites};
pub(crate) use endpoints::{is_dialable_ip, is_dns_name};
pub use identity::{
    AccessMap, DeclaredSignals, PeerIdentities, PeerRecord, Selectors, canonical_fingerprint, gateway_server_name,
    labels_satisfy, leaf_fingerprint, signals_server_name,
};
pub use parse::{Observation, PROVIDER_LABEL, SITE_LABEL, attribute, parse, parse_peer_frame};
pub(crate) use parse::{POOL_LABEL, in_pool, parse_scrape};
pub use poll::{
    PeerClientIdentity, PeerFailures, PeerTlsMaterial, PeerTransports, PollPeers, UNANSWERED_PEER_BUDGET, Unreachable,
};
pub use render::{MAX_RELAY_BYTES, MAX_RENDER_LINES_PER_PROVIDER_BATCH, RelayCapacity, Rendered, is_peer_signal};
pub use store::{CatchUp, ClockReading, LoadHeard, PeerCatchUp, PeerRounds, RenderedPeerRounds, SignalStore};

/// The single mTLS path the coarse rollup is served and polled on.
///
/// One path for peers and the local gateway. Scope comes from the caller's
/// certificate, never the path, so no second path can widen a caller's view.
pub const SIGNALS_PATH: &str = "/v1/site/signals";

/// Response header naming the serving site's membership source, `Swim` or `Local`.
pub const MEMBERSHIP_HEADER: &str = "x-grid-membership";
