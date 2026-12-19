//! High-level SWIM node wrapping a [`foca::Foca`] instance.
//!
//! [`SwimNode`] encapsulates foca internals (codec, RNG, broadcast handler,
//! and the [`GridRuntime`] adapter) so callers interact only with Grid-specific
//! types: [`AccumulatedOutput`], [`MemberEvent`], and `GridStateSnapshot`.
//!
//! The runtime is **not** thread-safe; run the node from a single task and pass
//! only [`AccumulatedOutput`] across task boundaries.

use std::{
    collections::BTreeMap,
    net::{Ipv6Addr, SocketAddr, SocketAddrV6},
    num::{NonZeroU32, NonZeroUsize},
    time::Duration,
};

use crdt::GridStateSnapshot;
use rand09::{SeedableRng as _, rngs::SmallRng};
use tokio::sync::watch;

use crate::{
    AccumulatedOutput, GridRuntime, NodeId,
    model_inventory::{ModelInventory, ModelInventoryBroadcast},
    runtime::TimerEvent,
    state_broadcast::{
        DEFAULT_MAX_RETAINED_ORIGINS, MAX_PINNED_KEYS_PER_ORIGIN, OriginStateHandle, PinKey, StateBroadcast,
        StateBroadcastHandler, TooManyPinnedKeys, TrustStore,
    },
};

// ---------------------------------------------------------------------------
// Internal type alias
// ---------------------------------------------------------------------------

/// Concrete foca type used by the Grid, wired with the CRDT broadcast handler.
///
/// Using `BincodeCodec` with the standard bincode 2.x config provides compact,
/// backward-compatible serialization.  `SmallRng` is adequate for gossip-target
/// randomization (not a cryptographic use).
type GridFoca = foca::Foca<NodeId, foca::BincodeCodec<bincode::config::Configuration>, SmallRng, StateBroadcastHandler>;

// ---------------------------------------------------------------------------
// Public types and constants
// ---------------------------------------------------------------------------

/// Maximum UDP payload, including optional transport encryption framing.
pub const MAX_SWIM_PACKET_BYTES: usize = 1_400;

/// Foca payload budget reserving room for transport encryption on every packet.
const MAX_FOCA_PACKET_BYTES: usize = MAX_SWIM_PACKET_BYTES - crate::crypto::OVERHEAD;

/// Maximum Kubernetes DNS-subdomain length used for a site identity.
const MAX_SITE_NAME_BYTES: usize = 253;

/// Network-order length prefix foca adds before each custom broadcast.
const CUSTOM_BROADCAST_LENGTH_PREFIX_BYTES: usize = 2;

/// Failure to encode or queue a state broadcast.
#[derive(Debug, thiserror::Error)]
pub enum PublishStateBroadcastError {
    /// Bincode could not encode the state payload.
    #[error("failed to encode state broadcast: {0}")]
    Encode(#[from] bincode::error::EncodeError),
    /// Foca rejected the encoded payload before queueing it.
    #[error("failed to queue state broadcast: {0}")]
    Queue(#[from] foca::Error),
    /// The payload cannot fit beside a worst-case SWIM broadcast header.
    #[error("state broadcast is {actual_bytes} bytes, exceeding safe SWIM payload budget of {maximum_bytes} bytes")]
    TooLarge {
        /// Encoded payload length.
        actual_bytes: usize,
        /// Maximum payload length safe for every valid site identity.
        maximum_bytes: usize,
    },
}

/// Failure to encode or queue a signed model inventory frame.
#[derive(Debug, thiserror::Error)]
pub enum PublishModelInventoryError {
    /// Bincode could not encode the frame.
    #[error("failed to encode model inventory frame: {0}")]
    Encode(#[from] bincode::error::EncodeError),
    /// Foca rejected the encoded frame before queueing it.
    #[error("failed to queue model inventory frame: {0}")]
    Queue(#[from] foca::Error),
    /// The frame cannot fit beside the SWIM broadcast header.
    #[error(
        "model inventory frame is {actual_bytes} bytes, exceeding safe SWIM payload budget of {maximum_bytes} bytes"
    )]
    TooLarge {
        /// Encoded frame length.
        actual_bytes: usize,
        /// Maximum encoded payload length.
        maximum_bytes: usize,
    },
}

/// Compute the safe payload budget for a SWIM state broadcast.
///
/// `local_id` must be the identity of the publishing node. The calculation
/// reserves space for that source identity, a worst-case destination identity,
/// the foca broadcast header, its custom-item length prefix, and encryption.
/// The same bound applies before and after a runtime key is configured. A payload
/// within this bound can be emitted even when ordinary piggyback messages lack
/// enough remaining space.
///
/// # Errors
///
/// Returns an encode error if the synthetic header cannot be serialized with
/// the configured foca codec.
pub fn state_broadcast_byte_budget(local_id: &NodeId) -> Result<usize, bincode::error::EncodeError> {
    let worst_case_address = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, u16::MAX, u32::MAX, u32::MAX));
    let worst_case_dst = NodeId::with_generation("x".repeat(MAX_SITE_NAME_BYTES), worst_case_address, u64::MAX);
    let header = foca::Header {
        src: local_id.clone(),
        src_incarnation: u16::MAX,
        dst: worst_case_dst,
        message: foca::Message::Broadcast,
    };
    let header_length = bincode::serde::encode_to_vec(header, bincode::config::standard())?.len();
    Ok(MAX_FOCA_PACKET_BYTES
        .saturating_sub(header_length)
        .saturating_sub(CUSTOM_BROADCAST_LENGTH_PREFIX_BYTES))
}

// ---------------------------------------------------------------------------
// SwimNode
// ---------------------------------------------------------------------------

/// A ready-to-drive SWIM node with live CRDT state broadcast support.
///
/// Callers drive the node by feeding incoming UDP bytes and timer events; after
/// each call, [`AccumulatedOutput`] contains UDP messages to send and timers to
/// schedule.
pub struct SwimNode {
    /// The foca membership instance (owns the [`StateBroadcastHandler`]).
    foca: GridFoca,

    /// Runtime adapter accumulating foca's side effects.
    runtime: GridRuntime,

    /// Watch receiver for the merged CRDT state snapshot.
    ///
    /// Written by the [`StateBroadcastHandler`] inside foca whenever a
    /// broadcast is received; read via [`SwimNode::state_snapshot`].
    state_rx: watch::Receiver<GridStateSnapshot>,

    /// Watch receiver for the gateway address map.
    ///
    /// Updated by the [`StateBroadcastHandler`] inside foca when a broadcast
    /// with a gateway address extension is received.
    gateway_addrs_rx: watch::Receiver<BTreeMap<String, String>>,

    /// Watch receiver for the public site certificate PEM map.
    ///
    /// Updated by the [`StateBroadcastHandler`] inside foca when a broadcast
    /// carrying a `site_cert_pem` extension is received.
    cert_pems_rx: watch::Receiver<BTreeMap<String, String>>,

    /// Watch receiver for the signals address map, keyed by origin site.
    signals_addrs_rx: watch::Receiver<BTreeMap<String, String>>,

    /// Watch receiver for complete signature-verified model inventories.
    model_inventories_rx: watch::Receiver<Vec<ModelInventory>>,

    /// Immediate control path for coordinated per-origin state eviction.
    origin_state: OriginStateHandle,

    /// Sender for the pinned-identity trust store read by the broadcast
    /// handler inside `foca`. See [`SwimNode::pin_origin`].
    trust_store_tx: watch::Sender<TrustStore>,

    /// Whether data claiming this node's identity has been warned about once.
    warned_self_data: bool,
}

impl SwimNode {
    /// Create a new SWIM node with the given identity.
    ///
    /// Uses foca's WAN configuration with periodic announce, down-member
    /// recovery, and gossip enabled.
    ///
    /// Membership events are available in [`AccumulatedOutput::events`]
    /// after each foca interaction.
    pub fn new(identity: NodeId) -> Self {
        Self::with_origin_capacity(identity, DEFAULT_MAX_RETAINED_ORIGINS)
    }

    /// Create a node with an explicit hard bound for retained state origins.
    pub fn with_origin_capacity(identity: NodeId, max_origins: usize) -> Self {
        let seed = {
            // Truncate nanoseconds to u64; we want spread, not precision.
            #[expect(
                clippy::cast_possible_truncation,
                reason = "intentional truncation for entropy mixing"
            )]
            #[expect(
                clippy::as_conversions,
                reason = "u128 -> u64 truncation is intentional for entropy mixing"
            )]
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or(Duration::ZERO)
                .as_nanos() as u64;
            let port = u64::from(identity.socket_addr().port());
            nanos ^ port.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        };
        let rng = SmallRng::seed_from_u64(seed);
        let codec = foca::BincodeCodec(bincode::config::standard());

        let site_id = identity.site_name().to_owned();
        let (handler, origin_state) = StateBroadcastHandler::with_capacity(site_id, max_origins);
        let state_rx = handler.subscribe();
        let gateway_addrs_rx = handler.subscribe_gateway_addrs();
        let cert_pems_rx = handler.subscribe_cert_pems();
        let signals_addrs_rx = handler.subscribe_signals_addrs();
        let model_inventories_rx = handler.subscribe_model_inventories();
        let trust_store_tx = handler.trust_store_sender();

        Self {
            foca: foca::Foca::with_custom_broadcast(identity, grid_config(), rng, codec, handler),
            runtime: GridRuntime::new(),
            state_rx,
            gateway_addrs_rx,
            cert_pems_rx,
            signals_addrs_rx,
            model_inventories_rx,
            origin_state,
            trust_store_tx,
            warned_self_data: false,
        }
    }

    /// Immediately remove provider, metadata, and revision state for one origin.
    pub fn evict_origin(&self, origin: &str) {
        self.origin_state.remove_origin(origin);
    }

    /// Forget a departed origin's gateway address and certificate, keeping its providers, its
    /// signals address and every revision guard.
    pub fn forget_departed_origin(&self, origin: &str) {
        self.origin_state.forget_departed(origin);
    }

    /// Identities foca currently holds as active, suspect ones included.
    pub fn live_identities(&self) -> impl Iterator<Item = &NodeId> {
        self.foca.iter_members().map(foca::Member::id)
    }

    /// Announce that this node is leaving.
    pub fn leave(&mut self) -> AccumulatedOutput {
        if let Err(err) = self.foca.leave_cluster(&mut self.runtime) {
            tracing::warn!(error = %err, "foca leave error");
        }
        self.runtime.take_output()
    }

    /// Pin `origin` to a bounded set of accepted raw ECDSA P-256 public keys.
    ///
    /// If `origin` has no existing pin (or its existing pin is empty),
    /// immediately purges any state already merged from that origin via
    /// [`evict_origin`](Self::evict_origin) before installing the new pin,
    /// so state accepted from `origin` while it was unauthenticated cannot
    /// silently remain trusted once signature enforcement begins for it.
    /// Updating an *existing* non-empty pin (e.g. adding a next key during
    /// rotation, or dropping a retired one) does not purge state, since
    /// that update never crosses the unauthenticated-to-authenticated
    /// boundary.
    ///
    /// # Errors
    ///
    /// Returns [`TooManyPinnedKeys`] if `keys` has more than
    /// [`MAX_PINNED_KEYS_PER_ORIGIN`] entries, without changing the trust
    /// store.
    pub fn pin_origin(&self, origin: String, keys: Vec<Vec<u8>>) -> Result<(), TooManyPinnedKeys> {
        if keys.len() > MAX_PINNED_KEYS_PER_ORIGIN {
            return Err(TooManyPinnedKeys {
                origin,
                supplied: keys.len(),
            });
        }
        let was_unpinned = self
            .trust_store_tx
            .borrow()
            .pin(&PinKey::Site(origin.clone()))
            .is_none_or(Vec::is_empty);
        if was_unpinned {
            self.evict_origin(&origin);
        }
        self.trust_store_tx.send_modify(|store| {
            store.set_pin(PinKey::Site(origin), keys);
        });
        Ok(())
    }

    /// Pin a site's signing key within one `GridNetwork` trust domain.
    ///
    /// First pinning or removing a previously accepted key clears only this
    /// peer's provider and inventory state in the grid, plus unverified provider
    /// values. Other grids' verified state and origin-wide metadata are retained.
    ///
    /// # Errors
    ///
    /// Returns [`TooManyPinnedKeys`] when more than
    /// [`MAX_PINNED_KEYS_PER_ORIGIN`] keys are supplied.
    pub fn pin_origin_for_grid(
        &self,
        grid_id: &str,
        origin: String,
        keys: Vec<Vec<u8>>,
    ) -> Result<(), TooManyPinnedKeys> {
        if keys.len() > MAX_PINNED_KEYS_PER_ORIGIN {
            return Err(TooManyPinnedKeys {
                origin,
                supplied: keys.len(),
            });
        }
        let key = PinKey::grid(grid_id, &origin);
        let previous = self.trust_store_tx.borrow().pin(&key).cloned();
        let purge = previous.as_ref().is_none_or(Vec::is_empty)
            || previous
                .as_ref()
                .is_some_and(|previous| previous.iter().any(|old| !keys.contains(old)));
        if purge || keys.is_empty() {
            self.origin_state.remove_grid(grid_id, Some(&origin));
        }
        self.trust_store_tx.send_modify(|store| {
            store.set_pin(key, keys);
        });
        Ok(())
    }

    /// Require signed state and authorize only the locally declared provider network.
    ///
    /// A new or changed binding clears this grid's providers and inventory state,
    /// plus provider values admitted without a grid-specific verified identity.
    /// It also clears this grid's signing-key pins, which must be reverified.
    /// Unchanged policy preserves state and pins. Peers republish after a purge.
    pub fn enforce_signed_grid(&self, grid_id: &str, network_name: &str) {
        let store = self.trust_store_tx.borrow();
        if store.is_strict(grid_id) && store.provider_network(grid_id) == Some(network_name) {
            return;
        }
        drop(store);
        self.origin_state.remove_grid(grid_id, None);
        self.trust_store_tx.send_modify(|pins| {
            pins.forget_grid(grid_id);
            pins.enforce(grid_id);
            pins.bind_provider_network(grid_id, network_name);
        });
    }

    /// Hold inbound state broadcasts until the controller applies `GridNetwork` trust.
    pub fn hold_state_admission(&self) {
        self.trust_store_tx.send_modify(TrustStore::hold_state_admission);
    }

    /// Resume inbound state broadcasts after the controller applies `GridNetwork` trust.
    pub fn open_state_admission(&self) {
        self.trust_store_tx.send_modify(TrustStore::open_state_admission);
    }

    /// Stop requiring signed state in `grid_id`, dropping its strictness and pins.
    ///
    /// Retained state is kept: it was verified when it merged.
    pub fn relax_signed_grid(&self, grid_id: &str) {
        self.trust_store_tx.send_modify(|store| store.forget_grid(grid_id));
    }

    /// Revoke a site identity and clear only its grid's provider and inventory state.
    pub fn unpin_origin_for_grid(&self, grid_id: &str, origin: &str) {
        self.origin_state.remove_grid(grid_id, Some(origin));
        self.trust_store_tx.send_modify(|store| {
            store.set_pin(PinKey::grid(grid_id, origin), Vec::new());
        });
    }

    /// Clear a site's current pin and allow only certificate bootstrap in a strict grid.
    ///
    /// This is used when a peer certificate is absent or no longer satisfies
    /// the declared trust policy. Ordinary grid state remains blocked until a
    /// newly validated pin is installed.
    pub fn clear_origin_pin_for_grid(&self, grid_id: &str, origin: &str) {
        self.origin_state.remove_grid(grid_id, Some(origin));
        self.trust_store_tx.send_modify(|store| {
            store.remove_pin(&PinKey::grid(grid_id, origin));
        });
    }

    /// Remove `origin`'s pin, returning it to unenforced (pass-through) status.
    ///
    /// Does not purge `origin`'s currently merged state; unpinning is a
    /// deliberate relaxation, not a security event, and the state was
    /// already accepted under whatever enforcement applied when it arrived.
    pub fn unpin_origin(&self, origin: &str) {
        self.trust_store_tx.send_modify(|store| {
            store.remove_pin(&PinKey::Site(origin.to_owned()));
        });
    }

    /// Feed an incoming UDP packet to foca.
    ///
    /// Returns accumulated side effects: outbound messages, scheduled timers,
    /// membership events, and any CRDT state broadcast payloads received.
    /// Protocol errors are logged at `warn` level, and data carrying this node's identity
    /// warns once, then logs at `debug`; neither aborts the output.
    pub fn handle_data(&mut self, data: &[u8]) -> AccumulatedOutput {
        match self.foca.handle_data(data, &mut self.runtime) {
            Ok(()) => {},
            // Self-seeds are filtered, so this is most likely two sites sharing one SWIM identity.
            Err(foca::Error::DataFromOurselves) if !self.warned_self_data => {
                self.warned_self_data = true;
                tracing::warn!(
                    len = data.len(),
                    "foca received data carrying this node's identity; check that no two sites share a SWIM identity or address"
                );
            },
            Err(foca::Error::DataFromOurselves) => {
                tracing::debug!(len = data.len(), "foca ignored data from this node");
            },
            Err(err) => tracing::warn!(error = %err, len = data.len(), "foca handle_data error"),
        }
        self.runtime.take_output()
    }

    /// Deliver a scheduled timer event to foca.
    ///
    /// Only [`TimerEvent::Token`] events are forwarded; others are silently
    /// ignored.
    pub fn handle_timer(&mut self, event: TimerEvent) -> AccumulatedOutput {
        if let TimerEvent::Token(token) = event
            && let Err(err) = self.foca.handle_timer(token, &mut self.runtime)
        {
            tracing::warn!(error = %err, "foca handle_timer error");
        }
        self.runtime.take_output()
    }

    /// Announce this node to a known peer, requesting membership inclusion.
    ///
    /// Any pending CRDT state broadcasts are piggybacked on the announce probe
    /// message; call [`publish_state_broadcast`] before announcing to a new
    /// peer to propagate state eagerly.
    ///
    /// [`publish_state_broadcast`]: SwimNode::publish_state_broadcast
    pub fn announce(&mut self, dst: NodeId) -> AccumulatedOutput {
        if let Err(err) = self.foca.announce(dst, &mut self.runtime) {
            tracing::warn!(error = %err, "foca announce error");
        }
        self.runtime.take_output()
    }

    /// Trigger an explicit gossip round.
    ///
    /// foca sends membership updates (including any queued CRDT state broadcasts)
    /// to a random subset of known members.  Call this after
    /// [`publish_state_broadcast`] to propagate state without waiting for a
    /// periodic probe timer.
    ///
    /// Returns an empty [`AccumulatedOutput`] when no members are known yet.
    ///
    /// [`publish_state_broadcast`]: SwimNode::publish_state_broadcast
    pub fn gossip(&mut self) -> AccumulatedOutput {
        if let Err(err) = self.foca.gossip(&mut self.runtime) {
            tracing::warn!(error = %err, "foca gossip error");
        }
        self.runtime.take_output()
    }

    /// Send queued custom broadcasts to all available broadcast candidates.
    ///
    /// Unlike a general gossip round, this uses foca's dedicated custom
    /// broadcast path. It is used for retained state repair so a healthy peer
    /// cannot remain permanently missing an origin's provider state.
    pub fn broadcast(&mut self) -> AccumulatedOutput {
        if let Err(err) = self.foca.broadcast(&mut self.runtime) {
            tracing::warn!(error = %err, "foca broadcast error");
        }
        self.runtime.take_output()
    }

    /// Queue a CRDT state broadcast for piggybacking on the next probe/gossip message.
    ///
    /// foca attaches queued broadcasts to outbound probe and gossip messages
    /// automatically.  Stale broadcasts (lower revision than what foca's
    /// peer already acknowledged) are silently dropped by the invalidation
    /// mechanism.
    ///
    /// # Errors
    ///
    /// Returns an error if the payload cannot be encoded or if foca rejects
    /// it before queueing, including when it exceeds the safe payload returned
    /// by [`state_broadcast_byte_budget`].
    pub fn publish_state_broadcast(&mut self, broadcast: &StateBroadcast) -> Result<(), PublishStateBroadcastError> {
        let bytes = broadcast.encode()?;
        let maximum_bytes = state_broadcast_byte_budget(self.foca.identity())?;
        if bytes.len() > maximum_bytes {
            return Err(PublishStateBroadcastError::TooLarge {
                actual_bytes: bytes.len(),
                maximum_bytes,
            });
        }
        match self.foca.add_broadcast(&bytes) {
            Ok(true) => {
                tracing::debug!(origin = %broadcast.origin_site, rev = broadcast.revision, "state broadcast queued");
            },
            Ok(false) => {
                tracing::debug!(origin = %broadcast.origin_site, "state broadcast rejected (stale or duplicate)");
            },
            Err(error) => {
                tracing::warn!(error = %error, bytes = bytes.len(), "foca add_broadcast failed");
                return Err(PublishStateBroadcastError::Queue(error));
            },
        }
        Ok(())
    }

    /// Queue one signed model inventory frame for SWIM gossip.
    ///
    /// The frame signature must already be bound to its origin and Grid ID.
    /// Receivers accept it only from an origin with a pinned signing key.
    ///
    /// # Errors
    ///
    /// Returns an error if the payload cannot be encoded, exceeds the safe
    /// UDP payload budget, or foca rejects it before queueing.
    pub fn publish_model_inventory_broadcast(
        &mut self,
        broadcast: &ModelInventoryBroadcast,
    ) -> Result<(), PublishModelInventoryError> {
        let bytes = broadcast.encode()?;
        let maximum_bytes = state_broadcast_byte_budget(self.foca.identity())?;
        if bytes.len() > maximum_bytes {
            return Err(PublishModelInventoryError::TooLarge {
                actual_bytes: bytes.len(),
                maximum_bytes,
            });
        }
        match self.foca.add_broadcast(&bytes) {
            Ok(_) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Return the current merged CRDT grid-state snapshot.
    ///
    /// The snapshot is updated each time a [`StateBroadcast`] is received from
    /// a peer.  Reading is non-blocking; the value is cloned from a watch channel
    /// maintained by the internal [`StateBroadcastHandler`].
    #[must_use]
    pub fn state_snapshot(&self) -> GridStateSnapshot {
        self.state_rx.borrow().clone()
    }

    /// Return complete, signature-verified model inventories that have not expired.
    #[must_use]
    pub fn model_inventories(&self) -> Vec<ModelInventory> {
        let now_ms = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or(Duration::ZERO)
                .as_millis(),
        )
        .unwrap_or(u64::MAX);
        self.with_model_inventories(|inventories| {
            inventories
                .iter()
                .filter(|inventory| inventory.expires_at_ms > now_ms)
                .cloned()
                .collect()
        })
    }

    /// Read the retained model inventories without cloning them.
    pub fn with_model_inventories<R, Read>(&self, read: Read) -> R
    where
        Read: FnOnce(&[ModelInventory]) -> R,
    {
        let inventories = self.model_inventories_rx.borrow();
        read(&inventories)
    }

    /// Return the current gateway address map from all received broadcasts.
    ///
    /// Keyed by origin site name.  Updated whenever a broadcast carrying a
    /// gateway address extension is received from a peer.
    #[must_use]
    pub fn gateway_addrs(&self) -> BTreeMap<String, String> {
        self.gateway_addrs_rx.borrow().clone()
    }

    /// Return the current public site certificate PEM map from all received broadcasts.
    ///
    /// Keyed by origin site name.  Contains only public certificate material,
    /// never private keys.  Updated whenever a broadcast carrying a
    /// `site_cert_pem` extension is received from a peer.
    #[must_use]
    pub fn cert_pems(&self) -> BTreeMap<String, String> {
        self.cert_pems_rx.borrow().clone()
    }

    /// Run `read` over the gateway, certificate, and signals maps without cloning them.
    pub fn with_peer_metadata<R, Read>(&self, read: Read) -> R
    where
        Read: FnOnce(&BTreeMap<String, String>, &BTreeMap<String, String>, &BTreeMap<String, String>) -> R,
    {
        read(
            &self.gateway_addrs_rx.borrow(),
            &self.cert_pems_rx.borrow(),
            &self.signals_addrs_rx.borrow(),
        )
    }

    /// Run `read` over the merged grid state without cloning it.
    pub fn with_state<R, Read: FnOnce(&GridStateSnapshot) -> R>(&self, read: Read) -> R {
        read(&self.state_rx.borrow())
    }

    /// Return the signals address each peer advertised, keyed by origin site.
    #[must_use]
    pub fn signals_addrs(&self) -> BTreeMap<String, String> {
        self.signals_addrs_rx.borrow().clone()
    }
}

// ---------------------------------------------------------------------------
// State publication
// ---------------------------------------------------------------------------

/// Publishes a node's latest merged state to readers at runtime boundaries.
///
/// Use a dedicated output channel for each publisher. Multiple writes between
/// calls to [`publish`] coalesce into the latest snapshot. Readers are notified
/// only when it compares unequal to their channel's current value.
///
/// ```
/// use crdt::GridStateSnapshot;
/// use swim::{NodeId, StateBroadcast, SwimNode, node::StatePublisher};
/// use tokio::sync::watch;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut node = SwimNode::new(NodeId::new("east".into(), "127.0.0.1:7946".parse()?));
/// let (sender, mut reader) = watch::channel(node.state_snapshot());
/// let mut publisher = StatePublisher::new(&node, sender);
/// publisher.publish();
/// assert!(!reader.has_changed()?);
///
/// let mut state = GridStateSnapshot::new("east".into());
/// state.increment_tenant_spend("tenant", 10);
/// let update = StateBroadcast::new("east".into(), 1, state, None);
/// node.publish_state_broadcast(&update)?;
/// publisher.publish();
/// assert!(reader.has_changed()?);
/// assert_eq!(*reader.borrow_and_update(), node.state_snapshot());
///
/// node.publish_state_broadcast(&update)?;
/// publisher.publish();
/// assert!(!reader.has_changed()?);
/// # Ok(())
/// # }
/// ```
///
/// [`publish`]: Self::publish
pub struct StatePublisher {
    /// The node's merged state, including local writes and evictions.
    source: watch::Receiver<GridStateSnapshot>,
    /// The last state made visible to consumers.
    target: watch::Sender<GridStateSnapshot>,
}

impl StatePublisher {
    /// Pair `node` with a channel for which this publisher is the only writer.
    /// The first publication also checks state that predates this publisher.
    pub fn new(node: &SwimNode, target: watch::Sender<GridStateSnapshot>) -> Self {
        let mut source = node.state_rx.clone();
        source.mark_changed();
        Self { source, target }
    }

    /// Publish any pending change, even if the node has since been dropped.
    pub fn publish(&mut self) {
        if matches!(self.source.has_changed(), Ok(false)) {
            return;
        }

        let state = self.source.borrow_and_update();
        let changed = self.target.send_if_modified(|current| {
            if *current == *state {
                return false;
            }
            current.clone_from(&state);
            true
        });

        // A NaN metric makes even a fresh clone unequal. Preserve the existing
        // notification rule until a later write replaces that metric.
        if changed
            && state
                .providers
                .values()
                .any(|provider| provider.metrics.ne(&provider.metrics))
        {
            drop(state);
            self.source.mark_changed();
        }
    }
}

// ---------------------------------------------------------------------------
// Foca configuration
// ---------------------------------------------------------------------------

/// Foca WAN configuration for cross-site SWIM.
///
/// Three is the minimum supported multi-site Grid topology. Capacity-specific
/// tuning belongs in an explicit operator configuration rather than an
/// assumed cluster size compiled into the transport.
fn grid_config() -> foca::Config {
    let expected_sites = NonZeroU32::new(3).unwrap_or(NonZeroU32::MIN);
    let mut config = foca::Config::new_wan(expected_sites);
    config.max_packet_size = NonZeroUsize::new(MAX_FOCA_PACKET_BYTES).unwrap_or(NonZeroUsize::MIN);
    config
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::{hint::black_box, io::Write as _, time::Instant};

    use crdt::{Capability, ProviderMetricsSnapshot, ProviderPhase, ProviderState};

    use super::*;
    use crate::state_broadcast::StateBroadcastError;

    // -----------------------------------------------------------------------
    // Test utilities
    // -----------------------------------------------------------------------

    fn local_id(site: &str, port: u16) -> NodeId {
        NodeId::new(
            site.to_owned(),
            format!("127.0.0.1:{port}")
                .parse()
                .unwrap_or_else(|_| std::process::abort()),
        )
    }

    fn make_node(site: &str, port: u16) -> (SwimNode, ()) {
        (SwimNode::new(local_id(site, port)), ())
    }

    fn provider_snap(site: &str, queue: f64) -> GridStateSnapshot {
        let mut snap = GridStateSnapshot::new(site.to_owned());
        snap.add_capability(Capability::Model("model-x".to_owned()));
        snap.upsert_provider(ProviderState {
            network_id: "net".to_owned(),
            site_id: site.to_owned(),
            provider_id: "provider-1".to_owned(),
            routing_cluster: site.to_owned(),
            models: vec!["model-x".to_owned()],
            tools: Vec::new(),
            backend_kind: "local".to_owned(),
            capacity_weight: 1,
            phase: ProviderPhase::Available,
            metrics: ProviderMetricsSnapshot {
                queue_depth: Some(queue),
                ..Default::default()
            },
            access_policy: crdt::ProviderAccessPolicy::default(),
            revision: 1,
            writer_id: site.to_owned(),
        });
        snap
    }

    // -----------------------------------------------------------------------
    // Basic node construction
    // -----------------------------------------------------------------------

    #[test]
    fn grid_config_uses_foca_wan_profile() {
        let config = grid_config();
        assert_eq!(config.probe_period, Duration::from_secs(5));
        assert_eq!(config.probe_rtt, Duration::from_secs(3));
        assert_eq!(config.suspect_to_down_after, Duration::from_secs(30));
        assert!(config.periodic_announce.is_some());
        assert!(config.periodic_announce_to_down_members.is_some());
        assert!(config.periodic_gossip.is_some());
        assert!(
            config.notify_down_members,
            "notify_down_members enables auto-rejoin with new generation"
        );
    }

    #[test]
    fn new_creates_node_without_panic() {
        let _node = SwimNode::new(local_id("test", 19_101));
    }

    #[test]
    fn initial_state_snapshot_is_empty() {
        let (node, _) = make_node("site-a", 19_102);
        let snap = node.state_snapshot();
        assert!(
            snap.capabilities.is_empty(),
            "initial snapshot must have no capabilities"
        );
        assert!(snap.providers.is_empty(), "initial snapshot must have no providers");
    }

    #[test]
    fn state_publication_coalesces_updates_and_rechecks_only_pending_writes() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut node = SwimNode::new(local_id("local", 19_103));
        let (target, mut reader) = watch::channel(node.state_snapshot());
        let mut publisher = StatePublisher::new(&node, target);
        publisher.publish();
        assert!(!reader.has_changed()?, "initial empty views agree");

        let site = "site-a".to_owned();
        let update = StateBroadcast::new(site.clone(), 2, provider_snap(&site, 0.2), None);
        node.publish_state_broadcast(&update)?;
        node.publish_state_broadcast(&StateBroadcast::new(site.clone(), 3, provider_snap(&site, 0.3), None))?;
        node.publish_state_broadcast(&update)?;
        assert!(!reader.has_changed()?, "the reader waits for the publication boundary");
        publisher.publish();
        assert!(reader.has_changed()?, "a stale replay cannot hide a pending write");
        assert_eq!(*reader.borrow_and_update(), node.state_snapshot());
        assert!(
            !publisher.source.has_changed()?,
            "publication consumed the latest version"
        );

        node.evict_origin("unknown");
        assert!(
            publisher.source.has_changed()?,
            "even an empty eviction writes the inner watch"
        );
        publisher.publish();
        assert!(!reader.has_changed()?, "equal writes must not wake readers");
        assert!(!publisher.source.has_changed()?, "an equal write is checked only once");

        node.enforce_signed_grid("grid", "net");
        publisher.publish();
        assert!(reader.has_changed()?, "trust purges publish without another packet");
        assert!(reader.borrow_and_update().providers.is_empty());
        assert!(matches!(
            node.publish_state_broadcast(&update),
            Err(PublishStateBroadcastError::Queue(_))
        ));
        publisher.publish();
        assert!(!reader.has_changed()?, "a refused write must not wake readers");
        Ok(())
    }

    #[test]
    fn metadata_at_capacity_publishes_the_displaced_origin_removal() -> Result<(), Box<dyn std::error::Error>> {
        let mut node = SwimNode::with_origin_capacity(local_id("local", 19_103), 1);
        node.publish_state_broadcast(&StateBroadcast::new("a".into(), 1, provider_snap("a", 0.2), None))?;
        let (target, mut reader) = watch::channel(GridStateSnapshot::new("local".into()));
        let mut publisher = StatePublisher::new(&node, target);
        publisher.publish();
        assert_eq!(
            reader.borrow_and_update().providers.len(),
            1,
            "existing state is published"
        );

        node.publish_state_broadcast(&StateBroadcast::new(
            "b".into(),
            1,
            GridStateSnapshot::new("b".into()),
            Some("b:8443".into()),
        ))?;
        drop(node);
        publisher.publish();
        assert!(
            reader.has_changed()?,
            "the last write is visible even after node shutdown"
        );
        assert!(reader.borrow().providers.is_empty());
        Ok(())
    }

    #[test]
    fn state_publication_preserves_partial_equality_for_nan_metrics() -> Result<(), Box<dyn std::error::Error>> {
        let mut node = SwimNode::new(local_id("local", 19_103));
        let (target, mut reader) = watch::channel(node.state_snapshot());
        let mut publisher = StatePublisher::new(&node, target);
        node.publish_state_broadcast(&StateBroadcast::new("a".into(), 1, provider_snap("a", f64::NAN), None))?;
        publisher.publish();
        assert!(reader.has_changed()?);
        reader.mark_unchanged();
        publisher.publish();
        assert!(
            reader.has_changed()?,
            "a snapshot containing NaN compares unequal to its clone"
        );

        node.evict_origin("a");
        publisher.publish();
        assert!(reader.borrow_and_update().providers.is_empty());
        publisher.publish();
        assert!(!reader.has_changed()?, "publication returns to normal after removal");
        Ok(())
    }

    #[test]
    fn handle_data_with_garbage_produces_no_messages() {
        let (mut node, _) = make_node("site-a", 19_103);
        let output = node.handle_data(b"not-swim-data");
        assert!(
            output.messages.is_empty(),
            "garbage data must produce no outbound messages"
        );
    }

    #[test]
    fn handle_timer_with_unrecognised_variant_is_noop() {
        let (mut node, _) = make_node("site-a", 19_104);
        let output = node.handle_timer(TimerEvent::PeriodicAnnounce);
        assert!(output.is_empty(), "non-Token timer must produce no output");
    }

    // -----------------------------------------------------------------------
    // Broadcast publishing
    // -----------------------------------------------------------------------

    #[test]
    fn encrypted_foca_packets_fit_the_complete_datagram_budget() -> Result<(), crate::crypto::CryptoError> {
        let plaintext = vec![0; grid_config().max_packet_size.get()];
        let encrypted = crate::crypto::encrypt(&[7; 32], &plaintext)?;

        assert!(
            encrypted.len() <= MAX_SWIM_PACKET_BYTES,
            "encryption must fit inside the advertised datagram limit"
        );
        assert_eq!(
            crate::crypto::decrypt(&[7; 32], &encrypted)?,
            plaintext,
            "the bounded encrypted packet must preserve its complete plaintext"
        );
        Ok(())
    }

    #[test]
    fn publish_state_broadcast_does_not_error() {
        let (mut node, _) = make_node("site-a", 19_105);
        let snap = provider_snap("site-a", 0.2);
        let bc = StateBroadcast::new("site-a".to_owned(), 1, snap, None);
        node.publish_state_broadcast(&bc)
            .unwrap_or_else(|_| std::process::abort());
    }

    #[test]
    fn publish_state_broadcast_accepts_the_largest_fitting_catalog_and_rejects_the_next() {
        let id = local_id("site-a", 7946);
        let byte_budget = state_broadcast_byte_budget(&id).unwrap_or_else(|_| std::process::abort());
        let candidates = (1_u16..=128)
            .map(|tool_count| {
                let mut snap = provider_snap("site-a", 0.2);
                snap.providers.values_mut().for_each(|provider| {
                    provider.tools = (0_u16..tool_count)
                        .map(|index| format!("tool-{index:03}-{}", "x".repeat(48)))
                        .collect();
                });
                StateBroadcast::new("site-a".to_owned(), 1, snap, None)
            })
            .collect::<Vec<_>>();
        let fitting = candidates
            .iter()
            .rfind(|broadcast| broadcast.encode().is_ok_and(|bytes| bytes.len() <= byte_budget))
            .unwrap_or_else(|| std::process::abort());
        let overflowing = candidates
            .iter()
            .find(|broadcast| broadcast.encode().is_ok_and(|bytes| bytes.len() > byte_budget))
            .unwrap_or_else(|| std::process::abort());
        let fitting_length = fitting.encode().map_or(usize::MAX, |bytes| bytes.len());
        let overflowing_length = overflowing.encode().map_or(0, |bytes| bytes.len());
        let fitting_tool_count = fitting
            .snapshot
            .provider("net", "site-a", "provider-1")
            .map_or(0, |provider| provider.tools.len());
        let id_a = local_id("site-a", 19_106);
        let id_b = local_id("site-b", 19_107);
        let (mut accepted_node, _) = make_node("site-a", 19_106);
        let (mut receiving_node, _) = make_node("site-b", 19_107);
        let (mut rejecting_node, _) = make_node("site-a", 19_108);
        drop(establish_membership(
            &mut accepted_node,
            &mut receiving_node,
            &id_a,
            &id_b,
        ));

        accepted_node
            .publish_state_broadcast(fitting)
            .unwrap_or_else(|_| std::process::abort());
        let outbound = accepted_node.broadcast();
        for message in &outbound.messages {
            if message.addr == id_b.socket_addr() {
                drop(receiving_node.handle_data(&message.data));
            }
        }
        let rejected = rejecting_node.publish_state_broadcast(overflowing);

        assert!(
            fitting_length <= byte_budget,
            "the accepted catalog must fit the configured packet budget"
        );
        assert!(
            overflowing_length > byte_budget,
            "the rejected catalog must exceed the configured packet budget"
        );
        assert!(
            matches!(
                rejected,
                Err(PublishStateBroadcastError::TooLarge {
                    actual_bytes,
                    maximum_bytes,
                }) if actual_bytes == overflowing_length && maximum_bytes == byte_budget
            ),
            "an oversized catalog must surface its exact byte-budget error, got {rejected:?}"
        );
        assert!(
            outbound
                .messages
                .iter()
                .any(|message| { message.addr == id_b.socket_addr() && message.data.len() <= MAX_SWIM_PACKET_BYTES }),
            "the largest fitting catalog must be emitted in a bounded dedicated broadcast"
        );
        assert_eq!(
            receiving_node
                .state_snapshot()
                .provider("net", "site-a", "provider-1")
                .map_or(0, |provider| provider.tools.len()),
            fitting_tool_count,
            "the receiving peer must recover every tool in the largest fitting catalog"
        );
    }

    // -----------------------------------------------------------------------
    // Trust-store pinning
    // -----------------------------------------------------------------------

    /// Generate an ECDSA P-256 signing key plus the raw SPKI EC point a
    /// verifier needs, independent of *how* a real deployment would source
    /// or pin this key material (grid#75, still open).
    fn generate_signing_key_and_pubkey() -> (Vec<u8>, Vec<u8>) {
        let key_pair = rcgen::KeyPair::generate().unwrap_or_else(|_| std::process::abort());
        let pkcs8_der = key_pair.serialize_der();
        let params = rcgen::CertificateParams::new(vec!["spike.grid.internal".to_owned()])
            .unwrap_or_else(|_| std::process::abort());
        let cert = params.self_signed(&key_pair).unwrap_or_else(|_| std::process::abort());
        let (_, parsed) = x509_parser::parse_x509_certificate(cert.der()).unwrap_or_else(|_| std::process::abort());
        let raw_pubkey = parsed.public_key().subject_public_key.as_ref().to_vec();
        (pkcs8_der, raw_pubkey)
    }

    /// Return the current wall-clock time in milliseconds since the Unix
    /// epoch, for constructing test broadcasts with a fresh `signed_at_ms`.
    fn now_ms() -> u64 {
        u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_else(|_| std::process::abort())
                .as_millis(),
        )
        .unwrap_or_else(|_| std::process::abort())
    }

    #[test]
    fn relaxing_a_grid_drops_only_that_grids_policy_and_pins() {
        let (node, _) = make_node("site-local", 19_232);
        for grid in ["grid-a", "grid-b"] {
            node.enforce_signed_grid(grid, "net");
            node.pin_origin_for_grid(grid, "site-peer".to_owned(), vec![vec![1]])
                .unwrap_or_else(|_| std::process::abort());
        }

        node.relax_signed_grid("grid-a");

        let pins = node.trust_store_tx.borrow().clone();
        assert!(!pins.is_strict("grid-a"), "a relaxed grid stops requiring signed state");
        assert_eq!(
            pins.provider_network("grid-a"),
            None,
            "relaxation removes network authorization"
        );
        assert_eq!(pins.provider_network("grid-b"), Some("net"), "other bindings survive");
        assert!(
            pins.pin(&PinKey::grid("grid-a", "site-peer")).is_none(),
            "a relaxed grid keeps no peer pins"
        );
        assert!(
            pins.is_strict("grid-b") && pins.pin(&PinKey::grid("grid-b", "site-peer")).is_some(),
            "other grids keep enforcing"
        );
    }

    #[test]
    fn empty_certificate_bootstrap_establishes_grid_scoped_signed_gossip() {
        let id_a = local_id("site-a", 19_229);
        let id_b = local_id("site-b", 19_230);
        let (mut node_a, _) = make_node("site-a", 19_229);
        let (mut node_b, _) = make_node("site-b", 19_230);
        establish_membership(&mut node_a, &mut node_b, &id_a, &id_b);
        let (private_key, public_key) = generate_signing_key_and_pubkey();
        node_a
            .pin_origin_for_grid("grid-a", "site-a".to_owned(), vec![public_key.clone()])
            .unwrap_or_else(|_| std::process::abort());
        node_b.enforce_signed_grid("grid-a", "net");

        let unsigned_bootstrap = StateBroadcast::new(
            "site-a".to_owned(),
            1,
            GridStateSnapshot::new("site-a".to_owned()),
            None,
        )
        .with_cert(Some("public certificate".to_owned()))
        .with_grid_id(Some("grid-a".to_owned()))
        .with_signed_at(Some(now_ms()));
        let bootstrap_signature = crate::signing::sign_ecdsa_p256(
            &private_key,
            &unsigned_bootstrap
                .signable_bytes()
                .unwrap_or_else(|_| std::process::abort()),
        )
        .unwrap_or_else(|_| std::process::abort());
        node_a
            .publish_state_broadcast(&unsigned_bootstrap.with_signature(Some(bootstrap_signature)))
            .unwrap_or_else(|_| std::process::abort());
        for message in &node_a.broadcast().messages {
            if message.addr == id_b.socket_addr() {
                drop(node_b.handle_data(&message.data));
            }
        }
        assert_eq!(
            node_b.cert_pems().get("site-a").map(String::as_str),
            Some("public certificate"),
            "strict grid accepts the empty certificate bootstrap for operator CA validation"
        );

        node_b
            .pin_origin_for_grid("grid-a", "site-a".to_owned(), vec![public_key])
            .unwrap_or_else(|_| std::process::abort());
        let unsigned_metadata = StateBroadcast::new(
            "site-a".to_owned(),
            2,
            GridStateSnapshot::new("site-a".to_owned()),
            None,
        )
        .with_signals_address(Some("site-a:9443".to_owned()))
        .with_grid_id(Some("grid-a".to_owned()))
        .with_signed_at(Some(now_ms()));
        let metadata_signature = crate::signing::sign_ecdsa_p256(
            &private_key,
            &unsigned_metadata
                .signable_bytes()
                .unwrap_or_else(|_| std::process::abort()),
        )
        .unwrap_or_else(|_| std::process::abort());
        node_a
            .publish_state_broadcast(&unsigned_metadata.with_signature(Some(metadata_signature)))
            .unwrap_or_else(|_| std::process::abort());
        for message in &node_a.broadcast().messages {
            if message.addr == id_b.socket_addr() {
                drop(node_b.handle_data(&message.data));
            }
        }

        assert_eq!(
            node_b.signals_addrs().get("site-a").map(String::as_str),
            Some("site-a:9443"),
            "after pinning, the same grid-scoped identity authenticates later empty metadata"
        );
    }

    #[test]
    fn pin_origin_rejects_more_than_the_max_pinned_keys() {
        let (node, _) = make_node("site-b", 19_230);

        let result = node.pin_origin("site-p".to_owned(), vec![vec![1], vec![2], vec![3]]);

        assert!(
            matches!(&result, Err(TooManyPinnedKeys { origin, supplied }) if origin == "site-p" && *supplied == 3),
            "pinning 3 keys (over MAX_PINNED_KEYS_PER_ORIGIN=2) must be rejected, got {result:?}"
        );
    }

    #[test]
    fn clearing_a_grid_pin_leaves_strict_bootstrap_policy_enabled() {
        let (node, _) = make_node("site-local", 19_231);
        node.enforce_signed_grid("grid-a", "net");
        node.pin_origin_for_grid("grid-a", "site-peer".to_owned(), vec![vec![1]])
            .unwrap_or_else(|_| std::process::abort());

        node.clear_origin_pin_for_grid("grid-a", "site-peer");

        let pins = node.trust_store_tx.borrow().clone();
        assert!(
            pins.pin(&PinKey::grid("grid-a", "site-peer")).is_none(),
            "a cleared peer returns to the certificate-bootstrap state"
        );
        assert!(
            pins.is_strict("grid-a"),
            "clearing a peer pin must not disable the grid's strict policy"
        );
    }

    #[test]
    fn pin_origin_purges_previously_unauthenticated_state_from_that_origin() {
        let id_a = local_id("site-a", 19_231);
        let id_b = local_id("site-b", 19_232);
        let (mut node_a, _) = make_node("site-a", 19_231);
        let (mut node_b, _) = make_node("site-b", 19_232);
        establish_membership(&mut node_a, &mut node_b, &id_a, &id_b);

        // A publishes unsigned state; B has no pin for A yet, so it merges.
        node_a
            .publish_state_broadcast(&StateBroadcast::new(
                "site-a".to_owned(),
                1,
                provider_snap("site-a", 0.4),
                None,
            ))
            .unwrap_or_else(|_| std::process::abort());
        for msg in &node_a.gossip().messages {
            if msg.addr == id_b.socket_addr() {
                drop(node_b.handle_data(&msg.data));
            }
        }
        assert!(
            node_b
                .state_snapshot()
                .provider("net", "site-a", "provider-1")
                .is_some(),
            "B must have accepted A's unsigned, unpinned state"
        );

        let (_key, pubkey) = generate_signing_key_and_pubkey();
        node_b
            .pin_origin("site-a".to_owned(), vec![pubkey])
            .unwrap_or_else(|_| std::process::abort());

        assert!(
            node_b
                .state_snapshot()
                .provider("net", "site-a", "provider-1")
                .is_none(),
            "pinning a previously-unpinned origin for the first time must purge its unauthenticated state"
        );
    }

    #[test]
    fn pin_origin_rotation_update_does_not_purge_already_authenticated_state() {
        let id_a = local_id("site-a", 19_233);
        let id_b = local_id("site-b", 19_234);
        let (mut node_a, _) = make_node("site-a", 19_233);
        let (mut node_b, _) = make_node("site-b", 19_234);
        establish_membership(&mut node_a, &mut node_b, &id_a, &id_b);

        let (signing_key, current_pubkey) = generate_signing_key_and_pubkey();
        node_b
            .pin_origin("site-a".to_owned(), vec![current_pubkey.clone()])
            .unwrap_or_else(|_| std::process::abort());

        let unsigned = StateBroadcast::new("site-a".to_owned(), 1, provider_snap("site-a", 0.5), None)
            .with_signed_at(Some(now_ms()));
        let signature = crate::signing::sign_ecdsa_p256(
            &signing_key,
            &unsigned.signable_bytes().unwrap_or_else(|_| std::process::abort()),
        )
        .unwrap_or_else(|_| std::process::abort());
        node_a
            .publish_state_broadcast(&unsigned.with_signature(Some(signature)))
            .unwrap_or_else(|_| std::process::abort());
        for msg in &node_a.gossip().messages {
            if msg.addr == id_b.socket_addr() {
                drop(node_b.handle_data(&msg.data));
            }
        }
        assert!(
            node_b
                .state_snapshot()
                .provider("net", "site-a", "provider-1")
                .is_some(),
            "B must have accepted A's correctly signed, pinned state"
        );

        // Rotation: add a next key alongside the current one. This is an
        // update to an existing non-empty pin, not a first-time pin.
        let (_next_key, next_pubkey) = generate_signing_key_and_pubkey();
        node_b
            .pin_origin("site-a".to_owned(), vec![current_pubkey, next_pubkey])
            .unwrap_or_else(|_| std::process::abort());

        assert!(
            node_b
                .state_snapshot()
                .provider("net", "site-a", "provider-1")
                .is_some(),
            "rotating an already-pinned origin's key set must not purge its already-authenticated state"
        );
    }

    #[test]
    fn unpin_origin_does_not_purge_existing_state() {
        let id_a = local_id("site-a", 19_235);
        let id_b = local_id("site-b", 19_236);
        let (mut node_a, _) = make_node("site-a", 19_235);
        let (mut node_b, _) = make_node("site-b", 19_236);
        establish_membership(&mut node_a, &mut node_b, &id_a, &id_b);

        node_a
            .publish_state_broadcast(&StateBroadcast::new(
                "site-a".to_owned(),
                1,
                provider_snap("site-a", 0.6),
                None,
            ))
            .unwrap_or_else(|_| std::process::abort());
        for msg in &node_a.gossip().messages {
            if msg.addr == id_b.socket_addr() {
                drop(node_b.handle_data(&msg.data));
            }
        }
        assert!(
            node_b
                .state_snapshot()
                .provider("net", "site-a", "provider-1")
                .is_some()
        );

        node_b.unpin_origin("site-a");

        assert!(
            node_b
                .state_snapshot()
                .provider("net", "site-a", "provider-1")
                .is_some(),
            "unpinning an origin must not purge its currently merged state"
        );
    }

    // -----------------------------------------------------------------------
    // Real foca CRDT broadcast propagation
    // -----------------------------------------------------------------------

    /// Exchange JOIN/ALIVE to establish bidirectional SWIM membership between two nodes.
    ///
    /// Returns a) everything A generated during the exchange so callers can continue
    /// processing timers, and b) the most recent set of messages A received from B.
    fn establish_membership(
        node_a: &mut SwimNode,
        node_b: &mut SwimNode,
        id_a: &NodeId,
        id_b: &NodeId,
    ) -> (AccumulatedOutput, Vec<crate::runtime::OutboundMessage>) {
        // A announces to B.
        let out_a = node_a.announce(id_b.clone());

        // B processes A's announce (receives JOIN, sends ALIVE back).
        let mut from_b: Vec<crate::runtime::OutboundMessage> = Vec::new();
        for msg in &out_a.messages {
            let ob = node_b.handle_data(&msg.data);
            from_b.extend(ob.messages);
        }

        // A processes B's responses (receives ALIVE; B is now in A's member list).
        for msg in &from_b {
            if msg.addr == id_a.socket_addr() {
                let oa = node_a.handle_data(&msg.data);
                // Pass any A->B follow-ups to B (acknowledgements etc.)
                for followup in &oa.messages {
                    if followup.addr == id_b.socket_addr() {
                        drop(node_b.handle_data(&followup.data));
                    }
                }
            }
        }
        (out_a, from_b)
    }

    #[test]
    fn a_leaving_node_is_dropped_from_the_peer_live_identities() {
        let id_a = local_id("site-a", 19_240);
        let id_b = local_id("site-b", 19_241);
        let (mut node_a, _) = make_node("site-a", 19_240);
        let (mut node_b, _) = make_node("site-b", 19_241);
        establish_membership(&mut node_a, &mut node_b, &id_a, &id_b);
        let live = |node: &SwimNode| node.live_identities().any(|id| id.site_name() == "site-a");
        assert!(live(&node_b), "joined");

        let mut left = false;
        for msg in node_a.leave().messages {
            if msg.addr == id_b.socket_addr() {
                left |=
                    node_b.handle_data(&msg.data).events.iter().any(
                        |event| matches!(event, crate::MemberEvent::Left { site_name, .. } if site_name == "site-a"),
                    );
            }
        }
        assert!(left, "the peer saw the leave");
        assert!(!live(&node_b), "no longer live");
    }

    /// Prove that foca carries the CRDT state payload to a peer via gossip.
    ///
    /// Flow:
    /// 1. Establish bidirectional SWIM membership (announce + ALIVE exchange).
    /// 2. A publishes a `StateBroadcast` (queued in foca's custom broadcast backlog).
    /// 3. A calls `gossip()`, and foca includes queued broadcasts in the gossip message.
    /// 4. B processes the gossip message -> `StateBroadcastHandler::receive_item` fires.
    /// 5. B's `state_snapshot()` reflects A's CRDT state.
    #[test]
    fn crdt_state_propagates_to_peer_via_foca_gossip_broadcast() {
        let id_a = local_id("site-a", 19_201);
        let id_b = local_id("site-b", 19_202);
        let (mut node_a, _) = make_node("site-a", 19_201);
        let (mut node_b, _) = make_node("site-b", 19_202);

        // Step 1: establish membership so A knows B and gossip will target B.
        establish_membership(&mut node_a, &mut node_b, &id_a, &id_b);

        // Step 2: queue a CRDT broadcast on A.
        let bc = StateBroadcast::new("site-a".to_owned(), 1, provider_snap("site-a", 0.2), None);
        node_a
            .publish_state_broadcast(&bc)
            .unwrap_or_else(|_| std::process::abort());

        // Step 3: gossip from A; the pending broadcast is piggybacked.
        let out_gossip = node_a.gossip();
        assert!(
            !out_gossip.messages.is_empty(),
            "gossip must produce outbound messages when B is known"
        );

        // Step 4: B processes A's gossip messages.
        for msg in &out_gossip.messages {
            if msg.addr == id_b.socket_addr() {
                drop(node_b.handle_data(&msg.data));
            }
        }

        // Step 5: verify B has A's CRDT state.
        let b_snap = node_b.state_snapshot();
        assert!(
            b_snap.provider("net", "site-a", "provider-1").is_some(),
            "B must receive A's provider state via SWIM custom gossip broadcast"
        );
        let received = b_snap
            .provider("net", "site-a", "provider-1")
            .unwrap_or_else(|| std::process::abort());
        assert_eq!(
            received.metrics.queue_depth,
            Some(0.2),
            "B must receive the correct queue depth from A's CRDT state"
        );
        assert!(
            !b_snap.capabilities.is_empty(),
            "B must receive A's capabilities via SWIM custom gossip broadcast"
        );
    }

    #[test]
    fn dedicated_broadcast_reaches_all_available_peers() {
        let id_a = local_id("site-a", 19_210);
        let id_b = local_id("site-b", 19_211);
        let id_c = local_id("site-c", 19_212);
        let (mut node_a, _) = make_node("site-a", 19_210);
        let (mut node_b, _) = make_node("site-b", 19_211);
        let (mut node_c, _) = make_node("site-c", 19_212);

        establish_membership(&mut node_a, &mut node_b, &id_a, &id_b);
        establish_membership(&mut node_a, &mut node_c, &id_a, &id_c);

        node_a
            .publish_state_broadcast(&StateBroadcast::new(
                "site-a".to_owned(),
                1,
                provider_snap("site-a", 0.2),
                None,
            ))
            .unwrap_or_else(|_| std::process::abort());

        let outbound = node_a.broadcast();
        let destinations: std::collections::BTreeSet<_> =
            outbound.messages.iter().map(|message| message.addr).collect();
        assert!(destinations.contains(&id_b.socket_addr()));
        assert!(destinations.contains(&id_c.socket_addr()));

        for message in &outbound.messages {
            if message.addr == id_b.socket_addr() {
                drop(node_b.handle_data(&message.data));
            } else if message.addr == id_c.socket_addr() {
                drop(node_c.handle_data(&message.data));
            }
        }

        assert!(
            node_b
                .state_snapshot()
                .provider("net", "site-a", "provider-1")
                .is_some()
        );
        assert!(
            node_c
                .state_snapshot()
                .provider("net", "site-a", "provider-1")
                .is_some()
        );
    }

    #[test]
    fn stale_broadcast_does_not_overwrite_newer_state_at_receiver() {
        let id_a = local_id("site-a", 19_203);
        let id_b = local_id("site-b", 19_204);
        let (mut node_a, _) = make_node("site-a", 19_203);
        let (mut node_b, _) = make_node("site-b", 19_204);
        establish_membership(&mut node_a, &mut node_b, &id_a, &id_b);

        // Send rev=2 (newer).
        node_a
            .publish_state_broadcast(&StateBroadcast::new(
                "site-a".to_owned(),
                2,
                provider_snap("site-a", 0.1),
                None,
            ))
            .unwrap_or_else(|_| std::process::abort());
        for msg in &node_a.gossip().messages {
            if msg.addr == id_b.socket_addr() {
                drop(node_b.handle_data(&msg.data));
            }
        }
        assert_eq!(
            node_b
                .state_snapshot()
                .provider("net", "site-a", "provider-1")
                .map(|prov| prov.metrics.queue_depth),
            Some(Some(0.1)),
            "B should have queue_depth=0.1 from rev=2"
        );

        // Send rev=1 (stale); B must reject it.
        node_a
            .publish_state_broadcast(&StateBroadcast::new(
                "site-a".to_owned(),
                1,
                provider_snap("site-a", 0.9),
                None,
            ))
            .unwrap_or_else(|_| std::process::abort());
        for msg in &node_a.gossip().messages {
            if msg.addr == id_b.socket_addr() {
                drop(node_b.handle_data(&msg.data));
            }
        }
        assert_eq!(
            node_b
                .state_snapshot()
                .provider("net", "site-a", "provider-1")
                .map(|prov| prov.metrics.queue_depth),
            Some(Some(0.1)),
            "stale rev=1 must not overwrite newer rev=2 state"
        );
    }

    #[test]
    fn malformed_broadcast_does_not_panic_or_corrupt_state() {
        let id_a = local_id("site-a", 19_205);
        let id_b = local_id("site-b", 19_206);
        let (mut node_a, _) = make_node("site-a", 19_205);
        let (mut node_b, _) = make_node("site-b", 19_206);
        establish_membership(&mut node_a, &mut node_b, &id_a, &id_b);

        // Send a valid broadcast so B has some state.
        node_a
            .publish_state_broadcast(&StateBroadcast::new(
                "site-a".to_owned(),
                1,
                provider_snap("site-a", 0.3),
                None,
            ))
            .unwrap_or_else(|_| std::process::abort());
        for msg in &node_a.gossip().messages {
            if msg.addr == id_b.socket_addr() {
                drop(node_b.handle_data(&msg.data));
            }
        }
        let before = node_b.state_snapshot();

        // Feed a garbage packet; foca parses it, the handler decode fails gracefully.
        drop(node_b.handle_data(b"totally-invalid-foca-packet-garbage"));

        let after = node_b.state_snapshot();
        assert_eq!(
            before.providers.len(),
            after.providers.len(),
            "malformed packet must not corrupt B's CRDT state"
        );
    }

    #[test]
    fn signed_frames_exceeding_the_swim_budget_are_rejected() -> Result<(), Box<dyn std::error::Error>> {
        let (mut node, _) = make_node("site-a", 19_252);
        let (private_key, _) = generate_signing_key_and_pubkey();
        let inventory = ModelInventory {
            origin_site: "site-a".to_owned(),
            grid_id: "g".repeat(253),
            network_id: "n".repeat(253),
            provider_id: "p".repeat(253),
            provider_uid: "u".repeat(128),
            revision: 1,
            expires_at_ms: now_ms().saturating_add(60_000),
            models: vec!["m".repeat(crate::MAX_MODEL_NAME_BYTES)],
        };
        let frame = inventory
            .frames()?
            .pop()
            .unwrap_or_else(|| std::process::abort())
            .sign(&inventory.origin_site, &inventory.grid_id, &private_key, now_ms())?;
        let broadcast = ModelInventoryBroadcast::new(inventory.origin_site, inventory.grid_id, frame);
        assert!(matches!(
            node.publish_model_inventory_broadcast(&broadcast),
            Err(PublishModelInventoryError::TooLarge { .. })
        ));
        Ok(())
    }

    #[test]
    fn signed_inventory_frames_cross_foca_and_publish_only_after_completion() -> Result<(), Box<dyn std::error::Error>>
    {
        let id_a = local_id("site-a", 19_250);
        let id_b = local_id("site-b", 19_251);
        let (mut node_a, _) = make_node("site-a", 19_250);
        let (mut node_b, _) = make_node("site-b", 19_251);
        establish_membership(&mut node_a, &mut node_b, &id_a, &id_b);
        let (private_key, public_key) = generate_signing_key_and_pubkey();
        node_a.enforce_signed_grid("grid-a", "net");
        node_b.enforce_signed_grid("grid-a", "net");
        node_a.pin_origin_for_grid("grid-a", "site-a".to_owned(), vec![public_key.clone()])?;
        node_b.pin_origin_for_grid("grid-a", "site-a".to_owned(), vec![public_key])?;
        let mut snapshot = provider_snap("site-a", 0.2);
        for provider in snapshot.providers.values_mut() {
            provider.models.clear();
        }
        let mut state = StateBroadcast::new("site-a".to_owned(), 1, snapshot, None)
            .with_grid_id(Some("grid-a".to_owned()))
            .with_provider_uids(vec![crate::ProviderUid {
                identity: crate::ProviderIdentity {
                    network: "net".to_owned(),
                    site: "site-a".to_owned(),
                    provider: "provider-1".to_owned(),
                },
                uid: "uid-a".to_owned(),
            }])
            .with_signed_at(Some(now_ms()));
        state.signature = Some(crate::signing::sign_ecdsa_p256(&private_key, &state.signable_bytes()?)?);
        node_a.publish_state_broadcast(&state)?;
        for message in node_a.broadcast().messages {
            drop(node_b.handle_data(&message.data));
        }
        let expected = ModelInventory {
            origin_site: "site-a".to_owned(),
            grid_id: "grid-a".to_owned(),
            network_id: "net".to_owned(),
            provider_id: "provider-1".to_owned(),
            provider_uid: "uid-a".to_owned(),
            revision: 1,
            expires_at_ms: now_ms().saturating_add(60_000),
            models: vec![
                "a".repeat(crate::MAX_MODEL_NAME_BYTES),
                "b".repeat(crate::MAX_MODEL_NAME_BYTES),
            ],
        };
        let mut frames = expected.frames()?;
        let first =
            frames
                .pop()
                .unwrap_or_else(|| std::process::abort())
                .sign("site-a", "grid-a", &private_key, now_ms())?;
        node_a.publish_model_inventory_broadcast(&ModelInventoryBroadcast::new(
            "site-a".to_owned(),
            "grid-a".to_owned(),
            first,
        ))?;
        for message in node_a.broadcast().messages {
            drop(node_b.handle_data(&message.data));
        }
        assert!(
            node_b.model_inventories().is_empty(),
            "a missing frame cannot produce an inventory"
        );
        for frame in frames {
            let signed = frame.sign("site-a", "grid-a", &private_key, now_ms())?;
            let broadcast = ModelInventoryBroadcast::new("site-a".to_owned(), "grid-a".to_owned(), signed);
            assert!(broadcast.encode()?.len() <= state_broadcast_byte_budget(&id_a)?);
            node_a.publish_model_inventory_broadcast(&broadcast)?;
        }
        for _ in 0..16 {
            for message in node_a.broadcast().messages {
                assert!(message.data.len() + crate::crypto::OVERHEAD <= MAX_SWIM_PACKET_BYTES);
                drop(node_b.handle_data(&message.data));
            }
            if !node_b.model_inventories().is_empty() {
                break;
            }
        }
        assert_eq!(node_b.model_inventories(), [expected]);
        let before = node_b.state_snapshot();
        node_b.enforce_signed_grid("grid-a", "net");
        assert_eq!(
            node_b.state_snapshot(),
            before,
            "identical policy preserves provider state"
        );
        assert_eq!(
            node_b.model_inventories().len(),
            1,
            "identical policy preserves inventory"
        );
        node_b.enforce_signed_grid("grid-a", "replacement-network");
        assert!(
            node_b.state_snapshot().providers.is_empty(),
            "changed policy purges old provider state"
        );
        assert!(
            node_b.model_inventories().is_empty(),
            "changed policy purges old inventory and UID history"
        );
        Ok(())
    }

    #[test]
    fn signed_provider_network_isolation_crosses_foca() -> Result<(), Box<dyn std::error::Error>> {
        let id_a = local_id("site-a", 19_260);
        let id_b = local_id("site-b", 19_261);
        let (mut source, _) = make_node("site-a", 19_260);
        let (mut receiver, _) = make_node("site-b", 19_261);
        establish_membership(&mut source, &mut receiver, &id_a, &id_b);
        let (private_key, public_key) = generate_signing_key_and_pubkey();
        for (grid, network) in [("grid-a", "network-a"), ("grid-b", "network-b")] {
            receiver.enforce_signed_grid(grid, network);
            receiver.pin_origin_for_grid(grid, "site-a".to_owned(), vec![public_key.clone()])?;
        }
        let subscribed = receiver.state_rx.clone();
        for (grid, network, revision, accepted) in [
            ("grid-b", "network-b", 1, true),
            ("grid-a", "network-a", 1, true),
            ("grid-a", "network-b", 2, false),
            ("grid-a", "network-a", 3, true),
        ] {
            let mut snapshot = provider_snap("site-a", 0.2);
            for mut provider in std::mem::take(&mut snapshot.providers).into_values() {
                network.clone_into(&mut provider.network_id);
                snapshot.upsert_provider(provider);
            }
            let mut state = StateBroadcast::new("site-a".to_owned(), revision, snapshot, None)
                .with_grid_id(Some(grid.to_owned()))
                .with_authoritative_provider_state()
                .with_signed_at(Some(now_ms()));
            state.signature = Some(crate::signing::sign_ecdsa_p256(&private_key, &state.signable_bytes()?)?);
            let before = subscribed.borrow().clone();
            source.publish_state_broadcast(&state)?;
            for message in source.broadcast().messages {
                drop(receiver.handle_data(&message.data));
            }
            if accepted {
                assert_eq!(
                    subscribed
                        .borrow()
                        .provider(network, "site-a", "provider-1")
                        .map(|provider| provider.revision),
                    Some(revision),
                    "a correctly scoped signature reaches the subscribed state"
                );
            } else {
                assert_eq!(
                    *subscribed.borrow(),
                    before,
                    "a valid signature cannot cross provider-network scopes"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn grid_trust_changes_preserve_other_grids_routes_inventories_and_metadata()
    -> Result<(), Box<dyn std::error::Error>> {
        for change in ["binding", "rotation", "revoke", "clear", "new-grid"] {
            let (mut node, _) = make_node("local", 19_270);
            let (private_key, public_key) = generate_signing_key_and_pubkey();
            for (grid, network) in [("grid-a", "network-a"), ("grid-b", "network-b")] {
                node.enforce_signed_grid(grid, network);
                node.pin_origin_for_grid(grid, "site-a".to_owned(), vec![public_key.clone()])?;
                let state = signed_grid_provider(grid, network, 10, &private_key)?;
                node.publish_state_broadcast(&state)?;
                let inventory = grid_provider_inventory(grid, network);
                for frame in inventory.frames()? {
                    node.publish_model_inventory_broadcast(&ModelInventoryBroadcast::new(
                        "site-a".to_owned(),
                        grid.to_owned(),
                        frame.sign("site-a", grid, &private_key, now_ms())?,
                    ))?;
                }
            }
            assert_eq!(
                node.state_snapshot().providers.len(),
                2,
                "installing B's binding and pin preserves A"
            );
            assert_eq!(node.model_inventories().len(), 2);
            let other = node
                .state_snapshot()
                .provider("network-b", "site-a", "provider-1")
                .cloned();
            let other_inventory: Vec<_> = node
                .model_inventories()
                .into_iter()
                .filter(|inventory| inventory.grid_id == "grid-b")
                .collect();

            match change {
                "binding" => node.enforce_signed_grid("grid-a", "replacement"),
                "rotation" => {
                    let (_, replacement_key) = generate_signing_key_and_pubkey();
                    node.pin_origin_for_grid("grid-a", "site-a".to_owned(), vec![replacement_key])?;
                },
                "revoke" => node.unpin_origin_for_grid("grid-a", "site-a"),
                "clear" => node.clear_origin_pin_for_grid("grid-a", "site-a"),
                _ => node.enforce_signed_grid("grid-c", "network-c"),
            }

            assert_eq!(
                node.state_snapshot().provider("network-b", "site-a", "provider-1"),
                other.as_ref(),
                "{change}: B's route survives"
            );
            assert_eq!(
                node.model_inventories()
                    .into_iter()
                    .filter(|inventory| inventory.grid_id == "grid-b")
                    .collect::<Vec<_>>(),
                other_inventory,
                "{change}: B's inventory survives"
            );
            assert_eq!(
                node.gateway_addrs().get("site-a").map(String::as_str),
                Some("site-a:8443")
            );
            assert_eq!(
                node.signals_addrs().get("site-a").map(String::as_str),
                Some("site-a:9091")
            );
            assert_eq!(node.cert_pems().get("site-a").map(String::as_str), Some("public-cert"));
            assert_eq!(
                node.state_snapshot()
                    .provider("network-a", "site-a", "provider-1")
                    .is_some(),
                change == "new-grid"
            );
            if change == "binding" {
                assert!(
                    node.publish_state_broadcast(&signed_grid_provider("grid-a", "replacement", 1, &private_key)?)
                        .is_err(),
                    "old pins cannot authorize a rebound grid"
                );
                node.pin_origin_for_grid("grid-a", "site-a".to_owned(), vec![public_key.clone()])?;
                node.publish_state_broadcast(&signed_grid_provider("grid-a", "replacement", 1, &private_key)?)?;
                assert_eq!(
                    node.state_snapshot()
                        .provider("replacement", "site-a", "provider-1")
                        .map(|provider| provider.revision),
                    Some(1),
                    "A's provider revision guard was cleared"
                );
            }
            let stale = signed_grid_provider("grid-b", "network-b", 1, &private_key)?;
            node.publish_state_broadcast(&stale)?;
            assert_eq!(
                node.state_snapshot().provider("network-b", "site-a", "provider-1"),
                other.as_ref(),
                "{change}: B's provider guard survives"
            );
        }
        Ok(())
    }

    #[test]
    fn gateway_address_propagates_to_peer_via_gossip_broadcast() {
        let id_a = local_id("site-a", 19_210);
        let id_b = local_id("site-b", 19_211);
        let (mut node_a, _) = make_node("site-a", 19_210);
        let (mut node_b, _) = make_node("site-b", 19_211);
        establish_membership(&mut node_a, &mut node_b, &id_a, &id_b);

        node_a
            .publish_state_broadcast(&StateBroadcast::new(
                "site-a".to_owned(),
                1,
                GridStateSnapshot::new("site-a".to_owned()),
                Some("10.0.0.2:19080".to_owned()),
            ))
            .unwrap_or_else(|_| std::process::abort());

        for msg in &node_a.gossip().messages {
            if msg.addr == id_b.socket_addr() {
                drop(node_b.handle_data(&msg.data));
            }
        }

        assert_eq!(
            node_b.gateway_addrs().get("site-a").map(String::as_str),
            Some("10.0.0.2:19080"),
            "B must receive A's gateway address via SWIM custom broadcast"
        );
    }

    #[test]
    fn signals_address_propagates_to_peer_via_gossip_broadcast() {
        let id_a = local_id("site-a", 19_212);
        let id_b = local_id("site-b", 19_213);
        let (mut node_a, _) = make_node("site-a", 19_212);
        let (mut node_b, _) = make_node("site-b", 19_213);
        establish_membership(&mut node_a, &mut node_b, &id_a, &id_b);

        let broadcast = StateBroadcast::new(
            "site-a".to_owned(),
            1,
            GridStateSnapshot::new("site-a".to_owned()),
            None,
        )
        .with_signals_address(Some("[2001:db8::7]:9091".to_owned()));
        node_a
            .publish_state_broadcast(&broadcast)
            .unwrap_or_else(|_| std::process::abort());
        for msg in &node_a.gossip().messages {
            if msg.addr == id_b.socket_addr() {
                drop(node_b.handle_data(&msg.data));
            }
        }

        assert_eq!(
            node_b.signals_addrs().get("site-a").map(String::as_str),
            Some("[2001:db8::7]:9091")
        );
        assert!(node_b.gateway_addrs().is_empty(), "no gateway address was sent");
    }

    #[test]
    fn two_independent_origins_merge_correctly_at_receiver() {
        let id_a = local_id("site-a", 19_207);
        let id_b = local_id("site-b", 19_208);
        let id_c = local_id("site-c", 19_209);
        let (mut node_a, _) = make_node("site-a", 19_207);
        let (mut node_b, _) = make_node("site-b", 19_208);
        let (mut node_c, _) = make_node("site-c", 19_209);

        // Establish A-C and B-C membership.
        establish_membership(&mut node_a, &mut node_c, &id_a, &id_c);
        establish_membership(&mut node_b, &mut node_c, &id_b, &id_c);

        // A gossips its state to C.
        node_a
            .publish_state_broadcast(&StateBroadcast::new(
                "site-a".to_owned(),
                1,
                provider_snap("site-a", 0.2),
                None,
            ))
            .unwrap_or_else(|_| std::process::abort());
        for msg in &node_a.gossip().messages {
            if msg.addr == id_c.socket_addr() {
                drop(node_c.handle_data(&msg.data));
            }
        }

        // B gossips its state to C.
        node_b
            .publish_state_broadcast(&StateBroadcast::new(
                "site-b".to_owned(),
                1,
                provider_snap("site-b", 0.8),
                None,
            ))
            .unwrap_or_else(|_| std::process::abort());
        for msg in &node_b.gossip().messages {
            if msg.addr == id_c.socket_addr() {
                drop(node_c.handle_data(&msg.data));
            }
        }

        let c_snap = node_c.state_snapshot();
        assert!(
            c_snap.provider("net", "site-a", "provider-1").is_some(),
            "C must have received A's state via SWIM gossip broadcast"
        );
        assert!(
            c_snap.provider("net", "site-b", "provider-1").is_some(),
            "C must have received B's state via SWIM gossip broadcast"
        );
    }

    // -----------------------------------------------------------------------
    // Tenant budget spend convergence (grid#40 AC3)
    // -----------------------------------------------------------------------

    /// Compute a spend increment in cents from a real product cost field
    /// ([`scoring::BackendConfig::cost_per_1k_input`], mirrored here without a
    /// crate dependency to keep `swim` free of the `scoring` crate) and a
    /// request's input token count, the same unit conversion
    /// `operator::crd::grid_network::spend_ratio` expects on the read side.
    fn cost_cents_for_request(cost_per_1k_input_usd: f64, input_tokens: u64) -> u64 {
        #[expect(
            clippy::as_conversions,
            clippy::cast_precision_loss,
            reason = "test-only cost simulation, not the production conversion path"
        )]
        let tokens = input_tokens as f64;
        let usd = cost_per_1k_input_usd * (tokens / 1000.0);
        #[expect(
            clippy::as_conversions,
            clippy::cast_sign_loss,
            clippy::cast_possible_truncation,
            reason = "usd is always non-negative in this test fixture"
        )]
        let cents = (usd * 100.0).round() as u64;
        cents
    }

    #[test]
    fn tenant_spend_from_two_origin_sites_converges_at_third_via_gossip() {
        let id_a = local_id("site-a", 19_216);
        let id_b = local_id("site-b", 19_217);
        let id_c = local_id("site-c", 19_218);
        let (mut node_a, _) = make_node("site-a", 19_216);
        let (mut node_b, _) = make_node("site-b", 19_217);
        let (mut node_c, _) = make_node("site-c", 19_218);

        establish_membership(&mut node_a, &mut node_c, &id_a, &id_c);
        establish_membership(&mut node_b, &mut node_c, &id_b, &id_c);

        // Site A serves a request for tenant-acme against a $0.03/1k-input-token backend.
        let a_cents = cost_cents_for_request(0.03, 4_000);
        let mut a_snap = GridStateSnapshot::new("site-a".to_owned());
        a_snap.increment_tenant_spend("tenant-acme", a_cents);
        node_a
            .publish_state_broadcast(&StateBroadcast::new("site-a".to_owned(), 1, a_snap, None))
            .unwrap_or_else(|_| std::process::abort());
        for msg in &node_a.gossip().messages {
            if msg.addr == id_c.socket_addr() {
                drop(node_c.handle_data(&msg.data));
            }
        }

        // Site B independently serves a request for the same tenant against a pricier backend.
        let b_cents = cost_cents_for_request(0.06, 2_500);
        let mut b_snap = GridStateSnapshot::new("site-b".to_owned());
        b_snap.increment_tenant_spend("tenant-acme", b_cents);
        node_b
            .publish_state_broadcast(&StateBroadcast::new("site-b".to_owned(), 1, b_snap, None))
            .unwrap_or_else(|_| std::process::abort());
        for msg in &node_b.gossip().messages {
            if msg.addr == id_c.socket_addr() {
                drop(node_c.handle_data(&msg.data));
            }
        }

        let c_snap = node_c.state_snapshot();
        let converged_total = c_snap
            .tenant_spend
            .get("tenant-acme")
            .unwrap_or_else(|| std::process::abort())
            .total();
        assert_eq!(
            converged_total,
            a_cents + b_cents,
            "tenant spend from two independent origin sites must converge to the true sum \
             at a third site via real SWIM gossip broadcast, proving AC3 (cross-site convergence)"
        );
    }

    // -----------------------------------------------------------------------
    // StateBroadcastError display
    // -----------------------------------------------------------------------

    #[test]
    fn state_broadcast_error_formats_correctly() {
        let err = StateBroadcastError::UnsupportedVersion {
            expected: 1,
            actual: 99,
        };
        let msg = err.to_string();
        assert!(msg.contains("99"), "error message must include the actual version");
    }

    #[test]
    #[ignore = "run cargo test --release -p swim benchmark_state_publication -- --ignored --nocapture"]
    fn benchmark_state_publication() -> Result<(), Box<dyn std::error::Error>> {
        let mut initial = GridStateSnapshot::new("local".into());
        for index in 0_usize..1_024 {
            let site = format!("site-{:02}", index % 32);
            let (_, mut provider) = provider_snap(&site, 0.2)
                .providers
                .pop_first()
                .ok_or("missing provider")?;
            provider.provider_id = format!("provider-{index:05}");
            provider.models.push("model-y".into());
            initial.upsert_provider(provider);
        }
        let mut output = std::io::stdout().lock();
        writeln!(output, "sample,write_period,operations,always_compare_ns,versioned_ns")?;
        for (period, operations) in [(0, 500), (100, 500), (1, 50)] {
            for sample in 0_u32..11 {
                let run = |versioned| publication_batch(&initial, period, operations, versioned);
                let (baseline, versioned) = if sample.is_multiple_of(2) {
                    (run(false)?, run(true)?)
                } else {
                    let versioned = run(true)?;
                    (run(false)?, versioned)
                };
                if sample != 0 {
                    writeln!(output, "{sample},{period},{operations},{baseline},{versioned}")?;
                }
            }
        }
        Ok(())
    }

    // ---------------------------------------------------------------------------
    // Test Utilities
    // ---------------------------------------------------------------------------

    /// Time a hot snapshot pair, writing the last provider every `period` calls (zero means never).
    fn publication_batch(
        initial: &GridStateSnapshot,
        period: u64,
        operations: u64,
        versioned: bool,
    ) -> Result<u128, Box<dyn std::error::Error>> {
        let (writer, source) = watch::channel(initial.clone());
        let (target, mut reader) = watch::channel(initial.clone());
        let mut publisher = StatePublisher { source, target };
        let started = Instant::now();
        for sequence in 1..=operations {
            if period != 0 && sequence.is_multiple_of(period) {
                writer.send_modify(|state| {
                    if let Some(mut entry) = state.providers.last_entry() {
                        entry.get_mut().revision = sequence.saturating_add(1);
                    }
                });
            }
            if versioned {
                black_box(&mut publisher).publish();
            } else {
                let state = black_box(&publisher.source).borrow();
                publisher.target.send_if_modified(|current| {
                    let changed = *current != *state;
                    if changed {
                        current.clone_from(&state);
                    }
                    changed
                });
            }
        }
        let elapsed = started.elapsed().as_nanos();
        assert_eq!(reader.has_changed()?, period != 0, "only writes wake readers");
        assert_eq!(
            *reader.borrow_and_update(),
            *writer.borrow(),
            "publish the final revision"
        );
        Ok(elapsed)
    }

    /// An inventory matching the signed provider test advertisement.
    fn grid_provider_inventory(grid: &str, network: &str) -> ModelInventory {
        ModelInventory {
            origin_site: "site-a".to_owned(),
            grid_id: grid.to_owned(),
            network_id: network.to_owned(),
            provider_id: "provider-1".to_owned(),
            provider_uid: "uid".to_owned(),
            revision: 10,
            expires_at_ms: now_ms().saturating_add(60_000),
            models: vec!["model-a".to_owned()],
        }
    }

    /// A signed provider and UID advertisement with shared origin metadata.
    fn signed_grid_provider(
        grid: &str,
        network: &str,
        revision: u64,
        private_key: &[u8],
    ) -> Result<StateBroadcast, Box<dyn std::error::Error>> {
        let mut snapshot = provider_snap("site-a", 0.2);
        for mut provider in std::mem::take(&mut snapshot.providers).into_values() {
            network.clone_into(&mut provider.network_id);
            provider.models.clear();
            snapshot.upsert_provider(provider);
        }
        let mut state = StateBroadcast::new("site-a".to_owned(), revision, snapshot, Some("site-a:8443".to_owned()))
            .with_grid_id(Some(grid.to_owned()))
            .with_signals_address(Some("site-a:9091".to_owned()))
            .with_cert(Some("public-cert".to_owned()))
            .with_provider_uids(vec![crate::ProviderUid {
                identity: crate::ProviderIdentity {
                    network: network.to_owned(),
                    site: "site-a".to_owned(),
                    provider: "provider-1".to_owned(),
                },
                uid: "uid".to_owned(),
            }])
            .with_authoritative_provider_state()
            .with_signed_at(Some(now_ms()));
        state.signature = Some(crate::signing::sign_ecdsa_p256(private_key, &state.signable_bytes()?)?);
        Ok(state)
    }
}
