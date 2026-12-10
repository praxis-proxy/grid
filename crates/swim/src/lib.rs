//! SWIM membership protocol wrapper for the AI Grid.
//!
//! Wraps the [`foca`] crate to provide peer-to-peer membership
//! discovery with a Tokio-native async interface. The SWIM
//! runtime sends [`MemberEvent`]s to the Grid Operator's
//! controllers via channels.
//!
//! ```
//! use swim::NodeId;
//!
//! let id = NodeId::new("cluster-a".to_owned(), "10.0.0.1:7946".parse().unwrap());
//! assert_eq!(id.site_name(), "cluster-a");
//! ```
//!
//! [`foca`]: https://crates.io/crates/foca

#![deny(unsafe_code)]

/// Measured SWIM payload budgets for bounded Grid records.
pub mod budget;
/// AES-256-GCM encryption/authentication for SWIM UDP packets.
pub mod crypto;
/// Membership events emitted by the SWIM runtime.
pub mod event;
/// SWIM node identity for the AI Grid.
pub mod identity;
/// Signed, bounded model inventory frames for SWIM gossip.
pub mod model_inventory;
/// High-level SWIM node wrapping a foca Foca instance.
pub mod node;
/// Foca runtime adapter with accumulated output.
pub mod runtime;
/// ECDSA P-256 sign/verify primitives for SWIM state broadcasts.
pub mod signing;
/// State snapshot payloads for SWIM custom broadcasts.
pub mod state_broadcast;

pub use budget::{MAX_SWIM_PACKET_BYTES, relay_safe_payload_budget, state_broadcast_byte_budget};
pub use event::MemberEvent;
pub use identity::NodeId;
pub use model_inventory::{
    FrameSigningError, InventoryFrameError, MAX_IN_PROGRESS_FRAMES_PER_ORIGIN, MAX_INVENTORY_FRAMES,
    MAX_INVENTORY_ID_BYTES, MAX_INVENTORY_MODELS, MAX_MODEL_NAME_BYTES, MAX_ORIGIN_INVENTORY_NAME_BYTES,
    MAX_PROVIDER_UID_BYTES, MODEL_INVENTORY_FRAME_VERSION, ModelInventory, ModelInventoryBroadcast,
    ModelInventoryFrame,
};
pub use node::{PublishModelInventoryError, SwimNode};
pub use runtime::{AccumulatedOutput, GridRuntime};
pub use signing::{SigningError, VerificationError};
pub use state_broadcast::{
    MAX_PINNED_KEYS_PER_ORIGIN, PinKey, ProviderIdentity, ProviderUid, STATE_BROADCAST_VERSION,
    STATE_BROADCAST_VERSION_V1, StateBroadcast, StateBroadcastError, StateBroadcastHandler, StateBroadcastKey,
    TooManyPinnedKeys, TrustStore,
};
