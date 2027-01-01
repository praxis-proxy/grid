//! Measured SWIM payload budgets for Grid application records.
//!
//! Foca keeps its WAN UDP packet limit at a size that avoids IP fragmentation.
//! Grid records therefore have to fit inside that packet beside foca's own
//! framing instead of raising the limit. This module derives that budget from
//! the framing itself and exposes the pieces every record encoder needs to size
//! a bounded record.
//!
//! ```text
//! +----------------+---------+-----------+------------+------------------+-----+
//! | foca header    | message | custom    | Grid       | record bytes     | pad |
//! | src/dst/gens   | tag     | len prefix| encryption | (budget)         |     |
//! +----------------+---------+-----------+------------+------------------+-----+
//! \----------- MAX_FOCA_PACKET_BYTES (plaintext) -----------/
//! \------------------ MAX_SWIM_PACKET_BYTES (datagram) ----------------------/
//! ```
//!
//! [`state_broadcast_byte_budget`] measures the header with the publishing
//! node's own identity and a worst-case destination. [`relay_safe_payload_budget`]
//! instead reserves the longest source header any member can present, because a
//! gossiped record is re-encoded beside the header of whichever node forwards
//! it, not only beside the header of the site that framed it.

use std::{
    net::{Ipv6Addr, SocketAddr, SocketAddrV6},
    num::NonZeroUsize,
};

use crate::NodeId;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Maximum UDP payload, including optional transport encryption framing.
pub const MAX_SWIM_PACKET_BYTES: usize = 1_400;

/// Foca payload budget reserving room for transport encryption on every packet.
pub const MAX_FOCA_PACKET_BYTES: usize = MAX_SWIM_PACKET_BYTES - crate::crypto::OVERHEAD;

/// Maximum Kubernetes DNS-subdomain length used for a site identity.
pub const MAX_SITE_NAME_BYTES: usize = 253;

/// Network-order length prefix foca adds before each custom broadcast.
pub const CUSTOM_BROADCAST_LENGTH_PREFIX_BYTES: usize = 2;

// ---------------------------------------------------------------------------
// Budgets
// ---------------------------------------------------------------------------

/// Compute the safe payload budget for a SWIM custom broadcast.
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
    payload_budget(local_id)
}

/// Compute the payload budget for a record any member may relay.
///
/// Foca re-encodes a gossiped record beside the header of the node that forwards
/// it and only puts the item in a packet that holds it whole, so a record packed
/// close to the publishing node's own budget strands at a forwarding node whose
/// site name is longer: the item stays queued and is retried without ever
/// fitting. Sizing against this budget reserves the longest source header any
/// member can present, so a record within it is deliverable from every node in
/// the grid and not just from the site that framed it.
///
/// # Errors
///
/// Returns an encode error if the synthetic header cannot be serialized with
/// the configured foca codec.
pub fn relay_safe_payload_budget() -> Result<usize, bincode::error::EncodeError> {
    payload_budget(&worst_case_identity(&"r".repeat(MAX_SITE_NAME_BYTES)))
}

/// Return the largest foca packet size that keeps an encrypted datagram inside
/// [`MAX_SWIM_PACKET_BYTES`].
#[must_use]
pub fn foca_packet_size() -> NonZeroUsize {
    NonZeroUsize::new(MAX_FOCA_PACKET_BYTES).unwrap_or(NonZeroUsize::MIN)
}

/// Compute one payload budget from the serialized foca header for `local_id`.
fn payload_budget(local_id: &NodeId) -> Result<usize, bincode::error::EncodeError> {
    Ok(MAX_FOCA_PACKET_BYTES
        .saturating_sub(header_bytes(local_id)?)
        .saturating_sub(CUSTOM_BROADCAST_LENGTH_PREFIX_BYTES))
}

/// Measure the widest foca header a node with `local_id` can put on the wire.
fn header_bytes(local_id: &NodeId) -> Result<usize, bincode::error::EncodeError> {
    // A node states its own identity but addresses an arbitrary peer, which may
    // be the longest supported site name at a dual-stack or IPv6 address.
    let header = foca::Header {
        src: local_id.clone(),
        src_incarnation: u16::MAX,
        dst: worst_case_identity(&"d".repeat(MAX_SITE_NAME_BYTES)),
        message: foca::Message::Broadcast,
    };
    Ok(bincode::serde::encode_to_vec(header, bincode::config::standard())?.len())
}

/// Return the widest identity a process of `site_name` can present.
fn worst_case_identity(site_name: &str) -> NodeId {
    let worst_case_address = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, u16::MAX, u32::MAX, u32::MAX));
    NodeId::with_generation(site_name.to_owned(), worst_case_address, u64::MAX)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_packets_fit_the_datagram_budget() -> Result<(), crate::crypto::CryptoError> {
        let plaintext = vec![0; foca_packet_size().get()];
        let encrypted = crate::crypto::encrypt(&[7; 32], &plaintext)?;

        assert_eq!(
            encrypted.len(),
            MAX_SWIM_PACKET_BYTES,
            "the foca packet limit plus the transport overhead must equal the datagram budget"
        );
        Ok(())
    }

    #[test]
    fn a_relayed_record_fits_every_members_packet() {
        let budget = relay_safe_payload_budget().unwrap_or_else(|_| std::process::abort());

        assert!(
            budget > 0 && budget < MAX_FOCA_PACKET_BYTES,
            "a relay must still have record bytes inside the packet, got {budget}"
        );
        for site in ["a", "site-a", &"s".repeat(63), &"s".repeat(MAX_SITE_NAME_BYTES)] {
            let header = header_bytes(&worst_case_identity(site)).unwrap_or_else(|_| std::process::abort());
            let packet = header
                .saturating_add(CUSTOM_BROADCAST_LENGTH_PREFIX_BYTES)
                .saturating_add(budget);

            assert!(
                packet <= MAX_FOCA_PACKET_BYTES,
                "{site:?}: a header of {header} bytes beside a relayed {budget}-byte record must fit {MAX_FOCA_PACKET_BYTES} bytes, got {packet}"
            );
            assert_eq!(
                relay_safe_payload_budget().unwrap_or_else(|_| std::process::abort()),
                budget,
                "relay budgets must be deterministic"
            );
        }
    }

    #[test]
    fn the_longest_source_header_sets_the_relay_budget() {
        let relay = relay_safe_payload_budget().unwrap_or_else(|_| std::process::abort());
        let longest = payload_budget(&worst_case_identity(&"s".repeat(MAX_SITE_NAME_BYTES)))
            .unwrap_or_else(|_| std::process::abort());

        assert_eq!(
            relay, longest,
            "the relay budget must be what the longest possible member can forward"
        );
    }

    #[test]
    fn a_short_named_member_can_publish_more_than_it_can_relay() {
        let address = SocketAddr::from(([127, 0, 0, 1], 7946));
        let node = NodeId::new("site-a".to_owned(), address);
        let admitted = state_broadcast_byte_budget(&node).unwrap_or_else(|_| std::process::abort());
        let relay = relay_safe_payload_budget().unwrap_or_else(|_| std::process::abort());

        assert!(
            relay < admitted,
            "the relay budget of {relay} must stay below the {admitted} bytes a short-named member is admitted with"
        );
        assert!(
            relay > 0,
            "reserving the longest source header must leave record bytes for every member"
        );
    }
}
