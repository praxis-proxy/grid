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
//! node's own identity and a worst-case destination. [`site_payload_budget`]
//! additionally reserves the worst-case address and generation for the
//! publishing site, so an encoder can size a record from the site name alone
//! and still be admissible from any process of that site.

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

/// Compute the payload budget an encoder may assume for records published by
/// `origin_site`.
///
/// The result reserves the worst-case address and generation a process of that
/// site can present, so a record sized from this budget is admissible from any
/// process of the site and not just the one that framed it.
///
/// # Errors
///
/// Returns an encode error if the synthetic header cannot be serialized with
/// the configured foca codec.
pub fn site_payload_budget(origin_site: &str) -> Result<usize, bincode::error::EncodeError> {
    payload_budget(&worst_case_identity(origin_site))
}

/// Return the largest foca packet size that keeps an encrypted datagram inside
/// [`MAX_SWIM_PACKET_BYTES`].
#[must_use]
pub fn foca_packet_size() -> NonZeroUsize {
    NonZeroUsize::new(MAX_FOCA_PACKET_BYTES).unwrap_or(NonZeroUsize::MIN)
}

/// Compute one payload budget from the serialized foca header for `local_id`.
fn payload_budget(local_id: &NodeId) -> Result<usize, bincode::error::EncodeError> {
    // A node states its own identity but addresses an arbitrary peer, which may
    // be the longest supported site name at a dual-stack or IPv6 address.
    let worst_case_dst = worst_case_identity(&"x".repeat(MAX_SITE_NAME_BYTES));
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
    fn a_maximum_site_name_identity_keeps_a_positive_budget() {
        let budget = site_payload_budget(&"s".repeat(MAX_SITE_NAME_BYTES)).unwrap_or_else(|_| std::process::abort());

        assert!(
            budget > 0 && budget < MAX_FOCA_PACKET_BYTES,
            "a maximum-length site name must still leave record bytes inside the packet, got {budget}"
        );
    }

    #[test]
    fn site_budget_never_exceeds_the_budget_a_real_node_is_admitted_with() {
        let address = SocketAddr::from(([127, 0, 0, 1], 7946));
        for site in ["a", "site-a", &"s".repeat(63), &"s".repeat(MAX_SITE_NAME_BYTES)] {
            let node = NodeId::new(site.to_owned(), address);
            let admitted = state_broadcast_byte_budget(&node).unwrap_or_else(|_| std::process::abort());
            let framed = site_payload_budget(site).unwrap_or_else(|_| std::process::abort());

            assert!(
                framed <= admitted,
                "{site:?}: framing {framed} must fit the {admitted} bytes a published frame is admitted with"
            );
            assert_eq!(
                site_payload_budget(site).unwrap_or_else(|_| std::process::abort()),
                framed,
                "framing budgets must be deterministic"
            );
        }
    }

    #[test]
    fn a_longer_site_name_leaves_less_payload() {
        let short = site_payload_budget("a").unwrap_or_else(|_| std::process::abort());
        let long = site_payload_budget(&"s".repeat(MAX_SITE_NAME_BYTES)).unwrap_or_else(|_| std::process::abort());

        assert!(
            long < short,
            "the longer source identity must consume payload space, {long} vs {short}"
        );
    }
}
