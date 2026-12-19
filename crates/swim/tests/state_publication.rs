//! State publication at packet boundaries between two SWIM peers.

#[cfg(test)]
mod tests {
    use crdt::{Capability, GCounter, GridStateSnapshot};
    use swim::{NodeId, StateBroadcast, SwimNode, node::StatePublisher};
    use tokio::sync::watch;

    #[test]
    fn only_gossip_that_changes_merged_state_wakes_a_subscriber() -> Result<(), Box<dyn std::error::Error>> {
        let local = NodeId::with_generation("local".into(), "127.0.0.1:7946".parse()?, 1);
        let mut sender = SwimNode::new(NodeId::with_generation("peer".into(), "127.0.0.1:7947".parse()?, 1));
        let mut receiver = SwimNode::new(local.clone());
        let (target, mut reader) = watch::channel(receiver.state_snapshot());
        let mut publisher = StatePublisher::new(&receiver, target);

        for join in sender.announce(local).messages {
            for reply in receiver.handle_data(&join.data).messages {
                drop(sender.handle_data(&reply.data));
            }
        }
        publisher.publish();
        assert!(!reader.has_changed()?, "membership alone leaves the state quiet");

        let mut snapshot = GridStateSnapshot::new("peer".into());
        snapshot.add_capability(Capability::Model("model".into()));
        snapshot.increment_tenant_spend("tenant", 42);
        sender.publish_state_broadcast(&StateBroadcast::new("peer".into(), 1, snapshot, None))?;
        let packet = sender.broadcast().messages.pop().ok_or("no broadcast for local peer")?;
        drop(receiver.handle_data(&packet.data));
        publisher.publish();
        assert!(reader.has_changed()?, "new remote state wakes the subscriber");
        assert_eq!(*reader.borrow_and_update(), receiver.state_snapshot());
        assert_eq!(
            reader.borrow().tenant_spend.get("tenant").map(GCounter::total),
            Some(42)
        );
        assert!(!reader.borrow().capabilities.is_empty());

        for data in [packet.data.as_slice(), b"invalid"] {
            drop(receiver.handle_data(data));
            publisher.publish();
            assert!(
                !reader.has_changed()?,
                "duplicate and malformed packets must stay quiet"
            );
        }
        Ok(())
    }
}
