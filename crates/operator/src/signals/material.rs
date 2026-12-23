//! The TLS material the signals listener and poller share.
//!
//! Both sides serve or present this site's own leaf, and both must notice when
//! cert-manager rewrites it. Watching it in one place keeps the listener and
//! the poller from drifting apart on what counts as a change.

use kube::Client;

use crate::{
    controller::grid_network::{self, OwnLeaf},
    crd::grid_network::GridNetwork,
    site_name,
};

/// How often the listener and poller re-read their own certificate.
///
/// Material rarely arrives with the process: cert-manager writes the Secret
/// after the operator rolls and rewrites it on renewal. Re-reading keeps a
/// listener that came up early from being stuck without TLS, and one that came
/// up before a renewal from serving the old key.
pub(crate) const SIGNALS_TLS_POLL: std::time::Duration = std::time::Duration::from_secs(30);

/// Total lookup-and-patch budget, so diagnostic publication cannot hold peer
/// freshness behind a slow Kubernetes API.
pub(crate) const PEER_AGES_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// This site's own leaf from the network this operator serves.
pub(crate) async fn sole_own_leaf(client: &Client) -> Option<OwnLeaf> {
    let network = Box::pin(site_name::network_or_none(client)).await?;
    Box::pin(own_leaf(&network, client)).await
}

/// This site's own leaf, logging a read error.
pub(crate) async fn own_leaf(network: &GridNetwork, client: &Client) -> Option<OwnLeaf> {
    match grid_network::own_leaf_identity(network, client).await {
        Ok(own) => own,
        Err(error) => {
            tracing::warn!(%error, "this site's own certificate is unreadable; its workloads cannot be recognised");
            None
        },
    }
}

/// Resolves when this site's certificate definitely stops matching `serving`.
///
/// A transient read failure is not a change: a momentary API-server hiccup must
/// not tear down a healthy mTLS listener (or the poller) for a poll interval
/// when the serving certificate never actually moved. Only a successfully
/// read leaf that differs, including a genuine removal, resolves.
pub(crate) async fn material_changed(client: Client, serving: Option<OwnLeaf>) {
    loop {
        tokio::time::sleep(SIGNALS_TLS_POLL).await;
        if let Some(observed) = Box::pin(observe_own_leaf(&client)).await
            && observed != serving
        {
            return;
        }
    }
}

/// This site's own leaf, `None` when unreadable.
async fn observe_own_leaf(client: &Client) -> Option<Option<OwnLeaf>> {
    let networks: kube::Api<GridNetwork> = kube::Api::all(client.clone());
    let list = networks.list(&kube::api::ListParams::default()).await.ok()?;
    let Some(network) = list.items.into_iter().next() else {
        return Some(None);
    };
    grid_network::own_leaf_identity(&network, client).await.ok()
}
