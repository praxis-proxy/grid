//! Durable SWIM revision leases.
//!
//! Each operator reserves a disjoint range of transport revisions and a
//! range of foca identity generations in a `ConfigMap`, before any of them
//! is used. Restarts and renewals extend the persisted high-water marks, so
//! two processes never publish under the same revision.

use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use k8s_openapi::api::core::v1::ConfigMap;
use kube::{
    Api, Client,
    api::{ObjectMeta, PostParams},
};

use crate::swim_runtime;

/// Revisions reserved durably per lease, renewed as a process uses them.
const REVISION_LEASE_SIZE: u64 = swim::state_broadcast::REVISION_LEASE_SPAN;
/// Maximum in-process foca identity renewals reserved for one operator.
const NODE_GENERATION_LEASE_SIZE: u64 = 1_u64 << 20;
/// Maximum resource-version conflicts retried during one reservation.
const REVISION_RESERVATION_ATTEMPTS: usize = 8;
/// `ConfigMap` data key containing the last reserved transport revision.
const REVISION_HIGH_KEY: &str = "revisionHighWatermark";
/// `ConfigMap` data key containing the last reserved identity generation.
const NODE_GENERATION_HIGH_KEY: &str = "nodeGenerationHighWatermark";

/// Reserve a disjoint transport-revision range and node generation.
pub(crate) async fn reserve_revision_lease(
    client: &Client,
    site_name: &str,
) -> Result<swim_runtime::RevisionLease, String> {
    let lease = cas_revision_lease(client, site_name, |held| match held {
        Some((revision, generation)) => next_revision_lease(revision, generation),
        None => initial_revision_lease(),
    })
    .await?;
    tracing::info!(
        first_revision = lease.first_revision,
        last_revision = lease.last_revision,
        first_node_generation = lease.first_node_generation,
        last_node_generation = lease.last_node_generation,
        "reserved SWIM revision range"
    );
    Ok(lease)
}

/// Renewer that persists the next revision range past a process's own `last` before it is used.
pub(crate) fn revision_renewer(client: Client, site_name: String) -> swim_runtime::RevisionRenewer {
    Arc::new(move |last| {
        let (client, site_name) = (client.clone(), site_name.clone());
        Box::pin(async move {
            let lease = cas_revision_lease(&client, &site_name, |held| {
                let (revision, generation) = held.unwrap_or((last, 0));
                let first = next_revision_start(revision.max(last), unix_millis()?);
                Ok(swim_runtime::RevisionLease {
                    first_node_generation: generation,
                    last_node_generation: generation,
                    ..revision_range(first)?
                })
            })
            .await?;
            tracing::debug!(
                first = lease.first_revision,
                last = lease.last_revision,
                "renewed SWIM revision range"
            );
            Ok((lease.first_revision, lease.last_revision))
        })
    })
}

/// Persist the lease `plan` makes from the held revision and generation marks, before any of it is used.
#[expect(
    clippy::large_stack_frames,
    reason = "the Kubernetes read/create/replace CAS loop keeps each conflict and fail-closed path explicit"
)]
async fn cas_revision_lease(
    client: &Client,
    site_name: &str,
    plan: impl Fn(Option<(u64, u64)>) -> Result<swim_runtime::RevisionLease, String>,
) -> Result<swim_runtime::RevisionLease, String> {
    let api: Api<ConfigMap> = Api::default_namespaced(client.clone());
    let cm_name = format!("grid-swim-revision-hwm-{site_name}");
    for _attempt in 0..REVISION_RESERVATION_ATTEMPTS {
        let written = match api.get(&cm_name).await {
            Ok(mut cm) => {
                let data = cm.data.as_ref().ok_or_else(|| format!("{cm_name} has no data"))?;
                let revision = parse_revision_value(data, REVISION_HIGH_KEY)
                    .or_else(|| parse_revision_value(data, "revision"))
                    .ok_or_else(|| format!("{cm_name} has no valid revision high-water mark"))?;
                let generation = parse_revision_value(data, NODE_GENERATION_HIGH_KEY)
                    .or_else(|| parse_revision_value(data, "nodeGeneration"))
                    .unwrap_or(0);
                let lease = plan(Some((revision, generation)))?;
                cm.data = Some(revision_lease_data(&lease));
                api.replace(&cm_name, &PostParams::default(), &cm).await.map(|_| lease)
            },
            Err(kube::Error::Api(not_found)) if not_found.code == 404 => {
                let lease = plan(None)?;
                let cm = ConfigMap {
                    metadata: ObjectMeta {
                        name: Some(cm_name.clone()),
                        ..ObjectMeta::default()
                    },
                    data: Some(revision_lease_data(&lease)),
                    ..ConfigMap::default()
                };
                api.create(&PostParams::default(), &cm).await.map(|_| lease)
            },
            Err(read_err) => return Err(format!("read {cm_name}: {read_err}")),
        };
        match written {
            Ok(lease) => return Ok(lease),
            Err(kube::Error::Api(conflict)) if conflict.code == 409 => {},
            Err(write_err) => return Err(format!("write {cm_name}: {write_err}")),
        }
    }
    Err(format!(
        "could not reserve SWIM revisions in {cm_name} after {REVISION_RESERVATION_ATTEMPTS} conflicts"
    ))
}

/// Parse an unsigned value from `ConfigMap` data.
fn parse_revision_value(data: &BTreeMap<String, String>, key: &str) -> Option<u64> {
    data.get(key).and_then(|value| value.parse().ok())
}

/// Render the durable high-water marks for one reservation.
fn revision_lease_data(lease: &swim_runtime::RevisionLease) -> BTreeMap<String, String> {
    BTreeMap::from([
        (REVISION_HIGH_KEY.to_owned(), lease.last_revision.to_string()),
        (
            NODE_GENERATION_HIGH_KEY.to_owned(),
            lease.last_node_generation.to_string(),
        ),
    ])
}

/// Build the first durable lease from wall-clock seeds.
fn initial_revision_lease() -> Result<swim_runtime::RevisionLease, String> {
    lease_from_seeds(unix_millis()?, unix_nanos()?)
}

/// Build the next lease after persisted high-water marks.
fn next_revision_lease(current_high: u64, current_generation_high: u64) -> Result<swim_runtime::RevisionLease, String> {
    plan_next_lease(current_high, current_generation_high, unix_millis()?, unix_nanos()?)
}

/// The next lease at `now_ms` and `now_nanos`, past the persisted marks.
fn plan_next_lease(
    current_high: u64,
    current_generation_high: u64,
    now_ms: u64,
    now_nanos: u64,
) -> Result<swim_runtime::RevisionLease, String> {
    let node_generation = current_generation_high
        .checked_add(1)
        .ok_or_else(|| "SWIM node generation exhausted".to_owned())?
        .max(now_nanos);
    lease_from_seeds(next_revision_start(current_high, now_ms), node_generation)
}

/// First revision past `current_high` and the clock, reseeded at the clock when its lease would pass the peer cap.
fn next_revision_start(current_high: u64, now_ms: u64) -> u64 {
    let next = current_high.saturating_add(1).max(now_ms);
    let last = next.saturating_add(REVISION_LEASE_SIZE - 1);
    if last > swim::state_broadcast::max_leased_revision(now_ms) {
        tracing::warn!(
            current_high,
            now_ms,
            "SWIM revision mark is past every peer's cap; reseeding at the clock"
        );
        return now_ms;
    }
    next
}

/// Build bounded revision and generation ranges from inclusive first values.
fn lease_from_seeds(first_revision: u64, node_generation: u64) -> Result<swim_runtime::RevisionLease, String> {
    let last_node_generation = node_generation
        .checked_add(NODE_GENERATION_LEASE_SIZE - 1)
        .ok_or_else(|| "SWIM node generation range exhausted".to_owned())?;
    Ok(swim_runtime::RevisionLease {
        first_node_generation: node_generation,
        last_node_generation,
        ..revision_range(first_revision)?
    })
}

/// A lease of [`REVISION_LEASE_SIZE`] revisions from `first`, generations left zero.
fn revision_range(first: u64) -> Result<swim_runtime::RevisionLease, String> {
    let last_revision = first
        .checked_add(REVISION_LEASE_SIZE - 1)
        .ok_or_else(|| "SWIM revision range exhausted".to_owned())?;
    Ok(swim_runtime::RevisionLease {
        first_revision: first,
        last_revision,
        first_node_generation: 0,
        last_node_generation: 0,
    })
}

/// Return milliseconds since the Unix epoch as `u64`.
fn unix_millis() -> Result<u64, String> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("system clock before Unix epoch: {error}"))?
        .as_millis();
    u64::try_from(millis).map_err(|_error| "Unix millisecond value exceeds u64".to_owned())
}

/// Return nanoseconds since the Unix epoch as `u64`.
fn unix_nanos() -> Result<u64, String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("system clock before Unix epoch: {error}"))?
        .as_nanos();
    u64::try_from(nanos).map_err(|_error| "Unix nanosecond value exceeds u64".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_from_seeds_reserves_full_disjoint_block() {
        let first = lease_from_seeds(100, 7).unwrap_or_else(|_| std::process::abort());
        let second = lease_from_seeds(
            first
                .last_revision
                .checked_add(1)
                .unwrap_or_else(|| std::process::abort()),
            first
                .last_node_generation
                .checked_add(1)
                .unwrap_or_else(|| std::process::abort()),
        )
        .unwrap_or_else(|_| std::process::abort());
        assert_eq!(first.first_revision, 100);
        assert_eq!(first.last_revision - first.first_revision + 1, REVISION_LEASE_SIZE);
        assert!(second.first_revision > first.last_revision);
        assert!(second.first_node_generation > first.last_node_generation);
    }

    #[test]
    fn persisted_values_win_when_clock_is_behind() {
        let now_ms = 1_800_000_000_000_u64;
        let now_nanos = now_ms * 1_000_000;
        let ahead = now_ms + 60_000;
        let lease = plan_next_lease(ahead, now_nanos + 5, now_ms, now_nanos).unwrap_or_else(|_| std::process::abort());
        assert_eq!(lease.first_revision, ahead + 1, "a mark within the cap is respected");
        assert_eq!(lease.first_node_generation, now_nanos + 6);
    }

    #[test]
    fn back_to_back_restarts_stay_under_every_peer_cap() {
        let now_ms = 1_800_000_000_000_u64;
        let now_nanos = now_ms * 1_000_000;
        let mut lease = lease_from_seeds(now_ms, now_nanos).unwrap_or_else(|_| std::process::abort());
        for restart in 0..2_000 {
            let next = plan_next_lease(lease.last_revision, lease.last_node_generation, now_ms, now_nanos)
                .unwrap_or_else(|_| std::process::abort());
            assert!(
                next.first_revision > lease.last_revision,
                "restart {restart} reuses no revision"
            );
            assert!(
                next.last_revision <= swim::state_broadcast::max_leased_revision(now_ms),
                "restart {restart} stays under the cap"
            );
            assert!(
                !swim::identity::is_future_generation(next.last_node_generation, now_nanos),
                "restart {restart} keeps its generation in the skew"
            );
            lease = next;
        }
    }

    #[test]
    fn a_mark_from_unbounded_leases_reseeds_at_the_clock() {
        let now_ms = 1_800_000_000_000_u64;
        for far in [now_ms + (1 << 32) * 5, u64::MAX] {
            let lease = plan_next_lease(far, 1, now_ms, 7).unwrap_or_else(|_| std::process::abort());
            assert_eq!(lease.first_revision, now_ms, "{far} reseeds");
        }
        assert_eq!(
            next_revision_start(now_ms - 5, now_ms),
            now_ms,
            "never behind the clock"
        );
    }

    #[test]
    fn exhausted_generation_fails_closed() {
        assert!(
            next_revision_lease(1, u64::MAX).is_err(),
            "u64::MAX generation must overflow"
        );
        assert!(lease_from_seeds(u64::MAX, 1).is_err(), "u64::MAX seed must overflow");
    }

    #[test]
    fn reservation_data_round_trips() {
        let lease = swim_runtime::RevisionLease {
            first_revision: 10,
            last_revision: 20,
            first_node_generation: 30,
            last_node_generation: 40,
        };
        let data = revision_lease_data(&lease);
        assert_eq!(parse_revision_value(&data, REVISION_HIGH_KEY), Some(20));
        assert_eq!(parse_revision_value(&data, NODE_GENERATION_HIGH_KEY), Some(40));
    }
}
