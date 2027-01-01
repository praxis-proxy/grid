//! Grid data-plane routing filters for the Praxis gateway.
//!
//! Registers `grid_site_route`, which routes a request to a cross-site cluster
//! by model, preferring the least-loaded site from live signals. The filter
//! reuses the descriptor data model and a first-admitted selection. The grid
//! contribution is ordering the candidates by live load off the request path.

#[cfg(test)]
mod conformance;
mod control;
mod decisions;
mod descriptor;
mod dial;
#[cfg(test)]
mod flow;
mod geo;
mod headers;
mod health;
mod metadata;
mod pin;
mod prefix;
mod provider;
mod route;
mod serving;
mod signals;
mod snapshot;

use std::sync::Arc;

use arc_swap::ArcSwap;
pub use control::{Binding, ReloadOutcome, Tuning};

/// Report the initial serving revision after the gateway has accepted its mounted file.
pub fn report_serving_revision(bytes: &[u8], candidate_count: usize) {
    control::report_serving_revision(bytes, candidate_count);
}
pub use decisions::SiteDecisions;
// The routing model and the snapshot builder are the crate's control-plane API:
// the gateway's refresh step orders candidates by live load and swaps the
// snapshot. The request path only reads a snapshot.
pub use descriptor::{AdmissionState, CandidateConfig, CapabilityKind, RouteCandidate};
pub use dial::{BACKEND_CA_BASE, CREDENTIAL_BASE, Dialed, GRID_TLS_MOUNT, GridIdentity};
pub use health::ClusterHealth;
pub use metadata::{CandidateCredential, CredentialRef};
use praxis_filter::{FilterError, FilterFactory, FilterRegistry, HttpFilter};
pub use prefix::{AffinitySettings, PrefixAffinity};
pub use provider::{
    PROVIDER_FILE, ProviderCandidate, ProviderConfig, ProviderRuntime, ProviderSnapshot, spawn_provider,
    validate_provider,
};
pub use serving::{
    AvailabilitySettings, CredentialStrategy, DIAL_FILE, DialConfig, DialCredential, DialSpec, DialTransport,
    DialVersion, GridRuntime, GridServingConfig, PeerServingConfig, dial_config_path, load_dial_config,
    load_serving_config, load_serving_config_with_bytes, spawn_grid_routing,
};
pub use signals::{Over, SiteReading, SiteSignals};
pub use snapshot::RouteSnapshot;

/// Grid counters the gateway emits, with the help text a scrape shows.
const COUNTER_HELP: [(&str, &str); 16] = [
    (
        "grid_route_decisions_total",
        "Requests the gateway decided, by outcome. A refusal records an empty site and cluster.",
    ),
    (
        "grid_route_selections_total",
        "Decisions by the path that produced them.",
    ),
    (
        "grid_route_fenced_total",
        "Requests the sovereignty fence refused, or would have when it only logs, by cause.",
    ),
    (
        "grid_route_prefix_affinity_total",
        "Prefix-affinity decisions by outcome.",
    ),
    (
        "grid_route_prefix_index_evictions_total",
        "Prefix keys that left a backend cluster's index, by reason: capacity for a live key a full index displaced, ttl for a confirmed key past its lifetime, pending for an expired key a request still waited on, forgotten for a failed or refused request's.",
    ),
    ("grid_serving_config_reload_total", "Serving-config reloads by result."),
    (
        "grid_route_series_withheld_total",
        "Site pairs and candidate models first seen past the series cap; counted once per key, not once per snapshot. The tracking set is bounded at 2048 keys each; once full, new withheld keys are not counted, so the counter may undercount under extreme churn. The gauge remains accurate. An increase means a new key joined the withheld set.",
    ),
    (
        "grid_route_site_silent_transitions_total",
        "Sites entering or leaving silence, by the state entered. A steady rate is a flapping link.",
    ),
    ("grid_signals_poll_total", "Polls of the local operator by result."),
    (
        "grid_signals_ingest_dropped_total",
        "Rows the operator served that the gateway refused, by reason.",
    ),
    (
        "grid_signals_feedback_failures_total",
        "Failed gateway feedback delivery attempts, by bounded reason.",
    ),
    (
        "grid_dial_failures_total",
        "Dialed requests that got no response head within the connect budget, by cluster.",
    ),
    (
        "grid_dial_refusals_total",
        "Requests a provider gateway refused because its site does not serve the candidate, by cluster. One orders that candidate last for 10 seconds and leaves the dial up.",
    ),
    (
        "grid_dial_server_errors_total",
        "Dialed requests the site answered with a server error other than 503 or 504, by cluster.",
    ),
    (
        "grid_provider_requests_total",
        "Peer requests a provider gateway served or refused, by result.",
    ),
    (
        "grid_provider_config_reload_total",
        "Provider-file reloads by result. A refused file keeps the last good one.",
    ),
];

/// Grid gauges the gateway emits.
const GAUGE_HELP: [(&str, &str); 30] = [
    (
        "grid_serving_unbound_provider_hops",
        "Provider hops the applied serving config declares that no startup-verified backend binds. Their candidates take no traffic until a serving config names the SNI that backend verified at startup, or, for a backend not verified at startup, until the gateway restarts.",
    ),
    (
        "grid_serving_undialable_clusters",
        "Dials in the applied dial file whose TLS files could not be read. Their candidates take no traffic until the files read.",
    ),
    (
        "grid_serving_refused_dial_clusters",
        "Dials in the applied dial file praxis refused, such as a private or metadata host not trusted. Their candidates take no traffic.",
    ),
    (
        "grid_serving_dial_shadowed_clusters",
        "Dials that replace a load_balancer cluster of the same name.",
    ),
    (
        "grid_dial_down",
        "1 while a dial is down after consecutive failures, 0 otherwise. A down dial is ordered last, never excluded.",
    ),
    (
        "grid_route_site_rho",
        "Saturation the draw weights the site by: the nearest limit it is up against, smoothed across samples. NaN when unmeasured.",
    ),
    (
        "grid_route_site_rho_reported",
        "The EPP's own pool saturation, published with flow control on; for a site without an in-flight count, the comparator it is read by. Uncapped. NaN where neither exists.",
    ),
    (
        "grid_route_site_rho_counted",
        "Requests in flight over the ceiling they are read against. NaN until a hard bound makes the count a reading rather than an upper bound.",
    ),
    (
        "grid_route_site_weight",
        "Capacity the draw weights the site by, after the explore floor. NaN when unmeasured.",
    ),
    (
        "grid_route_site_ceiling",
        "Requests a count is read against: the lesser of the two bounds, never below the floor. NaN when unmeasured.",
    ),
    (
        "grid_route_site_ceiling_soft",
        "Most requests the current site size has carried with nothing waiting. NaN until it is seen queue-free; retired after a sustained loss of serving units.",
    ),
    (
        "grid_route_site_rho_derived",
        "Gateway approximation of the EPP's pool saturation from pool averages at the detector's default thresholds. Uncapped. NaN without a KV share.",
    ),
    (
        "grid_route_site_rho_published",
        "1 when the comparator is the EPP's published pool saturation, 0 when it is the gateway's approximation; the two use different thresholds, the EPP's configured ones and the detector defaults. NaN without one.",
    ),
    (
        "grid_route_site_capacity_implied",
        "Requests the site would run at a full cache, running over KV share at queue-free instants. NaN below a 0.15 share or without one.",
    ),
    (
        "grid_route_site_ceiling_hard",
        "Fewest requests the site held while at a limit. NaN until it has been pushed to one.",
    ),
    (
        "grid_route_site_in_flight",
        "Requests the site held, as read. The numerator of the counted saturation. NaN when unmeasured.",
    ),
    (
        "grid_route_site_full",
        "1 while the site has had a backlog at its ceiling for long enough to shed, 0 otherwise. NaN where it publishes no backlog.",
    ),
    (
        "grid_route_site_reading_age_seconds",
        "Age of the sample the decision read. A frozen value and a steady one are the same picture without it.",
    ),
    (
        "grid_route_site_silent",
        "1 while a site that has published has sent nothing within the freshness window, so it takes no request while a live site can.",
    ),
    (
        "grid_route_site_last_sample_age_seconds",
        "Seconds since the site's newest sample, still counting past the freshness window.",
    ),
    (
        "grid_route_site_round_age_seconds",
        "Seconds since the operator's last poll round that tried this peer. NaN for this site or with no rounds reported.",
    ),
    (
        "grid_route_site_score",
        "Score the site ranks by in the current snapshot. NaN when excluded or demoted.",
    ),
    (
        "grid_route_site_score_unavailable",
        "1 when an otherwise routable load-publishing site has no queue score, by bounded reason: absent, stale, or unreadable. 0 otherwise.",
    ),
    (
        "grid_route_series_withheld",
        "Site pairs and candidate models past the series cap in the current snapshot; they still route. Non-zero means dashboards miss them until the gateway restarts.",
    ),
    (
        "grid_route_candidate_info",
        "1 while the gateway lists the model as a candidate at the site's backend cluster, 0 once it no longer does. Join a per-site series on site and cluster with == 1; a cluster serving more than one model has one series per model.",
    ),
    (
        "grid_route_shedding",
        "1 while the gateway sheds this model, 0 otherwise.",
    ),
    (
        "grid_route_prefix_index_entries",
        "Prefix keys this replica holds for a backend cluster, expired ones included until displaced.",
    ),
    (
        "grid_route_prefix_index_capacity",
        "Prefix keys this replica may hold for a backend cluster. 0 once the cluster leaves the serving config.",
    ),
    (
        "grid_signals_last_success_timestamp_seconds",
        "Unix time of the last successful poll of the local operator.",
    ),
    (
        "grid_signals_response_bytes",
        "Size of the last successful poll's response, in bytes.",
    ),
];

/// Describe every grid metric the gateway emits, so a scrape carries help text.
///
/// Call once after the Prometheus recorder is installed: the `metrics` crate
/// drops a description sent to the no-op recorder, and the emit sites run too
/// late and too often to carry one.
pub fn describe_metrics() {
    for (name, help) in COUNTER_HELP {
        metrics::describe_counter!(name, metrics::Unit::Count, help);
    }
    for (name, help) in GAUGE_HELP {
        metrics::describe_gauge!(name, help);
    }
}

/// The number of prefix keys `body` yields for a request to `path`, for the
/// peak-memory test; not an API.
///
/// ```rust
/// use ai_grid_filters::prefix_key_count;
///
/// let chat = "/v1/chat/completions";
/// let body = format!(
///     r#"{{"messages":[{{"role":"user","content":"{}"}}]}}"#,
///     "x".repeat(512)
/// );
/// assert_eq!(prefix_key_count(chat, body.as_bytes()), 2);
/// assert_eq!(prefix_key_count(chat, br#"{"messages":[]}"#), 0);
/// ```
#[doc(hidden)]
#[must_use]
pub fn prefix_key_count(path: &str, body: &[u8]) -> usize {
    prefix::Api::from_path(path)
        .and_then(|api| prefix::prefix_keys(api, body))
        .map_or(0, |keys| keys.as_slice().len())
}

/// Register `grid_site_route` into `registry` over a shared snapshot the gateway
/// owns and its refresh loop swaps.
///
/// Call this from the gateway after `FilterRegistry::with_builtins()`, passing
/// the snapshot, cluster health, and tuning from [`spawn_grid_routing`]. The factory captures
/// the snapshot, so every filter praxis rebuilds on a config reload clones the same `Arc` and
/// sees the live swaps. Each build sets the filter block's `availability` and `prefix_affinity` into
/// `tuning`, which the control step reads.
///
/// # Errors
///
/// Returns [`FilterError`] if the filter name is already registered.
pub fn register_grid_filters(
    registry: &mut FilterRegistry,
    snapshot: Arc<ArcSwap<RouteSnapshot>>,
    affinity: Arc<PrefixAffinity>,
    health: Arc<ClusterHealth>,
    tuning: Arc<Tuning>,
) -> Result<(), FilterError> {
    let factory = move |config: &serde_yaml::Value| -> Result<Box<dyn HttpFilter>, FilterError> {
        route::GridSiteRouteFilter::from_config(
            config,
            Arc::clone(&snapshot),
            Arc::clone(&affinity),
            Arc::clone(&health),
            &tuning,
        )
    };
    registry.register("grid_site_route", FilterFactory::Http(Arc::new(factory)))
}

/// Register `grid_provider` into `registry` over the snapshot `spawn_provider` keeps current.
///
/// # Errors
///
/// Returns [`FilterError`] if the filter name is already registered.
pub fn register_provider_filter(
    registry: &mut FilterRegistry,
    snapshot: Arc<ArcSwap<ProviderSnapshot>>,
) -> Result<(), FilterError> {
    let factory = move |config: &serde_yaml::Value| -> Result<Box<dyn HttpFilter>, FilterError> {
        provider::GridProviderFilter::from_config(config, Arc::clone(&snapshot))
    };
    registry.register("grid_provider", FilterFactory::Http(Arc::new(factory)))
}
