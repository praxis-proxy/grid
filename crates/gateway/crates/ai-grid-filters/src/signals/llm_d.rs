//! The raw series an llm-d EPP exposes and the grid operator relays as they are. The gateway
//! concludes in-flight from them here; a second provider is another file beside this one.

use grid_signals::{Combine, LoadStore};

use super::{Over, SiteReading, SiteSignals};

/// Requests waiting per endpoint, averaged over the pool, current EPP name first. Orders
/// candidates: lower is a better target.
///
/// The wire carries each backend's raw metric name, so the consumer maps every name it knows.
pub(crate) const QUEUE_METRICS: [&str; 2] = ["llm_d_epp_average_queue_size", "inference_pool_average_queue_size"];

/// The queue metric current llm-d EPPs export.
#[cfg(test)]
pub(crate) const QUEUE_METRIC: &str = QUEUE_METRICS[0];

/// Requests running per endpoint, averaged over the pool, current EPP name first.
const RUNNING_METRICS: [&str; 2] = [
    "llm_d_epp_average_running_requests",
    "inference_pool_average_running_requests",
];

/// Endpoints the EPP counts ready, current EPP name first. In-flight scales by the count taken
/// with each running sample, and zero of them is a site that cannot serve.
const ENDPOINT_METRICS: [&str; 2] = ["llm_d_epp_ready_endpoints", "inference_pool_ready_pods"];

/// What fraction of the pool's KV cache is committed, averaged over its units, and how far
/// apart the units are. Both come from the EPP's metrics logger, so both are published
/// wherever the EPP runs, and the reading is a fraction rather than a percentage.
const KV_METRICS: [&str; 2] = [
    "llm_d_epp_average_kv_cache_utilization",
    "inference_pool_average_kv_cache_utilization",
];

/// The deviation across the pool's units, the cheap bound on one hot unit behind a low mean.
const KV_SPREAD_METRIC: &str = "llm_d_epp_std_dev_kv_cache_utilization";

/// The EPP's own detector reading, the worst of its stage partitions: one line per stage
/// (prefill, decode and their maximum, effective), so the store's maximum is `effective`. Set
/// only with the flowControl gate on.
const POOL_SATURATION_METRIC: &str = "llm_d_epp_flow_control_pool_saturation";

/// Requests the EPP's flow control holds before scheduling: in flight, and a backlog. One
/// series per priority and fairness partition, summed at each instant.
const FLOW_CONTROL_QUEUE_METRIC: &str = "llm_d_epp_flow_control_queue_size";

/// The engine queue per serving unit, one series per unit, the busiest kept at each
/// instant. Its worst unit gates teaching: a scale-out dilutes the average below
/// `queue_full` while the old units still hold the backlog. It also tells a live pool from
/// a drained one: the EPP's pool gauges freeze at their last values once the pool has no
/// units, while this series comes from a collector that simply stops reporting.
const PER_UNIT_QUEUE_METRICS: [&str; 2] = ["inference_pool_per_pod_queue_size", "llm_d_epp_per_endpoint_queue_size"];

/// How same-instant lines of one metric under different labels combine in the store: the
/// flow-control hold is a count split across partitions, everything else is per unit.
pub(crate) fn combine(metric: &str) -> Combine {
    if metric == FLOW_CONTROL_QUEUE_METRIC {
        Combine::Sum
    } else {
        Combine::Max
    }
}

/// Waiting requests per unit that read as a full unit, the llm-d utilization detector's default
/// queue threshold.
pub(crate) const SATURATION_QUEUE_DEPTH: f64 = 5.0;

/// KV share that reads as a full unit, the llm-d utilization detector's default KV threshold.
pub(crate) const SATURATION_KV_SHARE: f64 = 0.8;

/// The least KV share running is divided by. Below it the share is mostly rounding (the EPP
/// publishes two decimals) and the quotient is noise.
pub(crate) const MIN_IMPLYING_SHARE: f64 = 0.15;

/// Lower is better for every series read here, so the worst sample is the maximum.
const LOWER_IS_BETTER: bool = true;

/// The most of anything a site can plausibly hold. A larger sample is refused as absent, so
/// one enrolled peer cannot teach a ceiling that pulls the grid to itself for days.
const MAX_COUNT: f64 = 1_000_000.0;

/// `value` as a count, or `None` when it is not one a site can hold.
fn as_count(value: f64) -> Option<f64> {
    (value.is_finite() && value <= MAX_COUNT).then(|| value.max(0.0))
}

/// `value` as a share of a whole, or `None` when it is not one. A provider publishing a
/// percentage rather than a fraction is refused rather than read as a hundred times saturated.
fn as_share(value: f64) -> Option<f64> {
    (value.is_finite() && (0.0..=1.0).contains(&value)).then_some(value)
}

/// One scrape's fullness: its mean widened by the spread across units. An invalid mean makes
/// the reading absent; an absent or invalid spread contributes nothing.
fn joined_share(share: Option<f64>, spread: Option<f64>) -> Option<f64> {
    Some((as_share(share?)? + spread.and_then(as_share).unwrap_or(0.0)).clamp(0.0, 1.0))
}

/// Which raw provider series in the store answer each field of a reading. `LLM_D` is what an
/// llm-d EPP publishes and the operator relays as it is; a provider that means the same things
/// under other names is another value of this type. The gateway concludes in-flight itself
/// from these, so no operator conclusion is read back as an input.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Series {
    /// Requests running per serving unit, averaged, first name found wins.
    pub(crate) running: &'static [&'static str],
    /// Requests waiting per serving unit, averaged, first name found wins.
    pub(crate) queued: &'static [&'static str],
    /// Serving units ready to take requests, first name found wins.
    pub(crate) endpoints: &'static [&'static str],
    /// Work held before scheduling, a count for the whole site.
    pub(crate) held: &'static str,
    /// Work waiting at each serving unit, first name found wins. Present only while the
    /// site has units.
    pub(crate) per_unit_queue: &'static [&'static str],
    /// The share of the KV cache committed, averaged over the pool's units.
    pub(crate) saturation: &'static [&'static str],
    /// The deviation of that share across the units.
    pub(crate) saturation_spread: &'static str,
    /// The EPP's own saturation reading, preferred over the gateway's approximation.
    pub(crate) pool_saturation: &'static str,
}

impl Series {
    /// The series an llm-d EPP publishes.
    pub(crate) const LLM_D: Self = Self {
        running: &RUNNING_METRICS,
        queued: &QUEUE_METRICS,
        endpoints: &ENDPOINT_METRICS,
        held: FLOW_CONTROL_QUEUE_METRIC,
        per_unit_queue: &PER_UNIT_QUEUE_METRICS,
        saturation: &KV_METRICS,
        saturation_spread: KV_SPREAD_METRIC,
        pool_saturation: POOL_SATURATION_METRIC,
    };
}

/// The store read under a series mapping.
///
/// Worst in the window rather than latest. A backend can publish a transient zero while
/// genuinely loaded, and zero is the best value every series here can hold, so the latest
/// sample alone makes the most loaded site the most attractive one for that window.
/// Readiness is the latest at any age: a recovered provider rejoins on its next poll, and a
/// partitioned peer keeps its last 0 rather than reading as ready once it ages out. A 0
/// stands until something newer arrives for the provider.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Mapped<'store> {
    /// Live samples per site.
    pub(crate) store: &'store LoadStore,
    /// Which series answer each field.
    pub(crate) series: &'static Series,
}

impl SiteSignals for Mapped<'_> {
    fn relay_heard_ms(&self) -> Option<i64> {
        self.store.relay_heard_ms()
    }

    fn round_ms(&self, site: &str) -> Option<i64> {
        self.store
            .newest_at(&LoadStore::key(site, grid_signals::poller::PROVIDER))
    }

    fn learning_state(&self, site: &str, cluster: &str, now_ms: i64, max_age_ms: i64) -> grid_signals::LearningState {
        self.store
            .learning_state(&LoadStore::key(site, cluster), now_ms, max_age_ms)
    }

    fn read(&self, site: &str, cluster: &str, over: Over) -> SiteReading {
        let key = LoadStore::key(site, cluster);
        let sampled_at = self.store.newest_at(&key);
        let queue_sampled_at = self
            .series
            .queued
            .iter()
            .filter_map(|metric| self.store.latest(&key, metric).map(|sample| sample.at_ms))
            .max();
        // A pool whose per-unit series stopped while its gauges kept stamping has no units:
        // the gauges are frozen, so the site is unready and nothing it says is measured.
        if self.drained(&key, over.horizon_ms) {
            return SiteReading {
                queue_sampled_at,
                unready: true,
                sampled_at,
                ..SiteReading::default()
            };
        }
        // Past the freshness window the site is unmeasured; only its standing readiness verdict holds.
        let Some(newest) = sampled_at.filter(|at| over.now_ms.saturating_sub(*at) <= over.window_ms) else {
            return SiteReading {
                queue_sampled_at,
                unready: self.unready(&key, sampled_at),
                sampled_at,
                ..SiteReading::default()
            };
        };
        // The horizon is anchored at the newest sample, so a site polled less often than the
        // horizon is judged on what it last said, and a spike older than the horizon is forgotten.
        // A stamp ahead of now (skew within the ingest bound) anchors at now.
        let lookback = over
            .now_ms
            .saturating_sub(newest.min(over.now_ms))
            .saturating_add(over.horizon_ms);
        self.live(
            &key,
            Over {
                window_ms: lookback,
                ..over
            },
            queue_sampled_at,
            sampled_at,
        )
    }

    /// Running over KV share at queue-free instants, the least in the window.
    fn implied_capacity(&self, site: &str, cluster: &str, over: Over) -> Option<f64> {
        let key = LoadStore::key(site, cluster);
        self.store.window_worst_of(
            &key,
            [
                self.published(&key, self.series.saturation),
                self.series.saturation_spread,
                self.published(&key, self.series.running),
                self.published(&key, self.series.queued),
                self.published(&key, self.series.endpoints),
                self.series.held,
            ],
            over.now_ms,
            over.horizon_ms,
            !LOWER_IS_BETTER,
            |[share, spread, running, queued, endpoints, held]| {
                if queued.and_then(as_count).is_some_and(|queued| queued >= 1.0)
                    || held.and_then(as_count).is_some_and(|held| held >= 1.0)
                {
                    return None;
                }
                let share = joined_share(share, spread).filter(|share| *share >= MIN_IMPLYING_SHARE)?;
                as_count(as_count(running?)? * as_count(endpoints?)? / share)
            },
        )
    }
}

impl Mapped<'_> {
    /// The reading of a site with units, `over` its window.
    fn live(&self, key: &str, over: Over, queue_sampled_at: Option<i64>, sampled_at: Option<i64>) -> SiteReading {
        let Over {
            now_ms,
            window_ms,
            queue_full,
            ..
        } = over;
        let worst = |metric: &str| {
            self.store
                .window_worst(key, metric, now_ms, window_ms, LOWER_IS_BETTER)
                .and_then(as_count)
        };
        let first = |metrics: &[&str]| metrics.iter().find_map(|metric| worst(metric));
        let backlog = |queued: Option<f64>, held: Option<f64>| {
            queued.is_some_and(|queued| queued >= queue_full) || held.is_some_and(|held| held >= 1.0)
        };
        let published_saturation = self.published_saturation(key, now_ms, window_ms, |_, _| true);
        SiteReading {
            in_flight: self.in_flight(key, now_ms, window_ms, |_, _| true),
            congested_in_flight: self.in_flight(key, now_ms, window_ms, backlog),
            queued: first(self.series.queued),
            queue_sampled_at,
            held: worst(self.series.held),
            deepest_queue: first(self.series.per_unit_queue),
            backlogged_at: sampled_at.filter(|at| self.in_flight(key, *at, 0, backlog).is_some()),
            unready: self.unready(key, sampled_at),
            sampled_at,
            units: self.units(key),
            published_saturation,
            derived_saturation: self.derived_saturation(key, now_ms, window_ms, |_, _| true),
            congested_saturation: if published_saturation.is_some() {
                self.published_saturation(key, now_ms, window_ms, backlog)
            } else {
                self.derived_saturation(key, now_ms, window_ms, backlog)
            },
        }
    }

    /// The EPP's published reading, per sample so one non-finite sample does not lose the
    /// window, over the instants `at` admits by that instant's waiting and held readings.
    fn published_saturation(
        &self,
        key: &str,
        now_ms: i64,
        window_ms: i64,
        at: impl Fn(Option<f64>, Option<f64>) -> bool,
    ) -> Option<f64> {
        self.store.window_worst_of(
            key,
            [
                self.series.pool_saturation,
                self.published(key, self.series.queued),
                self.series.held,
            ],
            now_ms,
            window_ms,
            LOWER_IS_BETTER,
            |[saturation, queued, held]| {
                at(queued.and_then(as_count), held.and_then(as_count)).then_some(())?;
                saturation.and_then(as_count)
            },
        )
    }

    /// The detector's rule at its default thresholds over pool averages; needs a KV share, so a
    /// queue-only provider still learns. Held work counts per unit, so the gate cannot move it.
    /// Over the instants `at` admits by that instant's waiting and held readings.
    fn derived_saturation(
        &self,
        key: &str,
        now_ms: i64,
        window_ms: i64,
        at: impl Fn(Option<f64>, Option<f64>) -> bool,
    ) -> Option<f64> {
        self.store.window_worst_of(
            key,
            [
                self.published(key, self.series.saturation),
                self.series.saturation_spread,
                self.published(key, self.series.queued),
                self.published(key, self.series.endpoints),
                self.series.held,
            ],
            now_ms,
            window_ms,
            LOWER_IS_BETTER,
            |[share, spread, queued, endpoints, held]| {
                let queued = queued.and_then(as_count);
                let held = held.and_then(as_count);
                at(queued, held).then_some(())?;
                let cache = joined_share(share, spread)? / SATURATION_KV_SHARE;
                let held = held
                    .zip(endpoints.and_then(as_count).filter(|units| *units > 0.0))
                    .map_or(0.0, |(held, units)| held / units);
                let waiting = queued.map_or(held, |queued| queued + held);
                Some(cache.max(waiting / SATURATION_QUEUE_DEPTH))
            },
        )
    }

    /// The site's latest ready-unit count, at any age.
    fn units(&self, key: &str) -> Option<f64> {
        self.series
            .endpoints
            .iter()
            .find_map(|metric| self.store.latest(key, metric))
            .map(|ready| ready.value)
            .and_then(as_count)
    }

    /// What the site holds: per-unit running plus waiting, over its ready units, plus what
    /// flow control holds in front of them. Concluded per instant from readings taken
    /// together, over the instants `at` admits by their waiting and held readings, then
    /// the worst of those in the window, so a unit count from one scrape never multiplies a
    /// running count from another.
    fn in_flight(
        &self,
        key: &str,
        now_ms: i64,
        window_ms: i64,
        at: impl Fn(Option<f64>, Option<f64>) -> bool,
    ) -> Option<f64> {
        self.store.window_worst_of(
            key,
            [
                self.published(key, self.series.running),
                self.published(key, self.series.queued),
                self.published(key, self.series.endpoints),
                self.series.held,
            ],
            now_ms,
            window_ms,
            LOWER_IS_BETTER,
            |[running, queued, endpoints, held]| {
                let queued = queued.and_then(as_count);
                let held = held.and_then(as_count);
                if !at(queued, held) {
                    return None;
                }
                let running = as_count(running?)?;
                let endpoints = as_count(endpoints?)?;
                as_count((running + queued.unwrap_or(0.0)) * endpoints + held.unwrap_or(0.0))
            },
        )
    }

    /// Whether the site's per-unit series last reported more than `lag_ms` before its
    /// ready-unit gauge did: the gauge is frozen at its last value because the pool has no
    /// units left. One exposition stamps every line alike, so the bound only tolerates a
    /// collector that lags by a scrape or two, not one that stopped.
    fn drained(&self, key: &str, lag_ms: i64) -> bool {
        let latest = |metrics: &[&str]| metrics.iter().find_map(|metric| self.store.latest(key, metric));
        match (latest(self.series.per_unit_queue), latest(self.series.endpoints)) {
            (Some(units), Some(ready)) => ready.at_ms.saturating_sub(units.at_ms) > lag_ms,
            _ => false,
        }
    }

    /// The first of `metrics` the site publishes at all, else the first name, so a site that
    /// publishes none joins nothing under it.
    fn published(&self, key: &str, metrics: &'static [&'static str]) -> &'static str {
        metrics
            .iter()
            .copied()
            .find(|metric| self.store.latest(key, metric).is_some())
            .or_else(|| metrics.first().copied())
            .unwrap_or("")
    }

    /// Whether the latest ready-unit count, at any age, is zero: it stands until something
    /// newer arrives for the site.
    fn unready(&self, key: &str, sampled_at: Option<i64>) -> bool {
        self.series
            .endpoints
            .iter()
            .find_map(|metric| self.store.latest(key, metric))
            .is_some_and(|ready| ready.value < 1.0 && sampled_at.is_none_or(|newest| newest <= ready.at_ms))
    }
}

/// The store read under the llm-d mapping.
impl SiteSignals for LoadStore {
    fn relay_heard_ms(&self) -> Option<i64> {
        Self::relay_heard_ms(self)
    }

    fn round_ms(&self, site: &str) -> Option<i64> {
        self.newest_at(&Self::key(site, grid_signals::poller::PROVIDER))
    }

    fn learning_state(&self, site: &str, cluster: &str, now_ms: i64, max_age_ms: i64) -> grid_signals::LearningState {
        self.learning_state(&LoadStore::key(site, cluster), now_ms, max_age_ms)
    }

    fn read(&self, site: &str, cluster: &str, over: Over) -> SiteReading {
        Mapped {
            store: self,
            series: &Series::LLM_D,
        }
        .read(site, cluster, over)
    }

    fn implied_capacity(&self, site: &str, cluster: &str, over: Over) -> Option<f64> {
        Mapped {
            store: self,
            series: &Series::LLM_D,
        }
        .implied_capacity(site, cluster, over)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn pinned_epp_releases_relay_pool_metrics_without_double_counting_aliases() {
        for (version, text) in [
            (
                "v0.9.0",
                include_str!("../../../../../../tests/fixtures/epp/v0.9.0.prom"),
            ),
            (
                "v0.10.0",
                include_str!("../../../../../../tests/fixtures/epp/v0.10.0.prom"),
            ),
            (
                "v0.11.0",
                include_str!("../../../../../../tests/fixtures/epp/v0.11.0.prom"),
            ),
        ] {
            for (pool, queued, running, units, kv) in [("pool-a", 2.0, 4.0, 2.0, 0.25), ("pool-b", 6.0, 8.0, 4.0, 0.75)]
            {
                let store = LoadStore::new(Duration::from_secs(60));
                for metric in text.lines().filter_map(grid_signals::exposition::parse) {
                    if metric.labels().any(|(name, value)| name == "name" && value == pool) {
                        let relayed = format!(
                            "{}{{grid_site=\"a\",grid_provider=\"{pool}\"}} {} 1000",
                            metric.name(),
                            metric.value()
                        );
                        store.ingest_at(&relayed, 1_000, 1_000, "a");
                    }
                }
                let reading = store.read("a", pool, over(1_000, 30_000, 5.0));
                assert_eq!(reading.queued, Some(queued), "{version}/{pool}: raw queue");
                assert_eq!(reading.units, Some(units), "{version}/{pool}: endpoint count");
                assert_eq!(
                    reading.in_flight,
                    Some((queued + running) * units),
                    "{version}/{pool}: aliases must not double the count"
                );
                assert!(!reading.unready, "{version}/{pool}: positive ready count");
                assert_eq!(
                    reading.derived_saturation,
                    Some((queued / 5.0_f64).max(kv / 0.8)),
                    "{version}/{pool}: pool pressure"
                );
                let unready = format!("llm_d_epp_ready_endpoints{{grid_site=\"a\",grid_provider=\"{pool}\"}} 0 2000");
                store.ingest_at(&unready, 2_000, 2_000, "a");
                assert!(
                    store.read("a", pool, over(2_000, 30_000, 5.0)).unready,
                    "{version}/{pool}: readiness loss"
                );
            }
        }
    }

    /// A reading at `now_ms` fresh and looking back over `window_ms`, `queue_full` the backlog threshold.
    const fn over(now_ms: i64, window_ms: i64, queue_full: f64) -> Over {
        Over {
            now_ms,
            window_ms,
            horizon_ms: window_ms,
            queue_full,
        }
    }

    static OTHER: Series = Series {
        running: &["vendor_running"],
        queued: &["vendor_queue"],
        endpoints: &["vendor_units"],
        held: "vendor_held",
        per_unit_queue: &["vendor_unit_queue"],
        saturation: &["vendor_kv"],
        saturation_spread: "vendor_kv_spread",
        pool_saturation: "vendor_saturation",
    };

    /// A store holding one sample of each of `OTHER`'s series for site a.
    fn stocked() -> LoadStore {
        let store = LoadStore::new(Duration::from_secs(60));
        for (metric, value) in [
            ("vendor_running", 10.0),
            ("vendor_queue", 0.5),
            ("vendor_units", 2.0),
            ("vendor_held", 3.0),
            ("vendor_unit_queue", 2.0),
        ] {
            let line = format!(r#"{metric}{{grid_site="a",grid_provider="pool-a"}} {value} 1000"#);
            store.ingest_at(&line, 1_000, 1_000, "a");
        }
        store
    }

    #[test]
    fn a_mapping_reads_the_same_store_under_other_names() {
        let store = stocked();
        let mapped = Mapped {
            store: &store,
            series: &OTHER,
        };
        // (10 running + 0.5 waiting) per unit, 2 units, plus 3 held: 24 in flight, and held
        // work makes that instant a congested one.
        let expected = SiteReading {
            in_flight: Some(24.0),
            congested_in_flight: Some(24.0),
            queued: Some(0.5),
            queue_sampled_at: Some(1_000),
            held: Some(3.0),
            deepest_queue: Some(2.0),
            backlogged_at: Some(1_000),
            unready: false,
            sampled_at: Some(1_000),
            units: Some(2.0),
            // No KV share and no published saturation, so no comparator: this site is learned.
            published_saturation: None,
            derived_saturation: None,
            congested_saturation: None,
        };
        assert_eq!(mapped.read("a", "pool-a", over(1_000, 30_000, 1.0)), expected);
        // The llm-d names see the sample stamp and nothing else.
        let provider = store.read("a", "pool-a", over(1_000, 30_000, 1.0));
        assert_eq!(
            provider,
            SiteReading {
                sampled_at: Some(1_000),
                ..SiteReading::default()
            }
        );
    }

    #[test]
    fn zero_ready_units_reads_as_unready_and_unmeasured() {
        let store = LoadStore::new(Duration::from_secs(60));
        for line in [
            r#"llm_d_epp_average_running_requests{grid_site="a",grid_provider="pool-a"} 10 1000"#,
            r#"llm_d_epp_ready_endpoints{grid_site="a",grid_provider="pool-a"} 0 1000"#,
        ] {
            store.ingest_at(line, 1_000, 1_000, "a");
        }
        let reading = store.read("a", "pool-a", over(1_000, 30_000, 1.0));
        assert!(reading.unready);
        assert_eq!(reading.in_flight, Some(0.0), "no unit, nothing in flight");
    }

    #[test]
    fn in_flight_is_concluded_from_readings_taken_together() {
        let store = LoadStore::new(Duration::from_secs(60));
        // Two units running 10 each, then one unit running 20, then a transient zero ready
        // count beside a running 4: 20 in flight, not the 40 of each series' own worst and
        // not the 0 of the window's fewest units.
        for (at, running, ready) in [(1_000, 10.0, 2.0), (2_000, 20.0, 1.0), (3_000, 4.0, 0.0)] {
            for line in [
                format!(r#"llm_d_epp_average_running_requests{{grid_site="a",grid_provider="pool-a"}} {running} {at}"#),
                format!(r#"llm_d_epp_ready_endpoints{{grid_site="a",grid_provider="pool-a"}} {ready} {at}"#),
            ] {
                store.ingest_at(&line, at, at, "a");
            }
        }
        let reading = store.read("a", "pool-a", over(3_000, 30_000, 1.0));
        assert_eq!(reading.in_flight, Some(20.0));
        assert!(reading.unready, "the latest ready count is zero");
    }

    #[test]
    fn congestion_is_read_at_instants_that_had_a_backlog() {
        let store = LoadStore::new(Duration::from_secs(60));
        // At the ceiling with nothing waiting, then well below it with a queue: the site was
        // never at its ceiling while congested, whatever each series' own worst says.
        for (at, running, queued) in [(1_000, 100.0, 0.0), (1_500, 20.0, 5.0)] {
            for line in [
                format!(r#"llm_d_epp_average_running_requests{{grid_site="a",grid_provider="pool-a"}} {running} {at}"#),
                format!(r#"llm_d_epp_average_queue_size{{grid_site="a",grid_provider="pool-a"}} {queued} {at}"#),
                format!(r#"llm_d_epp_ready_endpoints{{grid_site="a",grid_provider="pool-a"}} 1 {at}"#),
            ] {
                store.ingest_at(&line, at, at, "a");
            }
        }
        let reading = store.read("a", "pool-a", over(1_500, 30_000, 1.0));
        assert_eq!(reading.in_flight, Some(100.0));
        assert_eq!(reading.queued, Some(5.0));
        assert_eq!(
            reading.congested_in_flight,
            Some(25.0),
            "20 running plus 5 waiting, at the congested instant"
        );
    }

    #[test]
    fn a_pool_whose_per_unit_series_stopped_reads_as_drained() {
        let store = LoadStore::new(Duration::from_secs(60));
        let labels = r#"grid_site="a",grid_provider="pool-a""#;
        store.ingest_at(
            &format!(
                "llm_d_epp_ready_endpoints{{{labels}}} 2 1000\nllm_d_epp_average_running_requests{{{labels}}} 10 1000\ninference_pool_per_pod_queue_size{{{labels},pod=\"p0\"}} 0 1000"
            ),
            1_000,
            1_000,
            "a",
        );
        assert!(
            !store.read("a", "pool-a", over(1_000, 30_000, 1.0)).unready,
            "units reporting"
        );
        // The pool scales to zero: the gauges freeze at 2 and 10 and keep stamping, the
        // per-unit collector reports nothing more. Within the window's lag it is a collector
        // running late, past it the pool is drained.
        store.ingest_at(
            &format!(
                "llm_d_epp_ready_endpoints{{{labels}}} 2 2000\nllm_d_epp_average_running_requests{{{labels}}} 10 2000"
            ),
            2_000,
            2_000,
            "a",
        );
        assert!(
            !store.read("a", "pool-a", over(2_000, 30_000, 1.0)).unready,
            "one scrape late is not drained"
        );
        let reading = store.read("a", "pool-a", over(2_000, 500, 1.0));
        assert!(reading.unready, "a frozen positive ready count is not a ready pool");
        assert_eq!(reading.in_flight, None, "frozen gauges measure nothing");
    }

    #[test]
    fn held_work_is_the_total_across_partitions() {
        let store = LoadStore::with_combine(Duration::from_secs(60), combine);
        let labels = r#"grid_site="a",grid_provider="pool-a""#;
        store.ingest_at(
            &format!(
                "llm_d_epp_average_running_requests{{{labels}}} 10 1000\nllm_d_epp_ready_endpoints{{{labels}}} 1 1000\nllm_d_epp_flow_control_queue_size{{{labels},priority=\"0\"}} 0 1000\nllm_d_epp_flow_control_queue_size{{{labels},priority=\"1\"}} 4 1000\nllm_d_epp_flow_control_queue_size{{{labels},priority=\"2\"}} 3 1000"
            ),
            1_000,
            1_000,
            "a",
        );
        let reading = store.read("a", "pool-a", over(1_000, 30_000, 1.0));
        assert_eq!(reading.held, Some(7.0), "a zero partition first hides nothing");
        assert_eq!(reading.in_flight, Some(17.0));
    }

    #[test]
    fn cache_mean_and_spread_are_joined_before_the_worst_is_chosen() {
        let store = LoadStore::new(Duration::from_secs(60));
        let labels = r#"grid_site="a",grid_provider="pool-a""#;
        for (at, mean, spread) in [(1_000, 0.70, 0.0), (2_000, 0.50, 0.35)] {
            store.ingest_at(
                &format!(
                    "llm_d_epp_average_kv_cache_utilization{{{labels}}} {mean} {at}\n\
                     llm_d_epp_std_dev_kv_cache_utilization{{{labels}}} {spread} {at}"
                ),
                at,
                at,
                "a",
            );
        }
        let reading = store.read("a", "pool-a", over(2_000, 30_000, 1.0));
        assert_eq!(reading.derived_saturation, Some(0.85 / SATURATION_KV_SHARE));
    }

    #[test]
    fn an_out_of_range_cache_share_is_not_a_saturation_reading() {
        let store = LoadStore::new(Duration::from_secs(60));
        store.ingest_at(
            r#"llm_d_epp_average_kv_cache_utilization{grid_site="a",grid_provider="pool-a"} 1.01 1000"#,
            1_000,
            1_000,
            "a",
        );
        assert_eq!(
            store.read("a", "pool-a", over(1_000, 30_000, 1.0)).derived_saturation,
            None
        );
    }

    #[test]
    fn a_count_past_the_bound_reads_as_absent() {
        let store = LoadStore::new(Duration::from_secs(60));
        for line in [
            r#"llm_d_epp_average_running_requests{grid_site="a",grid_provider="pool-a"} 1e300 1000"#,
            r#"llm_d_epp_ready_endpoints{grid_site="a",grid_provider="pool-a"} 1 1000"#,
        ] {
            store.ingest_at(line, 1_000, 1_000, "a");
        }
        assert_eq!(store.read("a", "pool-a", over(1_000, 30_000, 1.0)).in_flight, None);
    }

    /// A reading at `now_ms`, fresh within `window_ms`, looking `horizon_ms` behind the newest sample.
    const fn anchored(now_ms: i64, window_ms: i64, horizon_ms: i64) -> Over {
        Over {
            now_ms,
            window_ms,
            horizon_ms,
            queue_full: 1.0,
        }
    }

    fn running(value: f64, at: i64) -> String {
        format!(r#"llm_d_epp_average_running_requests{{grid_site="a",grid_provider="pool-a"}} {value} {at}"#)
    }

    fn units(at: i64) -> String {
        format!(r#"llm_d_epp_ready_endpoints{{grid_site="a",grid_provider="pool-a"}} 1 {at}"#)
    }

    #[test]
    fn a_site_polled_less_often_than_the_horizon_is_judged_on_its_newest_sample() {
        let store = LoadStore::new(Duration::from_secs(60));
        for line in [running(10.0, 1_000), units(1_000)] {
            store.ingest_at(&line, 1_000, 1_000, "a");
        }
        // 39s after its only sample, inside an 82s freshness window, a 17s horizon from now
        // would hold nothing; anchored at the sample it holds the sample.
        let reading = store.read("a", "pool-a", anchored(40_000, 82_000, 17_000));
        assert_eq!(reading.in_flight, Some(10.0));
        assert_eq!(reading.sampled_at, Some(1_000));
    }

    #[test]
    fn a_spike_older_than_the_horizon_behind_the_newest_sample_is_forgotten() {
        let store = LoadStore::new(Duration::from_secs(60));
        for (value, at) in [(100.0, 1_000), (10.0, 20_000)] {
            for line in [running(value, at), units(at)] {
                store.ingest_at(&line, at, at, "a");
            }
        }
        // Worst over [3s, 20s] behind the newest sample: the spike at 1s has left the horizon
        // even though the 82s freshness window from 60s still reaches it.
        let reading = store.read("a", "pool-a", anchored(60_000, 82_000, 17_000));
        assert_eq!(reading.in_flight, Some(10.0), "the spike is forgotten");
        let wide = store.read("a", "pool-a", anchored(60_000, 82_000, 19_000));
        assert_eq!(wide.in_flight, Some(100.0), "a horizon reaching the spike holds it");
    }

    #[test]
    fn a_site_past_the_freshness_window_is_unmeasured_whatever_the_horizon() {
        let store = LoadStore::new(Duration::from_secs(60));
        for line in [running(10.0, 1_000), units(1_000)] {
            store.ingest_at(&line, 1_000, 1_000, "a");
        }
        let reading = store.read("a", "pool-a", anchored(90_000, 82_000, 100_000));
        assert_eq!(reading.in_flight, None, "stale, however far the horizon reaches");
        assert!(!reading.unready, "stale is not unready");
        assert_eq!(reading.sampled_at, Some(1_000), "the age is still reported");
    }

    /// A store holding one llm-d sample per series named, for site a at 1000.
    fn llm_d(series: &[(&str, f64)]) -> LoadStore {
        let store = LoadStore::new(Duration::from_secs(60));
        for (metric, value) in series {
            let line = format!(r#"{metric}{{grid_site="a",grid_provider="pool-a"}} {value} 1000"#);
            store.ingest_at(&line, 1_000, 1_000, "a");
        }
        store
    }

    #[test]
    fn a_kv_share_at_the_detector_threshold_reads_full() {
        let store = llm_d(&[("llm_d_epp_average_kv_cache_utilization", 0.8)]);
        let reading = store.read("a", "pool-a", over(1_000, 30_000, 1.0));
        assert_eq!(reading.derived_saturation, Some(1.0));
    }

    #[test]
    fn flow_control_held_counts_per_unit_and_absent_reads_as_none_held() {
        let base = [
            ("llm_d_epp_average_kv_cache_utilization", 0.1),
            ("llm_d_epp_average_queue_size", 1.0),
            ("llm_d_epp_ready_endpoints", 2.0),
        ];
        let held = llm_d(&[base[0], base[1], base[2], ("llm_d_epp_flow_control_queue_size", 4.0)]);
        let ungated = llm_d(&base);
        let read = |store: &LoadStore| {
            store
                .read("a", "pool-a", over(1_000, 30_000, 1.0))
                .derived_saturation
                .unwrap_or(f64::NAN)
        };
        // One waiting per unit plus four held over two units, over a depth of five.
        assert!((read(&held) - 0.6).abs() < 1e-9, "held adds per unit: {}", read(&held));
        assert!(
            (read(&ungated) - 0.2).abs() < 1e-9,
            "no held series adds nothing: {}",
            read(&ungated)
        );
    }

    #[test]
    fn the_comparator_is_not_capped_at_full() {
        let store = llm_d(&[
            ("llm_d_epp_average_kv_cache_utilization", 0.2),
            ("llm_d_epp_average_queue_size", 10.0),
            ("llm_d_epp_ready_endpoints", 1.0),
        ]);
        let reading = store.read("a", "pool-a", over(1_000, 30_000, 1.0));
        assert_eq!(
            reading.derived_saturation,
            Some(2.0),
            "ten waiting over a depth of five"
        );
    }

    #[test]
    fn the_epps_own_saturation_is_preferred_and_read_as_its_worst_stage() {
        let store = llm_d(&[
            ("llm_d_epp_average_kv_cache_utilization", 0.4),
            ("llm_d_epp_average_queue_size", 0.0),
            ("llm_d_epp_ready_endpoints", 1.0),
        ]);
        let labels = r#"grid_site="a",grid_provider="pool-a",inference_pool="p""#;
        for (stage, value) in [("decode", 0.4), ("prefill", 1.3), ("effective", 1.3)] {
            store.ingest_at(
                &format!(r#"llm_d_epp_flow_control_pool_saturation{{{labels},stage="{stage}"}} {value} 1000"#),
                1_000,
                1_000,
                "a",
            );
        }
        let reading = store.read("a", "pool-a", over(1_000, 30_000, 1.0));
        assert_eq!(
            reading.published_saturation,
            Some(1.3),
            "the effective stage is the worst one"
        );
        assert_eq!(reading.derived_saturation, Some(0.4 / SATURATION_KV_SHARE));
        assert_eq!(reading.comparator(), Some(1.3), "the EPP's configured detector wins");
    }

    #[test]
    fn without_the_epps_saturation_the_gateway_approximation_is_read() {
        let store = llm_d(&[
            ("llm_d_epp_average_kv_cache_utilization", 0.4),
            ("llm_d_epp_average_queue_size", 0.0),
            ("llm_d_epp_ready_endpoints", 1.0),
        ]);
        let reading = store.read("a", "pool-a", over(1_000, 30_000, 1.0));
        assert_eq!(
            reading.published_saturation, None,
            "flow control off publishes no pool saturation"
        );
        assert_eq!(reading.comparator(), Some(0.4 / SATURATION_KV_SHARE));
    }
}
