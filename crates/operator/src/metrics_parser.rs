// Copyright 2026 Praxis Proxy Authors
//! Pure Prometheus text-format parser for inference backend metrics.
//!
//! Parses the Prometheus exposition format (text, version 0.0.4) to extract
//! signal values for the Grid scoring engine.  No network calls are made here;
//! the caller is responsible for fetching the raw text from a backend's
//! `/metrics` endpoint and for scrape scheduling.
//!
//! ## Metric name mapping
//!
//! Because different inference servers expose the same signals under different
//! metric names, callers provide a `MetricNames` mapping.  Unrecognised or
//! unconfigured metric names are silently ignored; the corresponding signal
//! defaults to a neutral value that does not bias scoring.
//!
//! ## v1 limitations
//!
//! - **Gauge values only.**  Prometheus histogram-derived percentiles (e.g. latency P99 from bucket counts) are not
//!   supported.  The server must expose a pre-computed gauge, or a Prometheus recording rule must be configured to
//!   derive one.
//! - **First sample wins.** Each signal uses the first finite sample with the configured metric name and, when
//!   requested, the selected pool.
//! - **`queue_depth` normalisation.**  The `queue_depth` signal is expected to be in the range 0.0 to 1.0.  If the
//!   server exposes a raw queue length (an integer count), the caller must either normalise it externally (e.g. via a
//!   recording rule) or document the expected maximum.

use scoring::BackendMetrics;

// ---------------------------------------------------------------------------
// Neutral conversion defaults
// ---------------------------------------------------------------------------

/// Neutral score for missing runtime signals; mirrors the scoring crate's
/// private default for absent metrics.
const NEUTRAL_SIGNAL_SCORE: f64 = 0.5;

/// Maximum P99 latency used by the scoring crate for normalization.
///
/// A latency of 2500ms maps to a neutral latency score:
/// `1.0 - 2500 / 5000 = 0.5`.
const SCORING_MAX_LATENCY_MS: f64 = 5000.0;

// ---------------------------------------------------------------------------
// Metric name mapping
// ---------------------------------------------------------------------------

/// Configurable mapping from [`BackendMetrics`] fields to Prometheus metric
/// names, plus optional pool-selection and normalisation parameters.
///
/// Every signal-name field is `Option<String>`.  A `None` value means that
/// signal is not scraped; its corresponding field in [`PartialMetrics`] will
/// remain `None` and will be replaced by a neutral default when converting to
/// [`BackendMetrics`].
///
/// # Defaults
///
/// [`MetricNames::default()`] leaves all names as `None`.  Callers must set
/// the names that their inference backend exposes.
#[derive(Clone, Debug, Default)]
pub struct MetricNames {
    /// Metric name for request error rate (normalised 0.0 to 1.0).
    ///
    /// If absent and no `healthy` gauge is configured, the backend is assumed
    /// to have no errors.
    pub error_rate: Option<String>,

    /// Metric name for a health liveness gauge (any positive value = healthy).
    ///
    /// If absent, liveness is inferred: `error_rate < 1.0` -> healthy.
    /// If both are absent, the backend is assumed healthy (conservative default).
    pub healthy: Option<String>,

    /// Metric name for KV cache utilisation (normalised 0.0 to 1.0).
    pub kv_cache_utilization: Option<String>,

    /// Metric name for observed P99 latency in **milliseconds**.
    ///
    /// Must be a pre-computed gauge.  Histogram-based P99 computation is not
    /// supported in v1; configure a recording rule if needed.
    pub latency_p99_ms: Option<String>,

    /// Metric name for prefix cache hit ratio (normalised 0.0 to 1.0).
    pub prefix_cache_hit_ratio: Option<String>,

    /// Metric name for normalised queue depth (0.0 to 1.0).
    ///
    /// When [`MetricNames::queue_capacity`] is set, the raw value from this
    /// metric is divided by the capacity and clamped.  Otherwise the exporter
    /// must pre-normalise to the 0.0 to 1.0 range.
    pub queue_depth: Option<String>,

    /// Expected Prometheus `name` label value for pool-level metric selection.
    ///
    /// When set, only metric samples whose `name` label equals this value are
    /// matched.  This is required when scraping an endpoint that exposes
    /// metrics for multiple pools (e.g. an llm-d EPP).
    ///
    /// When absent, labels are stripped before matching (v1 behaviour).
    pub pool_name: Option<String>,

    /// Capacity denominator for raw queue-size normalisation.
    ///
    /// When set, the parsed `queue_depth` value is divided by this capacity
    /// and clamped to `[0.0, 1.0]`.  Zero, negative, and non-finite values
    /// are treated as absent.
    pub queue_capacity: Option<f64>,
}

// ---------------------------------------------------------------------------
// Partial metrics
// ---------------------------------------------------------------------------

/// Raw signal values extracted from a Prometheus scrape, before neutral
/// defaults are applied.
///
/// A `None` field means the corresponding metric name was not configured or
/// the metric was not present in the scraped text.  Convert to
/// [`BackendMetrics`] via [`PartialMetrics::into_backend_metrics`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PartialMetrics {
    /// Parsed error rate, or `None` if absent.
    pub error_rate: Option<f64>,

    /// Parsed health gauge value, or `None` if absent.
    pub healthy: Option<f64>,

    /// Parsed KV cache utilisation, or `None` if absent.
    pub kv_cache_utilization: Option<f64>,

    /// Parsed P99 latency in milliseconds, or `None` if absent.
    pub latency_p99_ms: Option<f64>,

    /// Parsed prefix cache hit ratio, or `None` if absent.
    pub prefix_cache_hit_ratio: Option<f64>,

    /// Parsed normalised queue depth, or `None` if absent.
    pub queue_depth: Option<f64>,
}

impl PartialMetrics {
    /// Convert to a [`BackendMetrics`] value, replacing absent signals with
    /// neutral defaults that do not bias scoring.
    ///
    /// | Field | Default when absent |
    /// |-------|---------------------|
    /// | `healthy` | `true` (backend is assumed healthy until proven otherwise) |
    /// | `error_rate` | `0.0` (no errors observed) |
    /// | `queue_depth` | `0.5` (neutral score for missing queue data) |
    /// | `kv_cache_utilization` | `0.5` (neutral score for missing cache data) |
    /// | `latency_p99_ms` | `2500.0` (neutral score with current scoring normalization) |
    /// | `prefix_cache_hit_ratio` | `0.5` (neutral score for missing prefix-cache data) |
    ///
    /// The `healthy` bool is derived as follows:
    /// - If a health gauge was scraped: positive non-zero -> `true`, zero -> `false`.
    /// - Otherwise, if `error_rate` is present: `error_rate < 1.0` -> `true`.
    /// - Otherwise: `true` (conservative default).
    #[must_use]
    pub fn into_backend_metrics(self) -> BackendMetrics {
        let healthy = match self.healthy {
            Some(h) => h > 0.0,
            None => self.error_rate.is_none_or(|e| e < 1.0),
        };
        BackendMetrics::new(
            self.error_rate.unwrap_or(0.0).clamp(0.0, 1.0),
            healthy,
            self.kv_cache_utilization
                .unwrap_or(NEUTRAL_SIGNAL_SCORE)
                .clamp(0.0, 1.0),
            self.latency_p99_ms
                .unwrap_or(NEUTRAL_SIGNAL_SCORE * SCORING_MAX_LATENCY_MS)
                .max(0.0),
            self.prefix_cache_hit_ratio
                .unwrap_or(NEUTRAL_SIGNAL_SCORE)
                .clamp(0.0, 1.0),
            self.queue_depth.unwrap_or(NEUTRAL_SIGNAL_SCORE).clamp(0.0, 1.0),
        )
    }
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

/// Parse Prometheus text exposition format and extract configured metric values.
///
/// Reads each non-comment line in `text`, matches the metric name against
/// entries in `names`, and respects optional pool-name label filtering and
/// queue-capacity normalisation.
///
/// ## Label selection
///
/// When [`MetricNames::pool_name`] is set, only samples whose `name` label
/// matches the configured pool name are considered.  Samples without labels
/// or with a different `name` label are skipped for that metric.  When
/// `pool_name` is absent, labels are stripped before matching (v1 behaviour).
///
/// ## Queue normalisation
///
/// When [`MetricNames::queue_capacity`] is finite and positive, the raw
/// `queue_depth` value is divided by the capacity and clamped to `[0.0, 1.0]`.
///
/// ## First-sample semantics
///
/// Each signal uses the first finite sample matching its metric name and
/// optional pool. Signals sharing a metric name use the same sample.
/// Malformed lines and non-finite values are skipped.
///
/// # Returns
///
/// `Ok(PartialMetrics)` where each field is `Some(value)` if the corresponding
/// name was configured and found, or `None` otherwise.
///
/// # Errors
///
/// Returns `Err` when `pool_name` is configured but no configured signal
/// matched a series carrying that pool name.  An unrelated metric with the
/// right pool label does **not** count; at least one routing-relevant signal
/// must match.
///
/// # Examples
///
/// Select one pool from a scrape and normalise its first valid queue sample.
///
/// ```rust
/// use operator::metrics_parser::{MetricNames, parse_prometheus_text};
///
/// let names = MetricNames {
///     healthy: Some("ready".to_owned()),
///     pool_name: Some("chat".to_owned()),
///     queue_capacity: Some(8.0),
///     queue_depth: Some("queued".to_owned()),
///     ..MetricNames::default()
/// };
/// let scrape = r#"queued{name="other"} 8
/// queued{name="chat"} NaN
/// queued{name="chat"} 2
/// queued{name="chat"} 7
/// requests_total{name="chat"} 100
/// ready{name="chat"} 1"#;
/// let signals = parse_prometheus_text(scrape, &names)?;
/// assert_eq!(signals.queue_depth, Some(0.25));
/// assert_eq!(signals.healthy, Some(1.0));
///
/// let unrelated = r#"requests_total{name="chat"} 100"#;
/// assert!(matches!(parse_prometheus_text(unrelated, &names), Err(_)));
/// # Ok::<(), String>(())
/// ```
pub fn parse_prometheus_text(text: &str, names: &MetricNames) -> Result<PartialMetrics, String> {
    let mut result = PartialMetrics::default();
    let mut pending = [
        (names.error_rate.as_deref(), &mut result.error_rate),
        (names.healthy.as_deref(), &mut result.healthy),
        (names.kv_cache_utilization.as_deref(), &mut result.kv_cache_utilization),
        (names.latency_p99_ms.as_deref(), &mut result.latency_p99_ms),
        (
            names.prefix_cache_hit_ratio.as_deref(),
            &mut result.prefix_cache_hit_ratio,
        ),
        (names.queue_depth.as_deref(), &mut result.queue_depth),
    ];
    let mut matched = false;

    for line in text.lines() {
        let line = line.trim_start();
        if line.starts_with('#') {
            continue;
        }
        let Some((metric_name, _)) = line.split_once(|ch: char| ch == '{' || ch.is_whitespace()) else {
            continue;
        };
        if !pending.iter().any(|(name, _)| *name == Some(metric_name)) {
            continue;
        }
        let Some(value) = sample_value(line, names.pool_name.as_deref()) else {
            continue;
        };

        matched = true;
        for (name, target) in &mut pending {
            if *name == Some(metric_name) {
                **target = Some(value);
                *name = None;
            }
        }
        if pending.iter().all(|(name, _)| name.is_none()) {
            break;
        }
    }

    if let Some(cap) = names.queue_capacity.filter(|c| c.is_finite() && *c > 0.0)
        && let Some(raw) = result.queue_depth
    {
        result.queue_depth = Some((raw / cap).clamp(0.0, 1.0));
    }
    if let Some(pool) = &names.pool_name
        && !matched
    {
        return Err(format!("pool {pool:?} matched no configured signal in scrape response"));
    }
    Ok(result)
}

/// Return the finite value of a sample belonging to the requested pool.
fn sample_value(line: &str, pool: Option<&str>) -> Option<f64> {
    let (name, rest) = line.split_once(char::is_whitespace)?;
    if name.contains('{') || rest.trim_start().starts_with('{') {
        let metric = grid_signals::exposition::parse(line)?;
        if let Some(expected) = pool
            && !metric.labels().any(|(key, value)| key == "name" && value == expected)
        {
            return None;
        }
        return Some(metric.value());
    }
    if pool.is_some() {
        return None;
    }
    rest.split_whitespace()
        .next()?
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]
mod tests {
    use super::*;

    fn names_for_all_signals() -> MetricNames {
        MetricNames {
            error_rate: Some("test_error_rate".to_owned()),
            healthy: Some("test_healthy".to_owned()),
            kv_cache_utilization: Some("test_kv_cache".to_owned()),
            latency_p99_ms: Some("test_latency_p99_ms".to_owned()),
            prefix_cache_hit_ratio: Some("test_prefix_cache".to_owned()),
            queue_depth: Some("test_queue_depth".to_owned()),
            pool_name: None,
            queue_capacity: None,
        }
    }

    // -----------------------------------------------------------------------
    // parse_prometheus_text: signal extraction
    // -----------------------------------------------------------------------

    #[test]
    fn parses_queue_depth_metric() {
        let text = "# HELP test_queue_depth Queue depth\ntest_queue_depth 0.75\n";
        let names = MetricNames {
            queue_depth: Some("test_queue_depth".to_owned()),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names).unwrap();
        assert_eq!(result.queue_depth, Some(0.75_f64), "queue depth must be parsed");
        assert!(result.kv_cache_utilization.is_none(), "other fields must be absent");
    }

    #[test]
    fn parses_kv_cache_metric() {
        let text = "test_kv_cache 0.42\n";
        let names = MetricNames {
            kv_cache_utilization: Some("test_kv_cache".to_owned()),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names).unwrap();
        assert_eq!(
            result.kv_cache_utilization,
            Some(0.42_f64),
            "KV cache utilisation must be parsed"
        );
    }

    #[test]
    fn parses_prefix_cache_metric() {
        let text = "test_prefix_cache 0.88\n";
        let names = MetricNames {
            prefix_cache_hit_ratio: Some("test_prefix_cache".to_owned()),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names).unwrap();
        assert_eq!(
            result.prefix_cache_hit_ratio,
            Some(0.88_f64),
            "prefix cache ratio must be parsed"
        );
    }

    #[test]
    fn parses_latency_p99_metric() {
        let text = "test_latency_p99_ms 123.4\n";
        let names = MetricNames {
            latency_p99_ms: Some("test_latency_p99_ms".to_owned()),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names).unwrap();
        assert_eq!(result.latency_p99_ms, Some(123.4_f64), "P99 latency must be parsed");
    }

    #[test]
    fn parses_error_rate_and_healthy_metrics() {
        let text = "test_error_rate 0.05\ntest_healthy 1\n";
        let names = names_for_all_signals();
        let result = parse_prometheus_text(text, &names).unwrap();
        assert_eq!(result.error_rate, Some(0.05_f64));
        assert_eq!(result.healthy, Some(1.0_f64));
    }

    #[test]
    fn missing_metrics_are_absent_in_partial() {
        let text = "test_queue_depth 0.5\n";
        let names = names_for_all_signals();
        let result = parse_prometheus_text(text, &names).unwrap();
        assert_eq!(result.queue_depth, Some(0.5_f64), "configured and present -> Some");
        assert!(result.kv_cache_utilization.is_none(), "not in text -> None");
        assert!(result.latency_p99_ms.is_none(), "not in text -> None");
        assert!(result.prefix_cache_hit_ratio.is_none(), "not in text -> None");
    }

    #[test]
    fn malformed_lines_do_not_panic_and_are_skipped() {
        // Lines without a parseable float value must be skipped silently.
        // "not_a_number" cannot be parsed as f64 -> the metric is absent.
        // A bare metric name with no value token is also skipped.
        let text = "not_a_metric_line\n\
                    test_queue_depth   \n\
                    test_queue_depth not_a_number\n\
                    test_kv_cache 0.3\n";
        let names = MetricNames {
            queue_depth: Some("test_queue_depth".to_owned()),
            kv_cache_utilization: Some("test_kv_cache".to_owned()),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names).unwrap();
        assert!(
            result.queue_depth.is_none(),
            "unparseable queue depth value must be skipped"
        );
        assert_eq!(
            result.kv_cache_utilization,
            Some(0.3_f64),
            "valid line after malformed must still be parsed"
        );
    }

    #[test]
    fn duplicate_metric_name_first_sample_wins() {
        // When the same metric name appears twice (e.g. with different labels),
        // the first value is used and subsequent values are ignored.
        let text = "test_queue_depth 0.1\ntest_queue_depth 0.9\n";
        let names = MetricNames {
            queue_depth: Some("test_queue_depth".to_owned()),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names).unwrap();
        assert_eq!(
            result.queue_depth,
            Some(0.1_f64),
            "first sample must win when names collide"
        );
    }

    #[test]
    fn shared_names_use_the_first_valid_sample_and_keep_other_signals_pending() -> Result<(), String> {
        let names = MetricNames {
            healthy: Some("ready".to_owned()),
            latency_p99_ms: Some("load".to_owned()),
            pool_name: Some("a".to_owned()),
            queue_capacity: Some(8.0),
            queue_depth: Some("load".to_owned()),
            ..MetricNames::default()
        };
        let text = r#"load_total{name="a"} 5
load{name="b"} 8
load{name="a"} +Inf
load{name="a"} malformed
load{name="a"} 2
load{name="a"} 3
unrelated{name="a"} 100
ready{name="a"} 0"#;

        assert_eq!(
            parse_prometheus_text(text, &names)?,
            PartialMetrics {
                healthy: Some(0.0),
                latency_p99_ms: Some(2.0),
                queue_depth: Some(0.25),
                ..PartialMetrics::default()
            },
            "only the queue is normalised and later signals remain eligible"
        );
        Ok(())
    }

    #[test]
    fn name_boundaries_follow_unicode_whitespace_and_braces() -> Result<(), String> {
        let names = MetricNames {
            healthy: Some("ready".to_owned()),
            queue_depth: Some("queued".to_owned()),
            ..MetricNames::default()
        };
        let text = "queued_total 17\n\u{2003}queued\u{a0}4 1234\nready{job=\"worker\"}\t1";

        let signals = parse_prometheus_text(text, &names)?;

        assert_eq!(signals.queue_depth, Some(4.0), "only an exact name matches");
        assert_eq!(signals.healthy, Some(1.0), "labels delimit the name");
        Ok(())
    }

    #[test]
    fn quoted_label_text_is_never_the_sample_value() -> Result<(), String> {
        let text = r#"queued{name="chat",path="x 3 "} 5
queued{name="chat",path="a b"} 9"#;
        for pool_name in [Some("chat".to_owned()), None] {
            let names = MetricNames {
                queue_depth: Some("queued".to_owned()),
                pool_name,
                ..MetricNames::default()
            };
            assert_eq!(parse_prometheus_text(text, &names)?.queue_depth, Some(5.0));
        }
        Ok(())
    }

    #[test]
    fn pool_selection_respects_quoted_delimiters_and_escapes() -> Result<(), String> {
        let names = MetricNames {
            queue_depth: Some("queued".to_owned()),
            pool_name: Some("chat,blue}".to_owned()),
            ..MetricNames::default()
        };
        let text = r#"queued{name="chat,blue}",path="unterminated} 1
queued{path="a b, } \"quoted\"",name="chat,blue}"} 5 123
queued{name="chat,blue}"} 9"#;
        assert_eq!(parse_prometheus_text(text, &names)?.queue_depth, Some(5.0));
        Ok(())
    }

    #[test]
    fn a_pool_needs_a_finite_value_for_a_configured_signal() {
        let names = MetricNames {
            pool_name: Some("a".to_owned()),
            queue_depth: Some("load".to_owned()),
            ..MetricNames::default()
        };
        let text = r#"load_total{name="a"} 3
load{name="b"} 2
load{name="a"} NaN
load{name="a"}"#;

        assert_eq!(
            parse_prometheus_text(text, &names),
            Err("pool \"a\" matched no configured signal in scrape response".to_owned()),
            "malformed and non-finite samples cannot satisfy a pool selection"
        );
    }

    #[test]
    fn unrelated_metrics_are_ignored() {
        let text = "unrelated_counter 999\nunrelated_gauge 1.0\ntest_kv_cache 0.5\n";
        let names = MetricNames {
            kv_cache_utilization: Some("test_kv_cache".to_owned()),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names).unwrap();
        assert_eq!(
            result.kv_cache_utilization,
            Some(0.5_f64),
            "configured metric must be extracted"
        );
        assert!(
            result.queue_depth.is_none(),
            "unrelated metric must not populate queue_depth"
        );
    }

    #[test]
    fn labels_are_stripped_before_matching() {
        // Labels in braces must be stripped; only the base metric name is matched.
        let text = r#"test_queue_depth{model="llama",pod="0"} 0.6
test_kv_cache{model="llama"} 0.3
"#;
        let names = MetricNames {
            queue_depth: Some("test_queue_depth".to_owned()),
            kv_cache_utilization: Some("test_kv_cache".to_owned()),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names).unwrap();
        assert_eq!(
            result.queue_depth,
            Some(0.6_f64),
            "labels must be stripped for queue depth"
        );
        assert_eq!(
            result.kv_cache_utilization,
            Some(0.3_f64),
            "labels must be stripped for kv cache"
        );
    }

    #[test]
    fn tab_separated_metric_line_is_parsed() {
        let text = "test_queue_depth\t0.44\n";
        let names = MetricNames {
            queue_depth: Some("test_queue_depth".to_owned()),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names).unwrap();
        assert_eq!(
            result.queue_depth,
            Some(0.44_f64),
            "Prometheus whitespace should not be limited to spaces"
        );
    }

    #[test]
    fn non_finite_metric_values_are_skipped() {
        let text = "test_queue_depth NaN\ntest_kv_cache +Inf\n";
        let names = MetricNames {
            queue_depth: Some("test_queue_depth".to_owned()),
            kv_cache_utilization: Some("test_kv_cache".to_owned()),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names).unwrap();
        assert!(result.queue_depth.is_none(), "NaN values must be skipped");
        assert!(result.kv_cache_utilization.is_none(), "infinite values must be skipped");
    }

    #[test]
    fn comment_and_type_lines_are_skipped() {
        let text = "# HELP test_queue_depth Queue depth (normalised)\n\
                    # TYPE test_queue_depth gauge\n\
                    test_queue_depth 0.55\n";
        let names = MetricNames {
            queue_depth: Some("test_queue_depth".to_owned()),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names).unwrap();
        assert_eq!(
            result.queue_depth,
            Some(0.55_f64),
            "metric line after comments must be parsed"
        );
    }

    #[test]
    fn empty_text_returns_all_absent() {
        let result = parse_prometheus_text("", &names_for_all_signals()).unwrap();
        assert_eq!(
            result,
            PartialMetrics::default(),
            "empty text must yield all-None partial"
        );
    }

    #[test]
    fn unconfigured_names_do_not_match_anything() {
        let text = "test_queue_depth 0.5\n";
        let names = MetricNames::default(); // all None
        let result = parse_prometheus_text(text, &names).unwrap();
        assert_eq!(
            result,
            PartialMetrics::default(),
            "no configured names -> all fields remain None"
        );
    }

    // -----------------------------------------------------------------------
    // PartialMetrics::into_backend_metrics: default/healthy derivation
    // -----------------------------------------------------------------------

    #[test]
    #[expect(clippy::float_cmp, reason = "exact neutral defaults are deterministic constants")]
    fn missing_fields_use_neutral_defaults() {
        let partial = PartialMetrics::default();
        let metrics = partial.into_backend_metrics();
        assert!(metrics.healthy, "absent healthy must default to true");
        assert_eq!(metrics.error_rate, 0.0, "absent error_rate must default to 0.0");
        assert_eq!(
            metrics.queue_depth, 0.5,
            "absent queue_depth must default to neutral 0.5"
        );
        assert_eq!(
            metrics.kv_cache_utilization, 0.5,
            "absent kv_cache must default to neutral 0.5"
        );
        assert_eq!(
            metrics.latency_p99_ms, 2500.0,
            "absent latency must default to neutral 2500ms"
        );
        assert_eq!(
            metrics.prefix_cache_hit_ratio, 0.5,
            "absent prefix cache must default to neutral 0.5"
        );
    }

    #[test]
    #[expect(clippy::float_cmp, reason = "clamp boundaries are exact IEEE 754 values")]
    fn out_of_range_signals_are_clamped_on_conversion() {
        let partial = PartialMetrics {
            error_rate: Some(1.2),
            kv_cache_utilization: Some(1.5),
            latency_p99_ms: Some(-10.0),
            prefix_cache_hit_ratio: Some(-0.25),
            queue_depth: Some(2.0),
            ..Default::default()
        };
        let metrics = partial.into_backend_metrics();
        assert_eq!(metrics.error_rate, 1.0, "error_rate must be clamped to 1.0");
        assert_eq!(
            metrics.kv_cache_utilization, 1.0,
            "kv cache utilisation must be clamped to 1.0"
        );
        assert_eq!(metrics.latency_p99_ms, 0.0, "latency must not go below 0.0");
        assert_eq!(
            metrics.prefix_cache_hit_ratio, 0.0,
            "prefix cache ratio must be clamped to 0.0"
        );
        assert_eq!(metrics.queue_depth, 1.0, "queue depth must be clamped to 1.0");
    }

    #[test]
    fn health_gauge_present_and_positive_means_healthy() {
        let partial = PartialMetrics {
            healthy: Some(1.0),
            ..Default::default()
        };
        assert!(
            partial.into_backend_metrics().healthy,
            "positive health gauge -> healthy"
        );
    }

    #[test]
    fn health_gauge_zero_means_unhealthy() {
        let partial = PartialMetrics {
            healthy: Some(0.0),
            ..Default::default()
        };
        assert!(
            !partial.into_backend_metrics().healthy,
            "zero health gauge -> unhealthy"
        );
    }

    #[test]
    fn error_rate_1_infers_unhealthy_when_no_health_gauge() {
        let partial = PartialMetrics {
            error_rate: Some(1.0),
            ..Default::default()
        };
        assert!(
            !partial.into_backend_metrics().healthy,
            "error_rate=1.0 must infer unhealthy"
        );
    }

    #[test]
    fn partial_error_rate_infers_healthy() {
        let partial = PartialMetrics {
            error_rate: Some(0.1),
            ..Default::default()
        };
        assert!(
            partial.into_backend_metrics().healthy,
            "error_rate < 1.0 must infer healthy"
        );
    }

    #[test]
    fn health_gauge_takes_precedence_over_error_rate() {
        // healthy=0 (unhealthy gauge) even though error_rate < 1.0 -> unhealthy.
        let partial = PartialMetrics {
            healthy: Some(0.0),
            error_rate: Some(0.1),
            ..Default::default()
        };
        assert!(
            !partial.into_backend_metrics().healthy,
            "explicit health gauge must take precedence over error_rate inference"
        );
    }

    #[test]
    #[expect(clippy::float_cmp, reason = "parsed float literals round-trip exactly")]
    fn full_round_trip_all_signals() {
        let text = "test_queue_depth 0.3\ntest_kv_cache 0.6\ntest_prefix_cache 0.9\n\
                    test_latency_p99_ms 250.0\ntest_error_rate 0.02\ntest_healthy 1\n";
        let names = names_for_all_signals();
        let partial = parse_prometheus_text(text, &names).unwrap();
        let metrics = partial.into_backend_metrics();
        assert_eq!(metrics.queue_depth, 0.3);
        assert_eq!(metrics.kv_cache_utilization, 0.6);
        assert_eq!(metrics.prefix_cache_hit_ratio, 0.9);
        assert_eq!(metrics.latency_p99_ms, 250.0);
        assert_eq!(metrics.error_rate, 0.02);
        assert!(metrics.healthy);
    }

    // -----------------------------------------------------------------------
    // sample_value: pool selector
    // -----------------------------------------------------------------------

    #[test]
    fn sample_value_matches_single_label() {
        assert!(
            sample_value(r#"my_metric{name="pool-a"} 1"#, Some("pool-a")).is_some(),
            "must match exact label"
        );
    }

    #[test]
    fn sample_value_matches_among_multiple_labels() {
        assert!(
            sample_value(r#"my_metric{zone="us",name="pool-a",host="h1"} 1"#, Some("pool-a")).is_some(),
            "must match label among multiple"
        );
    }

    #[test]
    fn sample_value_rejects_wrong_value() {
        assert!(
            sample_value(r#"my_metric{name="pool-b"} 1"#, Some("pool-a")).is_none(),
            "must reject mismatched value"
        );
    }

    #[test]
    fn sample_value_rejects_no_labels() {
        assert!(
            sample_value("my_metric 1", Some("pool-a")).is_none(),
            "must reject when no labels present"
        );
    }

    #[test]
    fn sample_value_rejects_absent_key() {
        assert!(
            sample_value(r#"my_metric{zone="us"} 1"#, Some("pool-a")).is_none(),
            "must reject when label key is absent"
        );
    }

    // -----------------------------------------------------------------------
    // parse_prometheus_text: pool name label selection
    // -----------------------------------------------------------------------

    #[test]
    fn pool_name_selects_matching_labeled_series() {
        let text = r#"# EPP metrics
llm_d_router_epp_average_kv_cache_utilization{name="pool-a"} 0.25
llm_d_router_epp_average_queue_size{name="pool-a"} 3.5
llm_d_router_epp_ready_endpoints{name="pool-a"} 2
"#;
        let names = MetricNames {
            kv_cache_utilization: Some("llm_d_router_epp_average_kv_cache_utilization".to_owned()),
            queue_depth: Some("llm_d_router_epp_average_queue_size".to_owned()),
            healthy: Some("llm_d_router_epp_ready_endpoints".to_owned()),
            pool_name: Some("pool-a".to_owned()),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names).unwrap();
        assert_eq!(result.kv_cache_utilization, Some(0.25), "kv cache must be extracted");
        assert_eq!(result.queue_depth, Some(3.5), "queue size must be extracted");
        assert_eq!(result.healthy, Some(2.0), "ready endpoints must be extracted");
    }

    #[test]
    fn pool_name_rejects_wrong_pool_label() {
        let text = r#"llm_d_router_epp_average_kv_cache_utilization{name="pool-b"} 0.8
"#;
        let names = MetricNames {
            kv_cache_utilization: Some("llm_d_router_epp_average_kv_cache_utilization".to_owned()),
            pool_name: Some("pool-a".to_owned()),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names);
        assert!(result.is_err(), "wrong pool label with configured signal must be Err");
    }

    #[test]
    fn pool_name_rejects_unlabeled_metric() {
        let text = "test_queue_depth 0.5\n";
        let names = MetricNames {
            queue_depth: Some("test_queue_depth".to_owned()),
            pool_name: Some("pool-a".to_owned()),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names);
        assert!(result.is_err(), "unlabeled metric with pool_name must be Err");
    }

    #[test]
    fn pool_name_absent_allows_any_label() {
        let text = r#"test_kv{name="pool-b"} 0.4
"#;
        let names = MetricNames {
            kv_cache_utilization: Some("test_kv".to_owned()),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names).unwrap();
        assert_eq!(
            result.kv_cache_utilization,
            Some(0.4),
            "without pool_name, any labeled series must match"
        );
    }

    #[test]
    fn pool_name_selects_correct_pool_from_multiple() {
        let text = r#"my_metric{name="pool-x"} 0.1
my_metric{name="pool-y"} 0.9
"#;
        let names = MetricNames {
            queue_depth: Some("my_metric".to_owned()),
            pool_name: Some("pool-y".to_owned()),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names).unwrap();
        assert_eq!(
            result.queue_depth,
            Some(0.9),
            "must select pool-y, not first-wins pool-x"
        );
    }

    // -----------------------------------------------------------------------
    // parse_prometheus_text: queue capacity normalisation
    // -----------------------------------------------------------------------

    #[test]
    fn queue_capacity_normalises_raw_value() {
        let text = "test_queue 5.0\n";
        let names = MetricNames {
            queue_depth: Some("test_queue".to_owned()),
            queue_capacity: Some(10.0),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names).unwrap();
        assert_eq!(result.queue_depth, Some(0.5), "raw 5.0 / capacity 10.0 = 0.5");
    }

    #[test]
    fn queue_capacity_clamps_to_one() {
        let text = "test_queue 15.0\n";
        let names = MetricNames {
            queue_depth: Some("test_queue".to_owned()),
            queue_capacity: Some(10.0),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names).unwrap();
        assert_eq!(
            result.queue_depth,
            Some(1.0),
            "raw 15.0 / capacity 10.0 must clamp to 1.0"
        );
    }

    #[test]
    fn queue_capacity_zero_treated_as_absent() {
        let text = "test_queue 5.0\n";
        let names = MetricNames {
            queue_depth: Some("test_queue".to_owned()),
            queue_capacity: Some(0.0),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names).unwrap();
        assert_eq!(
            result.queue_depth,
            Some(5.0),
            "zero capacity must not divide: raw value passes through"
        );
    }

    #[test]
    fn queue_capacity_negative_treated_as_absent() {
        let text = "test_queue 5.0\n";
        let names = MetricNames {
            queue_depth: Some("test_queue".to_owned()),
            queue_capacity: Some(-10.0),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names).unwrap();
        assert_eq!(
            result.queue_depth,
            Some(5.0),
            "negative capacity must not divide: raw value passes through"
        );
    }

    #[test]
    fn queue_capacity_absent_passes_through() {
        let text = "test_queue 0.3\n";
        let names = MetricNames {
            queue_depth: Some("test_queue".to_owned()),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names).unwrap();
        assert_eq!(result.queue_depth, Some(0.3), "no capacity -> raw value passes through");
    }

    #[test]
    fn pool_name_and_queue_capacity_combined() {
        let text = r#"llm_d_router_epp_average_queue_size{name="my-pool"} 4.0
llm_d_router_epp_average_kv_cache_utilization{name="my-pool"} 0.35
"#;
        let names = MetricNames {
            queue_depth: Some("llm_d_router_epp_average_queue_size".to_owned()),
            kv_cache_utilization: Some("llm_d_router_epp_average_kv_cache_utilization".to_owned()),
            pool_name: Some("my-pool".to_owned()),
            queue_capacity: Some(8.0),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names).unwrap();
        assert_eq!(result.queue_depth, Some(0.5), "raw 4.0 / capacity 8.0 = 0.5");
        assert_eq!(
            result.kv_cache_utilization,
            Some(0.35),
            "kv cache passes through unchanged"
        );
    }

    // -----------------------------------------------------------------------
    // parse_prometheus_text: pool name miss detection
    // -----------------------------------------------------------------------

    #[test]
    fn pool_name_miss_returns_error_even_with_unrelated_metric() {
        let text = r#"unrelated_metric{name="pool-a"} 42.0
other_metric{name="pool-a"} 1.0
"#;
        let names = MetricNames {
            kv_cache_utilization: Some("llm_d_router_epp_average_kv_cache_utilization".to_owned()),
            queue_depth: Some("llm_d_router_epp_average_queue_size".to_owned()),
            pool_name: Some("pool-a".to_owned()),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names);
        assert!(
            result.is_err(),
            "unrelated metric with matching pool label must not count as a signal match"
        );
    }

    #[test]
    fn pool_name_miss_no_series_at_all() {
        let text = "";
        let names = MetricNames {
            queue_depth: Some("test_queue".to_owned()),
            pool_name: Some("pool-a".to_owned()),
            ..Default::default()
        };
        let result = parse_prometheus_text(text, &names);
        assert!(result.is_err(), "empty response with pool_name must be Err");
    }
}
