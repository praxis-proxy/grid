//! The parity gate: the Rust demo fleet must answer the API exactly as the Go
//! implementation did, as captured in `tests/fixtures/`.
//!
//! Numbers are compared as `f64` within a relative tolerance, because Go
//! prints `66` where serde prints `66.0` and `math.Sin` may differ from
//! `f64::sin` in the last bit; neither is visible to the frontend. Every key
//! from the Go contract remains checked. Where the old API encoded missing
//! telemetry as zero or a partial total, this gate permits the new `null` only
//! when the response itself shows the corresponding metric is unavailable.

#![expect(clippy::unwrap_used, reason = "tests")]
#![expect(clippy::indexing_slicing, reason = "test assertions on known JSON structure")]

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use axum::{Router, body::Body};
    use fleet_dashboard::{
        api::{Assets, router},
        collector::{Collector, Metrics, Options},
        demo::sites,
        metrics::Source,
        model::{Config, Thresholds},
        queries::QuerySet,
    };
    use http::Request;
    use http_body_util::BodyExt as _;
    use serde_json::Value;
    use time::macros::datetime;
    use tokio::sync::watch;
    use tower::ServiceExt as _;

    /// The instant the Go fixtures were captured at.
    const CAPTURED_AT: time::OffsetDateTime = datetime!(2026-01-01 00:00:00 UTC);

    #[tokio::test]
    async fn config_matches_the_go_fixture() {
        let app = demo_app().await;
        let mut actual = get(&app, "/api/v1/config").await;
        let mut expected = fixture("config.json");
        actual["version"] = Value::Null;
        expected["version"] = Value::Null;
        assert_go_fields(&actual, &expected, "$");
    }

    #[tokio::test]
    async fn fleet_matches_the_go_fixture() {
        let app = demo_app().await;
        assert_go_fields(&get(&app, "/api/v1/fleet").await, &fixture("fleet.json"), "$");
    }

    #[tokio::test]
    async fn site_details_match_the_go_fixtures() {
        let app = demo_app().await;
        assert_go_fields(
            &get(&app, "/api/v1/sites/frankfurt").await,
            &fixture("site-frankfurt.json"),
            "$",
        );
        assert_go_fields(
            &get(&app, "/api/v1/sites/singapore").await,
            &fixture("site-singapore.json"),
            "$",
        );
    }

    #[tokio::test]
    async fn the_one_hour_series_matches_the_go_fixture() {
        let app = demo_app().await;
        assert_go_fields(
            &get(&app, "/api/v1/series?range=1h").await,
            &fixture("series-1h.json"),
            "$",
        );
    }

    // ---------------------------------------------------------------------------
    // Test Utilities
    // ---------------------------------------------------------------------------

    /// The demo fleet polled once at the capture instant, behind the router.
    async fn demo_app() -> Router {
        let (_sender, receiver) = watch::channel(Arc::new(sites()));
        let collector = Arc::new(Collector::new(Options {
            sites: receiver,
            source: Source::Demo,
            queries: QuerySet::defaults().unwrap(),
            thresholds: fleet_dashboard::queries::Thresholds::default(),
            sample_stale_after_seconds: 45,
            hub: None,
            interval: Duration::from_secs(15),
            site_timeout: Duration::from_secs(8),
            metrics: Arc::new(Metrics::new().unwrap()),
            clock: Arc::new(|| CAPTURED_AT),
        }));
        collector.poll().await;
        router(
            collector,
            api_config(),
            Assets::new(&[("index.html", b"<html></html>")]),
            watch::channel(false).1,
        )
    }

    /// The config the Go capture ran with; its version is masked in the test.
    fn api_config() -> Config {
        Config {
            hub: None,
            poll_interval_seconds: 15,
            sample_stale_after_seconds: 45,
            metrics_mode: "demo".to_owned(),
            demo: true,
            version: "test".to_owned(),
            thresholds: Thresholds {
                gpu_util_warn: 90.0,
                queue_warn: 50.0,
                latency_warn_ms: 5000.0,
            },
            user: None,
        }
    }

    fn fixture(name: &str) -> Value {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/");
        serde_json::from_str(&std::fs::read_to_string(format!("{path}{name}")).unwrap()).unwrap()
    }

    async fn get(app: &Router, uri: &str) -> Value {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{uri}");
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()
    }

    /// Checks every expected Go-contract field, tolerating numbers; `path` names the mismatch.
    fn assert_go_fields(actual: &Value, expected: &Value, path: &str) {
        let permitted_nulls = changed_missing_value_paths(actual, expected, path);
        assert_go_fields_inner(actual, expected, path, &permitted_nulls);
    }

    /// Finds old zero/partial values that now correctly serialize as unknown.
    fn changed_missing_value_paths(actual: &Value, expected: &Value, path: &str) -> std::collections::BTreeSet<String> {
        let mut paths = std::collections::BTreeSet::new();
        if let (Some(sites), Some(expected_sites)) = (
            actual.get("sites").and_then(Value::as_array),
            expected.get("sites").and_then(Value::as_array),
        ) {
            for (index, site) in sites.iter().enumerate() {
                let unavailable = site.get("metricsReachable") == Some(&Value::Bool(false));
                let total_is_missing = site.get("gpus").and_then(|gpus| gpus.get("total")) == Some(&Value::Null);
                let expected_total_is_numeric = expected_sites
                    .get(index)
                    .and_then(|expected_site| expected_site.get("gpus"))
                    .and_then(|gpus| gpus.get("total"))
                    .is_some_and(Value::is_number);
                if unavailable && total_is_missing && expected_total_is_numeric {
                    paths.insert(format!("{path}.sites[{index}].gpus.total"));
                }
            }

            let any_missing = |field: &str| sites.iter().any(|site| site.get(field).is_none_or(Value::is_null));
            let any_unreported = |field: &str| sites.iter().any(|site| site.get(field) == Some(&Value::Bool(false)));
            let summary = actual.get("summary").unwrap_or(&Value::Null);
            let expected_summary = expected.get("summary").unwrap_or(&Value::Null);
            let summary_rules = [
                (
                    "gpuTotal",
                    sites.iter().any(|site| {
                        site.get("gpus")
                            .and_then(|gpus| gpus.get("total"))
                            .is_none_or(Value::is_null)
                    }),
                ),
                (
                    "gpuUtilPct",
                    sites.iter().any(|site| {
                        let total = site.get("gpus").and_then(|gpus| gpus.get("total"));
                        let util = site.get("gpus").and_then(|gpus| gpus.get("utilPct"));
                        total.is_none_or(Value::is_null)
                            || (total.and_then(Value::as_f64).unwrap_or_default() > 0.0
                                && util.is_none_or(Value::is_null))
                    }),
                ),
                ("tokensPerSec", any_missing("tokensPerSec")),
                ("rps", any_missing("rps")),
                ("activeModels", any_unreported("modelsReported")),
                ("activeTenants", any_unreported("tenantsReported")),
            ];
            for (field, incomplete) in summary_rules {
                if incomplete
                    && summary.get(field) == Some(&Value::Null)
                    && expected_summary.get(field).is_some_and(Value::is_number)
                {
                    paths.insert(format!("{path}.summary.{field}"));
                }
            }
        } else if actual.get("metricsReachable") == Some(&Value::Bool(false))
            && actual.get("gpus").and_then(|gpus| gpus.get("total")) == Some(&Value::Null)
            && expected
                .get("gpus")
                .and_then(|gpus| gpus.get("total"))
                .is_some_and(Value::is_number)
        {
            paths.insert(format!("{path}.gpus.total"));
        }
        paths
    }

    fn assert_go_fields_inner(
        actual: &Value,
        expected: &Value,
        path: &str,
        permitted_nulls: &std::collections::BTreeSet<String>,
    ) {
        match (actual, expected) {
            (Value::Object(actual_fields), Value::Object(expected_fields)) => {
                for (key, expected_value) in expected_fields {
                    assert!(
                        actual_fields.contains_key(key),
                        "{path}.{key}: expected field is absent"
                    );
                    if let Some(actual_value) = actual_fields.get(key) {
                        assert_go_fields_inner(actual_value, expected_value, &format!("{path}.{key}"), permitted_nulls);
                    }
                }
            },
            (Value::Array(left), Value::Array(right)) => {
                assert_eq!(left.len(), right.len(), "{path}: array lengths differ");
                for (index, (value, want)) in left.iter().zip(right).enumerate() {
                    assert_go_fields_inner(value, want, &format!("{path}[{index}]"), permitted_nulls);
                }
            },
            (Value::Number(left), Value::Number(right)) => {
                let (left, right) = (left.as_f64().unwrap(), right.as_f64().unwrap());
                let scale = left.abs().max(right.abs()).max(1.0);
                assert!((left - right).abs() <= scale * 1e-9, "{path}: {left} != {right}");
            },
            (Value::Null, Value::Number(_)) if permitted_nulls.contains(path) => {},
            _ => assert_eq!(actual, expected, "{path}"),
        }
    }
}
