//! Sample/frame parsing, observation types, and attribution.

use std::{
    collections::{BTreeMap, HashMap},
    time::{Duration, SystemTime},
};

pub use grid_signals::exposition::{PROVIDER_LABEL, SITE_LABEL};

use super::{
    admission::{PEER_SIGNAL_NAMES, in_range},
    render::complete_batch,
};

/// Whether a metric name is one component of a histogram or summary.
fn is_aggregate_part(metric: &str) -> bool {
    metric.ends_with("_bucket") || metric.ends_with("_sum") || metric.ends_with("_count")
}

/// One parsed sample, owned so labels can be attributed and ordering is stable.
///
/// Labels are a `BTreeMap` so two renders of the same sample are byte-identical.
#[derive(Clone, Debug, PartialEq)]
pub struct Observation {
    /// Metric name.
    pub metric: String,
    /// Labels, including any this site attributed.
    pub labels: BTreeMap<String, String>,
    /// Reported value.
    pub value: f64,
    /// The per-sample exposition timestamp as parsed, epoch milliseconds.
    ///
    /// Read once, to derive a relayed sample's [`age`], and never rendered:
    /// every stamp this site serves is written at render.
    ///
    /// [`age`]: Self::age
    pub timestamp_ms: Option<i64>,
    /// How old the sample already was when this site collected it.
    ///
    /// Zero for a locally scraped sample. On a relayed peer sample, the peer's
    /// `Date` minus the sample's own stamp, both read on the peer's clock. A
    /// render stamps the sample at its own wall reading less this age and the
    /// time held since, so a step of this site's wall clock never lands in a
    /// stored stamp.
    pub age: Duration,
}

/// The label the EPP puts the pool on.
pub(crate) const POOL_LABEL: &str = "inference_pool";

/// Whether `o` belongs to `pool`. An unlabeled series never does.
///
/// Strict on purpose: on an EPP serving more than one pool, a series carrying no
/// `inference_pool` label is the total across pools. Counting it would overstate one
/// pool's readiness and, by inflating the wait subtracted from TTFT, understate its
/// prefill. Both errors flatter the provider, so the unlabeled series is left out and
/// the caller sees the series as absent.
pub(crate) fn in_pool(o: &Observation, pool: Option<&str>) -> bool {
    pool.is_none_or(|pool| o.labels.get(POOL_LABEL).is_some_and(|p| p == pool))
}

/// Parse an exposition response into observations.
///
/// Malformed revision metadata rejects payload while preserving independently
/// valid ordering fences.
#[must_use]
pub fn parse(text: &str) -> Vec<Observation> {
    parse_peer_frame(text).0
}

/// Parse peer rows together with whether their revision framing was malformed.
///
/// A malformed frame can retain trusted invalidations for standalone callers of
/// [`parse`], but must not replace an atomically paired provider catalog and signal
/// snapshot. Genuine empty frames and valid zero-sample fences are not malformed.
#[must_use]
pub fn parse_peer_frame(text: &str) -> (Vec<Observation>, bool) {
    let now = SystemTime::now();
    if text.lines().any(|line| {
        split_metric_name(line.trim()).is_some_and(|(name, _)| name == grid_signals::revision::METRIC)
            && grid_signals::exposition::parse(line)
                .and_then(|metric| grid_signals::revision::parse(&metric))
                .filter(|revision| grid_signals::revision::valid_epoch(revision.publisher_epoch, now))
                .is_none()
    }) {
        return (revision_fences(text, now), true);
    }
    let observations: Vec<_> = parse_scrape(text)
        .into_iter()
        .filter_map(|(o, republishable)| republishable.then_some(o))
        .collect();
    let mut raw_revisions = 0_usize;
    let malformed_sample = text
        .lines()
        .filter(|line| {
            let line = line.trim();
            !line.is_empty() && !line.starts_with('#')
        })
        .any(|line| {
            let Some(row) = parse_sample(line) else { return true };
            if row.metric == grid_signals::revision::METRIC {
                raw_revisions = raw_revisions.saturating_add(1);
            }
            PEER_SIGNAL_NAMES.contains(&row.metric.as_str()) && !in_range(&row)
        });
    let retained_revisions = observations
        .iter()
        .filter(|row| row.metric == grid_signals::revision::METRIC)
        .count();
    let (observations, malformed_batch) = retain_complete_batches_checked(observations);
    (
        observations,
        malformed_sample || malformed_batch || raw_revisions != retained_revisions,
    )
}

/// Retain unique, strictly valid metadata as invalidations after a framing failure.
fn revision_fences(text: &str, now: SystemTime) -> Vec<Observation> {
    let mut groups = BTreeMap::new();
    for line in text
        .lines()
        .filter(|line| split_metric_name(line.trim()).is_some_and(|(name, _)| name == grid_signals::revision::METRIC))
    {
        let Some(observation) = parse_sample(line) else {
            continue;
        };
        let key = (
            observation.labels.get(SITE_LABEL).cloned(),
            observation.labels.get(PROVIDER_LABEL).cloned(),
        );
        let fence = grid_signals::exposition::parse(line)
            .and_then(|metric| grid_signals::revision::parse(&metric))
            .filter(|revision| grid_signals::revision::valid_epoch(revision.publisher_epoch, now))
            .map(|_| invalidation(&observation));
        groups.entry(key).and_modify(|entry| *entry = None).or_insert(fence);
    }
    groups.into_values().flatten().collect()
}

/// Refuse incomplete revision groups before timestamp-to-age conversion loses information.
pub(super) fn retain_complete_batches(observations: Vec<Observation>) -> Vec<Observation> {
    retain_complete_batches_checked(observations).0
}

/// Preserve revision validation status before malformed groups become fences or disappear.
pub(super) fn retain_complete_batches_checked(observations: Vec<Observation>) -> (Vec<Observation>, bool) {
    if !observations
        .iter()
        .any(|sample| sample.metric == grid_signals::revision::METRIC)
    {
        return (observations, false);
    }
    let mut malformed = false;
    let mut groups = BTreeMap::<_, Vec<Observation>>::new();
    for observation in observations {
        let key = (
            observation.labels.get(SITE_LABEL).cloned(),
            observation.labels.get(PROVIDER_LABEL).cloned(),
        );
        groups.entry(key).or_default().push(observation);
    }
    let kept = groups
        .into_values()
        .flat_map(|group| {
            let metadata: Vec<_> = group
                .iter()
                .filter(|sample| sample.metric == grid_signals::revision::METRIC)
                .collect();
            match metadata.as_slice() {
                [] => group,
                [metadata] if complete_batch(&group.iter().collect::<Vec<_>>(), metadata) => group,
                [metadata] => {
                    malformed = true;
                    vec![invalidation(metadata)]
                },
                _ => {
                    malformed = true;
                    Vec::new()
                },
            }
        })
        .collect();
    (kept, malformed)
}

/// Preserve a trustworthy revision fence without qualifying unusable payload.
pub(super) fn invalidation(metadata: &Observation) -> Observation {
    let mut metadata = metadata.clone();
    metadata
        .labels
        .insert(grid_signals::revision::SAMPLES_LABEL.to_owned(), "0".to_owned());
    metadata
}

/// Parse a scrape this site made itself: every finite sample, each paired with whether
/// [`parse`] would keep it for republishing.
///
/// Counters and histogram parts stay, for this site's own latency and error windows.
#[must_use]
pub(crate) fn parse_scrape(text: &str) -> Vec<(Observation, bool)> {
    // Types first: a declaration may follow its samples, and reading in one
    // pass would admit a counter that had not been typed yet.
    let types: HashMap<&str, &str> = text
        .lines()
        .filter_map(|l| l.strip_prefix('#'))
        .filter_map(|rest| {
            let mut field = rest.split_whitespace();
            (field.next() == Some("TYPE")).then(|| field.next().zip(field.next()))?
        })
        .collect();

    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(parse_sample)
        .filter(|o| o.value.is_finite())
        .map(|o| {
            // Gauges and untyped only: a relayed counter reports our restarts,
            // and an aggregate we did not observe cannot be recombined. The name
            // check catches aggregates that arrive untyped.
            let republishable = matches!(types.get(o.metric.as_str()), None | Some(&("gauge" | "untyped")))
                && !is_aggregate_part(&o.metric);
            (o, republishable)
        })
        .collect()
}

/// Parse one sample line: `name{label="v",...} value [timestamp]`.
///
/// Hand-written because common parsers match the name with `\w+` (excluding the
/// colon in every vLLM metric) and delimit labels with `[^}]+` (stopping at a
/// brace inside a quoted value); both drop the line silently.
fn parse_sample(line: &str) -> Option<Observation> {
    let line = line.trim();
    let (metric, rest) = split_metric_name(line)?;
    let (labels, rest) = if rest.starts_with('{') {
        parse_labels(rest)?
    } else {
        (BTreeMap::new(), rest)
    };
    let mut fields = rest.split_whitespace();
    let value = fields.next()?.parse().ok()?;
    // A Prometheus line may carry a trailing millisecond timestamp. Keep it (the
    // peer poller reads it to preserve age), and tolerate a bad one as absent.
    let timestamp_ms = fields.next().and_then(|field| field.parse::<i64>().ok());
    Some(Observation {
        metric: metric.to_owned(),
        labels,
        value,
        timestamp_ms,
        age: Duration::ZERO,
    })
}

/// Split a leading metric name from the rest of the line.
fn split_metric_name(line: &str) -> Option<(&str, &str)> {
    let end = line
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
        .unwrap_or(line.len());
    let (name, rest) = line.split_at(end);
    let first = name.chars().next()?;
    (first.is_ascii_alphabetic() || first == '_' || first == ':').then_some((name, rest))
}

/// Parse a `{...}` label set, returning it and what follows the closing brace.
fn parse_labels(rest: &str) -> Option<(BTreeMap<String, String>, &str)> {
    let mut labels = BTreeMap::new();
    let mut s = rest.strip_prefix('{')?;
    loop {
        s = s.trim_start();
        if let Some(tail) = s.strip_prefix('}') {
            return Some((labels, tail));
        }
        let (name, tail) = split_label_name(s)?;
        let tail = tail.trim_start().strip_prefix('=')?.trim_start();
        let (value, tail) = parse_label_value(tail)?;
        labels.insert(name.to_owned(), value);
        s = tail.trim_start();
        s = s.strip_prefix(',').unwrap_or(s);
    }
}

/// Split a leading label name.
fn split_label_name(s: &str) -> Option<(&str, &str)> {
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(s.len());
    (end > 0).then(|| s.split_at(end))
}

/// Parse a quoted label value, honouring the three escapes the format defines.
fn parse_label_value(s: &str) -> Option<(String, &str)> {
    let mut rest = s.strip_prefix('"')?.chars();
    let mut value = String::new();
    loop {
        match rest.next()? {
            '"' => return Some((value, rest.as_str())),
            '\\' => value.push(match rest.next()? {
                'n' => '\n',
                other => other,
            }),
            c => value.push(c),
        }
    }
}

/// Attach the labels this site is authoritative for, preserving a provider's
/// own value under an `exported_` name. Works on parsed labels so a duplicate
/// label, which a scraper would reject, cannot be emitted.
#[must_use]
pub fn attribute(observations: Vec<Observation>, site: &str, provider: &str) -> Vec<Observation> {
    observations
        .into_iter()
        .map(|mut o| {
            for (key, value) in [(SITE_LABEL, site), (PROVIDER_LABEL, provider)] {
                if let Some(theirs) = o.labels.remove(key) {
                    o.labels.insert(format!("exported_{key}"), theirs);
                }
                o.labels.insert(key.to_owned(), value.to_owned());
            }
            o
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signals::test_support::*;

    #[test]
    fn an_unlabeled_series_belongs_to_no_named_pool() {
        let labelled = |labels: &[(&str, &str)]| Observation {
            metric: "llm_d_epp_flow_control_queue_size".to_owned(),
            labels: labels.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect(),
            value: 1.0,
            timestamp_ms: None,
            age: Duration::ZERO,
        };
        assert!(
            !in_pool(&labelled(&[]), Some("qwen3")),
            "no pool label on a multi-pool EPP is the total across pools, not this pool's"
        );
        assert!(
            !in_pool(&labelled(&[(POOL_LABEL, "other")]), Some("qwen3")),
            "another pool"
        );
        assert!(in_pool(&labelled(&[(POOL_LABEL, "qwen3")]), Some("qwen3")), "this pool");
        assert!(
            in_pool(&labelled(&[]), None),
            "with no pool named, an unlabeled series is all there is"
        );
    }

    #[test]
    fn a_colon_in_a_metric_name_is_a_name_not_a_delimiter() {
        // Every vLLM metric is named this way. The obvious parser crates match
        // the name with \w+, drop the whole line, and report a short scrape.
        let o = parse("vllm:num_requests_waiting{model=\"a\"} 7");
        let first = o.first().expect("colon-named metric must survive");
        assert_eq!(first.metric, "vllm:num_requests_waiting");
        assert_eq!(first.labels.get("model").map(String::as_str), Some("a"));
        assert!((first.value - 7.0).abs() < f64::EPSILON);
    }

    #[test]
    fn a_brace_inside_a_label_value_does_not_end_the_label_set() {
        let o = parse(r#"m{note="has } brace",k="v"} 3"#);
        let first = o.first().expect("line must parse");
        assert_eq!(first.labels.get("note").map(String::as_str), Some("has } brace"));
        assert_eq!(first.labels.get("k").map(String::as_str), Some("v"));
    }

    #[test]
    fn an_escaped_quote_stays_inside_the_value() {
        let o = parse(r#"m{a="say \"hi\"",b="c"} 1"#);
        let first = o.first().expect("line must parse");
        assert_eq!(first.labels.get("a").map(String::as_str), Some(r#"say "hi""#));
        assert_eq!(first.labels.get("b").map(String::as_str), Some("c"));
    }

    #[test]
    fn a_type_declared_after_its_samples_still_applies() {
        // Reading in one pass would admit this counter.
        let o = parse("c_total 5\n# TYPE c_total counter\n");
        assert!(o.is_empty(), "late TYPE must still drop the counter: {o:?}");
    }

    #[test]
    fn a_trailing_timestamp_is_kept_and_not_read_as_the_value() {
        let o = parse("m{a=\"b\"} 2 1700000000000");
        let first = o.first().expect("line must parse");
        assert!((first.value - 2.0).abs() < f64::EPSILON, "value, not timestamp");
        assert_eq!(
            first.timestamp_ms,
            Some(1_700_000_000_000),
            "the trailing timestamp is kept"
        );

        let none = parse("m{a=\"b\"} 2");
        assert_eq!(
            none.first().expect("line must parse").timestamp_ms,
            None,
            "no timestamp is None"
        );
    }

    #[test]
    fn peer_frame_validation_distinguishes_malformed_empty_and_valid_fences() {
        let valid = revision_text();
        let metadata = valid.lines().next().expect("metadata").to_owned();
        for text in [
            format!("{valid}{metadata}\n"),
            "not a sample".to_owned(),
            "llm_d_epp_average_queue_size{grid_site=\"peer\",grid_provider=\"pool\"} NaN".to_owned(),
            "llm_d_epp_average_queue_size{grid_site=\"peer\",grid_provider=\"pool\"} -1".to_owned(),
            "llm_d_epp_average_kv_cache_utilization{grid_site=\"peer\",grid_provider=\"pool\"} 2".to_owned(),
            format!("# TYPE {} counter\n{metadata}\n", grid_signals::revision::METRIC),
            valid.replace("batch_samples=\"2\"", "batch_samples=\"3\""),
            valid.replace("publisher_epoch=\"1\"", "publisher_epoch=\"0\""),
        ] {
            assert!(parse_peer_frame(&text).1, "malformed framing cannot look empty");
        }
        for text in [
            String::new(),
            "# intentionally empty\n".to_owned(),
            valid,
            metadata.replace("batch_samples=\"2\"", "batch_samples=\"0\""),
        ] {
            assert!(!parse_peer_frame(&text).1, "empty frames and fences are valid");
        }
        let (rows, malformed) = parse_peer_frame("# TYPE requests_total counter\nrequests_total 1\n");
        assert!(rows.is_empty(), "intentional metric filtering is not malformed framing");
        assert!(!malformed);
    }

    #[test]
    fn incomplete_conflicting_and_malformed_revision_batches_are_refused() {
        let valid = revision_text();
        assert_eq!(parse(&valid).len(), 3);
        for invalid in [
            valid.replace("provider_uid=\"u1\"", "provider_uid=\"u1\",provider_uid=\"u2\""),
            valid.replace("publisher_epoch=\"1\"", "publisher_epoch=\"0\""),
            format!("{valid}{}\n", valid.lines().next().expect("metadata")),
            format!("{valid}{}", valid.replace(" 7 2000", " 0 2000")),
            format!("{}{valid}", valid.replace(" 7 2000", " 0 2000")),
        ] {
            assert!(
                parse(&invalid).is_empty(),
                "an invalid batch must never be relayed: {invalid}"
            );
        }
    }

    #[test]
    fn future_publisher_epochs_are_never_relayed_as_payload_or_fences() {
        assert_eq!(
            grid_signals::revision::MAX_PUBLISHER_EPOCH_SKEW,
            swim::identity::MAX_LEASE_SKEW,
            "signals and SWIM enforce the same reservation bound"
        );
        let future = revision_text().replace("publisher_epoch=\"1\"", &format!("publisher_epoch=\"{}\"", u64::MAX));
        for invalid in [
            future.clone(),
            future.replace("batch_samples=\"2\"", "batch_samples=\"3\""),
            format!("{future}\nmalformed"),
            future.replace(" 2 2000", " 2 99999999"),
        ] {
            for date in [None, Some(UNIX_EPOCH + Duration::from_secs(20_000_000_000))] {
                let (rows, _) = reexpress_peer_ages(parse(&invalid), date, "east");
                assert!(
                    rows.is_empty(),
                    "future epochs cannot survive as invalidations, even with a missing or forged Date"
                );
            }
        }
        assert_eq!(parse(&revision_text()).len(), 3, "ordinary revisions still relay");
    }

    #[test]
    fn incomplete_payload_retains_only_its_revision_fence() {
        let valid = revision_text();
        for incomplete in [
            valid.replace("batch_samples=\"2\"", "batch_samples=\"3\""),
            valid.replace(" 2 2000", " 2 1999"),
            valid.replace(" 2 2000", " 2"),
        ] {
            let rows = parse(&incomplete);
            assert_eq!(
                rows.len(),
                1,
                "valid metadata survives unusable payload as an invalidation"
            );
            assert_eq!(
                rows.first()
                    .and_then(|row| row.labels.get(grid_signals::revision::SAMPLES_LABEL))
                    .map(String::as_str),
                Some("0")
            );
        }
    }

    #[test]
    fn comments_and_types_are_not_samples() {
        assert_eq!(scraped().len(), 1, "one sample, no comment lines");
    }

    #[test]
    fn a_peer_need_not_label_its_own_output() {
        // Through the real parse path: exposition text with no grid_site, which
        // today is dropped outright, so this is the contract statement that the
        // connection and not the body decides ownership.
        let observations = parse(&format!(r#"{QUEUE}{{name="pool-a"}} 3"#));

        let out = stamp_origin(observations, "east");

        let o = out.first().expect("the sample should survive without a site label");
        assert_eq!(
            o.labels.get(SITE_LABEL).map(String::as_str),
            Some("east"),
            "the dialed peer owns it"
        );
        assert_eq!(
            o.labels.get("name").map(String::as_str),
            Some("pool-a"),
            "unrelated labels survive"
        );
    }

    #[test]
    fn a_provider_cannot_set_the_labels_this_site_attributes() {
        let observations = parse(&format!(r#"{QUEUE}{{grid_site="evil",name="pool-a"}} 3"#));
        let out = attribute(observations, "east", "pool-a");
        let o = out.first().expect("one observation");
        assert_eq!(
            o.labels.get(SITE_LABEL).map(String::as_str),
            Some("east"),
            "this site decides"
        );
        assert_eq!(
            o.labels.get("exported_grid_site").map(String::as_str),
            Some("evil"),
            "the provider's value is kept under an exported name"
        );
        assert_eq!(
            o.labels.get("name").map(String::as_str),
            Some("pool-a"),
            "unrelated labels survive"
        );
    }

    #[test]
    fn a_label_value_containing_a_space_survives_a_round_trip() {
        let out = attribute(parse(r#"queue{path="/a b"} 3"#), "east", "p");
        let mut line = String::new();
        render_sample(&mut line, out.first().expect("one"), 1_700_000_000_000);
        assert!(line.contains(r#"path="/a b""#), "the space is preserved: {line}");
        // The consumer splits the timestamp off the end, then the value, so a
        // space inside a label must not shift either token.
        let (head, timestamp) = line.rsplit_once(' ').expect("timestamp token");
        let (_, value) = head.rsplit_once(' ').expect("value token");
        assert_eq!(timestamp, "1700000000000", "timestamp is the last token: {line}");
        assert_eq!(value, "3", "value is the token before it: {line}");
    }

    #[test]
    fn aggregates_are_not_republished() {
        // Type declared after the samples, which is how a naive exporter emits
        // it and how the parser is forced to treat them as untyped.
        let text = "h_bucket{le=\"1\"} 1\nh_sum 2\nh_count 1\nq 4\n";
        let names: Vec<String> = parse(text).into_iter().map(|o| o.metric).collect();
        assert_eq!(names, vec!["q".to_owned()], "only the plain gauge survives: {names:?}");
    }
}
