//! Exposition rendering, batching, and relay ages.

use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use super::{
    PROVIDER_LABEL, SITE_LABEL,
    admission::{PEER_SIGNAL_NAMES, PeerSignalRefusal},
    parse::{Observation, invalidation, retain_complete_batches},
};

/// The most a bounded render returns, three quarters of the gateway's 1 MiB read ceiling.
pub const MAX_RELAY_BYTES: usize = 768 * 1024;

/// Rows one provider batch may contribute to a bounded render, including revision metadata.
///
/// The publisher accepts at most [`grid_signals::revision::MAX_BATCH_SAMPLES`] metric rows;
/// one more row carries the revision that binds them. Applying this 4096-row bound per
/// provider keeps a large site from losing every provider after the aggregate row cap.
pub const MAX_RENDER_LINES_PER_PROVIDER_BATCH: usize = grid_signals::revision::MAX_BATCH_SAMPLES + 1;

/// A bounded render and what it left out.
#[derive(Debug, Default)]
pub struct Rendered {
    /// Exposition text, whole lines only.
    pub body: String,
    /// Age of the oldest sample emitted.
    pub oldest: Duration,
    /// Store targets from which every byte-over-budget provider batch was omitted.
    pub targets_dropped: usize,
    /// Rows omitted because a provider batch exceeded its row bound.
    pub lines_cut: usize,
    /// Provider batches omitted because their selected rows exceed the per-batch row bound.
    pub providers_omitted_by_rows: usize,
    /// Provider batches omitted because they exceed the remaining response byte budget.
    pub providers_omitted_by_bytes: usize,
    /// Provider batches refused because their revision metadata did not bind a complete batch.
    pub invalid_batches: usize,
}

impl Rendered {
    /// Whether capacity bounds omitted any otherwise renderable provider batch.
    #[must_use]
    pub const fn exceeded_capacity(&self) -> bool {
        self.providers_omitted_by_rows > 0 || self.providers_omitted_by_bytes > 0
    }
}

/// The latest outcome of the local Gateway's process-wide signals relay.
///
/// The HTTP handler records the result after constructing the response. The
/// `GridNetwork` reconciler consumes this snapshot and writes a condition only
/// when it changes; serving a request never writes Kubernetes status.
#[derive(Clone, Debug, Default)]
pub struct RelayCapacity(Arc<std::sync::atomic::AtomicU8>);

impl RelayCapacity {
    /// Record whether a completed relay omitted provider batches or poll-round rows for capacity.
    pub fn observe(&self, site: &Rendered, peers: &Rendered, poll_rounds_omitted: usize) {
        use std::sync::atomic::Ordering;

        let observed = if site.exceeded_capacity() || peers.exceeded_capacity() || poll_rounds_omitted > 0 {
            2
        } else {
            1
        };
        self.0.store(observed, Ordering::Relaxed);
    }

    /// Whether a completed relay has been observed and whether it exceeded capacity.
    #[must_use]
    pub fn exceeded(&self) -> Option<bool> {
        use std::sync::atomic::Ordering;

        match self.0.load(Ordering::Relaxed) {
            1 => Some(false),
            2 => Some(true),
            _ => None,
        }
    }
}

/// Whether `metric` is one of the series a gateway routes on.
#[must_use]
pub fn is_peer_signal(metric: &str) -> bool {
    PEER_SIGNAL_NAMES.contains(&metric)
}

/// Render one contract block under the caller's remaining byte budget.
pub(super) fn render_contract_block(
    samples: &[Observation],
    collect: &[String],
    held_for: Duration,
    wall: SystemTime,
    budget: usize,
) -> (String, Duration, RenderLoss) {
    render_batches(
        samples,
        RenderContext {
            collect,
            held_for,
            wall,
            bounded: true,
            budget,
        },
    )
}

/// Counts of complete provider batches omitted by a bounded render.
#[derive(Debug, Default)]
pub(super) struct RenderLoss {
    /// Rows omitted with batches that exceed the per-batch row bound.
    pub(super) lines_cut: usize,
    /// Provider batches omitted because they exceed the per-batch row bound.
    pub(super) providers_omitted_by_rows: usize,
    /// Provider batches omitted because they exceed the remaining byte budget.
    pub(super) providers_omitted_by_bytes: usize,
    /// Provider batches with invalid revision metadata.
    pub(super) invalid_batches: usize,
}

/// Values shared while one set of provider batches is sized and rendered.
#[derive(Clone, Copy)]
pub(super) struct RenderContext<'collect> {
    /// Requested metric names.
    pub(super) collect: &'collect [String],
    /// Age held since the original scrape.
    pub(super) held_for: Duration,
    /// Wall reading used for output stamps.
    pub(super) wall: SystemTime,
    /// Whether contract filtering and per-batch bounds apply.
    pub(super) bounded: bool,
    /// Remaining response bytes for this render.
    pub(super) budget: usize,
}

/// Byte-bound result for one complete provider batch.
pub(super) enum ProviderBatchCapacity {
    /// This render does not impose a per-batch byte bound.
    Unbounded,
    /// The rendered batch fits in the remaining budget.
    Fits(usize),
    /// The rendered batch exceeds the remaining budget.
    Exceeds,
}

/// Render complete provider batches, retaining metadata through metric selection.
pub(super) fn render_batches(samples: &[Observation], context: RenderContext<'_>) -> (String, Duration, RenderLoss) {
    let mut groups = BTreeMap::<_, Vec<&Observation>>::new();
    for sample in samples {
        let key = (sample.labels.get(SITE_LABEL), sample.labels.get(PROVIDER_LABEL));
        groups.entry(key).or_default().push(sample);
    }
    let mut block = String::new();
    let mut oldest = Duration::ZERO;
    let mut loss = RenderLoss::default();
    for group in groups.values() {
        let metadata = group
            .iter()
            .find(|sample| sample.metric == grid_signals::revision::METRIC)
            .copied();
        if let Some(metadata) = metadata
            && !complete_batch(group, metadata)
        {
            loss.invalid_batches = loss.invalid_batches.saturating_add(1);
            continue;
        }
        let selected_count = group
            .iter()
            .filter(|sample| selected_for_render(sample, context))
            .count();
        let count = selected_count.saturating_add(usize::from(metadata.is_some()));
        if context.bounded && count > MAX_RENDER_LINES_PER_PROVIDER_BATCH {
            loss.lines_cut = loss.lines_cut.saturating_add(count);
            loss.providers_omitted_by_rows = loss.providers_omitted_by_rows.saturating_add(1);
            continue;
        }
        let provider_context = RenderContext {
            budget: context.budget.saturating_sub(block.len()),
            ..context
        };
        let provider_capacity = match provider_batch_capacity(group, metadata, provider_context, selected_count) {
            ProviderBatchCapacity::Unbounded => None,
            ProviderBatchCapacity::Fits(capacity) => Some(capacity),
            ProviderBatchCapacity::Exceeds => {
                loss.providers_omitted_by_bytes = loss.providers_omitted_by_bytes.saturating_add(1);
                continue;
            },
        };
        let (provider_block, provider_oldest) =
            render_provider_batch(group, metadata, provider_context, selected_count, provider_capacity);
        if context.bounded
            && (provider_capacity != Some(provider_block.len())
                || block.len().saturating_add(provider_block.len()) > context.budget)
        {
            loss.providers_omitted_by_bytes = loss.providers_omitted_by_bytes.saturating_add(1);
            continue;
        }
        block.push_str(&provider_block);
        oldest = oldest.max(provider_oldest);
    }
    (block, oldest, loss)
}

/// Whether a sample survives this render's metric and collection filters.
pub(super) fn selected_for_render(sample: &Observation, context: RenderContext<'_>) -> bool {
    sample.metric != grid_signals::revision::METRIC
        && (!context.bounded || is_peer_signal(&sample.metric))
        && (context.collect.is_empty() || context.collect.iter().any(|name| name == &sample.metric))
}

/// Measure a batch only when the bounded renderer must enforce the remaining byte budget.
pub(super) fn provider_batch_capacity(
    group: &[&Observation],
    metadata: Option<&Observation>,
    context: RenderContext<'_>,
    selected_count: usize,
) -> ProviderBatchCapacity {
    if !context.bounded {
        return ProviderBatchCapacity::Unbounded;
    }
    match provider_batch_rendered_len(group, metadata, context, selected_count) {
        Some(capacity) => ProviderBatchCapacity::Fits(capacity),
        None => ProviderBatchCapacity::Exceeds,
    }
}

/// Count one complete provider batch without allocating its exposition body.
pub(super) fn provider_batch_rendered_len(
    group: &[&Observation],
    metadata: Option<&Observation>,
    context: RenderContext<'_>,
    selected_count: usize,
) -> Option<usize> {
    let mut length = 0;
    if let Some(metadata) = metadata {
        let samples = selected_count.to_string();
        let age = context.held_for.saturating_add(metadata.age);
        length = rendered_sample_line_len(
            metadata,
            wall_millis(context.wall, age),
            Some((grid_signals::revision::SAMPLES_LABEL, &samples)),
            context.budget,
        )?;
    }
    for sample in group
        .iter()
        .copied()
        .filter(|sample| selected_for_render(sample, context))
    {
        let age = context.held_for.saturating_add(sample.age);
        let line_length = rendered_sample_line_len(
            sample,
            wall_millis(context.wall, age),
            None,
            context.budget.saturating_sub(length),
        )?;
        length = length.checked_add(line_length)?;
    }
    Some(length)
}

/// Render a provider batch only after its bounded size is known to fit.
pub(super) fn render_provider_batch(
    group: &[&Observation],
    metadata: Option<&Observation>,
    context: RenderContext<'_>,
    selected_count: usize,
    capacity: Option<usize>,
) -> (String, Duration) {
    let mut block = capacity.map_or_else(String::new, String::with_capacity);
    let mut oldest = Duration::ZERO;
    if let Some(metadata) = metadata {
        let samples = selected_count.to_string();
        let age = context.held_for.saturating_add(metadata.age);
        render_sample_with_label_override(
            &mut block,
            metadata,
            wall_millis(context.wall, age),
            Some((grid_signals::revision::SAMPLES_LABEL, &samples)),
        );
        block.push('\n');
        oldest = oldest.max(age);
    }
    for sample in group
        .iter()
        .copied()
        .filter(|sample| selected_for_render(sample, context))
    {
        let age = context.held_for.saturating_add(sample.age);
        render_sample(&mut block, sample, wall_millis(context.wall, age));
        block.push('\n');
        oldest = oldest.max(age);
    }
    (block, oldest)
}

/// Whether metadata binds every row in its provider group at the same age.
pub(super) fn complete_batch(group: &[&Observation], metadata: &Observation) -> bool {
    /// The revision parser bounds identity values at this size.
    const MAX_REVISION_LABEL_VALUE_BYTES: usize = 256;
    const REVISION_LABELS: [&str; 6] = [
        SITE_LABEL,
        PROVIDER_LABEL,
        grid_signals::revision::UID_LABEL,
        grid_signals::revision::EPOCH_LABEL,
        grid_signals::revision::SEQUENCE_LABEL,
        grid_signals::revision::SAMPLES_LABEL,
    ];
    if metadata.labels.len() != REVISION_LABELS.len()
        || metadata.labels.iter().any(|(name, value)| {
            !REVISION_LABELS.contains(&name.as_str())
                || value.len() > MAX_REVISION_LABEL_VALUE_BYTES
                || !grid_signals::revision::valid_target(value)
        })
    {
        return false;
    }
    let mut line = String::new();
    render_sample(&mut line, metadata, metadata.timestamp_ms.unwrap_or(1));
    let Some(revision) =
        grid_signals::exposition::parse(&line).and_then(|metric| grid_signals::revision::parse(&metric))
    else {
        return false;
    };
    group
        .iter()
        .filter(|sample| sample.metric == grid_signals::revision::METRIC)
        .count()
        == 1
        && group.len() == revision.batch_samples.saturating_add(1)
        && group
            .iter()
            .all(|sample| sample.timestamp_ms == metadata.timestamp_ms && sample.age == metadata.age)
}

/// Render one observation as an exposition line, stamped with `stamp_ms`.
///
/// The trailing timestamp is load-bearing: a reader takes the sample's age as the
/// response `Date` less it.
pub(super) fn render_sample(out: &mut String, o: &Observation, stamp_ms: i64) {
    render_sample_with_label_override(out, o, stamp_ms, None);
}

/// Render one observation, substituting one already-present label without cloning the sample.
pub(super) fn render_sample_with_label_override(
    out: &mut String,
    o: &Observation,
    stamp_ms: i64,
    label_override: Option<(&str, &str)>,
) {
    // Written into the caller's buffer rather than returned. Building a string
    // per label, collecting them, joining them and then formatting the result
    // allocated once per label plus four more per sample, all of it discarded
    // into a buffer that was going to be grown anyway.
    out.push_str(&o.metric);
    if !o.labels.is_empty() {
        out.push('{');
        for (i, (key, value)) in o.labels.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(key);
            out.push_str("=\"");
            let value = label_override
                .filter(|(name, _)| *name == key.as_str())
                .map_or(value.as_str(), |(_, replacement)| replacement);
            escape_into(out, value);
            out.push('"');
        }
        out.push('}');
    }
    out.push(' ');
    out.push_str(&o.value.to_string());
    out.push(' ');
    out.push_str(&stamp_ms.to_string());
}

/// The exact byte count of one rendered sample line and newline, if it fits `budget`.
pub(super) fn rendered_sample_line_len(
    observation: &Observation,
    stamp_ms: i64,
    label_override: Option<(&str, &str)>,
    budget: usize,
) -> Option<usize> {
    let mut length = 0;
    length = add_rendered_len(length, &observation.metric, budget)?;
    if !observation.labels.is_empty() {
        length = add_rendered_len(length, "{", budget)?;
        for (index, (name, original)) in observation.labels.iter().enumerate() {
            if index > 0 {
                length = add_rendered_len(length, ",", budget)?;
            }
            length = add_rendered_len(length, name, budget)?;
            length = add_rendered_len(length, "=\"", budget)?;
            let value = label_override
                .filter(|(label, _)| *label == name.as_str())
                .map_or(original.as_str(), |(_, replacement)| replacement);
            let escaped_length = escaped_rendered_len(value, budget.saturating_sub(length))?;
            length = length.checked_add(escaped_length)?;
            length = add_rendered_len(length, "\"", budget)?;
        }
        length = add_rendered_len(length, "}", budget)?;
    }
    length = add_rendered_len(length, " ", budget)?;
    length = add_rendered_len(length, &observation.value.to_string(), budget)?;
    length = add_rendered_len(length, " ", budget)?;
    length = add_rendered_len(length, &stamp_ms.to_string(), budget)?;
    length = length.checked_add(1)?;
    (length <= budget).then_some(length)
}

/// Add a known rendered fragment's bytes without exceeding `budget`.
fn add_rendered_len(current: usize, fragment: &str, budget: usize) -> Option<usize> {
    let length = current.checked_add(fragment.len())?;
    (length <= budget).then_some(length)
}

/// Count escaped label bytes, stopping as soon as the result cannot fit `budget`.
fn escaped_rendered_len(value: &str, budget: usize) -> Option<usize> {
    let mut length = 0_usize;
    for character in value.chars() {
        let bytes = if matches!(character, '\\' | '"' | '\n') {
            2
        } else {
            character.len_utf8()
        };
        length = length.checked_add(bytes)?;
        if length > budget {
            return None;
        }
    }
    Some(length)
}

/// Epoch milliseconds for an observation collected `age` ago.
///
/// The consumer reads this against the response `Date`, so both ends of the
/// subtraction come from one reading of this host's clock and no foreign clock
/// is imported.
pub(super) fn wall_millis(now: SystemTime, age: Duration) -> i64 {
    let since_epoch = now
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .saturating_sub(age);
    i64::try_from(since_epoch.as_millis()).unwrap_or(i64::MAX)
}

/// Escape a label value for exposition.
fn escape_into(out: &mut String, value: &str) {
    // Single pass, no intermediate allocation.
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str(r"\n"),
            other => out.push(other),
        }
    }
}

// The relayed-sample age bounds, `RELAY_AGE_TOLERANCE_MS` and `MAX_RELAY_AGE_MS`,
// are `grid-signals`' own, so this hop and the gateway's keep and drop the same ages.
// Older than the one, or further ahead of the peer's `Date` than the other, means the
// peer's clock stepped or the stamp is garbage, so the row is dropped rather than
// refreshed into a value that reads as current.
use grid_signals::{MAX_RELAY_AGE_MS, RELAY_AGE_TOLERANCE_MS};

/// Carry each relayed peer sample's age into [`Observation::age`], dropping and
/// counting as `skew` each row whose age is implausible. Returns the rows kept and
/// how many were dropped.
///
/// Age is the peer's `Date` minus the sample's own timestamp, both on the peer
/// clock so no skew enters. The timestamp is then dropped: a render here stamps
/// the sample from its own clock reading and this age, so no wall time of this
/// site's is stored. A missing `Date` or stamp leaves the row aged from its
/// collection here, never from the peer's absolute clock.
pub(super) fn reexpress_peer_ages(
    observations: Vec<Observation>,
    date: Option<SystemTime>,
    peer: &str,
) -> (Vec<Observation>, usize) {
    let date_ms = date
        .and_then(|when| when.duration_since(UNIX_EPOCH).ok())
        .and_then(|since| i64::try_from(since.as_millis()).ok());
    let undated: std::collections::BTreeSet<_> = observations
        .iter()
        .filter(|observation| date_ms.is_none() && observation.metric == grid_signals::revision::METRIC)
        .filter_map(|observation| observation.labels.get(PROVIDER_LABEL).cloned())
        .collect();
    let mut kept = Vec::with_capacity(observations.len());
    let mut rejected = 0_usize;
    for mut observation in observations {
        if observation
            .labels
            .get(PROVIDER_LABEL)
            .is_some_and(|provider| undated.contains(provider))
        {
            if observation.metric == grid_signals::revision::METRIC {
                let mut metadata = invalidation(&observation);
                metadata.timestamp_ms = None;
                metadata.age = Duration::from_millis(86_400_001);
                kept.push(metadata);
            }
            rejected = rejected.saturating_add(1);
            crate::metrics::record_peer_signal_refused(peer, PeerSignalRefusal::Skew);
            continue;
        }
        let age = match (date_ms, observation.timestamp_ms.take()) {
            (Some(date_ms), Some(stamp_ms)) => relay_age(date_ms, stamp_ms),
            _ => Some(Duration::ZERO),
        };
        if let Some(age) = age {
            observation.age = age;
            kept.push(observation);
        } else {
            if observation.metric == grid_signals::revision::METRIC {
                let mut metadata = invalidation(&observation);
                metadata.age = Duration::from_millis(86_400_001);
                kept.push(metadata);
            }
            crate::metrics::record_peer_signal_refused(peer, PeerSignalRefusal::Skew);
            rejected = rejected.saturating_add(1);
        }
    }
    (retain_complete_batches(kept), rejected)
}

/// The age `stamp_ms` carries against its peer's `date_ms`, `None` when it is
/// implausible. Ahead of the `Date` within [`RELAY_AGE_TOLERANCE_MS`] is now.
pub(super) fn relay_age(date_ms: i64, stamp_ms: i64) -> Option<Duration> {
    let age = date_ms.saturating_sub(stamp_ms);
    (RELAY_AGE_TOLERANCE_MS.saturating_neg()..=MAX_RELAY_AGE_MS)
        .contains(&age)
        .then(|| Duration::from_millis(u64::try_from(age).unwrap_or(0)))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::{collections::BTreeSet as ProviderSet, time::Instant};

    use super::*;
    use crate::signals::test_support::*;

    #[test]
    fn reexpress_peer_ages_keeps_plausible_ages_and_drops_the_rest() {
        let date_ms = 5_000_000_000_000;
        let stamped = |stamp: Option<i64>| Observation {
            timestamp_ms: stamp,
            ..aged(Duration::ZERO)
        };
        let samples = vec![
            stamped(Some(date_ms - 30_000)),
            stamped(Some(date_ms + 1_000)),
            stamped(Some(date_ms + 1_001)),
            stamped(Some(date_ms - MAX_RELAY_AGE_MS)),
            stamped(Some(date_ms - MAX_RELAY_AGE_MS - 1)),
            stamped(None),
        ];
        let date = UNIX_EPOCH + Duration::from_millis(u64::try_from(date_ms).expect("positive"));
        let (kept, rejected) = reexpress_peer_ages(samples, Some(date), "reexpress-bounds");
        assert_eq!(
            kept.iter().map(|o| (o.age, o.timestamp_ms)).collect::<Vec<_>>(),
            [
                (Duration::from_secs(30), None),
                (Duration::ZERO, None),
                (Duration::from_millis(86_400_000), None),
                (Duration::ZERO, None)
            ],
            "30 s and a day keep their age, a second ahead reads as now, no stamp is aged from collection, \
             and no peer stamp is kept to be rendered"
        );
        assert_eq!(rejected, 2, "past a second ahead and past a day old are dropped");
        assert!(
            refused_metric("reexpress-bounds", "skew", 2),
            "each drop is counted as skew"
        );
    }

    #[test]
    fn a_relayed_row_without_a_date_is_aged_from_its_collection() {
        let undated = vec![Observation {
            timestamp_ms: Some(1_000),
            ..aged(Duration::ZERO)
        }];
        let (kept, rejected) = reexpress_peer_ages(undated, None, "undated");
        assert_eq!(
            (kept.first().map(|o| o.age), rejected),
            (Some(Duration::ZERO), 0),
            "without a Date there is no age to carry, and nothing to reject"
        );
    }

    #[test]
    fn the_bounded_render_carries_contract_series_only() {
        let store = SignalStore::new();
        let samples = vec![plain("vendor_private_gauge"), plain("inference_pool_ready_pods")];
        store.refresh(
            BTreeMap::from([("pool-a".to_owned(), samples)]),
            Duration::from_secs(60),
        );
        let rendered = store.render_bounded(None, &[], MAX_RELAY_BYTES, ClockReading::now());
        assert!(rendered.body.contains("inference_pool_ready_pods"), "{}", rendered.body);
        assert!(
            !rendered.body.contains("vendor_private_gauge"),
            "a non-contract series is not relayed"
        );
        let (unrestricted, _) = store.render_unrestricted(None, &[], ClockReading::now());
        assert!(
            unrestricted.contains("vendor_private_gauge"),
            "the unbounded render still has it"
        );
    }

    #[test]
    fn revision_metadata_survives_metric_selection_with_exact_count() {
        let store = SignalStore::new();
        store.refresh(
            BTreeMap::from([("model".to_owned(), parse(&revision_text()))]),
            Duration::from_secs(60),
        );
        let selected = vec!["llm_d_epp_average_queue_size".to_owned()];
        for bounded in [false, true] {
            let body = if bounded {
                store
                    .render_bounded(None, &selected, MAX_RELAY_BYTES, ClockReading::now())
                    .body
            } else {
                store.render_unrestricted(None, &selected, ClockReading::now()).0
            };
            let rows = parse(&body);
            assert_eq!(rows.len(), 2, "one selected gauge and its metadata survive: {body}");
            let metadata = rows
                .iter()
                .find(|row| row.metric == grid_signals::revision::METRIC)
                .expect("metadata");
            assert_eq!(
                metadata
                    .labels
                    .get(grid_signals::revision::SAMPLES_LABEL)
                    .map(String::as_str),
                Some("1")
            );
            assert!(rows.iter().all(|row| row.timestamp_ms == metadata.timestamp_ms));
        }
    }

    #[test]
    fn peer_relay_keeps_revision_batch_timestamps_together() {
        let (aged, rejected) = reexpress_peer_ages(
            parse(&revision_text()),
            Some(UNIX_EPOCH + Duration::from_millis(3000)),
            "east",
        );
        assert_eq!(rejected, 0);
        let (body, _, cut) = render_contract_block(
            &bound_fresh(aged, "east"),
            &[],
            Duration::from_secs(1),
            UNIX_EPOCH + Duration::from_secs(10),
            MAX_RELAY_BYTES,
        );
        let reparsed = parse(&body);
        assert_eq!(reparsed.len(), 3, "all rows survive a relay: {body}");
        assert_eq!(cut.lines_cut, 0);
        assert!(
            reparsed.iter().all(|row| row.timestamp_ms == Some(8000)),
            "the batch retains one relative age"
        );
    }

    #[test]
    fn a_provider_batch_past_the_row_cap_is_cut_and_the_others_still_render() {
        let store = SignalStore::new();
        let big = stocked("pool-big", MAX_RENDER_LINES_PER_PROVIDER_BATCH + 10);
        let small = stocked("pool-small", 1);
        store.refresh(BTreeMap::from([big, small]), Duration::from_secs(60));
        let rendered = store.render_bounded(None, &[], MAX_RELAY_BYTES, ClockReading::now());
        let big_lines = rendered.body.lines().filter(|line| line.contains("pool-big")).count();
        assert_eq!(big_lines, 0, "a provider group is never rendered as a prefix");
        assert_eq!(rendered.lines_cut, MAX_RENDER_LINES_PER_PROVIDER_BATCH + 10);
        assert_eq!(rendered.providers_omitted_by_rows, 1);
        assert_eq!(rendered.providers_omitted_by_bytes, 0);
        assert!(rendered.body.contains("pool-small"), "the small target still renders");
        assert_eq!(rendered.targets_dropped, 0);
    }

    #[test]
    fn revision_batches_at_and_over_the_row_limit_are_kept_or_omitted_whole() {
        let store = SignalStore::new();
        let mut rows = stocked("a-over", MAX_RENDER_LINES_PER_PROVIDER_BATCH + 1).1;
        rows.extend(revision_batch("z-exact", grid_signals::revision::MAX_BATCH_SAMPLES));
        store.refresh(BTreeMap::from([("site-a".to_owned(), rows)]), Duration::from_secs(60));
        let rendered = store.render_bounded(None, &[], MAX_RELAY_BYTES, ClockReading::now());
        let parsed = parse(&rendered.body);
        assert_eq!(
            parsed.len(),
            MAX_RENDER_LINES_PER_PROVIDER_BATCH,
            "the exact-bound batch keeps its metrics and revision"
        );
        assert!(
            parsed
                .iter()
                .all(|sample| sample.labels.get(PROVIDER_LABEL).is_some_and(|p| p == "z-exact"))
        );
        let revision = parsed
            .iter()
            .find(|sample| sample.metric == grid_signals::revision::METRIC)
            .expect("complete revision metadata");
        assert_eq!(
            revision
                .labels
                .get(grid_signals::revision::SAMPLES_LABEL)
                .map(String::as_str),
            Some("4095")
        );
        assert_eq!(rendered.lines_cut, MAX_RENDER_LINES_PER_PROVIDER_BATCH + 1);
        assert_eq!(rendered.providers_omitted_by_rows, 1);
        assert_eq!(rendered.providers_omitted_by_bytes, 0);
        assert_eq!(rendered.invalid_batches, 0);
    }

    #[test]
    #[expect(
        clippy::print_stdout,
        reason = "the test emits its measured relay envelope for evidence capture"
    )]
    fn all_256_epp_providers_fit_with_three_endpoints_and_complete_revision_batches() {
        let store = SignalStore::new();
        let mut rows = Vec::new();
        let mut expected = ProviderSet::new();
        for index in 0..MAX_PEER_PROVIDERS {
            let (provider, batch) = epp_provider_batch(index);
            expected.insert(provider);
            rows.extend(batch);
        }
        store.refresh(BTreeMap::from([("site-a".to_owned(), rows)]), Duration::from_secs(60));
        let now = ClockReading {
            instant: Instant::now(),
            wall: UNIX_EPOCH + Duration::from_millis(1_795_190_400_000),
        };
        let round_sites: Vec<_> = (0..MAX_PEER_PROVIDERS)
            .map(|index| format!("peer-{index:03}"))
            .collect();
        let rounds = PeerRounds::default();
        rounds.record(&round_sites, now.wall);
        let round_metadata = rounds.render_bounded(MAX_RELAY_BYTES);
        let rendered = store.render_bounded(None, &[], MAX_RELAY_BYTES - round_metadata.body.len(), now);
        let parsed = parse(&rendered.body);
        let emitted: ProviderSet<_> = parsed
            .iter()
            .filter(|sample| sample.metric == grid_signals::revision::METRIC)
            .filter_map(|sample| sample.labels.get(PROVIDER_LABEL).cloned())
            .collect();
        println!(
            "GRID_RELAY_CAPACITY_ENVELOPE={}",
            serde_json::json!({
                "providers": expected.len(),
                "metrics_per_provider": 26,
                "rows_per_provider_including_revision": 27,
                "rendered_rows": parsed.len(),
                "provider_body_bytes": rendered.body.len(),
                "poll_round_metadata_rows": MAX_PEER_PROVIDERS,
                "poll_round_metadata_bytes": round_metadata.body.len(),
                "poll_round_rows_omitted": round_metadata.rows_omitted,
                "total_bytes": rendered.body.len() + round_metadata.body.len(),
                "max_relay_bytes": MAX_RELAY_BYTES,
            })
        );
        assert_eq!(
            emitted,
            expected,
            "all provider revisions survive: {} bytes",
            rendered.body.len()
        );
        assert_eq!(
            parsed.len(),
            MAX_PEER_PROVIDERS * 27,
            "all 26 metric rows and one revision row survive"
        );
        assert!(
            rendered.body.len() + round_metadata.body.len() <= MAX_RELAY_BYTES,
            "{} relay bytes including {} bytes of poll-round metadata",
            rendered.body.len() + round_metadata.body.len(),
            round_metadata.body.len()
        );
        assert_eq!(
            round_metadata.rows_omitted, 0,
            "all peer round metadata fits in the response budget"
        );
        assert_eq!(rendered.targets_dropped, 0);
        assert_eq!(rendered.lines_cut, 0);
        assert_eq!(rendered.providers_omitted_by_rows, 0);
        assert_eq!(rendered.providers_omitted_by_bytes, 0);
        assert_eq!(rendered.invalid_batches, 0);
        for provider in &expected {
            assert_eq!(
                parsed
                    .iter()
                    .filter(|sample| sample.labels.get(PROVIDER_LABEL) == Some(provider))
                    .count(),
                27,
                "{provider} retains one complete revision batch"
            );
        }
    }

    #[test]
    fn a_peer_site_keeps_later_complete_revision_batches_when_an_earlier_batch_exceeds_bytes() {
        let store = SignalStore::new();
        let now = ClockReading::now();
        let small = revision_batch("z-small", 1);
        let small_store = SignalStore::new();
        small_store.refresh(
            BTreeMap::from([("site-a".to_owned(), small.clone())]),
            Duration::from_secs(60),
        );
        let small_bytes = small_store.render_bounded(None, &[], MAX_RELAY_BYTES, now).body.len();
        let mut large = revision_batch("a-large", 1);
        for sample in large
            .iter_mut()
            .filter(|sample| sample.metric != grid_signals::revision::METRIC)
        {
            sample.labels.insert("pod".to_owned(), "x".repeat(MAX_RELAY_BYTES * 8));
        }
        store.refresh(
            BTreeMap::from([("site-a".to_owned(), large.into_iter().chain(small).collect())]),
            Duration::from_secs(60),
        );
        let rendered = store.render_bounded(None, &[], small_bytes, now);
        assert!(
            !rendered.body.contains("grid_provider=\"a-large\""),
            "oversized batches are never split"
        );
        assert!(
            rendered.body.contains("grid_provider=\"z-small\""),
            "later batches still fit"
        );
        assert_eq!(
            parse(&rendered.body).len(),
            2,
            "the small provider's revision and sample survive together"
        );
        assert_eq!(rendered.providers_omitted_by_bytes, 1);
        assert_eq!(
            rendered.targets_dropped, 0,
            "the site is not lost with its oversized batch"
        );
        assert_eq!(rendered.invalid_batches, 0);
        assert!(rendered.body.len() <= small_bytes);
    }

    #[test]
    fn an_oversized_revision_label_is_rejected_without_rendering_the_metadata_line() {
        let store = SignalStore::new();
        let mut batch = revision_batch("pool-large-metadata", 1);
        let Some(metadata) = batch.last_mut() else {
            std::process::abort();
        };
        metadata.labels.insert(
            grid_signals::revision::UID_LABEL.to_owned(),
            "u".repeat(MAX_RELAY_BYTES * 8),
        );
        store.refresh(BTreeMap::from([("site-a".to_owned(), batch)]), Duration::from_secs(60));
        let rendered = store.render_bounded(None, &[], MAX_RELAY_BYTES, ClockReading::now());
        assert!(rendered.body.is_empty());
        assert_eq!(rendered.invalid_batches, 1);
        assert_eq!(rendered.providers_omitted_by_rows, 0);
        assert_eq!(rendered.providers_omitted_by_bytes, 0);
    }

    #[test]
    fn rendered_sample_byte_count_matches_escaped_output_and_label_override() {
        let sample = Observation {
            metric: "inference_pool_average_queue_size".to_owned(),
            labels: BTreeMap::from([
                ("batch_samples".to_owned(), "old".to_owned()),
                ("grid_provider".to_owned(), "pool-\\\"a\n☃".to_owned()),
            ]),
            value: 1.25,
            timestamp_ms: None,
            age: Duration::ZERO,
        };
        let override_label = Some((grid_signals::revision::SAMPLES_LABEL, "4095"));
        let mut exposition = String::new();
        render_sample_with_label_override(&mut exposition, &sample, 1_700_000_000_000, override_label);
        exposition.push('\n');
        assert_eq!(
            rendered_sample_line_len(&sample, 1_700_000_000_000, override_label, exposition.len()),
            Some(exposition.len())
        );
        assert_eq!(
            rendered_sample_line_len(&sample, 1_700_000_000_000, override_label, exposition.len() - 1),
            None
        );
    }

    #[test]
    fn invalid_revision_payload_is_relayed_as_invalidation_not_capacity_truncation() {
        let store = SignalStore::new();
        let invalid = revision_text().replace("batch_samples=\"2\"", "batch_samples=\"3\"");
        store.refresh(
            BTreeMap::from([("site-a".to_owned(), parse(&invalid))]),
            Duration::from_secs(60),
        );
        let rendered = store.render_bounded(None, &[], MAX_RELAY_BYTES, ClockReading::now());
        let parsed = parse(&rendered.body);
        assert_eq!(parsed.len(), 1, "only the preserved revision fence is relayed");
        let revision = parsed.first().unwrap_or_else(|| std::process::abort());
        assert_eq!(revision.metric, grid_signals::revision::METRIC);
        assert_eq!(
            revision
                .labels
                .get(grid_signals::revision::SAMPLES_LABEL)
                .map(String::as_str),
            Some("0"),
            "invalid payload rows are not advertised as current"
        );
        assert_eq!(
            rendered.invalid_batches, 0,
            "the parser already reduced it to a valid fence"
        );
        assert_eq!(rendered.providers_omitted_by_rows, 0);
        assert_eq!(rendered.providers_omitted_by_bytes, 0);
        assert!(!rendered.exceeded_capacity());
    }

    #[test]
    fn a_complete_revision_batch_without_scrape_timestamps_is_still_relayed() {
        let store = SignalStore::new();
        let mut batch = revision_batch("pool-untimestamped", 1);
        for sample in &mut batch {
            sample.timestamp_ms = None;
        }
        store.refresh(BTreeMap::from([("site-a".to_owned(), batch)]), Duration::from_secs(60));

        let rendered = store.render_bounded(None, &[], MAX_RELAY_BYTES, ClockReading::now());
        let parsed = parse(&rendered.body);

        assert_eq!(
            parsed.len(),
            2,
            "Prometheus samples without explicit timestamps retain their revision and payload"
        );
        assert_eq!(rendered.invalid_batches, 0);
    }

    #[test]
    fn a_revision_declaring_more_than_the_publisher_limit_is_invalid_not_row_overflow() {
        let store = SignalStore::new();
        let invalid = revision_batch("pool-invalid", grid_signals::revision::MAX_BATCH_SAMPLES + 1);
        store.refresh(
            BTreeMap::from([("site-a".to_owned(), invalid)]),
            Duration::from_secs(60),
        );
        let rendered = store.render_bounded(None, &[], MAX_RELAY_BYTES, ClockReading::now());
        assert!(rendered.body.is_empty());
        assert_eq!(rendered.invalid_batches, 1);
        assert_eq!(rendered.providers_omitted_by_rows, 0);
        assert_eq!(rendered.providers_omitted_by_bytes, 0);
        assert!(!rendered.exceeded_capacity());
    }

    #[test]
    fn relay_capacity_observation_tracks_round_row_and_byte_omissions() {
        let capacity = RelayCapacity::default();
        assert_eq!(capacity.exceeded(), None, "no relay has completed yet");
        capacity.observe(&Rendered::default(), &Rendered::default(), 0);
        assert_eq!(capacity.exceeded(), Some(false));
        let invalid = Rendered {
            invalid_batches: 1,
            ..Rendered::default()
        };
        capacity.observe(&Rendered::default(), &invalid, 0);
        assert_eq!(
            capacity.exceeded(),
            Some(false),
            "invalid batches are not capacity loss"
        );
        capacity.observe(&Rendered::default(), &Rendered::default(), 1);
        assert_eq!(
            capacity.exceeded(),
            Some(true),
            "omitted poll-round rows are capacity loss"
        );
        let overflow = Rendered {
            providers_omitted_by_bytes: 1,
            ..Rendered::default()
        };
        capacity.observe(&Rendered::default(), &overflow, 0);
        assert_eq!(capacity.exceeded(), Some(true));
        capacity.observe(&Rendered::default(), &Rendered::default(), 0);
        assert_eq!(capacity.exceeded(), Some(false), "a later complete relay recovers");
    }

    #[test]
    fn a_body_past_the_budget_drops_whole_targets_and_never_a_line() {
        let store = SignalStore::new();
        store.refresh(
            BTreeMap::from([stocked("pool-a", 20), stocked("pool-b", 20)]),
            Duration::from_secs(60),
        );
        let one = store
            .render_bounded(Some("pool-a"), &[], MAX_RELAY_BYTES, ClockReading::now())
            .body
            .len();
        // Room for one target and a bit: the second must go whole, not in part.
        let rendered = store.render_bounded(None, &[], one + one / 2, ClockReading::now());
        assert_eq!(rendered.targets_dropped, 1, "{}", rendered.body);
        assert_eq!(rendered.body.len(), one, "the first target is intact");
        assert!(rendered.body.ends_with('\n') && rendered.body.lines().all(|line| line.contains("pool-a")));
        let all = store.render_bounded(None, &[], MAX_RELAY_BYTES, ClockReading::now());
        assert_eq!(all.targets_dropped, 0, "under the budget nothing is dropped");
    }

    #[test]
    fn a_relayed_sample_renders_its_own_age_not_the_relay_time() {
        let store = SignalStore::new();
        store.refresh(
            BTreeMap::from([("pool-a".to_owned(), vec![aged(Duration::from_secs(3600))])]),
            Duration::from_secs(60),
        );
        let now = ClockReading::now();
        let (body, oldest) = store.render_unrestricted(None, &[], now);
        let hour_ago_ms = wall_millis(now.wall, Duration::from_secs(3600));
        assert!(
            (hour_ago_ms - 1_000..=hour_ago_ms).contains(&stamp_of(&body)),
            "a sample an hour old when relayed renders an hour old, not at the relay time: {body}"
        );
        assert!(
            oldest >= Duration::from_secs(3600),
            "Age reflects the sample age, not the relay: {oldest:?}"
        );
    }

    #[tokio::test]
    async fn a_wall_step_between_poll_and_render_leaves_relayed_ages_alone() {
        let peers = relayed_through_a_poll(30_000).await;
        let later = Instant::now() + Duration::from_secs(5);
        let wall = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let hour = Duration::from_secs(3600);
        let mut seen = Vec::new();
        for (label, stepped) in [("no step", wall), ("forward", wall + hour), ("backward", wall - hour)] {
            let now = ClockReading {
                instant: later,
                wall: stepped,
            };
            let (rendered, oldest) = peers.render_unrestricted(None, &[], now);
            let bounded = peers.render_bounded(None, &[], MAX_RELAY_BYTES, now);
            let read_ms = read_date_ms(&httpdate::fmt_http_date(now.wall));
            let age_ms = read_ms - stamp_of(&rendered);
            assert_eq!(
                read_ms - stamp_of(&bounded.body),
                age_ms,
                "{label}: the bounded render stamps the same"
            );
            assert!(
                (0..=1).contains(&(age_ms - i64::try_from(oldest.as_millis()).expect("fits i64"))),
                "{label}: Date minus the stamp is the age the render reports, {age_ms} ms against {oldest:?}"
            );
            seen.push(age_ms);
        }
        assert!(
            seen.iter().all(|age| (35_000..36_000).contains(age)),
            "Date minus each stamp is the peer's 30 s plus the 5 s held, whatever the wall reads: {seen:?}"
        );
        assert!(
            seen.windows(2).all(|pair| pair.first() == pair.last()),
            "a step of the wall clock moves the stamps and the Date together: {seen:?}"
        );
    }
}
