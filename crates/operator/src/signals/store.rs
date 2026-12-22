//! Signal storage, clocks, peer rounds, and catch-up state.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use super::{
    MAX_PEER_PROVIDERS, PROVIDER_LABEL, SITE_LABEL,
    identity::{AccessMap, permits},
    parse::Observation,
    render::{RenderContext, Rendered, render_batches, render_contract_block},
};

/// One reading of the two clocks a render needs.
///
/// Taken once per response and handed to every render in it, so each stamp and
/// the response's `Date` come from the same wall reading and a reader recovers
/// each age exactly.
#[derive(Clone, Copy, Debug)]
pub struct ClockReading {
    /// The monotonic clock, which ages held values.
    pub instant: Instant,
    /// The wall clock, which stamps them and dates the response.
    pub wall: SystemTime,
}

impl ClockReading {
    /// Read both clocks now.
    #[must_use]
    pub fn now() -> Self {
        Self {
            instant: Instant::now(),
            wall: SystemTime::now(),
        }
    }
}

/// What is held for one target.
#[derive(Clone, Debug)]
struct Cached {
    /// Parsed samples, already attributed.
    samples: Arc<[Observation]>,
    /// When the value was collected, on this process's monotonic clock.
    /// Reported as `Age` (a duration, not a time), so no two clocks are compared.
    collected_at: Instant,
    /// When this stops being served.
    expires_at: Instant,
}

/// The providers each peer has sent load rows for since this process started, its most recently
/// heard [`MAX_PEER_PROVIDERS`], so a candidate that publishes load can be told from one that
/// never will.
#[derive(Clone, Debug, Default)]
pub struct LoadHeard(Arc<RwLock<BTreeMap<String, std::collections::VecDeque<String>>>>);

impl LoadHeard {
    /// Note each provider `peer` sent a load row for in `observations`, keeping each peer's
    /// [`MAX_PEER_PROVIDERS`] most recently heard, so a renamed provider is learned, not refused.
    pub fn record(&self, peer: &str, observations: &[Observation]) {
        let Ok(mut heard) = self.0.write() else {
            return;
        };
        let held = heard.entry(peer.to_owned()).or_default();
        for observation in observations {
            if observation.metric == grid_signals::revision::METRIC {
                continue;
            }
            let Some(provider) = observation.labels.get(PROVIDER_LABEL) else {
                continue;
            };
            if let Some(at) = held.iter().position(|seen| seen == provider) {
                held.remove(at);
            } else if held.len() >= MAX_PEER_PROVIDERS {
                held.pop_front();
            }
            held.push_back(provider.clone());
        }
    }

    /// Forget every site `keep` no longer names.
    pub fn retain_sites<Keep: Fn(&str) -> bool>(&self, keep: Keep) {
        if let Ok(mut heard) = self.0.write() {
            heard.retain(|site, _| keep(site));
        }
    }

    /// Whether `site` has sent load for `provider`.
    #[must_use]
    pub fn heard(&self, site: &str, provider: &str) -> bool {
        self.0.read().is_ok_and(|heard| {
            heard
                .get(site)
                .is_some_and(|held| held.iter().any(|seen| seen == provider))
        })
    }

    /// Whether `site` has sent load for any provider.
    #[must_use]
    pub fn any_from(&self, site: &str) -> bool {
        self.0
            .read()
            .is_ok_and(|heard| heard.get(site).is_some_and(|held| !held.is_empty()))
    }
}

/// When the last poll round that included each peer ended, for this site's own gateway.
#[derive(Clone, Debug, Default)]
pub struct PeerRounds(Arc<RwLock<BTreeMap<String, SystemTime>>>);

/// How far each polled peer is from caught up after a restart: whether its catalog is held,
/// and how many rounds in a row it has gone unanswered. `None` before the first round.
#[derive(Clone, Debug, Default)]
pub struct CatchUp(Arc<RwLock<Option<HashMap<String, PeerCatchUp>>>>);

/// One polled peer's standing in [`CatchUp`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PeerCatchUp {
    /// Whether this site holds the peer's catalog.
    pub held: bool,
    /// Rounds in a row the peer has not answered.
    pub unanswered: u32,
}

impl CatchUp {
    /// Record a round over `polled`; a peer not in it is no longer polled.
    pub fn record<Answered: Fn(&str) -> bool, Held: Fn(&str) -> bool>(
        &self,
        polled: &[String],
        answered: Answered,
        held: Held,
    ) {
        let Ok(mut standing) = self.0.write() else {
            return;
        };
        let previous = standing.take().unwrap_or_default();
        *standing = Some(
            polled
                .iter()
                .map(|peer| {
                    let before = previous.get(peer).copied().unwrap_or_default();
                    let unanswered = if answered(peer) {
                        0
                    } else {
                        before.unanswered.saturating_add(1)
                    };
                    (
                        peer.clone(),
                        PeerCatchUp {
                            held: held(peer),
                            unanswered,
                        },
                    )
                })
                .collect(),
        );
    }

    /// Whether every polled peer's catalog is held, or it has gone `rounds` rounds unanswered.
    /// False before the first round, true for a round that polled no one.
    #[must_use]
    pub fn caught_up(&self, rounds: u32) -> bool {
        self.0.read().is_ok_and(|standing| {
            standing
                .as_ref()
                .is_some_and(|peers| peers.values().all(|peer| peer.held || peer.unanswered >= rounds))
        })
    }
}

impl PeerRounds {
    /// Record that a round polling `peers` ended `at`; a peer not in it is no longer polled.
    pub fn record(&self, peers: &[String], at: SystemTime) {
        if let Ok(mut rounds) = self.0.write() {
            *rounds = peers.iter().map(|peer| (peer.clone(), at)).collect();
        }
    }

    /// Render whole poll-round rows within the supplied response budget.
    #[must_use]
    pub fn render_bounded(&self, budget: usize) -> RenderedPeerRounds {
        let Ok(rounds) = self.0.read() else {
            return RenderedPeerRounds::default();
        };
        let mut rendered = RenderedPeerRounds::default();
        // Names come from `GridSite` identities, so none needs escaping; one that would is skipped.
        for (peer, at) in rounds
            .iter()
            .filter(|(peer, _)| certs::validate_site_name(peer).is_ok())
        {
            let stamp = at
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| i64::try_from(since.as_millis()).unwrap_or(i64::MAX));
            let stamp = stamp.to_string();
            let parts = [
                grid_signals::poller::METRIC,
                "{",
                SITE_LABEL,
                "=\"",
                peer,
                "\",",
                PROVIDER_LABEL,
                "=\"",
                grid_signals::poller::PROVIDER,
                "\"} 1 ",
                stamp.as_str(),
                "\n",
            ];
            let line_bytes = parts.iter().map(|part| part.len()).sum::<usize>();
            if line_bytes > budget.saturating_sub(rendered.body.len()) {
                rendered.rows_omitted = rendered.rows_omitted.saturating_add(1);
                continue;
            }
            for part in parts {
                rendered.body.push_str(part);
            }
        }
        rendered
    }
}

/// Bounded poll-round metadata and the number of whole rows it left out.
#[derive(Debug, Default)]
pub struct RenderedPeerRounds {
    /// Exposition text, whole rows only.
    pub body: String,
    /// Poll-round rows omitted because they exceed the remaining response budget.
    pub rows_omitted: usize,
}

/// Signals held per target, where a target is a provider routing identity.
#[derive(Clone, Debug, Default)]
pub struct SignalStore {
    /// Target to what is held for it.
    inner: Arc<RwLock<BTreeMap<String, Cached>>>,
    /// Maps each target to the selectors a reader must satisfy to be served it.
    ///
    /// Every selector applies, so routing permission and metric readability
    /// compose without either widening the other. Held apart from the samples
    /// because a policy changes only when its provider is edited, samples every
    /// scrape.
    access: Arc<RwLock<AccessMap>>,
    /// Set once the first refresh lands.
    published: Arc<tokio::sync::watch::Sender<bool>>,
}

impl SignalStore {
    /// Create an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace the access rules for every target.
    ///
    /// A target absent from `access` is unrestricted, which is what an empty
    /// `siteSelector` means on the provider.
    pub fn set_access(&self, access: AccessMap) {
        if let Ok(mut guard) = self.access.write() {
            *guard = access;
        }
    }

    /// Refresh the given targets and drop anything past its deadline.
    ///
    /// A target absent from `collected` is left alone rather than removed, so a
    /// single failed scrape does not erase what is known. It expires on its own
    /// once nothing refreshes it.
    pub fn refresh(&self, collected: BTreeMap<String, Vec<Observation>>, ttl: Duration) {
        let now = Instant::now();
        let Ok(mut guard) = self.inner.write() else {
            return;
        };
        for (target, samples) in collected {
            guard.insert(
                target,
                Cached {
                    samples: samples.into(),
                    collected_at: now,
                    expires_at: now + ttl,
                },
            );
        }
        guard.retain(|_, held| held.expires_at > now);
        drop(guard);
        self.published
            .send_if_modified(|published| !std::mem::replace(published, true));
    }

    /// Resolve once the first refresh has landed, at once if one already has.
    pub async fn published(&self) {
        drop(self.published.subscribe().wait_for(|published| *published).await);
    }

    /// Targets this reader may not be served.
    ///
    /// Decided before the samples are locked, so a denial costs no work and the
    /// two locks are never held together.
    fn denied(&self, reader: Option<&BTreeMap<String, String>>) -> std::collections::BTreeSet<String> {
        let Ok(access) = self.access.read() else {
            return std::collections::BTreeSet::new();
        };
        access
            .iter()
            .filter(|(_, required)| !permits(required, reader))
            .map(|(target, _)| target.clone())
            .collect()
    }

    /// Render exposition for `target`, or for every target when it is `None`.
    ///
    /// `reader` is the caller's site labels, from the connection not a parameter.
    /// A denied target is never rendered, so permission withholds data rather
    /// than trimming it after; `collect` narrows only within what is allowed.
    /// Each sample is stamped at `now`'s wall reading less its age, so the
    /// response's `Date` belongs to the same `now`. Returns the body and the age
    /// of its oldest value, so `Age` bounds the whole response.
    #[must_use]
    pub fn render(
        &self,
        target: Option<&str>,
        collect: &[String],
        reader: Option<&BTreeMap<String, String>>,
        now: ClockReading,
    ) -> (String, Duration) {
        self.render_with(target, collect, &self.denied(reader), now)
    }

    /// Render every target, applying no access policy.
    ///
    /// For a `Local` caller only, the site's own data plane, which is entitled
    /// to the whole grid view. Access policy scopes peer reads, not the site.
    #[must_use]
    #[cfg(test)]
    pub fn render_unrestricted(
        &self,
        target: Option<&str>,
        collect: &[String],
        now: ClockReading,
    ) -> (String, Duration) {
        self.render_with(target, collect, &std::collections::BTreeSet::new(), now)
    }

    /// Render for this site's own gateway: contract series only, each provider
    /// batch omitted whole when it exceeds its row or remaining byte budget.
    ///
    /// The gateway reads every site from one response under its own byte
    /// ceiling, past which the whole poll fails and every site goes unmeasured.
    /// Bounding here turns that cliff into counted loss of complete provider batches.
    /// Stamped from `now` as [`Self::render`] is.
    #[must_use]
    pub fn render_bounded(
        &self,
        target: Option<&str>,
        collect: &[String],
        budget: usize,
        now: ClockReading,
    ) -> Rendered {
        let Ok(guard) = self.inner.read() else {
            return Rendered::default();
        };
        let mut rendered = Rendered::default();
        for (name, held) in guard.iter() {
            if held.expires_at <= now.instant || target.is_some_and(|t| t != name) {
                continue;
            }
            let held_for = now.instant.saturating_duration_since(held.collected_at);
            let remaining = budget.saturating_sub(rendered.body.len());
            let (block, block_oldest, loss) =
                render_contract_block(&held.samples, collect, held_for, now.wall, remaining);
            rendered.lines_cut = rendered.lines_cut.saturating_add(loss.lines_cut);
            rendered.providers_omitted_by_rows = rendered
                .providers_omitted_by_rows
                .saturating_add(loss.providers_omitted_by_rows);
            rendered.providers_omitted_by_bytes = rendered
                .providers_omitted_by_bytes
                .saturating_add(loss.providers_omitted_by_bytes);
            rendered.invalid_batches = rendered.invalid_batches.saturating_add(loss.invalid_batches);
            if block.is_empty() && loss.providers_omitted_by_bytes > 0 {
                rendered.targets_dropped = rendered.targets_dropped.saturating_add(1);
            }
            rendered.body.push_str(&block);
            rendered.oldest = rendered.oldest.max(block_oldest);
        }
        rendered
    }

    /// Shared render body over a precomputed set of denied targets.
    fn render_with(
        &self,
        target: Option<&str>,
        collect: &[String],
        denied: &std::collections::BTreeSet<String>,
        now: ClockReading,
    ) -> (String, Duration) {
        let Ok(guard) = self.inner.read() else {
            return (String::new(), Duration::ZERO);
        };
        let mut out = String::new();
        let mut oldest = Duration::ZERO;
        for (name, held) in guard.iter() {
            if held.expires_at <= now.instant || target.is_some_and(|t| t != name) {
                continue;
            }
            if denied.contains(name.as_str()) {
                continue;
            }
            // TTL uses a monotonic instant; exposition wants epoch millis, so
            // derive from the age rather than store a wall clock that can jump.
            let held_for = now.instant.saturating_duration_since(held.collected_at);
            let (block, age, _) = render_batches(
                &held.samples,
                RenderContext {
                    collect,
                    held_for,
                    wall: now.wall,
                    bounded: false,
                    budget: usize::MAX,
                },
            );
            out.push_str(&block);
            oldest = oldest.max(age);
        }
        (out, oldest)
    }

    /// Every sample still served, across targets.
    #[must_use]
    pub fn current(&self) -> Vec<Observation> {
        let mut current = Vec::new();
        self.for_each_current(|sample| current.push(sample.clone()));
        current
    }

    /// Visit every sample still served, across targets, in the order [`current`] returns
    /// them, without cloning any.
    ///
    /// `visit` runs under the store's read lock, so it must not call back into this store's
    /// writers; a refresh waits until the visit ends.
    ///
    /// [`current`]: Self::current
    pub fn for_each_current<F: FnMut(&Observation)>(&self, mut visit: F) {
        let Ok(guard) = self.inner.read() else {
            return;
        };
        let now = Instant::now();
        guard
            .values()
            .filter(|held| held.expires_at > now)
            .flat_map(|held| held.samples.iter())
            .for_each(&mut visit);
    }

    /// Targets currently held and unexpired.
    #[must_use]
    pub fn targets(&self) -> Vec<String> {
        let Ok(guard) = self.inner.read() else {
            return Vec::new();
        };
        let now = Instant::now();
        guard
            .iter()
            .filter(|(_, held)| held.expires_at > now)
            .map(|(name, _)| name.clone())
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signals::test_support::*;

    #[test]
    fn a_restarted_site_catches_up_once_every_peer_is_held_or_long_silent() {
        let catch_up = CatchUp::default();
        assert!(!catch_up.caught_up(3), "not before the first round");
        let polled = ["east".to_owned(), "west".to_owned()];
        catch_up.record(&polled, |_| true, |site| site == "east");
        assert!(!catch_up.caught_up(3), "west answered, but its catalog is not held yet");
        catch_up.record(&polled, |site| site == "east", |site| site == "east");
        catch_up.record(&polled, |site| site == "east", |site| site == "east");
        assert!(!catch_up.caught_up(3), "west silent for two rounds");
        catch_up.record(&polled, |site| site == "east", |site| site == "east");
        assert!(catch_up.caught_up(3), "west silent for three rounds is not waited on");
        catch_up.record(&polled, |_| true, |site| site == "east");
        assert!(!catch_up.caught_up(3), "an answer resets the count");
        catch_up.record(&[], |_| true, |_| true);
        assert!(catch_up.caught_up(3), "a site with no peers has nothing to wait for");
    }

    #[test]
    fn heard_load_keeps_each_peers_most_recent_providers() {
        let row = |provider: String| Observation {
            metric: "inference_pool_average_queue_size".to_owned(),
            labels: BTreeMap::from([(PROVIDER_LABEL.to_owned(), provider)]),
            value: 0.0,
            timestamp_ms: None,
            age: Duration::ZERO,
        };
        let heard = LoadHeard::default();
        let first: Vec<_> = (0..MAX_PEER_PROVIDERS).map(|i| row(format!("old-{i}"))).collect();
        heard.record("east", &first);
        heard.record("east", &[row("old-0".to_owned())]);
        heard.record("east", &[row("renamed".to_owned())]);
        assert!(heard.heard("east", "renamed"), "a new name past the cap is learned");
        assert!(heard.heard("east", "old-0"), "one heard again is kept");
        assert!(!heard.heard("east", "old-1"), "the least recently heard is dropped");
        assert!(!heard.heard("west", "renamed"), "kept per peer");
    }

    #[test]
    fn poller_rounds_render_one_stamped_row_per_peer() {
        let rounds = PeerRounds::default();
        let at = UNIX_EPOCH + Duration::from_millis(1_700_000_000_123);
        rounds.record(&["east".to_owned(), "west".to_owned()], at);
        assert_eq!(
            rounds.render_bounded(usize::MAX).body,
            "grid_peer_poll_round{grid_site=\"east\",grid_provider=\"_poller\"} 1 1700000000123\n\
             grid_peer_poll_round{grid_site=\"west\",grid_provider=\"_poller\"} 1 1700000000123\n"
        );
        rounds.record(&["west".to_owned()], at);
        assert!(
            !rounds.render_bounded(usize::MAX).body.contains("east"),
            "a peer no longer polled has no row"
        );
    }

    #[test]
    fn a_denied_target_is_never_rendered() {
        let silver = BTreeMap::from([("tier".to_owned(), "silver".to_owned())]);
        let body = restricted_store()
            .render(None, &[], Some(&silver), ClockReading::now())
            .0;
        assert!(
            !body.contains("secret-pool"),
            "a reader the policy denies is served nothing for that target: {body}"
        );
        assert!(
            body.contains("open-pool"),
            "and still receives what it may read: {body}"
        );
    }

    #[test]
    fn a_matching_reader_is_served_the_restricted_target() {
        let body = restricted_store()
            .render(None, &[], Some(&gold()), ClockReading::now())
            .0;
        assert!(body.contains("secret-pool"), "labels satisfy the selector: {body}");
    }

    #[test]
    fn an_unnamed_reader_is_denied_a_restricted_target() {
        let body = restricted_store().render(None, &[], None, ClockReading::now()).0;
        assert!(
            !body.contains("secret-pool"),
            "identity unknown fails closed rather than open: {body}"
        );
        assert!(
            body.contains("open-pool"),
            "an unrestricted target still serves: {body}"
        );
    }

    #[test]
    fn naming_a_denied_target_does_not_reach_it() {
        let silver = BTreeMap::from([("tier".to_owned(), "silver".to_owned())]);
        let body = restricted_store()
            .render(Some("secret-pool"), &[], Some(&silver), ClockReading::now())
            .0;
        assert_eq!(body, "", "a parameter cannot widen what the connection decided");
    }

    #[test]
    fn two_callers_see_different_scrapes() {
        // Six pools. site-a may read one, site-b may read all. One endpoint,
        // one store, two responses.
        let store = SignalStore::new();
        let mut held = BTreeMap::new();
        let mut access = BTreeMap::new();
        for n in 1..=6 {
            let pool = format!("pool{n}");
            held.insert(pool.clone(), attribute(scraped(), "east", &pool));
            if n > 1 {
                access.insert(pool, vec![gold()]);
            }
        }
        store.refresh(held, Duration::from_secs(60));
        store.set_access(access);

        let silver = BTreeMap::from([("tier".to_owned(), "silver".to_owned())]);
        let restricted = store.render(None, &[], Some(&silver), ClockReading::now()).0;
        let full = store.render(None, &[], Some(&gold()), ClockReading::now()).0;

        assert!(
            restricted.contains("pool1"),
            "site-a reads the one it may: {restricted}"
        );
        for n in 2..=6 {
            assert!(
                !restricted.contains(&format!("pool{n}")),
                "and none of the other five: {restricted}"
            );
        }
        for n in 1..=6 {
            assert!(full.contains(&format!("pool{n}")), "site-b reads all six: {full}");
        }
        assert_eq!(restricted.lines().filter(|l| !l.is_empty()).count(), 1);
        assert_eq!(full.lines().filter(|l| !l.is_empty()).count(), 6);
    }

    #[test]
    fn collect_cannot_reach_a_denied_target() {
        // `collect[]` is chosen by the caller, so it narrows within what the
        // caller may see and can never name past the policy.
        let silver = BTreeMap::from([("tier".to_owned(), "silver".to_owned())]);
        let body = restricted_store()
            .render(None, &[QUEUE.to_owned()], Some(&silver), ClockReading::now())
            .0;
        assert!(
            !body.contains("secret-pool"),
            "asking for the metric by name does not reach a denied provider: {body}"
        );
        assert!(
            body.contains("open-pool"),
            "and the same request still returns what the caller may read: {body}"
        );
    }

    #[test]
    fn a_denied_provider_leaves_no_trace_in_the_response() {
        // Absent, not zeroed and not redacted. A reader cannot tell a denied
        // provider from one that does not exist or is not reporting.
        let silver = BTreeMap::from([("tier".to_owned(), "silver".to_owned())]);
        let denied = restricted_store()
            .render(None, &[], Some(&silver), ClockReading::now())
            .0;
        let served = restricted_store()
            .render(None, &[], Some(&gold()), ClockReading::now())
            .0;
        let lines = |body: &str| body.lines().filter(|l| !l.is_empty()).count();
        assert_eq!(
            lines(&denied),
            lines(&served) - 1,
            "exactly the denied provider's series are missing, nothing else changes"
        );
        assert!(!denied.contains("secret-pool"), "no label, no name, no line: {denied}");
    }

    #[test]
    fn every_selector_has_to_be_satisfied() {
        let store = SignalStore::new();
        store.refresh(
            BTreeMap::from([("pool-a".to_owned(), attribute(scraped(), "east", "pool-a"))]),
            Duration::from_secs(60),
        );
        // Routing allows the reader, a metrics-specific selector does not.
        store.set_access(BTreeMap::from([(
            "pool-a".to_owned(),
            vec![gold(), BTreeMap::from([("audit".to_owned(), "yes".to_owned())])],
        )]));
        assert_eq!(
            store.render(None, &[], Some(&gold()), ClockReading::now()).0,
            "",
            "satisfying one selector is not satisfying both"
        );
    }

    #[test]
    fn target_selects_one_provider() {
        let store = SignalStore::new();
        store.refresh(
            BTreeMap::from([
                ("pool-a".to_owned(), attribute(scraped(), "east", "pool-a")),
                ("pool-b".to_owned(), attribute(scraped(), "east", "pool-b")),
            ]),
            Duration::from_secs(60),
        );
        let (one, _) = store.render(Some("pool-a"), &[], None, ClockReading::now());
        assert!(one.contains(r#"grid_provider="pool-a""#), "the asked-for target: {one}");
        assert!(!one.contains(r#"grid_provider="pool-b""#), "and only that one: {one}");
        assert_eq!(
            store.render(None, &[], None, ClockReading::now()).0.lines().count(),
            2,
            "no target returns every target"
        );
    }

    #[test]
    fn collect_selects_signals_by_name() {
        let store = SignalStore::new();
        store.refresh(
            BTreeMap::from([("pool-a".to_owned(), attribute(scraped(), "east", "pool-a"))]),
            Duration::from_secs(60),
        );
        assert_eq!(
            store
                .render(None, &[QUEUE.to_owned()], None, ClockReading::now())
                .0
                .lines()
                .count(),
            1,
            "the named signal"
        );
        assert_eq!(
            store
                .render(None, &["absent".to_owned()], None, ClockReading::now())
                .0
                .lines()
                .count(),
            0,
            "and nothing else"
        );
    }

    #[test]
    fn age_reports_the_oldest_value_in_the_response() {
        let store = SignalStore::new();
        store.refresh(
            BTreeMap::from([("pool-a".to_owned(), scraped())]),
            Duration::from_secs(60),
        );
        let (_, age) = store.render(None, &[], None, ClockReading::now());
        assert!(
            age < Duration::from_secs(1),
            "a value just collected is reported as new: {age:?}"
        );
    }

    #[test]
    fn a_target_nothing_refreshes_stops_being_served() {
        let store = SignalStore::new();
        store.refresh(BTreeMap::from([("pool-a".to_owned(), scraped())]), Duration::ZERO);
        assert_eq!(
            store.render(None, &[], None, ClockReading::now()).0,
            "",
            "absence is what says it is stale"
        );
    }

    #[test]
    fn a_target_absent_from_a_refresh_is_kept_until_it_expires() {
        let store = SignalStore::new();
        store.refresh(
            BTreeMap::from([("pool-a".to_owned(), scraped())]),
            Duration::from_secs(60),
        );
        store.refresh(
            BTreeMap::from([("pool-b".to_owned(), scraped())]),
            Duration::from_secs(60),
        );
        assert_eq!(store.targets().len(), 2, "one failed scrape must not erase a target");
    }

    #[tokio::test]
    async fn visiting_the_current_samples_sees_what_current_returns_and_skips_the_expired() {
        let store = SignalStore::new();
        let mut visited = Vec::new();
        store.for_each_current(|sample| visited.push(sample.clone()));
        assert!(visited.is_empty(), "an empty store visits nothing");
        store.refresh(
            BTreeMap::from([("pool-a".to_owned(), scraped()), ("pool-b".to_owned(), scraped())]),
            Duration::from_secs(60),
        );
        store.refresh(
            BTreeMap::from([("pool-c".to_owned(), scraped())]),
            Duration::from_millis(20),
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        store.for_each_current(|sample| visited.push(sample.clone()));
        assert_eq!(visited.len(), 2, "pool-c expired while still held: {visited:?}");
        assert_eq!(visited, store.current(), "the same samples, in the same order");
    }

    #[test]
    fn non_finite_values_never_reach_the_store() {
        let scraped = "\
q{pool=\"a\"} NaN
q{pool=\"b\"} +Inf
q{pool=\"c\"} -Inf
q{pool=\"d\"} 0.35
";
        let kept = parse(scraped);
        assert_eq!(kept.len(), 1, "only the finite sample survives: {kept:?}");
        let kept_value = kept.first().map(|o| o.value).expect("one sample kept");
        assert!((kept_value - 0.35).abs() < f64::EPSILON);
        assert!(
            kept.iter().all(|o| o.value.is_finite()),
            "a non-finite score outranks every finite one at the consumer"
        );
    }

    #[test]
    fn every_cache_reading_the_gateway_takes_is_relayed_and_bounded() {
        let names = grid_signals::llm_d::KV_METRICS
            .into_iter()
            .chain([grid_signals::llm_d::LLM_D_KV_CACHE_SPREAD]);
        for name in names {
            assert!(
                PEER_SIGNAL_NAMES.contains(&name),
                "{name} is read by the gateway but never relayed to a peer"
            );
            assert!(
                UNIT_SIGNALS.contains(&name),
                "{name} is a share the gateway refuses above one, but a hub accepts any value"
            );
        }
    }

    #[test]
    fn the_epp_pool_saturation_the_gateway_prefers_is_relayed_unbounded() {
        let name = grid_signals::llm_d::LLM_D_POOL_SATURATION;
        assert!(
            PEER_SIGNAL_NAMES.contains(&name),
            "{name} is read by the gateway but never relayed"
        );
        assert!(
            in_range(&peer_sample(name, "pool-b", 2.5)),
            "an oversubscribed pool reads above one and must survive the hub"
        );
    }

    #[test]
    fn llm_d_kv_cache_spread_is_relayed_as_a_bounded_share() {
        let spread = peer_sample("llm_d_epp_std_dev_kv_cache_utilization", "pool-b", 0.71);
        assert_eq!(
            refusal(&spread),
            None,
            "the pinned EPP spread series must be accepted and relayed to remote gateways"
        );

        let invalid_spread = peer_sample("llm_d_epp_std_dev_kv_cache_utilization", "pool-b", 1.01);
        assert_eq!(
            refusal(&invalid_spread),
            Some(PeerSignalRefusal::Value),
            "the KV-cache spread is a normalized share and must stay within one"
        );
    }
}
