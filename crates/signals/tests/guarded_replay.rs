//! Guarded publication replay through the poller's store interface.
//!
//! Compare direct and local aggregate replays of a fixed eight-provider response.
//! The aggregate omits the other sites, which still require withdrawal.
//! Run with
//! `cargo test --release -p grid-signals --test guarded_replay -- --ignored --nocapture`.

#[cfg(test)]
mod tests {
    use std::{
        hint::black_box,
        io::{self, Write as _},
        sync::Barrier,
        thread,
        time::{Duration, Instant},
    };

    use grid_signals::{Ingested, LoadStore, revision};

    // ---------------------------------------------------------------------------
    // Constants
    // ---------------------------------------------------------------------------

    /// Shared operator and store clock for deterministic publication ages.
    const NOW: i64 = 10_000;

    #[test]
    fn concurrent_direct_publishers_preserve_owner_and_sequence_boundaries() {
        let store = LoadStore::new(Duration::from_secs(30)).with_revision_guard(30_000);
        let east = publication("east", 8, 2);
        let west = publication("west", 8, 1);
        let stale = publication("east", 1, 1);

        let writers = [("east", &east), ("west", &west), ("east", &stale)];
        let start = Barrier::new(writers.len());
        thread::scope(|scope| {
            for (owner, text) in writers {
                let start = &start;
                let store = &store;
                let _writer = scope.spawn(move || {
                    start.wait();
                    for _ in 0..32 {
                        store.ingest_at(text, NOW, NOW, owner);
                    }
                });
            }
        });

        let other = store.learning_state("west/p7", NOW, 30_000);
        assert!(other.epoch.is_some());
        assert!(store.learning_state("east/p7", NOW, 30_000).epoch.is_some());
        assert_eq!(store.ingest_at(&stale, NOW, NOW, "east").unparsed, 2);
        assert!(store.learning_state("east/p7", NOW, 30_000).epoch.is_some());

        let partial = publication("east", 1, 3);
        assert_eq!(store.ingest_at(&partial, NOW, NOW, "east").kept, 2);
        assert_eq!(store.learning_state("east/p7", NOW, 30_000).epoch, None);
        assert_eq!(store.newest_at("east/p7"), Some(NOW));
        assert_eq!(store.ingest_at(&east, NOW, NOW, "east").unparsed, 16);
        assert_eq!(store.learning_state("east/p7", NOW, 30_000).epoch, None);

        assert_eq!(store.ingest_at(&west, NOW, NOW, "east").mismatched, 16);
        assert_eq!(store.newest_at("east/p7"), None);
        assert_eq!(store.learning_state("west/p7", NOW, 30_000), other);
        assert_eq!(store.newest_at("west/p7"), Some(NOW));
    }

    #[test]
    #[ignore = "release-mode timing comparison with variable retained provider counts"]
    fn replay_eight_providers_with_unrelated_sites() -> io::Result<()> {
        let text = publication("east", 8, 1);
        for source in ["east", "hub"] {
            let store = LoadStore::new(Duration::from_secs(30))
                .with_local_site("hub")
                .with_revision_guard(30_000);
            assert_eq!(store.ingest_at(&text, NOW, NOW, source).kept, 16);
            let initial = store.learning_state("east/p7", NOW, 30_000);
            assert!(initial.epoch.is_some());

            for sites in 0_usize..=15 {
                if sites > 0 {
                    let owner = format!("other{sites}");
                    let other = publication(&owner, 256, 1);
                    assert_eq!(store.ingest_at(&other, NOW, NOW, &owner).kept, 512);
                }
                if matches!(sites, 0 | 1 | 4 | 15) {
                    assert_eq!(store.ingest_at(&text, NOW, NOW, source), Ingested::default());
                    let median = replay_time(&store, &text, source);
                    writeln!(
                        io::stdout(),
                        "{source}, {sites} other sites, median for 256 replays {median:?}"
                    )?;
                    assert_eq!(store.learning_state("east/p7", NOW, 30_000), initial);
                }
            }
        }
        Ok(())
    }

    // ---------------------------------------------------------------------------
    // Test Utilities
    // ---------------------------------------------------------------------------

    /// Median of seven warmed replay batches, excluding setup and result checks.
    fn replay_time(store: &LoadStore, text: &str, source: &str) -> Duration {
        let mut batches = [Duration::ZERO; 7];
        for batch in &mut batches {
            let start = Instant::now();
            for _ in 0..256 {
                black_box(store.ingest_at(black_box(text), NOW, NOW, source));
            }
            *batch = start.elapsed();
        }
        batches.sort_unstable();
        let [_, _, _, median, ..] = batches;
        median
    }

    /// One complete publication with a single pressure sample per provider.
    fn publication(site: &str, count: usize, sequence: u64) -> String {
        (0..count)
            .map(|number| {
                let labels = format!(r#"grid_site="{site}",grid_provider="p{number}""#);
                format!(
                    "{}{{{labels},provider_uid=\"u{number}\",publisher_epoch=\"1\",batch_sequence=\"{sequence}\",\
                     batch_samples=\"1\"}} 1 {NOW}\nqueue{{{labels},worker=\"w0\"}} {number} {NOW}\n",
                    revision::METRIC
                )
            })
            .collect()
    }
}
