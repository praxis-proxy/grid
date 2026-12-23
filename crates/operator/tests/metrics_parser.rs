// Copyright 2026 Praxis Proxy Authors
//! Check that a shared Prometheus scrape produces the right routing signals.

#[cfg(test)]
mod tests {
    use operator::metrics_parser::{MetricNames, parse_prometheus_text};
    use scoring::{BackendConfig, BackendKind, GridState, ProviderKind, ScoringWeights, score_backends};

    #[test]
    fn scoring_uses_the_first_queue_sample_and_later_health_for_each_pool() -> Result<(), Box<dyn std::error::Error>> {
        let scrape = r#"queued{name="offline"} 0
queued{name="chat"} NaN
queued{name="chat"} 2
requests_total{name="chat"} 999
queued{name="chat"} 8
ready{name="offline"} 0
ready{name="chat"} 1"#;
        let mut state = GridState::new();

        for pool in ["chat", "offline"] {
            let names = MetricNames {
                healthy: Some("ready".to_owned()),
                pool_name: Some(pool.to_owned()),
                queue_capacity: Some(8.0),
                queue_depth: Some("queued".to_owned()),
                ..MetricNames::default()
            };
            let metrics = parse_prometheus_text(scrape, &names)?.into_backend_metrics();

            state.add_backend(BackendConfig::new(
                pool.to_owned(),
                0.0,
                0.0,
                format!("https://{pool}.example"),
                BackendKind::Local,
                ProviderKind::OpenAi,
                None,
            ))?;
            state.set_metrics(pool.to_owned(), metrics);
        }

        let weights = ScoringWeights::default();
        let ranked = score_backends(&state, &weights, None);

        assert_eq!(ranked.len(), 1, "late health samples exclude the offline pool");
        let selected = ranked.first().ok_or("missing healthy pool")?;
        assert_eq!(selected.name, "chat", "health belongs to the selected pool");
        assert!(
            (selected.breakdown.queue_depth - weights.queue_depth * 0.75).abs() < f64::EPSILON,
            "a queue with two of eight slots occupied contributes 75% of its weight"
        );
        Ok(())
    }
}
