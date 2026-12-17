//! Registration and ranking through the public scoring API.

#[cfg(test)]
mod tests {
    use scoring::{
        BackendConfig, BackendKind, BackendMetrics, CoreError, GridState, ProviderKind, ScoringWeights, score_backends,
    };

    #[test]
    fn tied_scores_keep_registration_order_and_the_first_endpoint() -> Result<(), CoreError> {
        let mut state = GridState::new();
        state.set_metrics(
            "pool-0".to_owned(),
            BackendMetrics {
                healthy: false,
                ..BackendMetrics::healthy_default()
            },
        );

        let names: Vec<_> = (0..1_024).rev().map(|index| format!("pool-{index}")).collect();
        for name in &names {
            state.add_backend(backend(name, BackendKind::Local))?;
        }
        state.set_metrics("pool-1".to_owned(), BackendMetrics::healthy_default());

        for duplicate in ["pool-0", "pool-1", "pool-1023"] {
            assert!(
                matches!(
                    state.add_backend(backend(duplicate, BackendKind::Remote)),
                    Err(CoreError::DuplicateBackend { name }) if name == duplicate
                ),
                "a remote backend must not displace {duplicate}"
            );
        }

        assert!(
            state.backends().iter().map(|backend| &backend.name).eq(&names),
            "registration should retain every original backend in insertion order"
        );

        let ranked = score_backends(&state, &ScoringWeights::default(), None);
        assert!(
            ranked
                .iter()
                .map(|backend| &backend.name)
                .eq(names.iter().filter(|name| *name != "pool-0")),
            "equal scores should preserve registration order and exclude the unhealthy backend"
        );
        assert!(
            ranked.iter().all(|backend| backend.endpoint == "http://local.example"),
            "duplicates must not change the endpoint selected for routing"
        );

        Ok(())
    }

    // ---------------------------------------------------------------------------
    // Test Utilities
    // ---------------------------------------------------------------------------

    /// Creates a local or remote provider with a distinct endpoint.
    fn backend(name: &str, kind: BackendKind) -> BackendConfig {
        let endpoint = if kind == BackendKind::Local {
            "http://local.example"
        } else {
            "http://remote.example"
        };

        BackendConfig::new(
            name.to_owned(),
            0.001,
            0.002,
            endpoint.to_owned(),
            kind,
            ProviderKind::OpenAi,
            None,
        )
    }
}
