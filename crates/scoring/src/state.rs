//! Grid state snapshot.

use std::{collections::HashMap, hash::BuildHasher as _};

use crate::{backend::BackendConfig, error::CoreError, metrics::BackendMetrics};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Maximum number of backends registered without a name index.
const LINEAR_SCAN_LIMIT: usize = 32;

// ---------------------------------------------------------------------------
// Grid State
// ---------------------------------------------------------------------------

/// Snapshot of the grid's known backends and their metrics.
///
/// For MVP, this is populated from static configuration.
/// In production, it will be backed by the local CRDT replica
/// populated via SWIM gossip.
#[derive(Clone, Debug, Default)]
pub struct GridState {
    /// Registered backends in insertion order.
    backends: Vec<BackendConfig>,

    /// Earliest possible match for each name hash in a large inventory.
    first_by_hash: Option<HashMap<u64, usize>>,

    /// Per-backend metrics keyed by backend name.
    metrics: HashMap<String, BackendMetrics>,
}

impl GridState {
    /// Creates an empty grid state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a backend in registration order, preserving any existing metrics.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::DuplicateBackend`] if the exact name is
    /// already registered. The original configuration and its metrics
    /// remain unchanged.
    ///
    /// # Examples
    ///
    /// ```
    /// # fn main() -> Result<(), scoring::CoreError> {
    /// use scoring::{BackendConfig, BackendKind, BackendMetrics, CoreError, GridState, ProviderKind};
    ///
    /// let backend = |name: &str| BackendConfig::new(
    ///     name.to_owned(), 0.01, 0.02, "http://localhost:8080".to_owned(),
    ///     BackendKind::Local, ProviderKind::OpenAi, None,
    /// );
    /// let mut state = GridState::new();
    /// state.set_metrics("west".to_owned(), BackendMetrics::healthy_default());
    /// state.add_backend(backend("west"))?;
    /// state.add_backend(backend("West"))?;
    /// assert!(matches!(
    ///     state.add_backend(backend("west")),
    ///     Err(CoreError::DuplicateBackend { name }) if name == "west"
    /// ));
    ///
    /// for index in 0..128 {
    ///     state.add_backend(backend(&format!("pool-{index}")))?;
    /// }
    ///
    /// for duplicate in ["west", "pool-127"] {
    ///     assert!(matches!(
    ///         state.add_backend(backend(duplicate)),
    ///         Err(CoreError::DuplicateBackend { name }) if name == duplicate
    ///     ));
    /// }
    /// assert_eq!(state.backend_count(), 130);
    /// assert_eq!(state.backends().first().map(|entry| entry.name.as_str()), Some("west"));
    /// assert!(state.metrics("west").is_some_and(|metrics| metrics.healthy));
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// [`CoreError::DuplicateBackend`]: crate::CoreError::DuplicateBackend
    pub fn add_backend(&mut self, backend: BackendConfig) -> Result<(), CoreError> {
        let position = self.backends.len();
        let candidates = if position < LINEAR_SCAN_LIMIT {
            self.backends.as_slice()
        } else {
            let index = self.first_by_hash.get_or_insert_with(|| {
                let mut index = HashMap::with_capacity(position.saturating_add(1));
                for (offset, existing) in self.backends.iter().enumerate() {
                    first_position(&mut index, &existing.name, offset);
                }
                index
            });

            // A new hash starts at the end. A collision can only match at
            // or after the first backend with that hash.
            let first = first_position(index, &backend.name, position);
            self.backends.get(first..).unwrap_or(&self.backends)
        };

        if candidates.iter().any(|existing| existing.name == backend.name) {
            return Err(CoreError::DuplicateBackend { name: backend.name });
        }

        self.backends.push(backend);
        Ok(())
    }

    /// Returns the number of registered backends.
    #[must_use]
    pub fn backend_count(&self) -> usize {
        self.backends.len()
    }

    /// Returns all backends in registration order.
    #[must_use]
    pub fn backends(&self) -> &[BackendConfig] {
        &self.backends
    }

    /// Returns metrics for a backend by name.
    #[must_use]
    pub fn metrics(&self, name: &str) -> Option<&BackendMetrics> {
        self.metrics.get(name)
    }

    /// Updates metrics for a named backend.
    pub fn set_metrics(&mut self, name: String, metrics: BackendMetrics) {
        self.metrics.insert(name, metrics);
    }
}

// ---------------------------------------------------------------------------
// Utility Functions
// ---------------------------------------------------------------------------

/// Records the earliest position associated with this name hash.
fn first_position(index: &mut HashMap<u64, usize>, name: &str, position: usize) -> usize {
    let hash = index.hasher().hash_one(name);
    *index.entry(hash).or_insert(position)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{BackendKind, ProviderKind};

    #[test]
    fn empty_state() {
        let state = GridState::new();
        assert_eq!(state.backend_count(), 0, "new state should be empty");
    }

    #[test]
    fn add_and_count() {
        let mut state = GridState::new();
        state
            .add_backend(test_backend("a"))
            .unwrap_or_else(|_| std::process::abort());
        state
            .add_backend(test_backend("b"))
            .unwrap_or_else(|_| std::process::abort());
        assert_eq!(state.backend_count(), 2, "should have 2 backends");
    }

    #[test]
    fn small_inventories_reject_exact_names_without_an_index() -> Result<(), CoreError> {
        let mut state = GridState::new();
        for original in ["", "west", "West", "\u{e9}", "e\u{301}"] {
            state.add_backend(test_backend(original))?;
            assert!(
                matches!(
                    state.add_backend(test_backend(original)),
                    Err(CoreError::DuplicateBackend { name }) if name == original
                ),
                "the exact duplicate name must be returned"
            );
        }

        assert_eq!(state.backend_count(), 5, "failed registrations must not append");
        assert!(state.first_by_hash.is_none(), "small inventories need no index");
        Ok(())
    }

    #[test]
    fn index_covers_earlier_names_and_survives_cloning() -> Result<(), CoreError> {
        let mut state = GridState::new();
        for offset in 0..LINEAR_SCAN_LIMIT {
            state.add_backend(test_backend(&format!("pool-{offset}")))?;
        }
        assert!(state.first_by_hash.is_none(), "the threshold is inclusive");

        assert!(
            matches!(
                state.add_backend(test_backend("pool-0")),
                Err(CoreError::DuplicateBackend { name }) if name == "pool-0"
            ),
            "the first indexed lookup must check the original names"
        );
        assert!(state.first_by_hash.is_some(), "larger inventories need a name index");

        state.add_backend(test_backend("later"))?;
        let mut snapshot = state.clone();
        for original in ["pool-0", "later"] {
            assert!(
                matches!(
                    snapshot.add_backend(test_backend(original)),
                    Err(CoreError::DuplicateBackend { name }) if name == original
                ),
                "cloned states must reject names registered before and after indexing"
            );
        }

        state.add_backend(test_backend("next"))?;
        snapshot.add_backend(test_backend("next"))?;
        assert_eq!(
            snapshot.backend_count(),
            state.backend_count(),
            "indexes must grow independently"
        );
        Ok(())
    }

    #[test]
    fn hash_collisions_preserve_distinct_names_and_detect_later_duplicates() -> Result<(), Box<dyn std::error::Error>> {
        let mut state = GridState::new();
        for offset in 0..=LINEAR_SCAN_LIMIT {
            state.add_backend(test_backend(&format!("pool-{offset}")))?;
        }

        let index = state.first_by_hash.as_mut().ok_or("missing name index")?;
        let collision = index.hasher().hash_one("collision");
        index.insert(collision, 0);

        state.add_backend(test_backend("collision"))?;
        assert_eq!(
            state.first_by_hash.as_ref().and_then(|entries| entries.get(&collision)),
            Some(&0),
            "the earlier position must remain reachable"
        );
        assert!(
            matches!(
                state.add_backend(test_backend("collision")),
                Err(CoreError::DuplicateBackend { name }) if name == "collision"
            ),
            "a duplicate can occur after the first matching hash"
        );
        Ok(())
    }

    #[test]
    fn set_and_get_metrics() {
        let mut state = GridState::new();
        state.set_metrics("test".to_owned(), BackendMetrics::healthy_default());
        let got = state.metrics("test");
        assert!(got.is_some(), "should have metrics");
        assert!(got.is_some_and(|bm| bm.healthy), "should be healthy");
    }

    #[test]
    fn missing_metrics_returns_none() {
        let state = GridState::new();
        assert!(state.metrics("nope").is_none(), "should be None");
    }

    // -----------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------

    /// Creates a test backend with the given name.
    fn test_backend(name: &str) -> BackendConfig {
        BackendConfig::new(
            name.to_owned(),
            0.01,
            0.02,
            "http://localhost:8080".to_owned(),
            BackendKind::Local,
            ProviderKind::OpenAi,
            None,
        )
    }
}
