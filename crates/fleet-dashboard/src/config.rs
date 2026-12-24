//! The optional config file the Helm chart renders: thresholds, hub position,
//! and query overrides, merged over the defaults.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use serde::Deserialize;

use crate::{
    geocode::{self, Coordinates},
    model::{self, Hub, LocationSource},
    queries::Thresholds,
};

/// Why the config file could not be used.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file could not be read.
    #[error("read config {path}: {source}")]
    Read {
        /// The configured path.
        path: PathBuf,
        /// The I/O failure.
        source: std::io::Error,
    },
    /// The file is not the expected YAML.
    #[error("parse config {path}: {source}")]
    Parse {
        /// The configured path.
        path: PathBuf,
        /// The decode failure.
        source: serde_yaml::Error,
    },
}

/// Thresholds as written; `Option` so an explicit 0 is an override, not an
/// absent key.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ThresholdsYaml {
    /// GPU utilization percent at or above which a site is yellow.
    gpu_util_warn: Option<f64>,
    /// Queue depth at or above which a site is yellow.
    queue_warn: Option<f64>,
    /// Median latency in milliseconds at or above which a site is yellow.
    latency_warn_ms: Option<f64>,
    /// Consecutive unreachable polls at or above which a site is red.
    red_after_failures: Option<u32>,
}

/// The hub as written.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct HubYaml {
    /// Display name; an empty name means no hub.
    name: String,
    /// Cloud region code, geocoded when coordinates are absent.
    region: String,
    /// Latitude in degrees.
    lat: Option<f64>,
    /// Longitude in degrees.
    lng: Option<f64>,
}

/// Freshness classification settings as written in the config file.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct FreshnessYaml {
    /// Maximum age in seconds before a retained Prometheus sample is stale.
    sample_stale_after_seconds: Option<u64>,
}

/// The file's root.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct FileYaml {
    /// Threshold overrides.
    thresholds: Option<ThresholdsYaml>,
    /// The hub glyph.
    hub: Option<HubYaml>,
    /// PromQL overrides by key.
    queries: BTreeMap<String, String>,
    /// Source-sample timestamp queries for custom PromQL expressions.
    sample_times: BTreeMap<String, String>,
    /// Freshness classification configuration.
    freshness: Option<FreshnessYaml>,
}

/// The effective configuration: file values over defaults.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfigFile {
    /// When a site turns yellow or red.
    pub thresholds: Thresholds,
    /// The hub glyph, when configured.
    pub hub: Option<Hub>,
    /// PromQL overrides by key.
    pub queries: BTreeMap<String, String>,
    /// PromQL expressions that return raw source-sample timestamps.
    pub sample_times: BTreeMap<String, String>,
    /// Age after which a retained Prometheus value is shown as stale.
    pub sample_stale_after_seconds: u64,
}

impl Default for ConfigFile {
    fn default() -> Self {
        Self {
            thresholds: Thresholds::default(),
            hub: None,
            queries: BTreeMap::new(),
            sample_times: BTreeMap::new(),
            sample_stale_after_seconds: 45,
        }
    }
}

impl ConfigFile {
    /// The defaults with `path` merged over them, or just the defaults when
    /// there is no path.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] when the file cannot be read or is not valid YAML.
    pub fn load(path: Option<&Path>) -> Result<Self, ConfigError> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        let raw: FileYaml = serde_yaml::from_str(&text).map_err(|source| ConfigError::Parse {
            path: path.to_owned(),
            source,
        })?;
        let mut config = Self::default();
        if let Some(thresholds) = &raw.thresholds {
            merge_thresholds(&mut config.thresholds, thresholds);
        }
        config.hub = raw.hub.filter(|hub| !hub.name.is_empty()).map(hub_from);
        config.queries = raw.queries;
        config.sample_times = raw.sample_times;
        if let Some(seconds) = raw.freshness.and_then(|freshness| freshness.sample_stale_after_seconds) {
            config.sample_stale_after_seconds = seconds;
        }
        Ok(config)
    }

    /// The thresholds the SPA displays. `red_after_failures` stays server-side;
    /// the UI only ever sees its outcome.
    #[must_use]
    pub fn api_thresholds(&self) -> model::Thresholds {
        model::Thresholds {
            gpu_util_warn: self.thresholds.gpu_util_warn,
            queue_warn: self.thresholds.queue_warn,
            latency_warn_ms: self.thresholds.latency_warn_ms,
        }
    }
}

/// Overrides each threshold the file sets.
fn merge_thresholds(into: &mut Thresholds, from: &ThresholdsYaml) {
    if let Some(value) = from.gpu_util_warn {
        into.gpu_util_warn = value;
    }
    if let Some(value) = from.queue_warn {
        into.queue_warn = value;
    }
    if let Some(value) = from.latency_warn_ms {
        into.latency_warn_ms = value;
    }
    if let Some(value) = from.red_after_failures {
        into.red_after_failures = value;
    }
}

/// Resolves a complete valid explicit pair first, then an approximate region location.
fn hub_from(hub: HubYaml) -> Hub {
    let explicit = hub
        .lat
        .zip(hub.lng)
        .and_then(|(latitude, longitude)| Coordinates::checked(latitude, longitude));
    let (coordinates, location_source) = explicit.map_or_else(
        || {
            geocode::lookup(&hub.region).map_or((None, None), |coordinates| {
                (Some(coordinates), Some(LocationSource::RegionEstimate))
            })
        },
        |coordinates| (Some(coordinates), Some(LocationSource::ExplicitCoordinates)),
    );
    let (lat, lng) = coordinates.map_or((None, None), |at| (Some(at.latitude), Some(at.longitude)));
    Hub {
        name: hub.name,
        region: hub.region,
        lat,
        lng,
        location_source,
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests")]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{ConfigError, ConfigFile, LocationSource};

    #[test]
    fn no_path_gives_the_defaults() {
        let config = ConfigFile::load(None).unwrap();
        assert_eq!(config.thresholds.gpu_util_warn, 90.0);
        assert_eq!(config.sample_stale_after_seconds, 45);
        assert!(config.hub.is_none() && config.queries.is_empty(), "{config:?}");
    }

    #[test]
    fn a_file_merges_over_the_defaults_and_geocodes_the_hub() {
        let path = temp_file(
            "merge",
            "thresholds:\n  gpuUtilWarn: 80\n  redAfterFailures: 3\nhub:\n  name: aigrid-ds-hub\n  region: us-east-1\nqueries:\n  gpuUtil: avg(custom_util)\n",
        );
        let config = ConfigFile::load(Some(&path)).unwrap();
        let thresholds = &config.thresholds;
        assert_eq!(
            (
                thresholds.gpu_util_warn,
                thresholds.queue_warn,
                thresholds.red_after_failures
            ),
            (80.0, 50.0, 3)
        );
        let hub = config.hub.as_ref().unwrap();
        assert_eq!(
            (hub.name.as_str(), hub.lat),
            ("aigrid-ds-hub", Some(38.95)),
            "a hub with only a region is geocoded"
        );
        assert_eq!(hub.location_source, Some(LocationSource::RegionEstimate));
        assert_eq!(
            config.queries.get("gpuUtil").map(String::as_str),
            Some("avg(custom_util)")
        );
    }

    #[test]
    fn an_explicit_zero_threshold_is_honored() {
        let path = temp_file("zero", "thresholds:\n  redAfterFailures: 0\n  queueWarn: 0\n");
        let thresholds = ConfigFile::load(Some(&path)).unwrap().thresholds;
        assert_eq!(
            (
                thresholds.red_after_failures,
                thresholds.queue_warn,
                thresholds.gpu_util_warn
            ),
            (0, 0.0, 90.0)
        );
    }

    #[test]
    fn explicit_hub_coordinates_win_over_the_region_table() {
        let path = temp_file("hub", "hub:\n  name: hq\n  region: us-east-1\n  lat: 1.5\n  lng: 2.5\n");
        let hub = ConfigFile::load(Some(&path)).unwrap().hub.unwrap();
        assert_eq!((hub.lat, hub.lng), (Some(1.5), Some(2.5)));
        assert_eq!(hub.location_source, Some(LocationSource::ExplicitCoordinates));
    }

    #[test]
    fn invalid_or_partial_hub_coordinates_fall_back_to_region_or_remain_unknown() {
        let known = temp_file(
            "invalid-known",
            "hub:\n  name: hq\n  region: us-east-2\n  lat: 91\n  lng: 0\n",
        );
        let hub = ConfigFile::load(Some(&known)).unwrap().hub.unwrap();
        assert_eq!((hub.lat, hub.lng), (Some(40.09), Some(-82.75)));
        assert_eq!(hub.location_source, Some(LocationSource::RegionEstimate));

        let unknown = temp_file(
            "invalid-unknown",
            "hub:\n  name: hq\n  region: nowhere-9\n  lat: .nan\n  lng: 0\n",
        );
        let unknown_hub = ConfigFile::load(Some(&unknown)).unwrap().hub.unwrap();
        assert_eq!(
            (unknown_hub.lat, unknown_hub.lng, unknown_hub.location_source),
            (None, None, None)
        );
    }

    #[test]
    fn sample_freshness_threshold_and_custom_timestamp_queries_load_from_config() {
        let path = temp_file(
            "freshness",
            "freshness:\n  sampleStaleAfterSeconds: 75\nsampleTimes:\n  gpuUtil: min(timestamp(custom_util))\n",
        );
        let config = ConfigFile::load(Some(&path)).unwrap();
        assert_eq!(config.sample_stale_after_seconds, 75);
        assert_eq!(
            config.sample_times.get("gpuUtil").map(String::as_str),
            Some("min(timestamp(custom_util))")
        );
    }

    #[test]
    fn rejects_misspelled_freshness_threshold() {
        let path = temp_file("freshness-typo", "freshness:\n  sampleStaleAfterSecond: 75\n");
        assert!(
            ConfigFile::load(Some(&path))
                .unwrap_err()
                .to_string()
                .contains("sampleStaleAfterSecond")
        );
    }

    #[test]
    fn a_missing_file_is_an_error() {
        let err = ConfigFile::load(Some(Path::new("/nonexistent/fleet/config.yaml"))).unwrap_err();
        assert!(matches!(err, ConfigError::Read { .. }), "{err}");
    }

    #[test]
    fn api_thresholds_drop_red_after_failures() {
        let api = ConfigFile::load(None).unwrap().api_thresholds();
        assert_eq!(
            (api.gpu_util_warn, api.queue_warn, api.latency_warn_ms),
            (90.0, 50.0, 5000.0)
        );
    }

    // ---------------------------------------------------------------------------
    // Test Utilities
    // ---------------------------------------------------------------------------

    fn temp_file(name: &str, contents: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("fleet-config-{}-{name}.yaml", std::process::id()));
        std::fs::write(&path, contents).unwrap();
        path
    }
}
