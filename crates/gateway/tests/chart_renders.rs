//! The chart's default renders load in praxis, so a bad default fails here, not at pod start.
//!
//! Needs `helm` on PATH. Set `GRID_SKIP_CHART_RENDER=1` to skip where helm is absent;
//! otherwise a missing helm fails rather than passing vacuously.

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::expect_used, clippy::panic, clippy::indexing_slicing, reason = "tests")]
mod tests {
    use std::{
        path::PathBuf,
        process::Command,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use praxis_core::config::{Config, ConfigFile, DEFAULT_CONFIG};
    use serde::Deserialize as _;

    /// Values every case starts from: a rendered gateway config with no auth.
    const BASE: &[&str] = &[
        "--set=praxisConfig.source=render",
        "--set=grid.siteName=hub",
        "--set=praxisConfig.render.model=qwen3",
        "--set=praxisConfig.render.auth.mode=none",
    ];

    /// The default local backend, a local tls workload with its CA, and a remote peer.
    const CASES: &[(&str, &[&str])] = &[
        (
            "local plaintext",
            &[
                "--set=praxisConfig.render.backends[0].cluster=site-a",
                "--set=praxisConfig.render.backends[0].transport.mode=plaintext",
                "--set=praxisConfig.render.backends[0].endpoints[0]=10.0.0.5:8000",
            ],
        ),
        (
            "local tls",
            &[
                "--set=praxisConfig.render.backends[0].cluster=kserve",
                "--set=praxisConfig.render.backends[0].transport.mode=tls",
                "--set=praxisConfig.render.backends[0].transport.sni=qwen3.ns.svc",
                "--set=praxisConfig.render.backends[0].transport.ca.configMapName=service-ca",
                "--set=praxisConfig.render.backends[0].endpoints[0]=10.0.0.6:8443",
            ],
        ),
        (
            "remote peer",
            &[
                "--set=praxisConfig.render.backends[0].cluster=pool-b",
                "--set=praxisConfig.render.backends[0].site=site-b",
                "--set=praxisConfig.render.backends[0].transport.mode=mutual_tls",
                "--set=praxisConfig.render.backends[0].transport.sni=site-b.grid.internal",
                "--set=praxisConfig.render.backends[0].endpoints[0]=203.0.113.7:8443",
                "--set=gridIdentity.tlsSecretName=grid-site-identity",
                "--set=gridIdentity.caSecretName=grid-ca",
            ],
        ),
    ];

    /// The rendered praxis.yaml for `values`, or `None` when helm is absent and skipping is asked for.
    fn render(values: &[&str]) -> Option<String> {
        let chart = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../charts/praxis-gateway");
        let output = match Command::new("helm")
            .args(["template", "render"])
            .arg(&chart)
            .args(BASE)
            .args(values)
            .args(["--show-only", "templates/gateway-config.yaml"])
            .output()
        {
            Ok(output) => output,
            Err(_) if std::env::var("GRID_SKIP_CHART_RENDER").is_ok_and(|skip| skip == "1") => return None,
            Err(error) => panic!("helm is needed to render the chart ({error}); set GRID_SKIP_CHART_RENDER=1 to skip"),
        };
        assert!(
            output.status.success(),
            "helm template: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let config_map: serde_yaml::Value = serde_yaml::from_slice(&output.stdout).expect("a ConfigMap");
        Some(
            config_map["data"]["praxis.yaml"]
                .as_str()
                .expect("praxis.yaml")
                .to_owned(),
        )
    }

    /// Load `yaml` the way the gateway does at startup.
    fn load(yaml: &str) -> Result<(), String> {
        // Tests run as threads of one process, so each load needs its own file.
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            "chart-render-{}-{}.yaml",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
        std::fs::write(&path, yaml).expect("write");
        let file = ConfigFile::read(&path).map_err(|error| error.to_string())?;
        let loaded = Config::from_config_file_or(Some(&file), DEFAULT_CONFIG)
            .map(drop)
            .map_err(|error| error.to_string());
        let _removed = std::fs::remove_file(&path);
        loaded
    }

    #[test]
    fn a_provider_serving_from_the_provider_file_loads() {
        let Some(yaml) = render(&[
            "--set=image.flavor=grid-gateway",
            "--set=grid.networkName=grid",
            "--set=praxisConfig.render.role=provider",
            "--set=gridIdentity.tlsSecretName=grid-site-identity",
            "--set=praxisConfig.render.peerTrust.mode=spiffe",
            "--set=praxisConfig.render.gridServing.enabled=true",
            "--set=praxisConfig.render.gridServing.gatewayRefName=grid-gateway",
        ]) else {
            return;
        };
        assert!(
            yaml.contains("- filter: grid_provider"),
            "the provider file render:\n{yaml}"
        );
        load(&yaml).unwrap_or_else(|error| panic!("provider file render: {error}"));
    }

    #[test]
    fn every_default_render_loads() {
        for (name, values) in CASES {
            let Some(yaml) = render(values) else { return };
            load(&yaml).unwrap_or_else(|error| panic!("{name}: {error}"));
        }
    }

    #[test]
    fn a_grid_serving_render_with_site_route_tuning_loads() {
        for (setting, value) in [
            ("enabled", "false"),
            ("queued_request_seconds", "0"),
            ("prefix_tokens_per_queued_request", "0"),
            ("prefix_tokens_per_queued_request", "20000"),
        ] {
            let switch = format!("--set=praxisConfig.render.gridServing.siteRoute.prefixAffinity.{setting}={value}");
            let Some(yaml) = render(&[
                "--set=image.flavor=grid-gateway",
                "--set=praxisConfig.render.gridServing.enabled=true",
                "--set=praxisConfig.render.gridServing.networkName=grid",
                "--set=praxisConfig.render.gridServing.siteRoute.availability.shedding=true",
                &switch,
                "--set=gridIdentity.tlsSecretName=grid-site-identity",
                "--set=gridIdentity.caSecretName=grid-ca",
                "--set=praxisConfig.render.backends[0].cluster=pool-b",
                "--set=praxisConfig.render.backends[0].transport.mode=mutual_tls",
                "--set=praxisConfig.render.backends[0].transport.sni=site-b.grid.internal",
                "--set=praxisConfig.render.backends[0].endpoints[0]=203.0.113.7:8443",
            ]) else {
                return;
            };
            assert!(
                yaml.contains("availability:") && yaml.contains("shedding: true"),
                "the availability block is rendered:\n{yaml}"
            );
            assert!(
                yaml.contains("prefix_affinity:") && yaml.contains(&format!("{setting}: {value}")),
                "the prefix affinity {setting} switch renders:\n{yaml}"
            );
            load(&yaml).unwrap_or_else(|error| panic!("grid serving with site route tuning: {error}"));
        }
    }

    #[test]
    fn the_prefix_capacity_example_changes_only_the_cluster_limit() -> Result<(), Box<dyn std::error::Error>> {
        let Some(yaml) = render(&[
            "--set=image.flavor=grid-gateway",
            "--set=praxisConfig.render.gridServing.enabled=true",
            "--set=praxisConfig.render.gridServing.networkName=grid",
            "--set=gridIdentity.tlsSecretName=grid-site-identity",
            "--set=gridIdentity.caSecretName=grid-ca",
            concat!(
                "--values=",
                env!("CARGO_MANIFEST_DIR"),
                "/../../examples/gateway/prefix-capacity.yaml"
            ),
        ]) else {
            return Ok(());
        };

        load(&yaml)?;
        let config: serde_yaml::Value = serde_yaml::from_str(&yaml)?;
        let filters = config["filter_chains"][0]["filters"]
            .as_sequence()
            .ok_or("missing filters")?;
        let route = filters
            .iter()
            .find(|filter| filter["filter"] == "grid_site_route")
            .ok_or("missing route filter")?;
        let affinity = route.get("prefix_affinity").ok_or("missing prefix affinity")?;
        let settings = ai_grid_filters::AffinitySettings::deserialize(affinity)?;
        assert_eq!(settings.capacity.get(), 65_536, "enough room for 65,280 distinct keys");
        assert!(
            affinity.as_mapping().is_some_and(|fields| fields.len() == 1),
            "the example must leave other affinity options alone"
        );
        Ok(())
    }

    #[test]
    fn a_grid_serving_render_without_backends_loads() {
        let Some(yaml) = render(&[
            "--set=image.flavor=grid-gateway",
            "--set=praxisConfig.render.gridServing.enabled=true",
            "--set=praxisConfig.render.gridServing.networkName=grid",
            "--set=praxisConfig.render.gridServing.backendCAs[0].secretName=kserve-ca",
            "--set=gridIdentity.tlsSecretName=grid-site-identity",
            "--set=gridIdentity.caSecretName=grid-ca",
        ]) else {
            return;
        };
        assert!(
            yaml.contains("clusters: []") && !yaml.contains("load_balancer"),
            "grid_site_route declares no clusters and no load_balancer is rendered:\n{yaml}"
        );
        let parsed: serde_yaml::Value = serde_yaml::from_str(&yaml).expect("praxis.yaml");
        assert!(parsed.get("clusters").is_none(), "no top-level clusters:\n{yaml}");
        load(&yaml).unwrap_or_else(|error| panic!("grid serving without backends: {error}"));
    }
}
