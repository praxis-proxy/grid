#!/usr/bin/env python3
"""Capture pool metrics from pinned upstream EPP registries without Kubernetes.

Requires gh, Go, and network access. Each upstream tree and its temporary test
live in a disposable directory. Output is Prometheus text from the real metric
registration and recording code, not a hand-written approximation of a scrape.
"""

import argparse
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile


RELEASES = {
    "v0.9.0": ("5f4e762f341a5196393ce79f8a57c3e1900c4a6b", 1002),
    "v0.10.0": ("71f4f0999f95b96c49a9d0c4afbd18dfdb943c26", 1001),
    "v0.11.0": ("a5cbe600ebade00cf3e9885beaf2bfacddeabce1", 1001),
}
ROOT = Path(__file__).resolve().parents[1]


def go_environment() -> dict[str, str]:
    """Pass Go's executable, home, temporary and cache paths without credentials."""
    allowed = ("PATH", "HOME", "TMPDIR", "TMP", "TEMP", "GOCACHE", "GOPATH", "GOMODCACHE", "GOTOOLCHAIN")
    return {name: os.environ[name] for name in allowed if name in os.environ}


def capture(version: str, output: Path) -> None:
    """Record two pools and verify default request-metric fairness cardinality."""
    commit, series = RELEASES[version]
    output.mkdir(parents=True, exist_ok=True)
    destination = output.resolve() / f"{version}.prom"
    with tempfile.TemporaryDirectory(prefix="grid-epp-") as temporary:
        work = Path(temporary)
        archive = work / "source.tar.gz"
        with archive.open("wb") as stream:
            subprocess.run(
                ["gh", "api", f"repos/llm-d/llm-d-router/tarball/{commit}"],
                stdout=stream,
                check=True,
            )
        source = work / "source"
        source.mkdir()
        with tarfile.open(archive) as bundle:
            for member in bundle.getmembers():
                _, separator, relative = member.name.partition("/")
                if separator and relative:
                    member.name = relative
                    bundle.extract(member, source, filter="data")
        harness = source / "pkg/epp/metrics/grid_compatibility_test.go"
        harness.write_bytes((ROOT / "tests/fixtures/epp/capture_test.go").read_bytes())
        (source / "pkg/epp/server/grid_metric_options_test.go").write_bytes(
            (ROOT / "tests/fixtures/epp/options_test.go").read_bytes()
        )
        if version == "v0.11.0":
            (harness.parent / "grid_fairness_limit_test.go").write_bytes(
                (ROOT / "tests/fixtures/epp/fairness_limit_test.go").read_bytes()
            )
        environment = dict(
            go_environment(),
            GRID_EPP_METRICS_OUTPUT=str(destination),
            GRID_EPP_FAIRNESS_SERIES=str(series),
            GRID_EPP_CONFIGURABLE_FAIRNESS=str(version == "v0.11.0").lower(),
            GRID_EPP_MANIFEST_DIR=str(ROOT / "tests/e2e/topologies/grid-llmd-pool-metrics/resources"),
        )
        subprocess.run(
            [
                "go", "test", "./pkg/epp/metrics", "./pkg/epp/datalayer/logger", "./pkg/epp/server",
                "-run", "^Test(GridCompatibilityCapture|GridFairnessZeroLimit|GridMetricOptions|GridDeploymentArgs|RefreshPrometheusMetricsAvgValues)$",
                "-count=1", "-v",
            ],
            cwd=source,
            env=environment,
            check=True,
        )
        print(f"{version} {commit}: {destination}", flush=True)


def main() -> None:
    """Capture selected releases; fixture regeneration is always explicit."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", choices=RELEASES, action="append")
    parser.add_argument("--output-dir", type=Path, required=True)
    arguments = parser.parse_args()
    for version in arguments.version or RELEASES:
        capture(version, arguments.output_dir)


if __name__ == "__main__":
    main()
