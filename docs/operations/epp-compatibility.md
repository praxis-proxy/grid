# EPP metric compatibility

AI Grid Network (AGN) uses EPP pool metrics to compare provider sites. This
matrix verifies the metric contract of **v0.9.0, v0.10.0 and v0.11.0**, not
every patch or future release in those lines. It does not qualify replacing
the local endpoint picker with Grid.

## Verified releases

| EPP release | Modern pool gauges | Deprecated `inference_pool_*` aliases | Request metric fairness-ID control |
|---|---|---|---|
| [v0.9.0][v09] | Present | Present | No built-in bound found in request counter recording; 1,002 distinct IDs produce 1,002 series. No `--fairness-id-metric-label-limit` flag. |
| [v0.10.0][v10] | Present | Present | Fixed limit of 1,000 nonempty IDs plus an `other` overflow bucket: 1,002 IDs produce 1,001 series. No configurable CLI limit. |
| [v0.11.0][v11] | Present | Removed for these core gauges | Default limit of 1,000 nonempty IDs plus `other`; configurable with `--fairness-id-metric-label-limit`. Zero folds nonempty IDs into `other`. |

Use modern names for **all three versions**. The modern family was already
present in v0.9.0; it is incorrect to describe v0.9/v0.10 as exporting only
the deprecated family. Do not sum old and new aliases: they describe the same
observations.

The fairness limits above describe the tested core request counter, not an
overall bound on every EPP metric or third-party plugin. Empty fairness IDs
are a separate value, and model, priority, histogram and other label dimensions
can multiply the series count. The configurable limit bounds metric labels;
it does not disable fairness scheduling. Prometheus relabeling can limit
ingestion but cannot prevent allocation inside EPP. Prefer a bounded EPP
release for deployments with untrusted request-derived fairness IDs.

## Pool signals and configuration

| Grid input | Modern metric | Unit |
|---|---|---|
| Queue depth | `llm_d_epp_average_queue_size` | Waiting requests per ready endpoint, averaged over the pool |
| KV-cache pressure | `llm_d_epp_average_kv_cache_utilization` | Fraction, 0-1 |
| Readiness / endpoint count | `llm_d_epp_ready_endpoints` | Number of ready endpoints |
| Running requests | `llm_d_epp_average_running_requests` | Running requests per endpoint, averaged over the pool |

Each gauge uses **`name="<InferencePool name>"`**. Configure `poolName`
explicitly so another pool's sample cannot satisfy the scrape. The raw queue
count needs a capacity denominator for the operator's normalized score; this
does not change the raw queue count relayed to the Grid Gateway.

```yaml
metricsConfig:
  endpoint: http://llmd-epp-metrics.inference.svc.cluster.local:9090
  poolName: pool-a
  queueCapacity: 4
  signalNames:
    queueDepth: llm_d_epp_average_queue_size
    kvCacheUtilization: llm_d_epp_average_kv_cache_utilization
    healthy: llm_d_epp_ready_endpoints
```

`queueCapacity: 4` is the deterministic test topology's denominator, not a
production recommendation. Choose it for the actual serving pool.

Both pools in the [qualification topology][topology] already use this modern
mapping. The xtask-generated configuration preserves it. The demo reader
selects the requested pool and reads the value before any optional timestamp.

For v0.11.0, an optional EPP argument can reduce retained fairness labels:

```yaml
args:
  - --fairness-id-metric-label-limit=64
```

This fragment adds one argument to the EPP's existing argument list; it is not
a complete deployment configuration. Do not pass this flag to v0.9.0 or
v0.10.0: their server options do not define it. The checked-in v0.11.0 demo
uses the bounded upstream default; Grid does not require this optional flag.

### Deployment argument differences

Pool A's checked-in EPP arguments parse in all three releases. Pool B's HTTP
and mTLS manifests additionally pass `--feature-gates=flowControl`, a CLI
option present in v0.11.0 but **absent in v0.9.0 and v0.10.0**.

For a basic metric experiment with either earlier release, remove that
argument from both pool-B deployment variants in a separate topology copy;
the remaining arguments parse in the tested releases. An image override
alone is insufficient. The capture harness verifies both the rejection of
the unchanged arguments and the documented adjustment.

This adjustment does not enable flow control in the older release. The full
cross-site qualification expects pool-B flow-control telemetry and is not
qualified for these earlier versions. Keep v0.11.0 for that proof. Enabling
older releases' flow control through their configuration format is outside
this metric-contract matrix.

## Validation and limitations

The committed fixtures were generated on 2026-12-14 by executing the real
upstream metric registration and recording functions at pinned commits. A
small Go test records two pools with different values, gathers the upstream
Prometheus registry, and verifies request-counter cardinality for 1,002
nonempty fairness IDs. The harness also exercises upstream logger averages,
server flag registration/parsing, and the v0.11.0 zero-limit behavior. This
includes parsing both pools' HTTP and mTLS deployment arguments against each
release's flags, with the documented pool-B adjustment for earlier releases.
It runs without Kubernetes or an inference engine.

| Release | Exact source commit | Queue / KV / ready samples for pool-a | Samples for pool-b | Default request series |
|---|---|---|---|---|
| v0.9.0 | `5f4e762f341a5196393ce79f8a57c3e1900c4a6b` | 2 / 0.25 / 2 | 6 / 0.75 / 4 | 1,002 |
| v0.10.0 | `71f4f0999f95b96c49a9d0c4afbd18dfdb943c26` | 2 / 0.25 / 2 | 6 / 0.75 / 4 | 1,001 |
| v0.11.0 | `a5cbe600ebade00cf3e9885beaf2bfacddeabce1` | 2 / 0.25 / 2 | 6 / 0.75 / 4 | 1,001 |

Grid tests feed these fixtures through the operator scoring parser, the demo
reader, and the Gateway's relayed-signal reader. They check pool selection,
queue normalization, KV fractions, ready counts, and alias handling. The
Gateway test also checks readiness loss and derived in-flight/pressure values.

**This is metric-contract validation, not full deployment qualification.** The
fixtures are controlled registry output, not captures of a deployed EPP under
inference traffic. They do not prove image startup, Kubernetes discovery,
metrics authentication, scheduling, failover or performance for each version.
Additional flow-control, latency, error-ratio, per-endpoint and KV-spread
series are not covered by this matrix. Do not assume identical contracts
across these releases or infer that an absent series means zero pressure.

The `llm_d_router_epp_*` fallback retained by the demo is not emitted by these
three verified releases. It is legacy compatibility behavior, not a tested
release mapping.

Use the [full topology guide][topology] for deployed qualification. Record the
exact EPP image digest, configuration, scrape evidence and runtime results
when expanding support beyond this metric contract.

## Reproduce

Prerequisites: Python 3.12+, authenticated `gh`, network access and a Go
toolchain compatible with each pinned upstream module. The script downloads
immutable source commits into disposable directories and runs the selected
capture, option and logger tests. It uses the normal Go module and build caches.
Only `gh` inherits GitHub credentials; upstream tests receive an explicit
environment containing executable, home, temporary and Go cache paths plus
the fixture settings.

```console
python3 scripts/test-capture-epp-metrics.py
python3 scripts/capture-epp-metrics.py --output-dir /tmp/epp-metrics
diff -u tests/fixtures/epp/v0.9.0.prom /tmp/epp-metrics/v0.9.0.prom
diff -u tests/fixtures/epp/v0.10.0.prom /tmp/epp-metrics/v0.10.0.prom
diff -u tests/fixtures/epp/v0.11.0.prom /tmp/epp-metrics/v0.11.0.prom
cargo test -p operator --lib pinned_epp --locked
cargo test -p xtask llmd_pool_metrics_demo --locked
cargo test --manifest-path crates/gateway/Cargo.toml -p ai-grid-filters --lib pinned_epp --locked
```

[v09]: https://github.com/llm-d/llm-d-router/blob/5f4e762f341a5196393ce79f8a57c3e1900c4a6b/pkg/epp/metrics/metrics.go
[v10]: https://github.com/llm-d/llm-d-router/blob/71f4f0999f95b96c49a9d0c4afbd18dfdb943c26/pkg/epp/metrics/metrics.go
[v11]: https://github.com/llm-d/llm-d-router/blob/a5cbe600ebade00cf3e9885beaf2bfacddeabce1/pkg/epp/metrics/metrics.go
[topology]: ../../tests/e2e/topologies/grid-llmd-pool-metrics/README.md
