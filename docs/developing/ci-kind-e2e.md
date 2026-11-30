# CI Kind E2E Implementation

This document describes the CI coverage for AGN's Kind-based end-to-end
validation suite.

## Validation tiers

| Tier | Scope | Purpose |
|---|---|---|
| Static | Formatting, linting, documentation, CRD schema checks | Catches deterministic issues before any cluster work starts. |
| Unit | Operator, scoring, xtask, and parser tests | Validates controller logic, overlay rendering, scoring, metrics handling, and harness helpers without Kind. |
| Smoke Kind | Single-topology operator routing validation | Proves the operator can reconcile resources, render an overlay, and drive a consumer gateway in Kind. |
| Multi-cluster Kind | SWIM, CRDT, stale GC, metrics routing, and credential validation | Proves the distributed control-plane paths across multiple Kind clusters. |
| Single-cluster multi-gateway Kind | Shared-site overlays, independent consumer processes, provider attribution, and gateway failure behavior | Proves that multiple gateways can share one Kubernetes control plane without implying cross-cluster behavior. |

## Gate implementation

CI gating is organized as static + unit + smoke Kind for the fast path.  The
multi-cluster suite runs on `main`, nightly, or release validation because it
requires multiple Kind clusters and serialized execution.

Sequence:

1. Static checks and unit tests on every PR.
2. `validate-operator-routing` as the first Kind PR gate.
3. `verify-swim-membership` and `verify-swim-state` for distributed membership
   validation.
4. Full two-provider suite for nightly or release validation.

## Single-cluster multi-gateway coverage

The `run-grid-single-cluster-multi-gateway-qualification` command uses one Kind
cluster, one AGN Operator, one GridNetwork, and one GridSite named `single`, with
two consumer gateways and three provider gateways. It is distinct from both a
single gateway smoke test and the multi-cluster provider-traffic qualification:
the single-cluster test shares one site, Kubernetes control plane, and overlay
state, while the multi-cluster test exercises multiple sites connected through
SWIM. Provider-selection cursors remain local to each Praxis process. The
qualification must prove accepted and serving overlay revisions, per-consumer
attributed traffic, provider withdrawal and restoration, consumer failure, and
positive and negative security probes before it can report success.

Topology and execution details are maintained in the
[single-cluster topology README](../../tests/e2e/topologies/grid-single-cluster-multi-gateway/README.md).

## Multi-cluster coverage set

| Validation | Behavior proven |
|---|---|
| `verify-swim-membership` | Real SWIM gossip drives GridNetwork membership state. |
| `verify-swim-state` | CRDT-over-SWIM provider state propagates across sites. |
| `verify-swim-dns-hostnames` | Hostname-based advertise and seed endpoints resolve before SWIM startup, then membership and provider-state propagation are verified. |
| `verify-metrics-routing` | Live normalized metrics affect overlay ordering and request routing. |
| `regional_policy_consumers` (provider-traffic `--full`) | Trusted region and sovereignty metadata filter the overlay before scoring; affinity fallback, locked no-route, session invalidation, and operator-to-Gateway revision acceptance are proven across `intelligent_route` and `grid_site_route`. |
| `regional_policy_intelligent_route` (combined-site `--full`) and `regional_policy_consumers` (llm-d `--full`) | Deployed policy-on coverage applies the same affinity and lock to both consumers. Combined-site exercises drain, recovery, session reuse, and authoritative empty revisions. llm-d proves queue- and KV-driven remote scores cannot bypass an admitted preferred group or region lock, then proves permitted fallback and recovery. |
| `verify-stale-gc-ttl` | Aged stale candidates are omitted from rendered overlays when TTL is configured. |
| `verify-api-fallback-native` | Provider credentials are injected from mounted Secret files, not overlay or ConfigMap token bytes. |
| `verify-failover-under-lost-peer` | Lost peer state degrades remote candidates and routes shared-model traffic to healthy fallback capacity. |

## Regional-policy routing coverage matrix

This is the authoritative coverage matrix for the regional-policy requirement.
It covers every routing `xtask`, names its deployed routing consumer, and
distinguishes a runtime policy proof from a topology that cannot make a
cross-region routing decision. A manifest or unit assertion alone is not a
qualification result: an applicable row is **passed** only when the command's
Full-mode `results.json` records its named proof as successful and teardown
also succeeds. The PR description links to those evidence files and may
summarize this table, but does not replace it.

| Routing xtask / required mode | Consumer(s) | Regional-policy cases | Evidence status |
|---|---|---|---|
| `run-grid-provider-traffic-qualification --full` | `intelligent_route`, embedded `grid_site_route` | Trusted affinity; permitted fallback; recovery; sovereignty-aware hard lock; accepted and serving revisions; session invalidation; empty locked overlay; provider-gateway and backend non-contact. | `regional_policy_consumers` |
| `run-grid-combined-site-demo --full` | `intelligent_route`, embedded `grid_site_route` | Affinity; permitted fallback; recovery; hard lock; session safety; authoritative empty revision; serving-revision acceptance; backend non-contact. | `regional_policy_intelligent_route` |
| `run-grid-llmd-pool-metrics-demo --full` | `intelligent_route`, embedded `grid_site_route` | Queue-score ordering cannot bypass affinity or lock; permitted fallback and recovery; both consumer serving paths. | `regional_policy_consumers` |
| `run-grid-llmd-pool-metrics-demo --full --kv-cache` | `intelligent_route`, embedded `grid_site_route` | The same contract while KV-cache pressure, rather than queue depth, drives the candidate score. | `regional_policy_consumers` |
| `run-grid-glb-demo --full` | `intelligent_route` on `east-edge` and `west-edge` | Cross-region affinity that differs from geography-first routing; each edge's permitted fallback and recovery after its preferred provider is withdrawn; per-edge hard lock and session-safe no-route after the allowed region disappears; live ineligible provider-gateway and every backend non-contact, with pod identities guarding counter resets. The named policy capability uses in-cluster Jobs; the global demo also tests GTM ingress separately. | `Regional policy enforcement` capability |
| `run-grid-glb-demo --no-ingress --full` | `intelligent_route` on `east-edge` and `west-edge` | The same policy proof uses in-cluster Jobs to reach edge Services. This run qualifies the workload topology without GTM ingress; it does not add a different request origin to the named policy capability. | `Regional policy enforcement` capability |
| `run-grid-static-weighted-qualification --full` | `intelligent_route` | Regional policy before `weightedRandom`: preferred selection; permitted fallback; recovery; locked empty serving revision; session-safe no-route; backend and provider-gateway non-contact. | `regional_policy_intelligent_route` |
| `run-grid-token-rate-limit-qualification` | `intelligent_route` on `consumer-gateway-a` and `consumer-gateway-b` | Both consumers: affinity; permitted fallback; recovery; hard lock; accepted and serving revisions; session safety; backend and provider-gateway non-contact. | `regional_policy_consumers` |
| `run-grid-single-cluster-multi-gateway-qualification` | Two same-site consumers | Not applicable. The topology has one `GridSite` and no remote region from which a policy could select or exclude capacity. Its multi-consumer lifecycle and isolation coverage remains required independently. | N/A — single-site topology |
| `run-grid-operator-routing-qualification` | One local embedded Grid Gateway | Not applicable. The topology has one local site and no alternate regional candidate. It qualifies local dial derivation and passive-health recovery, not regional selection. | N/A — single-site topology |

When an applicable topology changes, its row must be re-run with the source
images under test. The PR records: command, commit SHA, evidence directory,
the named proof/capability result, and `teardown_success` (or the topology's
equivalent cleanup field). A skipped or missing result is not a pass.

## Sequencing requirements

Multi-cluster validations run sequentially.  The current suite assumes shared
cluster names and shared local operator process ports.  Sequential execution avoids:

- SWIM UDP port conflicts
- Overlapping writes to the same Kind clusters
- Stale test fixtures from a previous validation affecting the next
- Competing gateway or provider deployments with the same names

Static and unit jobs run in parallel with each other.  Kind jobs are serialized
until the harness supports per-job cluster name isolation.

## Environment requirements

CI runners require:

- Docker access for Kind
- `kind`
- `kubectl`
- The repository Rust toolchain
- The nightly toolchain used by formatting checks
- Gateway and mock-provider images available to Kind
- Permission to create and delete local Kind clusters

The Praxis AI gateway image must include the data-plane filters required for
AGN routing and by the validation suite. CI consumes a reviewed, published image rather than building
an unpinned image during the test job.

## Flake controls

Each Kind run starts from a clean environment:

```bash
cargo xtask env down -c tests/env/<config>.toml
cargo xtask env up -c tests/env/<config>.toml
cargo xtask env load-gateway-images -c tests/env/<config>.toml
```

SWIM and failover tests do not use automatic retries.  Those tests exercise
process lifecycle and membership timing; retrying from a partially mutated cluster
state can hide real bugs.  If a retry is needed, it is a full clean `down` / `up`
rerun.

## Runtime tiers

| Tier | Trigger | Approximate runtime |
|---|---|---|
| Static + unit | Every PR | 2-4 minutes |
| Smoke Kind | Every PR (requires resolved gateway image) | 5-8 minutes |
| Multi-cluster Kind | Mainline, nightly, or release qualification | 35-45 minutes |
| Full release sweep | Manual or release candidate | 60+ minutes |

## Multi-cluster gate requirements

The full multi-cluster suite requires:

- A reviewed Praxis AI gateway image with the required routing filters must be
  published and referenced by CI.
- Kind cluster names must be either isolated per-job or the suite must run
  serially on a single runner.
- A reusable cleanup preflight removes all known E2E resources before a suite
  starts, making sequential runs reliable.
