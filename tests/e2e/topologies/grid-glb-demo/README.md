# grid-glb-demo: Internal E2E Topology

Internal test topology for the AGN global-ingress E2E scenario.

## xtask command

```console
cargo xtask env run-grid-glb-demo \
  --forge-config tests/e2e/topologies/grid-glb-demo/forge.yaml \
  --quick --teardown
```

The default configuration pulls
`ghcr.io/praxis-proxy/ai:0.7.0`, which contains the
`intelligent_route`, `provider_route`, and `credential_inject` filters used by
this topology. A local AI build must be selected explicitly:

```console
GRID_XTASK_GATEWAY_IMAGE=praxis-ai:dev \
GRID_XTASK_OPERATOR_IMAGE=grid-operator:dev \
GRID_XTASK_IMAGE_PULL_POLICY=Never \
cargo xtask env run-grid-glb-demo \
  --forge-config tests/e2e/topologies/grid-glb-demo/forge.yaml \
  --quick --teardown
```

The local gateway image must be built from a `praxis-proxy/ai` revision that
contains [`provider_route`](https://github.com/praxis-proxy/ai/pull/386) and
supports `session_affinity.store: local`. The xtask renders that explicit
store setting for image overrides; the published `ai:0.7.0` default uses its
older affinity configuration without the field.

The Grid `Triggered Integration Test` workflow runs this checked-in Forge
topology through the same `cargo xtask env run-grid-glb-demo` command. It tests
the resolved Grid main, PR merge, or selected branch revision without checking
out topology assets from the separate Praxis demos repository. Use the
workflow's `branch` input to validate a branch in the repository that owns the
workflow, including a fork branch.

## What this tests

- Five-cluster global-ingress topology (2 edges, 2 providers, 1 GTM emulator)
- SWIM discovery and overlay convergence
- Active/active routing through the local GTM emulator
- Secure provider boundary (mTLS, peer identity, credential replacement)
- Edge withdrawal and recovery
- Hot-reload failure safety
- Full mode: both edge consumers independently prove cross-region affinity,
  permitted fallback, recovery, hard-lock no-route, and no contact with the excluded
  provider gateway or any of its backends. In both demo modes, this policy
  proof sends in-cluster Jobs to edge Services. Run global ingress and
  `--no-ingress` workload mode to qualify the two overall topologies.

## Public quickstarts

User-facing demos with full documentation are maintained in the
[Praxis demos repository](https://github.com/praxis-proxy/demos).
