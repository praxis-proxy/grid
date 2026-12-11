# grid-combined-site: Internal E2E Topology

Internal test topology for the AGN combined-site E2E scenario.

## xtask command

```console
cargo xtask env run-grid-combined-site-demo \
  --forge-config tests/e2e/topologies/grid-combined-site/forge.yaml \
  --quick --teardown
```

The scenario asserts actual `NetworkPolicy` enforcement and therefore requires
stable Kind `v0.24.0` or newer; CI uses `v0.32.0`. Older Kind releases accept
the policy API but do not enforce the policy with their default CNI.

Quick mode defaults to
`ghcr.io/praxis-proxy/ai:0.7.0`, which contains the provider-side
filters used by this topology, and
`ghcr.io/praxis-proxy/grid-operator:v0.3.0`, which understands the
`GridNetwork.spec.membership.swim.seeds` contract. It also pulls
`ghcr.io/praxis-proxy/grid-overlay-sync:v0.3.0` for the consumer sidecar.
Do not override the
operator with the older `v0.1.4` image. For local development, set
`GRID_XTASK_GATEWAY_IMAGE` to an AI image containing
[`provider_route`](https://github.com/praxis-proxy/ai/pull/386), select its
session-affinity contract explicitly, and set
`GRID_XTASK_IMAGE_PULL_POLICY=Never`:

```console
export GRID_XTASK_GATEWAY_IMAGE=praxis-ai:dev
export GRID_XTASK_SESSION_AFFINITY_STORE=local
export GRID_XTASK_IMAGE_PULL_POLICY=Never
```

`GRID_XTASK_SESSION_AFFINITY_STORE` is intentionally an explicit
image-contract choice, not a version check: use `local` for images that
require `session_affinity.store: local`, or `omit` for images using the legacy
syntax. The checked-in default retains its legacy syntax automatically. An
overridden gateway image without this selection fails before any cluster is
created.

Full mode qualifies current regional-policy generation and the project-owned
embedded Grid Gateway. It therefore requires source-matched operator,
overlay-sync, and Grid Gateway images from the Grid checkout. Build them before
running Full mode:

```console
docker pull ghcr.io/praxis-proxy/ai:0.7.0
docker pull ghcr.io/neuralmagic/vllm-vcr:vllm0.23
docker build -f deploy/operator/Containerfile \
  -t grid-operator:combined-site-demo .
docker build -f crates/overlay-sync/Containerfile \
  -t grid-overlay-sync:combined-site-demo .
docker build -f deploy/gateway/Containerfile \
  -t grid-gateway:combined-site-demo .
export GRID_XTASK_OPERATOR_IMAGE=grid-operator:combined-site-demo
export GRID_XTASK_OVERLAY_SYNC_IMAGE=grid-overlay-sync:combined-site-demo
export GRID_XTASK_GRID_GATEWAY_IMAGE=grid-gateway:combined-site-demo
export GRID_XTASK_IMAGE_PULL_POLICY=Never
```

The Full preflight refuses missing source-image overrides before creating
clusters. The demo loads a host-local embedded Gateway into the central Kind
cluster under `Never` or `IfNotPresent`. If no local image exists,
`IfNotPresent` retains normal registry-pull behavior.

## What this tests

- Three-cluster combined topology (consumer and provider roles colocated)
- SWIM auto-discovery across all sites
- Encrypted SWIM gossip: every site's `GridNetwork` references the shared
  `grid-swim-key` Secret, so membership, state broadcasts, and model
  inventory frames are AES-256-GCM encrypted on the wire; convergence
  assertions prove the key path end to end (the operator fail-closes if the
  key is missing or invalid)
- Local-preference routing (each site prefers its own provider)
- Dynamic provider lifecycle (secondary provider add/remove)
- Full-mode regional-policy qualification across both `intelligent_route` and
  embedded `grid_site_route`: attributed baseline traffic records each
  consumer's selected site; a remote affinity policy moves fresh sessions to
  a different remote site while all three sites remain eligible. Eight fresh
  sessions per consumer must reach that site. The proof then restores central
  affinity, checks fallback after central drains and local recovery, and
  verifies that a hard lock serves an authoritative empty revision without
  contacting a remote provider.
- Provider boundary with organization-only trust
- External provider integration (optional)

## Operator crypto profile

The Triggered Integration Test has an `operator_image_mode` choice. `standard`
is the default for manual runs and is selected explicitly by the nightly
schedule. It builds and uses the standard Grid operator image on an ordinary
GitHub-hosted runner.

The optional `fips` mode builds and selects the FIPS operator image, and stops
before deployment unless it is running on the self-hosted `linux`/`fips` runner
and its kernel reports `/proc/sys/crypto/fips_enabled` as `1`. The workflow
rejects PR merge sources, but does not determine whether a repository branch
is trusted; operators must select a branch they trust before using the
self-hosted runner. The operator startup check also requires OpenSSL's default
properties to enable FIPS; installing the provider package alone is not
sufficient. A successful FIPS-mode combined-site run qualifies FIPS startup of
the Grid operator only; it does not qualify the Praxis AI gateway, overlay-sync,
or the full deployment as FIPS-compliant. The standard nightly result does not
qualify FIPS startup. Disk-pruning runs only on the standard hosted runner, so
self-hosted FIPS runners must be provisioned with sufficient free disk. The
separate FIPS image build and packaging checks remain in the image CI workflows.

## Public quickstarts

User-facing AGN demos with full documentation are maintained in the
[Praxis demos repository](https://github.com/praxis-proxy/demos).
