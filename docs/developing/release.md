# Release Process

## Versioning

AI Grid Network (AGN) uses [Semantic Versioning][semver]. The workspace version
is defined in `workspace.package.version` in the root `Cargo.toml`. Workspace
crates inherit that version. Keep the separate `crates/gateway/Cargo.toml`
workspace version and its explicit gateway package version aligned with the
root workspace; root version changes do not update them. Package versions alone
do not establish image compatibility: qualify the tagged source and intended
consumer below.

The six charts published by this release (`grid-operator`, `grid-site`,
`praxis-gateway`, `grid-mock-providers`, `grid-enrollment`, and
`grid-fleet-dashboard`) have versions matching the AGN release. The
`appVersion` for AGN-owned workloads in the release charts also matches the
AGN tag. The `praxis-gateway` chart is different: its `appVersion` identifies
the default Praxis AI image and may advance independently of AGN.

`grid-enrollment` joined the release line in 0.2.0. Before that it versioned
independently and its image was published elsewhere, so a reader installing
from chart defaults could not pull it.

`grid-fleet-dashboard` joins the release line in 0.3.0. Its image was
already published at every release tag from 0.2.0, but the chart stayed at
0.1.4 and was not published, so its default image tag `v0.1.4` did not exist.
Its chart lives at `crates/fleet-dashboard/charts/grid-fleet-dashboard`, not
under `charts/`.

The project-owned `grid-gateway` operand is versioned with AGN and must be
built from the same tagged AGN source. It is distinct from the separately
released Praxis AI image used by the `praxis-gateway` chart.

[semver]: https://semver.org/

## Release Artifacts

An AGN release publishes:

- `ghcr.io/praxis-proxy/grid-gateway:v<version>`;
- `ghcr.io/praxis-proxy/grid-operator`;
- `ghcr.io/praxis-proxy/grid-operator:<version>-fips` and
  `ghcr.io/praxis-proxy/grid-overlay-sync:<version>-fips` for the UBI 9 FIPS
  images;
- `ghcr.io/praxis-proxy/grid-mock-providers`;
- `ghcr.io/praxis-proxy/grid-overlay-sync`;
- `ghcr.io/praxis-proxy/grid-enrollment`;
- `ghcr.io/praxis-proxy/grid-fleet-dashboard`;
- the `grid-operator`, `grid-site`, `praxis-gateway`,
  `grid-mock-providers`, `grid-enrollment`, and `grid-fleet-dashboard` Helm
  charts; and
- a GitHub Release containing generated notes and immutable artifact digests.

Build `grid-gateway:v<version>` from the matching AGN release tag and record
its immutable digest in the release manifest. Image publication does not depend
on a chart or operator consuming the image.

The `praxis-gateway` chart uses the separately released
`ghcr.io/praxis-proxy/ai:<tag>` image. Qualify any chart or operator that
consumes `grid-gateway` separately, as described below.

AGN does not publish a Praxis AI image or an AI rollup. The release workflow
verifies the pinned official Praxis AI image used by the `praxis-gateway` chart,
including its digest and OCI provenance.

Optional Praxis AI filters are an explicit deployment dependency. Examples or
qualifications that require optional filters must document the required Cargo
features and require the caller to provide a compatible image. They must not
silently substitute a custom-built Praxis AI image.

## Pre-release Checklist

Before opening a release preparation pull request:

- [ ] Update the workspace version in `Cargo.toml` and regenerate `Cargo.lock`.
- [ ] Update both `workspace.package.version` and `package.version` in
      `crates/gateway/Cargo.toml` and regenerate `crates/gateway/Cargo.lock`.
- [ ] Update the six release-chart versions listed above.
- [ ] Update their AGN workload `appVersion` values to the AGN tag.
- [ ] Verify the `praxis-gateway` `appVersion` and default image match the
      intended official Praxis AI release.
- [ ] Bump every chart value that pins an AGN image tag explicitly, such as
      `praxis-gateway` `overlay.sidecar.image.tag`. An empty tag there resolves
      to the chart `appVersion`, which is the Praxis AI version, so these are
      pinned by hand and the release workflow does not check them.
- [ ] Run `UPDATE_GOLDEN=1 crates/fleet-dashboard/hack/helm-template-test.sh`
      and commit the result. The fleet dashboard golden renders carry the
      chart version and the default image tag.
- [ ] Run `make generate-deploy` and commit the result. The manifests under
      `deploy/operator` and `deploy/overlays` render from `charts/grid-operator`,
      so they carry the operator image tag and the kind version label.
- [ ] Confirm the release workflow builds
      `ghcr.io/praxis-proxy/grid-gateway:v<version>` from the same tagged AGN
      source, publishes the version tag, and records the resulting immutable
      digest.
- [ ] Update the release workflow's pinned AI tag, digest, and source revision
      when the default Praxis AI image changes.
- [ ] Run `make lint` for both workspaces, then `make lint-extra`.
- [ ] Run `make test` and `make doc` for the root workspace.
- [ ] Run `cargo test --locked --manifest-path crates/gateway/Cargo.toml --workspace`
      for the separate Gateway workspace.
- [ ] Run `make codegen-check` and `make crds-check`. When the opt-in A2A API
      changes, also run `make crds-check-experimental`.
- [ ] Run `make deploy-check`.
- [ ] Run `git diff --check` and validate the release workflow with
      `actionlint`.
- [ ] Lint and render the six release charts with their required values.
- [ ] Validate affected Forge topologies.
- [ ] Run the relevant integration qualifications when routing, overlay, or
      gateway compatibility changes.
- [ ] Confirm generated evidence and local build artifacts are not committed.
- [ ] Review pull request labels so generated release notes are useful.

The first-class integration qualifications are documented in
[the evaluation and end-to-end guide](ci-kind-e2e.md#choose-a-scenario). They build
isolated Kind environments, exercise runtime behavior, record evidence, and
clean up their resources.

### Triggered Integration Test dispatch and schedules

The **Triggered Integration Test** manual dispatch uses one **Release
qualification** dropdown. Its supported choices are:

| Dropdown choice | Runner command | Mode |
|---|---|---|
| `glb-quick` | `run-grid-glb-demo` | `--quick` |
| `glb-full` | `run-grid-glb-demo` | `--full` |
| `static-weighted` | `run-grid-static-weighted-qualification` | Fixed `--quick` |
| `combined-site` | `run-grid-combined-site-demo` | Fixed `--full` |
| `llmd-pool-metrics-quick` | `run-grid-llmd-pool-metrics-demo` | `--quick` |
| `llmd-pool-metrics-full` | `run-grid-llmd-pool-metrics-demo` | `--full` |

Static-weighted full mode and combined-site quick mode are not selectable in
this workflow: its validation and runner intentionally support only the fixed
modes above. The GLB `--no-ingress` variant is also omitted because the
Triggered Integration Test does not expose that topology selector.

The quick-mode qualifications have daily scheduled workflows. The Triggered
Integration Test also runs `combined-site` in full mode each day at 19:00 UTC,
using the standard operator image. Its direct `glb-quick` schedule runs at
18:00 UTC. The separate quick-mode starts are spaced one hour apart.

| Scheduled workflow | Release qualification | Daily UTC start |
|---|---|---:|
| `Scheduled GLB Quick Qualification` | `glb-quick` | 00:00 |
| `Scheduled Static-Weighted Qualification` | `static-weighted` | 01:00 |
| `Scheduled llm-d Pool-Metrics Quick Qualification` | `llmd-pool-metrics-quick` | 02:00 |

The manual and reusable workflow also accept `operator_image_mode` (`standard`
or `fips`). It defaults to `standard`, and scheduled runs use `standard`. The
optional `fips` mode builds and selects the FIPS operator image
on a self-hosted `linux`/`fips` runner, whose kernel must report
`/proc/sys/crypto/fips_enabled=1`; the operator's startup verification
additionally checks OpenSSL's effective FIPS properties. FIPS mode refuses PR
merge sources because it runs on a self-hosted runner, but it does not assess
whether a repository branch is trusted; operators must select a trusted branch.
The destructive disk-pruning step runs only in standard mode, so the self-hosted
FIPS runner must be provisioned with sufficient free disk. A successful FIPS
combined-site run qualifies Grid operator startup only, not the Praxis AI
gateway, overlay-sync, or the whole deployment as FIPS-compliant. The image mode
is included in the uploaded artifact name, image manifest, and job summary. FIPS
image build/packaging checks remain separate from the standard nightly Kind
runtime qualification.

The scheduled workflows call the same reusable Triggered Integration Test
workflow as manual runs, so source resolution, image selection, evidence
upload, cleanup, and failure diagnostics stay shared.

## Integration qualification checklist

Run the individual qualification commands below against fresh source builds
and fresh, uniquely tagged images. There is deliberately no aggregate release
qualification command. Run the commands sequentially in a dedicated checkout:
several use shared Forge state, Kind cluster names, or Docker network names.
Until Forge teardown is run-scoped, a concurrent run using the same state
directory can lose its clusters even when it uses a different config file.

| Area | Command | Topology/config path | Classification | Required when | Feature docs |
|---|---|---|---|---|---|
| Provider traffic selection, regional policy, and round-robin | `GRID_XTASK_SESSION_AFFINITY_STORE=local GRID_XTASK_GRID_GATEWAY_IMAGE="grid-gateway:$IMAGE_TAG" cargo xtask env run-grid-provider-traffic-qualification --forge-config tests/e2e/topologies/grid-provider-traffic/forge.yaml --full --teardown --evidence-dir "$EVIDENCE_DIR"` | `tests/e2e/topologies/grid-provider-traffic/forge.yaml` | Release qualification | Routing, `regionalPolicy`, trusted geography or sovereignty metadata, provider candidates, overlay selection policy, provider attribution, or gateway compatibility changes | [README](https://github.com/praxis-proxy/grid/blob/main/tests/e2e/topologies/grid-provider-traffic/README.md) |
| Operator-derived local routing and passive-health recovery | `cargo xtask env run-grid-operator-routing-qualification --forge-config tests/e2e/topologies/grid-operator-routing/forge.yaml --teardown --keep-on-failure --evidence-dir "$EVIDENCE_DIR"` | `tests/e2e/topologies/grid-operator-routing/forge.yaml` | Experimental integration qualification | Operator-derived local backend dials, embedded Gateway passive health, backend endpoint replacement, or related local routing changes | [README](https://github.com/praxis-proxy/grid/blob/main/tests/e2e/topologies/grid-operator-routing/README.md) |
| Static weighted provider selection and regional policy | `GRID_XTASK_SIM_IMAGE=ghcr.io/llm-d/llm-d-inference-sim:v0.10.2 cargo xtask env run-grid-static-weighted-qualification --forge-config tests/e2e/topologies/grid-static-weighted/forge.yaml --full --teardown --evidence-dir "$EVIDENCE_DIR"` | `tests/e2e/topologies/grid-static-weighted/forge.yaml` | Release qualification | `weightedRandom`, static placement, provider capacity, regional policy, weighted overlay, final-provider withdrawal/restoration, or cross-site capacity propagation changes | [README](https://github.com/praxis-proxy/grid/blob/main/tests/e2e/topologies/grid-static-weighted/README.md) |
| Distributed token quota and regional policy | `cargo xtask env run-grid-token-rate-limit-qualification --forge-config tests/e2e/topologies/grid-token-rate-limit/forge.yaml --image-tag "$IMAGE_TAG" --evidence-dir "$EVIDENCE_DIR"` | `tests/e2e/topologies/grid-token-rate-limit/forge.yaml` | Experimental integration qualification | Quota, identity, Basic Auth, Valkey, gateway image, shared consumers, or regional policy changes | [README](https://github.com/praxis-proxy/grid/blob/main/tests/e2e/topologies/grid-token-rate-limit/README.md) |
| Single-cluster multi-gateway | `cargo xtask env run-grid-single-cluster-multi-gateway-qualification --forge-config tests/e2e/topologies/grid-single-cluster-multi-gateway/forge.yaml --evidence-dir "$EVIDENCE_DIR"` | `tests/e2e/topologies/grid-single-cluster-multi-gateway/forge.yaml` | Release qualification | Same-site gateway lifecycle, overlay delivery, provider selection, concurrency, or NetworkPolicy behavior changes | [README](https://github.com/praxis-proxy/grid/blob/main/tests/e2e/topologies/grid-single-cluster-multi-gateway/README.md) |
| Combined-site lifecycle | `GRID_XTASK_OPERATOR_IMAGE="${GRID_XTASK_OPERATOR_IMAGE:?build a source-matched Grid operator}" GRID_XTASK_OVERLAY_SYNC_IMAGE="${GRID_XTASK_OVERLAY_SYNC_IMAGE:?build a source-matched overlay-sync}" GRID_XTASK_GRID_GATEWAY_IMAGE="${GRID_XTASK_GRID_GATEWAY_IMAGE:?build a source-matched Grid Gateway}" cargo xtask env run-grid-combined-site-demo --forge-config tests/e2e/topologies/grid-combined-site/forge.yaml --full --teardown --evidence-dir "$EVIDENCE_DIR"` | `tests/e2e/topologies/grid-combined-site/forge.yaml` | Release qualification | Combined-site routing, provider add/remove/re-add, session fallback, rollout, trust, or lifecycle changes | [README](https://github.com/praxis-proxy/grid/blob/main/tests/e2e/topologies/grid-combined-site/README.md) |
| GLB | `cargo xtask env run-grid-glb-demo --forge-config tests/e2e/topologies/grid-glb-demo/forge.yaml --full --teardown --evidence-dir "$EVIDENCE_DIR"` | `tests/e2e/topologies/grid-glb-demo/forge.yaml` | Release qualification | GLB, ingress, edge/provider boundary, mTLS, network-boundary, or regional policy changes | [README](https://github.com/praxis-proxy/grid/blob/main/tests/e2e/topologies/grid-glb-demo/README.md) |
| Workload inference / no ingress | `cargo xtask env run-grid-glb-demo --forge-config tests/e2e/topologies/grid-glb-demo/forge.yaml --no-ingress --full --teardown --evidence-dir "$EVIDENCE_DIR"` | Reuses `tests/e2e/topologies/grid-glb-demo/forge.yaml`; documented by `tests/e2e/topologies/grid-workload-inference/README.md` | Release qualification | Workload inference, no-ingress routing, cluster-local workload entry, or regional policy changes | [README](https://github.com/praxis-proxy/grid/blob/main/tests/e2e/topologies/grid-workload-inference/README.md) |

Use the following one-line command stack after setting `IMAGE_TAG` and
`EVIDENCE_DIR` for each run. The quota qualification additionally requires a
Praxis AI image built with the optional features shown below; the other
topologies require the filters documented in their READMEs and may use the
official compatible AI image where applicable.

<!-- markdownlint-disable MD013 -->
```console
GRID_XTASK_SESSION_AFFINITY_STORE=local GRID_XTASK_GRID_GATEWAY_IMAGE="grid-gateway:$IMAGE_TAG" cargo xtask env run-grid-provider-traffic-qualification --forge-config tests/e2e/topologies/grid-provider-traffic/forge.yaml --full --teardown --evidence-dir "$EVIDENCE_DIR"
cargo xtask env run-grid-operator-routing-qualification --forge-config tests/e2e/topologies/grid-operator-routing/forge.yaml --teardown --keep-on-failure --evidence-dir "$EVIDENCE_DIR"
GRID_XTASK_SIM_IMAGE=ghcr.io/llm-d/llm-d-inference-sim:v0.10.2 cargo xtask env run-grid-static-weighted-qualification --forge-config tests/e2e/topologies/grid-static-weighted/forge.yaml --full --teardown --evidence-dir "$EVIDENCE_DIR"
cargo xtask env run-grid-token-rate-limit-qualification --forge-config tests/e2e/topologies/grid-token-rate-limit/forge.yaml --image-tag "$IMAGE_TAG" --evidence-dir "$EVIDENCE_DIR"
cargo xtask env run-grid-single-cluster-multi-gateway-qualification --forge-config tests/e2e/topologies/grid-single-cluster-multi-gateway/forge.yaml --evidence-dir "$EVIDENCE_DIR"
GRID_XTASK_OPERATOR_IMAGE="${GRID_XTASK_OPERATOR_IMAGE:?build a source-matched Grid operator; see the Combined-Site README}" GRID_XTASK_OVERLAY_SYNC_IMAGE="${GRID_XTASK_OVERLAY_SYNC_IMAGE:?build a source-matched overlay-sync; see the Combined-Site README}" GRID_XTASK_GRID_GATEWAY_IMAGE="${GRID_XTASK_GRID_GATEWAY_IMAGE:?build a source-matched Grid Gateway; see the Combined-Site README}" cargo xtask env run-grid-combined-site-demo --forge-config tests/e2e/topologies/grid-combined-site/forge.yaml --full --teardown --evidence-dir "$EVIDENCE_DIR"
cargo xtask env run-grid-glb-demo --forge-config tests/e2e/topologies/grid-glb-demo/forge.yaml --full --teardown --evidence-dir "$EVIDENCE_DIR"
cargo xtask env run-grid-glb-demo --forge-config tests/e2e/topologies/grid-glb-demo/forge.yaml --no-ingress --full --teardown --evidence-dir "$EVIDENCE_DIR"
GRID_XTASK_OPERATOR_IMAGE="${GRID_XTASK_OPERATOR_IMAGE:?build a source-matched Grid operator; see the llm-d README}" GRID_XTASK_GRID_GATEWAY_IMAGE="${GRID_XTASK_GRID_GATEWAY_IMAGE:?build a source-matched Grid Gateway; see the llm-d README}" cargo xtask env run-grid-llmd-pool-metrics-demo --forge-config tests/e2e/topologies/grid-llmd-pool-metrics/forge.yaml --full --teardown --evidence-dir "$EVIDENCE_DIR/llmd-queue"
GRID_XTASK_OPERATOR_IMAGE="${GRID_XTASK_OPERATOR_IMAGE:?build a source-matched Grid operator; see the llm-d README}" GRID_XTASK_GRID_GATEWAY_IMAGE="${GRID_XTASK_GRID_GATEWAY_IMAGE:?build a source-matched Grid Gateway; see the llm-d README}" cargo xtask env run-grid-llmd-pool-metrics-demo --forge-config tests/e2e/topologies/grid-llmd-pool-metrics/forge.yaml --kv-cache --full --teardown --evidence-dir "$EVIDENCE_DIR/llmd-kv"
```
<!-- markdownlint-enable MD013 -->

Both llm-d Full runs are required: retain separate successful `evidence.json`
files and image evidence for queue-depth and KV-cache. One flavor does not
qualify the other.

For release evidence, use the triggered workflow's immutable EPP and simulator
image references, or reject the run if either reference lacks a `sha256`
digest or the recorded container image ID is missing. The command above uses
mutable defaults when these image variables are unset and does not enforce
those evidence requirements by itself.

The checked-in Praxis configurations for these Kind qualifications explicitly
enable both `insecure_options.allow_private_endpoints` and
`insecure_options.allow_private_upstreams` because their test backends use
private Kind Service addresses and reserved cluster IPs. These are
qualification-only settings; production configurations retain the default
private-upstream rejection.

### Images and optional features

Each run must use exact image references that are materialized into the
resolved Forge configuration and loaded into Kind when `imagePullPolicy:
Never` is used. Record the image IDs or immutable digests in the evidence.
Typical local overrides are:

```console
export GRID_XTASK_GATEWAY_IMAGE=praxis-ai:$IMAGE_TAG
export GRID_XTASK_GRID_GATEWAY_IMAGE=grid-gateway:$IMAGE_TAG
export GRID_XTASK_OPERATOR_IMAGE=grid-operator:$IMAGE_TAG
export GRID_XTASK_OVERLAY_SYNC_IMAGE=grid-overlay-sync:$IMAGE_TAG
export GRID_XTASK_MOCK_PROVIDER_IMAGE=grid-mock-providers:$IMAGE_TAG
export GRID_XTASK_SIM_IMAGE=ghcr.io/neuralmagic/vllm-vcr:vllm0.23
export GRID_XTASK_IMAGE_PULL_POLICY=Never
```

In the current qualification tooling, `GRID_XTASK_GATEWAY_IMAGE` names the
Praxis AI gateway image used by the fixtures. `GRID_XTASK_GRID_GATEWAY_IMAGE`
names the separately built project-owned `grid-gateway` operand used by the
full provider-traffic qualification.

The distributed token-quota qualification requires the optional Praxis AI
`token-rate-limit-filter`. Praxis AI 0.4.0 already includes Basic Auth; a
custom quota image only needs to enable the token filter. The qualification's
image label still declares both available filters:

```text
token-rate-limit-filter,praxis-filter/basic-auth-filter
```

The image label and runtime registrations must match the compiled feature
set. The standard official AI image may be suitable for provider selection and
other gateway paths, but a quota run must be **BLOCKED**, never marked PASS, if
the required filters are absent or its feature label is unavailable or
inaccurate. See the [provider traffic README](https://github.com/praxis-proxy/grid/blob/main/tests/e2e/topologies/grid-provider-traffic/README.md), [quota README](https://github.com/praxis-proxy/grid/blob/main/tests/e2e/topologies/grid-token-rate-limit/README.md), and the other topology READMEs for exact image preparation.

### Evidence, cleanup, and release gates

Create a new UTC-stamped evidence directory for every run, normally beneath
`evidence/`. Evidence from an older commit, source tree, image tag, or image
digest is not valid for the current release. Generated evidence must not be
committed.

Use `--teardown` where the command accepts it; the quota and single-cluster
qualifications attempt cleanup by default unless `--keep` is set. SIGKILL can
stop either qualification before cleanup runs, and the quota runner's default
SIGINT path also skips its cleanup guard. Verify the actual cleanup results
and ownership before removing anything manually. A missing
prerequisite, unavailable image, missing Forge binary, or failed
readiness/convergence check is **BLOCKED** or **FAIL**, never PASS. Preserve
non-2xx responses and first failures in the evidence; do not hide them with
retries or reinterpret them as successful routing.

`cargo xtask env validate-all` is a separate legacy/local validation suite. It
does not run the release qualification matrix above and must not be presented
as a substitute for these topology-specific commands.

Experimental classification means that a topology is outside the default
supported release surface; it does not permit weakening assertions or ignoring
failed results. When an experimental path is changed or claimed in release
notes, run it and report its evidence independently.

### Qualification details

| Area | Behavior proved | Images and overrides | Evidence, runtime, and cleanup | Feature docs |
|---|---|---|---|---|
| Provider traffic selection, regional policy, and round-robin | Grid publishes stable provider candidates and groups; the full run also proves affinity, sovereignty exclusion, locked no-route behavior, session invalidation, and accepted serving revisions for both supported consumers. | Official compatible Praxis AI gateway image, plus locally built `grid-operator`, `grid-overlay-sync`, VCR simulator, and `grid-gateway` images. For release evidence, set `GRID_XTASK_GRID_GATEWAY_IMAGE=grid-gateway:$IMAGE_TAG` so the full run selects the freshly built image rather than the qualification default tag. Use the `GRID_XTASK_*_IMAGE` overrides above when validating unreleased Grid code. | Write to the run's UTC-stamped `EVIDENCE_DIR`; the full run is typically several minutes. Verify teardown against the run inventory. | [README](https://github.com/praxis-proxy/grid/blob/main/tests/e2e/topologies/grid-provider-traffic/README.md) |
| Operator-derived local routing and passive-health recovery | The operator derives local backend dials from InferenceProvider endpoints, publishes them, and the embedded Gateway serves those dials. Attributed requests prove initial routing, passive-health demotion after inference-connect failures, same-endpoint recovery, and eventual routing to a replacement endpoint. The replacement scenario does not isolate passive-health reset from the normal cooldown or promise request continuity during convergence. It does not duplicate cross-site/EPP signal routing or administrative drain proofs. | Build the Grid operator, Grid Gateway, and mock-provider image from the same checkout; use the three `GRID_XTASK_*_IMAGE` overrides and `GRID_XTASK_IMAGE_PULL_POLICY=Never` documented by the topology README. The qualification client image remains a public pull. | Save ConfigMap and mounted-dial revisions, attributed requests, Gateway passive-health logs, local image IDs and runtime Pod imageIDs under `EVIDENCE_DIR`. Use `--teardown --keep-on-failure`; diagnostics are captured before a failed run is retained. | [README](https://github.com/praxis-proxy/grid/blob/main/tests/e2e/topologies/grid-operator-routing/README.md) |
| Static weighted provider selection | Three weighted distributions, regional affinity/fallback/recovery/lock, then sequential withdrawal to an authoritative empty revision and restoration. The proof checks published and mounted revisions, Praxis accepted/serving revision, affinity-bound and new no-route responses, provider/backend counters, and gateway restart identity. | Requires the planned Praxis AI 0.7.0 image, built from Praxis 0.7.4, with support for empty versioned routing snapshots. Also use locally built `grid-operator` and VCR images. | Write structured results and the revision transition under `EVIDENCE_DIR`; regional policy requires Full mode. A run with an incompatible gateway image is failed, not a completed release qualification. Verify teardown against the run inventory. | [README](https://github.com/praxis-proxy/grid/blob/main/tests/e2e/topologies/grid-static-weighted/README.md) |
| Distributed token quota | Basic Auth precedes admission; Alice's sliding-window budget is shared across consumers; routing spans sites; concurrency, expiry, restart persistence, Valkey fail-closed behavior, recovery, NetworkPolicy, and regional policy on both consumers are exercised. | Praxis AI 0.4.0 includes Basic Auth; a custom quota image must enable `token-rate-limit-filter` and declare both available filters in its image label. Use `--image-tag` and the exact image required by the README. | Record structured quota and routing evidence under `EVIDENCE_DIR`; runtime is variable and materially longer than a smoke test. The command attempts cleanup on normal completion or handled failure; do not use `--keep` for release evidence. | [README](https://github.com/praxis-proxy/grid/blob/main/tests/e2e/topologies/grid-token-rate-limit/README.md) |
| Single-cluster multi-gateway | Two consumer gateways independently accept and serve the same three-provider overlay inside one Kubernetes cluster and one GridSite; attributed round-robin selection, provider withdrawal/restoration, consumer failure/recovery, concurrent traffic, and NetworkPolicy boundaries are exercised. | The fixed `grid-operator:single-cluster-qualification`, `grid-overlay-sync:single-cluster-qualification`, and `praxis-ai:single-cluster-qualification` references are local-development defaults. Release validation should set `GRID_XTASK_OPERATOR_IMAGE`, `GRID_XTASK_OVERLAY_SYNC_IMAGE`, and `GRID_XTASK_GATEWAY_IMAGE` to unique references; set `GRID_XTASK_SIM_IMAGE` as needed. All resolved references are loaded into Kind under `imagePullPolicy: Never`. | The command records timestamped structured evidence and attempts cleanup unless `--keep` is explicitly supplied. It does not claim multi-site SWIM, WAN behavior, or a globally shared round-robin cursor. | [README](https://github.com/praxis-proxy/grid/blob/main/tests/e2e/topologies/grid-single-cluster-multi-gateway/README.md) |
| Combined-site lifecycle | Combined-site bootstrap, trusted round-robin, provider drain and restoration, secondary add/remove/re-add, session fallback, revision convergence, and lifecycle cleanup. | Official compatible Praxis AI image plus source-matched `grid-operator`, `grid-overlay-sync`, and `grid-gateway` images; use the explicit overrides documented by the topology. | Save lifecycle timelines and request attribution under `EVIDENCE_DIR`; a full run is typically on the order of tens of minutes. Run alone and verify teardown against the run inventory. | [README](https://github.com/praxis-proxy/grid/blob/main/tests/e2e/topologies/grid-combined-site/README.md) |
| GLB | Global load-balancing and network-boundary behavior, including provider attribution, configured ingress, and regional policy across both edge consumers. | Official compatible Praxis AI image plus the topology's required local `grid-operator`, `grid-overlay-sync`, and VCR simulator images; use the listed overrides and `Never` pull policy for local images. | Save results under `EVIDENCE_DIR`; regional policy requires `--full`; use `--quick` only for bounded diagnostics. Run alone and verify teardown against the run inventory. | [README](https://github.com/praxis-proxy/grid/blob/main/tests/e2e/topologies/grid-glb-demo/README.md) |
| Workload inference / no ingress | Workload inference through the no-ingress path and its provider/network behavior, including the same two-edge regional-policy contract. This reuses the GLB command with `--no-ingress`; it is not a separate invented CLI command. | Same image set and overrides as GLB, with any optional AI features required by that topology's README. | Save no-ingress evidence under `EVIDENCE_DIR`; regional policy requires `--full`; use `--quick` only for diagnostics. Run alone and verify teardown against the run inventory. | [README](https://github.com/praxis-proxy/grid/blob/main/tests/e2e/topologies/grid-workload-inference/README.md) |
| llm-d pool metrics, cross-site signals, site saturation, partition, and recovery | Quick mode proves deterministic local metric scoring and recovery. Full mode additionally checks operator-to-operator mTLS signal polling, Gateway polling of its local operator, a current-generation `SignalRelayCapacity=False/WithinBudget` condition at the site with the polling Grid Gateway and zero provider-batch omission counters at both operators (local and peer stores), live pressure selection, stale-signal exclusion with SWIM connected, wrong-pin rejection and recovery, a deployed network partition and reconvergence, and response attribution headers. No completed local relay is required at a site without a polling Gateway. The site saturation proof requires each llm-d site's weight to equal its EPP's ready endpoints and to follow a replica change; pool-B, whose EPP runs flow control, to be read by the EPP's published pool saturation; pool-A to be read by the Gateway's own comparator, which must match the value computed from the EPP's gauges; a spent cache with nothing waiting to stay not full and unshed; a queue past depth 5 to make both sites full and to recover when it drains; and no learned ceiling for either site. Cross-site pressure samples check the live Gateway's queue-score order and compare attributed traffic to its capacity-weighted two-site share, integrating the live weighted share across bounded request batches if saturation changes during sampling. | Full mode requires Grid Operator and Grid Gateway images built from the same Grid checkout and set through `GRID_XTASK_OPERATOR_IMAGE` and `GRID_XTASK_GRID_GATEWAY_IMAGE`. Pool-B's pinned EPP enables `flowControl`. | Save signal, serving-revision, mounted-config, saturation, route, partition, image, and restoration evidence under `EVIDENCE_DIR`; verify teardown against the run inventory. The site saturation proof restores simulator load and replica counts on success and failure. | [README](https://github.com/praxis-proxy/grid/blob/main/tests/e2e/topologies/grid-llmd-pool-metrics/README.md) |

### Coverage gaps that remain visible

The llm-d qualification separately rejects a wrong peer certificate pin while
SWIM remains connected, then tests a deployed network partition with both
operators and the Grid Gateway running. The standalone
`verify-failover-under-lost-peer` operator check stops an operator process and
does not cover that deployed boundary.

Geography-first selection after peer auto-discovery remains unqualified.
Auto-discovered `GridSite` resources do not currently carry region and zone
from SWIM; a deployed three-tier proof needs that metadata propagation before
it can assert geography without manually patching discovered resources.

The optional GLB external-provider proof is a separately configured live check.
When its protected credential is absent, the runner reports `SKIPPED`; that
does not count as a passed external-provider qualification.

## Tagging A Release

Tags use `v<MAJOR>.<MINOR>.<PATCH>`, with an optional pre-release segment for a
release candidate, as in `v0.3.0-rc.4`. Build metadata is refused, because an OCI
tag cannot carry a plus. Create the tag only from the reviewed commit after its
pull request and CI checks pass, which for a squash-merged preparation branch is
the resulting commit on `main`, not the branch tip. Sign the tag using the
project's normal Git signing configuration:

```console
VERSION="${VERSION:?set VERSION to the workspace release version}"
TAG="v${VERSION}"
REMOTE="${REMOTE:-origin}"
git tag -s "$TAG" -m "AGN $TAG"
git push "$REMOTE" "$TAG"
```

Only a tag on this repository starts the Release workflow. A clone that keeps
this repository under a name other than `origin`, such as a fork checkout whose
`origin` is the fork, needs `REMOTE` set to the name that points here;
`git remote -v` shows which. A tag pushed to a fork publishes nothing.

Do not move or recreate a published release tag. Prepare a new patch release
for corrections.

A pre-release tag publishes the same artifacts as any other, under its own
version. The workflow marks its GitHub release as a pre-release, so it does not
become the repository's latest release. Every image and chart carries the full
version, `0.3.0-rc.4`, and nothing floating moves onto it.

Tell consumers which way a candidate sorts. SemVer orders `0.3.0-rc.4` above
`0.2.2` and below `0.3.0`. A Helm range such as `^0.2` leaves a candidate alone,
because ranges exclude pre-releases. An exact `--version 0.3.0-rc.4`, or a tag
read straight from the registry, lands on it. A reader tracking the charts needs
to know which of those they are doing.

## Automated Publication

Pushing a valid release tag triggers the **Release** workflow. The workflow:

1. verifies that the tag matches the workspace version;
2. reruns lint, tests, and documentation validation from the tagged source;
3. verifies the pinned official Praxis AI image and provenance;
4. builds and publishes the version-tagged AGN container images, including
   `grid-gateway`, with SBOM and provenance attestations;
5. validates, packages, and publishes the six release charts; and
6. creates the GitHub Release with generated notes and immutable digests.

The workflow can also be dispatched for an existing immutable release tag. A
manual dispatch does not replace the requirement for a reviewed, signed tag.

## Post-publication Verification

For every release:

- [ ] Confirm `ghcr.io/praxis-proxy/grid-gateway:v<version>` exists and its
      registry digest matches the digest recorded in the GitHub Release
      manifest.
- [ ] Confirm that deployments using the `praxis-gateway` chart still resolve
      the separately released `ghcr.io/praxis-proxy/ai:<tag>` image; that chart
      is not evidence that the `grid-gateway` operand is wired.

### `grid-gateway` consumer qualification

Before deploying the `grid-gateway` operand:

- [ ] Identify the intended chart or operator consumer and verify that its
      rendered image reference uses the release's `grid-gateway` image by its
      recorded immutable digest, or a version tag that resolves to that digest.
- [ ] Preserve the rendered consumer reference with the deployment evidence.

Until that consumer exists and passes this check, record `grid-gateway`
consumption as **NOT QUALIFIED**. This does not block publication of
`grid-gateway` or the other AGN release artifacts.

## Release Notes

AGN uses [GitHub Releases][releases] for release notes. There is no committed
version-specific changelog. Add the user-facing summary, compatibility notes,
upgrade considerations, qualification results, and demonstration links to the
GitHub Release page.

[releases]: https://github.com/praxis-proxy/grid/releases

## Release Branches

Release branches are optional. Create one from a release tag only when a
supported line needs a backport. Use `release/v<MAJOR>.<MINOR>.x`, cherry-pick
the focused fix, and publish a new patch tag through the normal workflow.
