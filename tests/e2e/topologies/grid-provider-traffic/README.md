# Provider Traffic Selection

This topology demonstrates AGN publishing a provider-selection contract and Praxis applying that contract locally for each request. It creates three Kind clusters, three independently attributable provider gateways, and one consumer gateway.

The focused proof sends 60 requests without session affinity. With
`selectionPolicy.mode: roundRobin`, the expected result is a repeating
three-provider cycle and exactly 20 responses from each provider. The first
measured request can use any provider because readiness probes may already have
advanced the gateway-local cursor.

This scenario tests provider selection across AGN sites. It does not test load balancing among replicas hidden behind one provider gateway, distributed token quotas, or cloud bursting.

## Topology

```mermaid
flowchart TB
    client[Client requests]

    subgraph a[Kind cluster: provider-a]
        consumer[Consumer gateway<br/>intelligent_route]
        operatorA[AGN Operator]
        gatewayA[Provider gateway A]
        simulatorA[VCR simulator A]
        operatorA -->|accepted overlay| consumer
        gatewayA --> simulatorA
    end

    subgraph b[Kind cluster: provider-b]
        operatorB[AGN Operator]
        gatewayB[Provider gateway B]
        simulatorB[VCR simulator B]
        gatewayB --> simulatorB
    end

    subgraph c[Kind cluster: provider-c]
        operatorC[AGN Operator]
        gatewayC[Provider gateway C]
        simulatorC[VCR simulator C]
        gatewayC --> simulatorC
    end

    client --> consumer
    consumer -->|candidate A| gatewayA
    consumer -->|candidate B over mTLS| gatewayB
    consumer -->|candidate C over mTLS| gatewayC

    operatorA <-->|SWIM state| operatorB
    operatorB <-->|SWIM state| operatorC
    operatorC <-->|SWIM state| operatorA
```

Only `provider-a` runs a consumer gateway. Every cluster runs an AGN Operator, a provider gateway, and a VCR inference simulator. SWIM distributes provider state between the operators. Each operator reconciles that state into a versioned overlay; the consumer uses its local accepted copy.

## Who makes each decision?

```mermaid
flowchart LR
    state[Provider health, trust,<br/>admission, and site state]
    grid[AGN reconciliation]
    overlay[Versioned routing overlay<br/>groups + selection policy]
    praxis[Praxis intelligent_route<br/>accepted in-memory snapshot]
    provider[Selected provider gateway]
    backend[Provider-local simulator]

    state --> grid --> overlay --> praxis --> provider --> backend
```

AGN decides which candidates are eligible, their priority group, and the selection policy published in the overlay. Praxis chooses a candidate at request time from that already-accepted snapshot. Requests do not call AGN, Kubernetes, SWIM, or a metrics service.

The provider gateway then resolves its configured local backend. That is a separate routing boundary: AGN selects provider gateways, not individual inference replicas hidden behind them.

## Request decision flow

```mermaid
flowchart TD
    request[Request arrives at consumer]
    snapshot{Accepted overlay available?}
    model{Matching model candidates?}
    affinity{Permitted session binding?}
    group[Find first viable selection group]
    mode{Selection mode}
    deterministic[Choose first ranked candidate]
    roundRobin[Choose next candidate in local cycle]
    random[Choose uniformly from the group]
    forward[Forward to selected provider gateway]
    reject[Return routing error]

    request --> snapshot
    snapshot -->|no| reject
    snapshot -->|yes| model
    model -->|no| reject
    model -->|yes| affinity
    affinity -->|yes| forward
    affinity -->|no| group --> mode
    mode -->|deterministic| deterministic --> forward
    mode -->|roundRobin| roundRobin --> forward
    mode -->|random| random --> forward
```

The proof uses unbound requests so session affinity cannot pin the sequence to one provider. All three candidates are fresh, admitted, and assigned to `selection_group: 0`.

## Configuration

The topology configures the AI Grid Network with an explicit policy:

```yaml
gridNetwork:
  name: grid-provider-traffic
  routingPolicy: scoreFirst
  scoringPolicy:
    strategy: noMetrics
  selectionPolicy:
    mode: roundRobin
```

`scoreFirst` with `noMetrics` puts the three fresh, admitted providers in the same active group. `roundRobin` then gives each candidate an equal turn. Scores are not weights, and lower-priority groups do not participate while this group remains viable.

The complete environment is in [`forge.yaml`](./forge.yaml). Supporting files are intentionally local to this topology:

| Path | Purpose |
|---|---|
| [`configs/consumer/praxis.yaml`](./configs/consumer/praxis.yaml) | Consumer filter chain, accepted overlay, provider-hop clusters, and mTLS endpoints |
| [`configs/provider/praxis.yaml`](./configs/provider/praxis.yaml) | Provider identity validation, exact candidate routing, credential injection, and response attribution |
| [`resources/common/vcr-provider-workload.yaml`](./resources/common/vcr-provider-workload.yaml) | One attributed VCR backend per provider cluster |
| [`resources/common/backend-network-policy.yaml`](./resources/common/backend-network-policy.yaml) | Restricts backend access to the provider gateway |

## Run the proof

Prerequisites include Docker, Kind, `kubectl`, Helm, OpenSSL, and `praxis-forge`. Build the source images below before using the default `Never` pull policy.

Install pinned upstream Forge and build the source images from clean Grid and Praxis AI checkouts:

```console
# From the `praxis-proxy/grid` repository.
./scripts/forge.sh install
docker build -f deploy/operator/Containerfile \
  -t grid-operator:provider-traffic-qualification .
docker build -f deploy/gateway/Containerfile \
  -t grid-gateway:provider-traffic-qualification .
docker build -f crates/overlay-sync/Containerfile \
  -t grid-overlay-sync:provider-traffic-qualification .
docker build -f crates/mock-providers/Containerfile \
  -t grid-mock-providers:provider-traffic-qualification .

# From the Praxis AI repository.
docker build -f Containerfile \
  -t praxis-ai:provider-traffic-qualification .
```

The shared [Forge wrapper](../../../../scripts/forge.sh) selects the pinned
upstream executable. See [Forge tooling](../../../../docs/developing/forge.md)
for cache provenance and explicit overrides. Verify the environment before creating clusters:

```console
./scripts/forge.sh config validate \
  --config tests/e2e/topologies/grid-provider-traffic/forge.yaml
cargo test -p xtask provider_traffic --locked
```

```console
export GRID_XTASK_OPERATOR_IMAGE=grid-operator:provider-traffic-qualification
export GRID_XTASK_GATEWAY_IMAGE=praxis-ai:provider-traffic-qualification
export GRID_XTASK_SESSION_AFFINITY_STORE=local
export GRID_XTASK_GRID_GATEWAY_IMAGE=grid-gateway:provider-traffic-qualification
export GRID_XTASK_OVERLAY_SYNC_IMAGE=grid-overlay-sync:provider-traffic-qualification
export GRID_XTASK_MOCK_PROVIDER_IMAGE=grid-mock-providers:provider-traffic-qualification
export GRID_XTASK_SIM_IMAGE=ghcr.io/neuralmagic/vllm-vcr:vllm0.23
export GRID_XTASK_IMAGE_PULL_POLICY=Never

cargo xtask env run-grid-provider-traffic-qualification \
  --forge-config tests/e2e/topologies/grid-provider-traffic/forge.yaml \
  --full \
  --teardown
```

`GRID_XTASK_SESSION_AFFINITY_STORE` declares the selected Praxis image contract:
use `local` when the image requires `session_affinity.store: local`, or `omit`
for a legacy image. The qualification intentionally refuses to infer this from
an image tag.

Both modes preserve the original six scenarios, including the 60-request
round-robin proof. `--full` additionally exercises the generated
`consumerConfig`, the embedded `grid-gateway` serving-config consumer, and a
`regional_policy_consumers` qualification before the general
provider-withdrawal lifecycle. It temporarily applies trusted geography to the
three `GridSite` objects and the same `regionalPolicy` to both consumers:
Provider A is preferred, Provider B is the permitted fallback, and Provider C
is excluded by sovereignty zone. It proves affinity, fallback only after A
cannot accept work, recovery for new work, `locked` no-route behavior,
invalid-update rejection without a revision change, session invalidation on a
restrictive empty revision, and backend non-contact. Each transition waits for
operator publication and embedded-gateway serving acceptance. `--quick` runs
only the original six scenarios.

The qualification builds both consumers from compatible source under test.
Deployments must upgrade and roll out every consumer before using this Grid
version, because images without empty-overlay support reject
the authoritative empty snapshot.

Full mode also exercises the generated consumer credential lifecycle in two
phases: it first renders `credential_inject` with an empty table and rolls out
the consumer with a read-only test-Secret mount at
`/run/secrets/grid-credentials/grid-system/vcr-inference-credential`; projected
Secret paths include namespace, Secret name, and key. Only after that rollout does it
set `supportsProjectedCredentials` and publish a credential-bearing Provider A
candidate. The in-cluster request omits the provider credential, and the probe
requires a successful provider-A-attributed response. The Secret value is not
included in test evidence.

For registry-hosted images, use immutable tags or digests and set
`GRID_XTASK_IMAGE_PULL_POLICY=IfNotPresent`. Do not reuse evidence from a run
that used different source commits or image digests.

## Expected result

A qualifying run demonstrates:

- three Kind clusters become healthy;
- SWIM discovers and authorizes the remote sites;
- the accepted overlay contains three stable provider candidates;
- every candidate is in selection group `0`;
- the overlay publishes `selection_policy.mode: roundRobin`;
- all 60 requests return successfully;
- attribution follows a rotation-equivalent three-provider cycle, such as
  `provider-a`, `provider-b`, `provider-c` or `provider-b`, `provider-c`,
  `provider-a`;
- each provider serves exactly 20 requests;
- the semantic overlay revision remains stable during traffic;
- in full mode, a partial withdrawal serves only the remaining providers;
- in full mode, `regional_policy_consumers` proves that both the overlay-backed
  `intelligent_route` consumer and embedded `grid_site_route` consumer use
  Provider A while its preferred group is viable, then use only Provider B
  after A becomes unavailable and fallback is allowed; Provider C is never
  eligible because its sovereignty zone is disallowed;
- in full mode, stored Responses and Conversations created through
  `grid_site_route` return Grid-tagged IDs and successfully continue at their
  owning Provider A. A restrictive policy excludes A while new requests still
  reach B; both stored IDs are rejected without rebinding or backend contact;
- in full mode, a locked policy admits only Provider A; after A is withdrawn,
  an authoritative empty overlay and serving config reject previously bound
  `intelligent_route` sessions and embedded stored-state IDs without provider
  or backend contact. Embedded chat probes establish ordinary no-route
  behavior, since `grid_site_route` does not consume `X-Session-Id`;
- in full mode, last-route withdrawal publishes a new empty revision that the
  overlay-backed and embedded Grid gateway consumers both accept and serve;
- in full mode, new and previously bound overlay-backed requests and, when
  embedded gateway setup succeeds, equivalent embedded Grid gateway requests
  receive unattributed HTTP 404 responses (RFC 9110 §15.5.5);
- provider workloads are Ready before the no-route probes; backend request and
  provider-gateway POST counters remain unchanged across the probes;
- restoration publishes and serves a new revision and attributed requests
  resume;
- teardown removes the clusters and shared network.

Provider identity comes from request-scoped HTTP response attribution, not only
from logs or expected configuration. A balanced count without a repeating
ordered cycle is insufficient for the strict round-robin proof. The cycle's
starting provider is not significant.

The regional stored-owner phase temporarily installs the existing
`grid-mock-providers` chart in each run-owned cluster. Provider gateways retain
their mTLS, candidate validation and credential injection, with an additional
exact `/v1/conversations` path and a private state-mock endpoint. VCR stays in
place for operator discovery and metrics. Conversation follow-ups use
`POST /v1/responses` with a `conversation` reference, so they exercise owner
selection through the same exact inference path as Response continuations.
Backend receipts include process identity and total requests, allowing the
qualification to detect accidental contact, rebinding and backend restarts.
Each policy phase retains its serving digest and a receipt after the mutation
boundary. Cleanup restores provider configurations, waits for their rollouts,
and removes the state mocks even when a probe fails. The mock image defaults
to `grid-mock-providers:latest`; the explicit source-built override above is
recommended for full-mode qualification.

## Example sequence

```mermaid
sequenceDiagram
    participant C as Client
    participant E as Consumer gateway
    participant A as Provider A
    participant B as Provider B
    participant P as Provider C

    Note over E: Earlier readiness probes may have advanced the local cursor
    C->>E: First measured request
    E->>A: Next candidate in group 0
    A-->>C: 200 + provider-a attribution
    C->>E: Request 2
    E->>B: Next candidate in group 0
    B-->>C: 200 + provider-b attribution
    C->>E: Request 3
    E->>P: Next candidate in group 0
    P-->>C: 200 + provider-c attribution
    Note over E: Local cursor returns to provider-a
```

## Troubleshooting

| Symptom | Check |
|---|---|
| Forge stops before cluster creation | Validate `forge.yaml` and confirm `praxis-forge` is installed |
| A local image is missing | Build the configured tag or use registry images with a pull-enabled policy |
| Only one provider receives traffic | Confirm requests have no reusable session ID and all candidates are in group `0` |
| Remote providers do not appear | Check SWIM addresses, discovered `GridSite` resources, fingerprints, and trust authorization |
| A provider rejects the request | Check candidate stable ID, model/path validation, mTLS identity, and credential mounting |
| Counts are balanced but not cyclic | Confirm `roundRobin`, a stable overlay, and one consumer process for the measured sequence; any rotation of A/B/C is valid |
| A request hangs | Preserve the failure; do not discard or silently retry it |

## Related documentation

- [Round-robin selection in the AGN Routing Guide](../../../../docs/routing.md#3-round-robin-selection)
- [Routing](../../../../docs/architecture/routing.md)
- [Provider Scoring](../../../../docs/architecture/scoring.md)
- [Consumer Config](../../../../docs/reference/consumer-config.md)
