# AGN Routing Architecture and Overlay Contract

For operator-facing routing choices and configuration examples, see the
[AGN Routing Guide](../routing.md). This page describes how AGN renders,
versions, distributes, and secures routing state.

AGN routing is split between the AGN Operator control plane and the Praxis
data plane. The operator renders routing state. Praxis consumes that state and
proxies requests.

## Overview

```text
GridNetwork + InferenceProvider CRDs
  + provider metrics
  + CRDT provider records
        |
        v
AGN Operator
        |
        v
Versioned routing overlay ConfigMap
        |
        v
Praxis validates and accepts a routing snapshot
        |
        v
intelligent_route serves from that exact snapshot
        |
        v
Praxis provider gateway
        |
        v
llm-d / EPP / inference backend
```

AGN does not proxy traffic. It writes the overlay used by Praxis filters.

AGN orders candidates and assigns group metadata before publishing the
overlay. Praxis consumes that state locally; the user-facing semantics of
routing policies, selection groups, and picker modes are described in the
[AGN Routing Guide](../routing.md).

## Control-plane rendering path

For each `GridNetwork` and gateway reference, the operator:

1. Lists local `InferenceProvider` resources for the network.
2. Collects provider metrics from `spec.metricsConfig` when configured.
3. Reads remote provider records received through CRDT state.
4. Converts providers into scoring backends and routing candidates.
5. Scores and orders candidates.
6. Builds a versioned, content-addressed overlay envelope.
7. Server-side applies an overlay `ConfigMap`.
8. Reports rendered and distributed revision state on the `GridNetwork`.

The `ConfigMap` contains:

| Key | Purpose |
|---|---|
| `routing-overlay.json` | Versioned envelope with scope, provenance, digest, and routing payload. |
| `routing-config.json` | Bare routing payload for consumers that have not enabled the envelope contract. |

Both keys describe the same routing state.

## How re-ranking updates

AGN does not re-rank a provider inside the request path. Re-ranking happens
when the AGN Operator reconciles a `GridNetwork` and publishes a new routing
overlay. Praxis then uses the most recent overlay that it has accepted.

The complete update path is:

```text
provider metrics / Kubernetes state / remote AGN state changes
                              |
                              v
                    AGN Operator reconcile
                              |
              scrape and normalize provider metrics
                              |
                  score and order candidates
                              |
          write a new versioned overlay ConfigMap
                              |
                 ConfigMap watch / projection
                              |
                    overlay-sync, if enabled
                              |
                    Praxis atomic hot reload
                              |
              next request uses the new ordering
```

### What causes a reconcile

The operator has two kinds of triggers:

| Trigger | What happens | Typical timing |
|---|---|---:|
| `InferenceProvider` change | Provider health, endpoint, model, metrics, or configuration changes can enqueue the owning `GridNetwork`. | Immediate watch event |
| `GridSite` change | Site labels, geography, membership, or site status changes can enqueue the owning `GridNetwork`. | Immediate watch event |
| `GridNetwork` change | A change to the network or gateway references enqueues that network. | Immediate watch event |
| Remote SWIM/CRDT state observed | Remote provider and site state is consumed during reconciliation. | On the next reconcile/event-driven enqueue |
| Periodic requeue | The operator periodically re-scrapes metrics and re-renders overlays. | **300 seconds by default** |
| TLS metrics configuration | A network with any TLS-protected metrics provider uses a shorter bounded requeue so certificate rotation is noticed without a Secret watch. | **60 seconds** |

The periodic interval is important for live metrics: a changing EPP queue does
not itself change a Kubernetes resource, so it normally waits for the next
`GridNetwork` reconcile. A provider or site watch can cause an earlier
reconcile for other state changes.

Set `spec.metricsRefreshInterval` when a deployment needs a different periodic
cadence:

```yaml
spec:
  metricsRefreshInterval: "10s"
```

The value accepts seconds or millisecond durations of at least one second; the
CRD rejects zero, subsecond, and unsupported formats before they reach the
operator. The controller also fails reconciliation if malformed data reaches
it outside the Kubernetes admission path. An absent value uses the safe
default of 300 seconds for plaintext metrics. A network with TLS
metric credentials defaults to 60 seconds and never permits a custom interval
longer than that bound, so certificate rotation detection is not delayed.
Shorter intervals increase Kubernetes API, metrics-scrape, and overlay-update
load. Ten seconds is a reasonable demo value: it is responsive enough to show
EPP pressure transitions while avoiding the extra churn of a five-second loop.
Use shorter intervals only for deliberately latency-sensitive deployments.

### What happens during re-ranking

During reconciliation, AGN:

1. Lists the eligible `InferenceProvider` resources and `GridSite` resources.
2. Scrapes each configured metrics endpoint, such as an llm-d EPP endpoint.
3. Normalizes the signal selected by `scoringPolicy` and applies freshness and
   health handling.
4. Builds the candidate set, including eligible remote providers received
   through AGN state.
5. Computes the selected strategy's score and applies admission and
   `routingPolicy` ordering. The first candidate receives rank `0`, the next
   receives rank `1`, and so on.
6. Renders a content-addressed overlay for each gateway reference. Each
   gateway can therefore receive a different ranking because its `localSite`
   and routing perspective can differ.
7. Applies the overlay ConfigMap and records rendered/distributed revision
   status.

If rendering or applying a new overlay fails, AGN retains the previously
distributed revision rather than publishing a partial routing state.

### How the new overlay reaches Praxis

After AGN applies the ConfigMap, delivery is separate from re-ranking:

- With `overlay-sync` enabled, the sidecar watches the named ConfigMap,
  validates the envelope and digest, atomically replaces the serving file, and
  exposes readiness/liveness state.
- Without `overlay-sync`, Praxis uses the direct ConfigMap mount and its normal
  file-watch/projection behavior.
- Praxis validates the new overlay and atomically swaps its in-memory snapshot.
  Invalid updates leave the last-known-good snapshot serving; no request reads
  Kubernetes or AGN directly.

Overlay-sync can remove kubelet projection delay, but it does **not** make
metrics collection or operator reconciliation more frequent. The end-to-end
route-change time is the sum of metric availability, the next reconcile,
ConfigMap application, overlay delivery, and Praxis hot reload.

### Demo-specific forced refresh

The LLM-D pool metrics demo deliberately annotates the `GridNetwork` after a
pressure or recovery transition. That annotation creates an immediate watch
event and bypasses the normal 300-second periodic requeue, allowing the demo
to show the queue change, re-ranking, overlay revision, and routed request in
one controlled flow. This is orchestration behavior for the demo; it is not a
different AGN scoring algorithm.

## Routing overlay format

The envelope is the authoritative observable contract consumed by Praxis AI:

```json
{
  "schema_version": "1.0.0",
  "revision": {
    "kind": "content_addressed",
    "algorithm": "sha256",
    "value": "64-lowercase-hex-characters"
  },
  "content_digest": {
    "algorithm": "sha256",
    "value": "64-lowercase-hex-characters"
  },
  "scope": {
    "network": "production",
    "gateway": "inference-edge",
    "namespace": "praxis-system",
    "local_site": "site-east"
  },
  "provenance": {
    "producer": "grid-operator",
    "producer_version": "0.1.0",
    "source_name": "production",
    "source_uid": "00000000-0000-0000-0000-000000000000",
    "source_generation": 12,
    "rendered_at": "2026-07-29T00:00:00Z"
  },
  "overlay": {
    "network": "production",
    "local_site": "site-east",
    "selection_policy": {
      "mode": "weightedRandom"
    },
    "candidates": []
  }
}
```

The nested `overlay` is the compact routing payload:

```json
{
  "network": "production",
  "local_site": "site-east",
  "selection_policy": {
    "mode": "weightedRandom"
  },
  "candidates": [
    {
      "kind": "inference_model",
      "name": "shared-model",
      "site": "site-east",
      "cluster": "gateway-site-east",
      "fresh": true,
      "selection_group": 0,
      "traffic_weight": 50
    },
    {
      "kind": "inference_model",
      "name": "shared-model",
      "site": "site-west",
      "cluster": "gateway-site-west",
      "fresh": true,
      "selection_group": 0,
      "traffic_weight": 30,
      "credential": {
        "strategy": "bearer_token",
        "secretRef": {
          "name": "west-api-token",
          "namespace": "grid-system",
          "key": "token"
        }
      }
    }
  ]
}
```

`selection_group` is a zero-based, contiguous priority group for each
capability (the candidate's `kind` and `name`). Praxis considers the first
viable group and applies the overlay-level `selection_policy` within it.
`traffic_weight` is a relative weight for `weightedRandom`, not a percentage
or a score. AGN emits it from configured provider capacity when static
weighted placement is enabled. If `selection_policy` is omitted, Praxis uses
deterministic selection. Unknown selection modes and malformed policy
structures are rejected rather than silently changed to a different mode.

### Revision semantics

The v1 revision is the lowercase SHA-256 digest of the RFC 8785 canonical form
of these routing-relevant fields:

- `network`
- `local_site`
- the ordered `candidates` array
- `selection_policy`, when present

Timestamps, provenance, Kubernetes metadata, and envelope annotations are not
part of the semantic payload. Re-rendering identical routing state therefore
produces the same revision. Candidate membership, order, admission, locality,
freshness, `selection_group`, `traffic_weight`, credential references, or other
serialized candidate content changes the revision.

In schema v1, `revision.value` and `content_digest.value` are identical. Praxis
AI rejects an envelope when either value is malformed, the values disagree, or
the recomputed digest does not match.

### Scope and provenance

Scope binds an overlay to one network, gateway, namespace, and local site.
Praxis AI deployments configure the scope they expect and reject a validly
encoded overlay intended for a different gateway. Enabling expected scope also
requires the envelope format; the consumer cannot silently downgrade to the
unscoped legacy payload.

Provenance identifies the producing AGN Operator and source `GridNetwork`.
Praxis AI validates required values and bounds before accepting the envelope.
Provenance supports audit and diagnosis but is not an authorization credential.

The `ConfigMap` repeats the schema version, semantic revision, and content
digest in `grid.praxis.fast/*` annotations so Kubernetes tooling can inspect
the contract without decoding the data value.

### Revision lifecycle

The contract distinguishes four observable stages:

| Stage | Owner | Evidence |
|---|---|---|
| **Rendered** | AGN Operator | `GridNetwork.status.routingMapStatus[].renderedRevision` |
| **Distributed** | AGN Operator and Kubernetes | `distributedRevision` plus the applied `ConfigMap` `resourceVersion` |
| **Accepted** | Praxis AI | Successful validation and atomic snapshot-load event |
| **Serving** | Praxis AI request path | The selected immutable snapshot revision attached to provider-hop telemetry |

On a successful apply, rendered and distributed revisions match. If AGN
renders revision B but cannot apply it, status can report rendered B while
retaining distributed A and its `resourceVersion`. This distinction prevents a
render attempt from being mistaken for a deployed routing change.

Praxis AI performs bounded reads and strict validation before replacing its
in-memory snapshot. Invalid cold-start state fails closed. An invalid update
retains the same-process last-known-good snapshot, and an unchanged semantic
revision does not cause a replacement. The request path reads the immutable
accepted snapshot from memory and does not read Kubernetes, the filesystem,
SWIM, or AGN APIs.

For a provider hop, `intelligent_route` removes any caller-supplied revision context
and sets `x-ai-routing-revision` from the exact snapshot that served the
selection. The provider gateway validates its syntax, consumes it after peer
authentication, removes it from the forwarded request, and sets
`x-ai-provider-routing-revision` for backend telemetry. These headers provide
correlation; they do not replace mTLS identity or provider-local route policy.

Candidate fields:

|Field|Meaning|
|---|---|
|`kind`|Capability kind, currently `inference_model` for model routing.|
|`name`|Model or capability name matched by the consumer gateway.|
|`site`|AGN site advertising the capability.|
|`cluster`|Praxis load-balancer cluster identity used for upstream routing.|
|`fresh`|Whether provider status is considered fresh enough for normal routing.|
|`credential`|Optional. Projected when `auth.credentialsManagedExternally` is false and `auth.strategy` is `bearer_token` and the Secret reference has non-empty `name`, `namespace`, and `key`, regardless of `backendKind`. Contains only Secret locating information, never the token value.|
|`stable_id`|Optional. Deterministic FNV-1a hash of `{kind}/{name}/{site}/{cluster}`. Used as `candidate_id` in provider gateway `provider_route` configuration. This differs from InferenceProvider `.metadata.name`; it can also key consumer-side affinity.|
|`admission_state`|Optional Praxis value: `new_and_existing`, `existing_only`, or `none`. AGN removes excluded candidates before serialization and does not currently emit `none`.|
|`selection_tier`|Optional locality tier: `same_site`, `same_zone`, `same_region`, `cross_region`, or `unknown`. Derived from `GridSite` region and zone.|
|`rank`|Optional zero-based position in the final sorted overlay.|
|`selection_group`|Optional zero-based, contiguous priority group per capability. Praxis selects within the first viable group; mixing grouped and ungrouped candidates for one capability is invalid.|
|`traffic_weight`|Optional positive bounded relative weight for `weightedRandom`. Required for every candidate in weighted mode and rejected by other modes. It is neither a percentage nor a score.|

Overlay-level fields:

|Field|Meaning|
|---|---|
|`generated_at`|Optional RFC 3339 timestamp for when the overlay was rendered.|
|`selection_policy`|Optional object with mode `deterministic`, `roundRobin`, `random`, or `weightedRandom`. Omission means deterministic. Invalid policies are rejected; the field contributes to the semantic revision.|

The metadata fields above belong to the generic Praxis AI routing contract.
AGN supplies its values through that contract. The generated Praxis
static `intelligent_route` configuration intentionally strips
`stable_id`, `admission_state`, `selection_tier`, `rank`, and `generated_at`
because current static `intelligent_route` candidate config rejects unknown fields.
Praxis overlay-file hot reload consumes the producer's raw overlay and must remain
forward-compatible with unknown overlay metadata fields.

### Credential field security contract

When `credential` is present on a candidate, the field contains only:
- `strategy`: the authentication mechanism (currently `"bearer_token"`)
- `secretRef.name` / `secretRef.namespace` / `secretRef.key`: Kubernetes Secret locating information

The token value is **never written into the overlay ConfigMap**. The `intelligent_route`
filter parses the field and makes it available to downstream filters, but does
not perform Kubernetes API calls or inject credentials itself.

Credential injection is handled by the final-hop gateway that makes the final
backend call.  For direct API-provider or cloud-provider fallback, the consumer
gateway is often also the final-hop gateway, so it mounts the Secret and Praxis
AI injects the credential before forwarding to the provider API.  For remote
For remote AGN sites, provider backend credentials stay in the remote provider site or
provider-side component; the consumer gateway should not receive those provider
tokens.

Native file-backed injection requires the Praxis AI `credential_inject`
filter. AGN can render the overlay and generated config for that path today,
but runtime deployments must use a Praxis AI image that includes the filter.

## Candidate scoring and ordering

The operator orders candidates before writing the overlay. Ordering proceeds
in two phases:

1. **Scoring.** Each provider is scored by `scoring::score_backends` using
   the signal selected by `GridNetwork.spec.scoringPolicy.strategy`, optional
   live metrics, and optional CRDT-propagated provider metrics.
   Providers with no live metrics use neutral metric scores.
   See [Scoring](scoring.md) for the available strategies.

2. **Enrichment and ordering.** Each candidate is enriched with admission
   state, locality tier, stable ID, score, score breakdown, and rank.
   Candidates whose admission state is `"none"` (unhealthy) are removed.
   `GridNetwork.spec.routingPolicy` then selects one of two orderings:

   | Policy | Order |
   |---|---|
   | `geographyFirst` (default) | admission, locality, freshness, score descending, deterministic tie-break |
   | `scoreFirst` | admission, freshness, score descending, locality, deterministic tie-break |

   The deterministic tie-break is `(site, name, cluster)`. After
   deduplication, each candidate receives a zero-based `rank`.

Both policies ensure that a healthy cross-region provider
(`new_and_existing`) ranks before an overloaded same-region provider
(`existing_only`). Admission state takes priority over locality and score.
`scoreFirst` additionally allows comparable runtime metrics to move a remote
provider ahead of a local provider before either reaches an admission
threshold.

The enrichment and ordering phase runs after existing hard constraints (auth,
capability, access policy, freshness, phase filters). It does not override
data-residency or sovereignty constraints; those must be enforced separately
before candidates reach the ordering phase.

### Sovereignty fence

A site's zone is its `GridSite` `spec.sovereigntyZone`; every provider on the site
is in it. The operator writes each serving site's zone once, as `sovereignty_zones`
in the serving config, and reads the `GridSite` objects again on every reconcile, so
a zone change reaches the render it triggers. When `grid_site_route` sets a
`sovereignty` block, a request names its zones in `sovereignty.header`, one zone or
a comma-separated list in a single line, and only sites in one of them serve it:

```yaml
- filter: grid_site_route
  sovereignty:
    header: x-grid-sovereignty-zone
    mode: enforce   # or audit
```

| Request | `enforce` | `audit` |
|---------|-----------|---------|
| No header, an empty or invalid zone, or more than one header line | 400 | routed, counted |
| Model served, but by no site in the named zones | 403 | routed, counted |
| Model served by no site at all | 404 | 404 |
| Another filter already chose a cluster | 403 | kept, counted |

`grid_route_fenced_total{cause, enforced}` counts each refusal, or each request
`audit` would have refused. Zones match case-insensitively. A site with no zone, or
an invalid one, is in none, and no fence admits it. The fence trusts the header: the
gateway in front must set it from the caller's identity and replace any copy the
caller sent.

#### Gateway-first rollout

Where any `GridSite` sets `spec.sovereigntyZone`, upgrade every gateway before
upgrading the operator that publishes `sovereignty_zones`. The operator emits
the map for serving sites with zones even when no gateway has enabled the
fence. Older gateways reject this unknown field and retain their last accepted
serving config, so a mixed-version rollout can leave them routing on stale
config. If an older gateway restarts after the operator publishes the map, it
has no last accepted config to retain and fails startup when parsing the file.
When no `GridSite` sets `spec.sovereigntyZone`, the empty map is omitted and
this compatibility constraint does not apply. A zoned site that is not serving
yet still requires gateway-first ordering: it may become a candidate during
the rollout.

1. Roll out a gateway image that supports `sovereignty_zones` and the
   sovereignty fence to every gateway replica at every site. Wait for all
   replicas to finish upgrading before upgrading the operator.
2. Upgrade the operator and let it publish the serving configs with the site
   zone maps. Wait for the mounted configs to update on every gateway.
3. Before enabling `mode: enforce`, verify the exact zone-bearing config on
   every gateway replica using the controlled startup procedure below. A
   mounted ConfigMap or the `grid.praxis.fast/serving-digest` annotation alone
   proves publication, not gateway acceptance.
4. Enable the fence in `enforce` mode only after all gateways have passed
   these checks. Loading the zone map alone does not enable enforcement.

The gateway does not expose an accepted serving-config digest or revision.
`grid_serving_config_reload_total{result="applied"}` does not identify content:
identity rotation can increment it while reapplying the last good config.
Checking that `result="rejected"` did not increase is a useful additional
diagnostic, but neither counter alone proves acceptance of a particular map.

Use a controlled verification window in which serving-config publication and
changes to the mounted serving and identity files are held stable. For each
gateway deployment, record its expected serving-config bytes or a checksum,
and inspect `sovereignty_zones` for the expected site-to-zone assignments.
For each replica:

1. Check that the file at its active `GRID_SERVING_CONFIG` path matches that
   exact config, including the zone map.
2. Restart the gateway against that unchanged file and require successful
   data-plane startup with Grid serving enabled. Check the replacement process,
   not a still-running old replica or just the metrics listener. A fresh process
   has no cached serving config: it must read and parse this file before
   starting Grid routing. If recreating the pod, gate gateway startup on the
   expected file checksum in the new pod, for example with an init container;
   checking only the previous pod's mount does not verify the new one.
3. Confirm that the same file bytes or checksum are still present after
   startup. If the file changed during verification, repeat the check against a
   stable revision. Inspect that replica's logs and check that its
   `grid_serving_config_reload_total{result="rejected"}` does not increase
   during verification. A new rejection blocks proceeding until its cause is
   resolved.

Do not enable enforcement if a stable verification window cannot be arranged
or any replica's accepted config remains uncertain. Resume normal publication
after all replicas pass. Loading the map and enforcing the request fence remain
separate steps.

For the separate legacy pin-format migration, see the gateway chart's
[upgrade guidance][gateway-upgrade].

[gateway-upgrade]:
  ../../charts/praxis-gateway/README.md#providers-from-the-provider-file

### Admission state derivation

When `spec.admissionPolicy` is omitted, admission preserves the legacy
instantaneous behavior:

| Condition | State |
|-----------|-------|
| No metrics available | `new_and_existing` |
| `healthy = false` | `none` (excluded; current AGN omits the candidate from its overlay) |
| `queue_depth > 0.85` or `kv_cache_utilization > 0.90` | `existing_only` |
| Otherwise | `new_and_existing` |

New installations from the `grid-site` Helm chart render stabilized admission
parameters, but do not select a metrics scoring strategy by default. Pressure
transitions therefore require operators to configure an active metrics strategy
and matching provider signal names. When a configured signal is missing or
expired, the policy fails closed to `existing_only` by default (or `none` when
`missingMetrics: excluded`). Stabilized admission requires repeated pressure
observations before entering `existing_only`, and repeated low-pressure
observations plus a minimum state duration and recovery hold-down before
returning to `new_and_existing`. Hard health failures still move immediately to
`none`. The evaluator is control-plane state keyed by provider identity; no
admission check runs in the request path. With no active signal configured,
AGN treats the observation as `NotConfigured` and keeps otherwise healthy
providers `new_and_existing`.

The wire states remain `new_and_existing`, `existing_only`, and `none`, so this
change is compatible with existing Praxis consumers. Restarting the operator
resets the hysteresis counters and requires fresh observations before a
restrictive provider is promoted.

### Locality tier derivation

Locality tier is derived from `GridSite.spec.region` and `GridSite.spec.zone`:

| Condition | Tier |
|-----------|------|
| Consumer and provider are the same named site | `same_site` |
| Same region **and** same zone | `same_zone` |
| Same region, different zone | `same_region` |
| Different regions | `cross_region` |
| Either site has no region | `unknown` |

Zone comparison requires a region match because zone names are not globally
unique.  When no `GridSite` geography is configured, all candidates receive
`unknown` tier and ordering falls through to score-based ranking, preserving
backward compatibility with deployments that predate geography fields.

`Unavailable` providers are excluded. `Degraded` providers remain in the
overlay with `fresh: false`. Providers with no live metrics use neutral metric
scores.

At request time, `intelligent_route` selects from this pre-sorted candidate list rather
than recomputing the full scoring formula.

## Stale candidate retention and expiry

### Policy

Stale candidates (`fresh: false`) are **retained in the overlay** rather than
immediately excluded.  This policy supports:
- **Observability**: operators can see that a remote peer is degraded before
  it recovers.
- **Last-resort fallback**: if no healthy candidate exists for a model, a
  stale candidate is better than a hard 404.

The authoritative GC policy function is `should_retain_candidate` in
`crates/operator/src/resources/routing_overlay.rs`.  Rules, in priority order:

| Condition | Result |
|---|---|
| `fresh = true` | Always retain (local and healthy remote candidates) |
| No TTL configured | Retain indefinitely (current default) |
| Age unknown | Retain conservatively |
| Age < TTL | Retain (within the allowed window) |
| Age ≥ TTL | Evict |

### SWIM member age

`MemberRecord.age_secs` tracks the elapsed time since a member last transitioned
to `Dead` or `Suspect`.

The SWIM runtime (`crates/operator/src/swim_runtime.rs`) records the transition instant
in a private `status_changed_at: Option<Instant>` field for each member.  When a
member transitions to `Dead` or `Suspect`, the instant is recorded and preserved
monotonically.  When the member rejoins (`Alive`), the instant is cleared.  The
public `MemberRecord.age_secs` is computed as `now.saturating_duration_since(status_changed_at).as_secs()`
at snapshot time.

A `age_secs = 0` has two distinct meanings:
- **Alive member**: no Dead/Suspect transition has occurred.
- **Dead/Suspect member with `age_secs = 0`**: the runtime has just transitioned
  (elapsed is less than one second), or a synthetic snapshot did not include age.
  The GC helper `dead_or_suspect_age_secs` treats `age_secs = 0` on a
  Dead/Suspect member as "unknown" and retains conservatively.

**`crdt::ProviderState`** carries only a monotonic `revision` counter, not
a wall-clock timestamp.  CRDT storage-level GC is outside the current operator contract.

### Per-GridNetwork TTL (`spec.staleCandidateTtlSeconds`)

The `GridNetwork` CRD exposes `spec.staleCandidateTtlSeconds` (optional `u32`)
to control when stale candidates are removed from the overlay.

| `spec.staleCandidateTtlSeconds` | Behaviour |
|---|---|
| Absent (default) | No-op; stale candidates retained indefinitely |
| `0` | Rejected by the CRD schema (`minimum: 1`) |
| `N >= 1` | Remote `fresh=false` candidates with SWIM member age `>= N` seconds are omitted from the overlay |

The filter runs every reconcile cycle after `apply_swim_staleness_override`.
Only remote candidates in the `Degraded` phase are subject to GC.  Local
candidates and `Available` remote candidates are always retained.

The controller also defensively treats an internally observed `0` as absent, so
malformed data cannot accidentally trigger immediate eviction outside the normal
Kubernetes API validation path.

**Recommended starting value:** `3600` (one hour), which allows short outages to
recover without overlay churn while bounding accumulation of truly dead peers.

**Important:** The TTL is applied at overlay-rendering time.  CRDT provider
records in storage are not deleted by this mechanism.  CRDT storage-level GC
is outside the current operator contract.

### Not implemented: hard exclusion

The GC policy does not implement hard exclusion of all `fresh=false` candidates.
A `fresh=false` candidate is only evicted after the TTL expires; it is
**deprioritized**, not excluded.  See the scoring section for how `fresh=false`
affects candidate ordering.

## Backend kinds

`InferenceProvider.spec.backendKind` is a placement and policy category. It is
not strictly a wire-protocol choice, and it does not by itself mean a route does
or does not use a Praxis gateway.

| `backendKind` | Meaning | Typical path | Placement intent |
|----------------|---------|--------------|------------------|
| `local` | Self-hosted capacity in the local site. | Consumer Praxis directly to local/provider-side Praxis or local backend cluster. | Prefer first when healthy. |
| `remote` | Self-hosted capacity in another AGN site. | Gateway-to-gateway mTLS to a remote Praxis provider gateway. | Prefer after local AGN capacity. |
| `cloud_managed` | Managed model capacity under the operator's cloud account. | Praxis gateway, provider adapter, or direct managed-service endpoint depending on deployment. | Prefer after AGN-managed capacity and before generic SaaS fallback. |
| `api_provider` | Third-party API/SaaS provider fallback. | Praxis injects configured provider credential and forwards to the API endpoint. | Last-resort or explicit fallback tier. |

`cloud_managed` is distinct because AGN should apply different cost,
credential, observability, and placement assumptions than it applies to
self-hosted sites. A deployment may still place Praxis in front of a
cloud-managed backend; the category describes operational ownership, not a
requirement to bypass Praxis.

## Multi-cluster model routing

Multi-cluster model routing is the baseline AGN data-plane behavior:

1. Each provider site declares the models it can serve through
   `InferenceProvider.spec.models`.
2. `spec.clusterName` names the Praxis upstream cluster that can reach
   that provider site.
3. The operator renders one overlay candidate per routable model/provider pair.
4. The consumer Praxis gateway extracts the requested model and selects the
   first matching candidate from the ordered overlay.
5. For remote sites, traffic goes gateway-to-gateway over mTLS before reaching
   provider-local filters and serving infrastructure.

Example overlay shape:

```json
{
  "kind": "inference_model",
  "name": "model-west",
  "site": "site-west",
  "cluster": "gateway-site-west",
  "fresh": true
}
```

In that example, a request for `model-west` selects the `gateway-site-west`
Praxis cluster. The concrete pod or endpoint inside `site-west` is still chosen
by the provider-side serving stack, such as llm-d/EPP endpoint selection.

## API-provider fallback

API-provider fallback uses the same overlay mechanism as self-hosted routing.
The difference is the backend category and credential handling:

1. An `InferenceProvider` declares `backendKind: api_provider`.
2. The operator includes the API provider as a candidate when it is available.
3. Scoring normally places self-hosted candidates ahead of API-provider
   candidates, so API providers are used as fallback or explicit lower-priority
   routes.
4. Praxis AI applies credential injection before forwarding the request to the
   provider endpoint (see "Credential injection" below).
5. If no self-hosted candidate is available for a model, the API-provider
   candidate can become the selected route.

The fallback decision is therefore still local to the consumer gateway at
request time: `intelligent_route` selects from the pre-rendered candidate list, and the
Praxis AI filter chain handles credential injection and upstream forwarding.

AGN overlay and credential-injection validation is distinct from
provider-protocol acceptance. Each external provider integration must
separately qualify its protocol, authentication exchange, timeout and retry
semantics, error mapping, streaming behavior, and credential rotation.

## Credential injection

When an `InferenceProvider` has `spec.auth.strategy: bearer_token` with a
`spec.auth.secretRef`, the operator projects a credential reference (never the
token value) into the routing overlay candidate:

```json
{
  "kind": "inference_model",
  "name": "model-z",
  "site": "api-provider",
  "cluster": "gateway-api-provider",
  "fresh": true,
  "credential": {
    "strategy": "bearer_token",
    "secretRef": {
      "name": "my-api-token",
      "namespace": "grid-system",
      "key": "token"
    }
  }
}
```

### Native injection path (current)

The native injection path uses two gateway filters in sequence:

1. **`intelligent_route`** selects the candidate and writes the secretRef fields to
   in-process filter metadata: `intelligent_route.credential.strategy`,
   `intelligent_route.credential.name`, `intelligent_route.credential.namespace`,
   `intelligent_route.credential.key`.  No token value is written.

2. **`credential_inject`** reads those metadata keys, looks up the
   matching token in its configured credential map, and injects
   `Authorization: Bearer <token>` into the upstream request.

Consumer config filter chain ordering:

```text
intelligent_route              → selects candidate; writes credential metadata
credential_inject  → reads credential metadata; injects Authorization
load_balancer           → upstream cluster selection with injected headers
```

This filter chain requires a Praxis AI image that includes
`credential_inject`. AGN renders the overlay and generated config shape;
the runtime image must provide the filter implementation.

### File-backed token source

In the current xtask validation mode for direct API-provider fallback, the token
value is resolved from a Kubernetes Secret by the xtask harness and written into
a Kubernetes Secret in the consumer cluster.  The consumer pod mounts that
Secret as a file, and `credential_inject` reads the token from its
configured `file:` path at filter construction time.

In production, the same rule applies at the final-hop point: mount the Secret
only into the final-hop gateway or provider-side component that makes the final
backend call. AGN does not copy Secret values across clusters.

The token does NOT appear in:

- The AGN Operator overlay `ConfigMap` (JSON).
- The `intelligent_route` filter candidates YAML.
- The consumer Praxis `ConfigMap`.
- The `intelligent_route.*` in-process filter metadata.
- Tracing spans or log lines.
- HTTP error response bodies.

### Deployment ownership

The operator generates the consumer Praxis config including the `credential_inject`
section for direct API-provider routes.  Secret provisioning (creating,
rotating, and synchronizing the mounted credential Secret in the final-hop
cluster) is the responsibility of platform automation or an external Secret
manager.

The `intelligent_route` → `credential_inject` filter chain interface is the same
regardless of how the final-hop Secret is provisioned.

## Routing eligibility

The AGN Operator enforces a routing eligibility gate on remote provider state
received over SWIM CRDT broadcasts.  A remote provider record is included in the
routing overlay only when the corresponding `GridSite.status.phase` is `Active`, or
`Unreachable` under poll signal transport, where the gateway judges reachability from
signals.

| Site state | Remote CRDT providers eligible |
|---|---|
| No matching `GridSite` | No (fail-closed) |
| `Pending` | No |
| `Discovered` | No |
| `Connecting` | No |
| `Active` | Yes (control-plane eligible) |
| `Unreachable` | Under poll signal transport only |
| `Left` | No |

The matching rule: for a remote CRDT provider with `site_id = S` in network `N`,
the operator looks for a `GridSite` resource whose Kubernetes name equals
`discovered_site_k8s_name(N, S)` (the auto-discovered name derivation) and whose
`spec.gridNetworkRef == N` and `status.phase == Active` (or `Unreachable` under poll).

`Active` indicates control-plane eligibility: the operator has verified the remote
site's certificate fingerprint against the configured trust policy and confirmed TCP
connectivity to the gateway. This allows the site's providers to appear in routing
overlays for consideration by consumer gateways.

GridSite Active is a control-plane eligibility signal. It means AGN has enough
site/trust information to consider the site for overlay generation. It does not
currently prove that a Praxis gateway has completed an mTLS handshake, accepted
client identity, loaded the latest routing config, or authorized provider-side
traffic. Data-plane readiness is enforced separately at request time.

See [Authentication and Access Policy](auth.md) for the trust contract.

**Local providers** (from `InferenceProvider` resources in the same cluster) are
always eligible.  They are not filtered by `GridSite.status.phase`.

**Claim**: SWIM membership + TCP reachability + public cert material alone are not
sufficient for a remote provider to become routable.  `Active` is the explicit
routing eligibility gate; the operator only sets it after the configured
fingerprint trust policy matches.

**Validation**: `verify-swim-mesh-three-node` proves the eligibility gate in a
three-node mesh (A→B→C topology).  It asserts that C's provider is absent from
A's overlay before C's `GridSite` is `Active`, and appears only after `Active`
is set, even though CRDT state from C reached A transitively through B.  The
same validation confirms wrong-network provider records are absent from A's
correct-network overlay.

## Consumer gateway selection

At request time, `intelligent_route` matches the requested model against the
already-loaded overlay candidates, then chooses from AGN's pre-rendered
candidate order.  It does not call Kubernetes, SWIM, or the operator, and it
does not recompute the full scoring formula per request.

The Praxis consumer gateway extracts request facts such as the requested model
and runs `intelligent_route` against the overlay. For model inference, the filter scans
for matching `inference_model` candidates and sets the selected Praxis upstream
cluster.

If no candidate matches, the request fails cleanly instead of falling through to
an unrelated backend.

### External edge routing

External client ingress uses the same overlay consumption path. A Praxis AI
edge-ingress gateway loads an AGN overlay rendered for that edge's routing
perspective and runs `intelligent_route` identically to a cluster-local consumer
gateway.

The difference is upstream of `intelligent_route`: the external edge sits behind a
global traffic manager that selects a healthy edge before the request body or
model is known.  The edge then parses the OpenAI-compatible request, extracts
the model, and runs the loaded overlay selection.  Two-stage routing separates
edge selection (network proximity, health) from provider selection (model,
policy, capacity, location affinity).

AGN renders a per-gateway overlay specific to each edge's site and region.
With overlay-file hot reload enabled, the edge validates a replacement overlay
and swaps its in-memory snapshot atomically without process restart. Each
request uses one loaded snapshot for selection.

See [External Client Ingress](external-ingress.md) for the full external
routing design.

## Provider gateway trust

Provider gateways terminate mTLS before forwarding traffic to local inference
infrastructure. When the gateway image includes the `peer_identity_trust` filter,
provider gateways verify the peer identity from the downstream client certificate
and reject untrusted peers with HTTP 403 before forwarding to local infrastructure.

Provider gateways require a client certificate and can match both its exact
digest and organization. Certificate identity authorizes the peer; it does not
authorize an arbitrary candidate, model, or backend.

## Provider-side request forwarding

After site selection, the edge AI filter removes inbound copies of the fixed
`X-AI-Routing-*` contract and reconstructs the selected stable candidate and hop
request ID. The provider consumes those fields only after mTLS and
`peer_identity_trust`. `provider_route` removes them, validates an exact
provider-local candidate/model/path map, and selects the local backend cluster.
It performs no discovery, scoring, affinity, or hot reload.

Praxis AI rejects provider pipelines at startup unless the listener requires
client certificates and an unconditional, fail-closed `peer_identity_trust` is
the first filter before the top-level `provider_route`. First position
prevents an earlier branch from bypassing peer authorization. The validation
cannot be downgraded with the generic pipeline-validation skip options.

The provider inference path is:

```text
intelligent_route
  -> mTLS provider hop
  -> peer_identity_trust
  -> inference parser
  -> provider_route
  -> optional credential_inject
  -> load_balancer
  -> private backend
```

A provider can then use a local llm-d-style scheduling path:

```text
provider gateway
  -> ext_proc
  -> llm-d external processor
  -> endpoint_selector
  -> inference pod or service
```

AGN chooses the provider site. llm-d or the provider-local scheduler chooses
the concrete pod, GPU, or endpoint inside that site. Envoy ExternalProcessor
service integration is owned by
[`praxis-proxy/extproc`](https://github.com/praxis-proxy/extproc); it is an
optional provider-local integration and is not part of the AGN overlay
contract.

The project-owned `grid_provider` filter keeps its base request-header isolation
by default. A provider can opt in to forwarding the accepted llm-d contract
headers through `praxisConfig.render.provider.forwardLlmdContractHeaders`; Grid
neither generates nor normalizes those values. Whatever trusted filter stamps
them must replace caller-supplied copies before the request enters the Grid
provider hop.

## Metrics and CRDT inputs

Local provider metrics enter routing through `InferenceProvider.spec.metricsConfig`.
Remote provider records enter routing through CRDT state broadcast over SWIM.
Both inputs are converted into the same scoring model before overlay rendering.

Remote records are filtered by network and local site identity so a site does
not route to its own CRDT echo or to providers from another `GridNetwork`.

## Metrics normalization contract

The `scoring::BackendMetrics` struct is the handoff point between metrics
ingestion and the scoring engine.  The following table defines the normalization
responsibility at each layer:

| Signal | Expected range in `BackendMetrics` | Normalization owner |
|---|---|---|
| `error_rate` | `[0.0, 1.0]` (ratio) | Prometheus exporter; clamped in the operator ingestion layer |
| `healthy` | `bool` | Derived by the operator from a health gauge or error rate |
| `kv_cache_utilization` | `[0.0, 1.0]` (ratio) | Prometheus exporter; clamped in the operator ingestion layer |
| `latency_p99_ms` | `≥ 0.0 ms` (raw milliseconds) | Prometheus exporter exposes a pre-computed P99 gauge; the **scoring engine** normalizes internally using `MAX_LATENCY = 5000 ms` |
| `prefix_cache_hit_ratio` | `[0.0, 1.0]` (ratio) | Prometheus exporter; clamped in the scoring engine |
| `queue_depth` | `[0.0, 1.0]` (ratio) | Exporter or recording rule; alternatively AGN divides a raw count by `metricsConfig.queueCapacity` |

### Destination-normalized metrics preferred

Sites and clusters should normalize their own capability metrics where
possible: the Prometheus exporter (or a recording rule on the destination)
converts raw queue depths to a `[0.0, 1.0]` ratio. This remains the preferred
pattern because heterogeneous sites can adapt normalization to their local
context. When an llm-d EPP exposes an absolute average queue size, set
`metricsConfig.queueCapacity`; AGN divides the raw value by that capacity and
clamps the result to `[0.0, 1.0]`.

For cloud-managed providers and third-party APIs where the destination
cannot export normalized metrics, the AGN Operator may apply an adapter
when the normalization contract is stable.

### Missing-value defaults

When a provider has no live metrics (no `spec.metricsConfig`, scrape
failure, or absent CRDT record), scored signals default to neutral values
and health/error signals default to no evidence of failure:

| Signal | Default | Effect |
|---|---|---|
| `error_rate` | `0.0` | No evidence of errors; used for health derivation, not direct scoring |
| `healthy` | `true` | Assume reachable until evidence of failure |
| `kv_cache_utilization` | `0.5` | Neutral |
| `latency_p99_ms` | `2500.0 ms` | `1.0 - 2500/5000 = 0.5` neutral latency score |
| `prefix_cache_hit_ratio` | `0.5` | Neutral |
| `queue_depth` | `0.5` | Neutral |

### NaN and infinity

Prometheus scraping drops NaN and ±Inf values at parse time.  CRDT values
are treated as absent when non-finite and then defaulted/clamped in
`crdt_metrics_to_backend`.  The scoring engine does not re-validate for
NaN/Inf; callers must not propagate non-finite values.

### Stale metrics grace period

For metrics without `tls`, a Prometheus scrape failure immediately causes the
provider to fall back to neutral (0.5) scoring for all signals. When
`spec.metricsConfig.staleMetricsSeconds` is set, the operator keeps a
cross-reconcile cache of the last successful scrape for each provider.  If
the current scrape fails but the cached sample is no older than
`staleMetricsSeconds`, the cached values are used instead of neutral
scoring.

After the grace period expires, plaintext metrics failures use the neutral
compatibility behavior. When `spec.tls` or a `metricsConfig.tls` override is
configured, a TLS resolution or scrape failure with no unexpired successful sample instead
marks the provider unhealthy, excluding it from routing. The cache is
per-operator-process; restarting the operator clears all cached samples.

`staleMetricsSeconds` has no effect on successful scrapes: fresh scraped
values always win.  Setting it only extends the window in which a
temporarily-unavailable endpoint's last known metrics influence scoring.

The field is optional. When absent (default), plaintext scrape failures
produce neutral scoring immediately; TLS-configured failures fail closed once
there is no usable last-known-good sample.

### Silent sites

For ordinary model-based selection, the gateway excludes a silent candidate
while a non-silent eligible candidate remains in the selected regional group.
This is the current availability decision: missing load readings cannot prove
that a site has capacity or that its request path still works. Request successes
do not replace load samples or clear silence, and this selection path does not
send exploratory requests to a silent site. A healthy backend can therefore
lose its share when only its signal path fails. Restore that signal path to
restore its normal participation.

A previously measured site becomes silent after its last sample is older than
the configured load freshness window. In an operator-relayed setup, the clock
advances with completed peer-poll rounds; a stalled relay or poller preserves
the last verdict rather than declaring every peer silent. A silent candidate
returns after two distinct new samples, with no full freshness window between
them. Existing admission, readiness, health and regional constraints still apply.
When all otherwise eligible candidates are silent, selection uses the existing
fallback and each pick counts as a fallback; this does not bypass those constraints
or guarantee an equal share to every candidate.

Never receiving telemetry is a separate case. A candidate expected to publish
load becomes silent after a full window of reported operator rounds without a
sample. Without such round evidence it remains unmeasured, and a cold start
with no load readings can still distribute requests by configured capacity.
A candidate declared with `publishes_load: false` is not marked silent solely
for publishing nothing. It remains subject to the usual unmeasured/fallback
selection rules when other candidates have usable readings.

Alert on `grid_route_site_silent`. A steady rate of
`grid_route_site_silent_transitions_total` is a flapping link, and a growing
`grid_route_site_round_age_seconds` is a stalled poller. See
[Metrics](../reference/metrics.md).

### KV-cache affinity

The operator's scoring does not route by KV-cache affinity. The
`kv_cache_utilization` signal influences scoring but does not implement
affinity-aware routing. The grid gateway's `grid_site_route` filter prefers the
site holding a request's prompt; see [Prefix Affinity](prefix-affinity.md).

## When the routing overlay regenerates

The overlay `ConfigMap` is regenerated by the AGN Operator whenever the owning
`GridNetwork` reconciles.

| Trigger | Effect |
|---|---|
| `GridNetwork` created or updated | Immediate reconcile; overlays regenerated |
| `InferenceProvider` created, updated, or deleted | Owning `GridNetwork` reconcile triggered; overlays regenerated |
| `GridSite` created, updated, or deleted | Owning `GridNetwork` reconcile triggered; overlays regenerated |
| Periodic requeue | Every 300 seconds by default; overlays regenerated |

During each render pass, the operator uses the current local CRDs, current
provider metrics, and current SWIM/CRDT state it has received so far.

Overlay regeneration is reconcile-driven, not per-request.  If a remote cluster
disappears, the overlay is not rewritten at packet time; it updates when the
operator's next reconciliation loop observes the new SWIM/member/provider state
and re-renders.

Rendering or distributing a new `ConfigMap` does not mean the gateway accepted
it. The recommended deployment uses `grid-overlay-sync` to watch the named
`ConfigMap` through the Kubernetes API, validate each content-addressed
envelope, and atomically write accepted revisions into a shared `emptyDir`.
Praxis watches that file and installs the new snapshot without a pod restart.

This avoids depending on kubelet's eventual projected-ConfigMap refresh loop,
which can leave the gateway serving an older route after the operator has
published a new preference. It also adds validation, atomic writes,
last-known-good retention, delivery health, and revision metrics at the handoff
boundary. See [Architecture Overview](overview.md#configmap-handoff) and the
[Praxis gateway chart](https://github.com/praxis-proxy/grid/blob/main/charts/praxis-gateway/README.md#routing-overlay-delivery).

Direct ConfigMap projection remains available when
`overlay.sidecar.enabled=false`, but its delivery latency is controlled by the
kubelet and it does not provide the sidecar's validation or delivery status.

Consumers without overlay-file reload must apply changes through supported
`praxis.yaml` file watching or a deployment rollout. See
[Consumer Config](../reference/consumer-config.md#reload-and-rollout).

## Relevant files

| File | Role |
|------|------|
| `crates/operator/src/controller/grid_network.rs` | Reconcile loop wiring for metrics, CRDT snapshots, overlay rendering, and status. |
| `crates/operator/src/resources/routing_overlay.rs` | Provider-to-candidate mapping, scoring input construction, and overlay JSON rendering. |
| `crates/operator/src/resources/overlay_envelope.rs` | Envelope construction, RFC 8785 canonicalization, semantic digest, scope, and provenance. |
| `crates/operator/src/resources/provider_metrics.rs` | Prometheus scrape and metric-name mapping for `metricsConfig`. |
| `crates/scoring/src/scoring.rs` | Backend scoring engine (strategy-selected signals). |
| `crates/swim/src/state_broadcast.rs` | CRDT state broadcast handler used by SWIM custom broadcasts. |
| `crates/xtask/src/env/consumer.rs` | Local validation consumer gateway configuration. |
| `crates/xtask/src/env/gateway.rs` | Local validation provider gateway configuration. |
| `crates/xtask/src/env/operator.rs` | Local validation fixtures and overlay checks. |
