# Gateway examples

These examples cover policy, gateway configuration and Helm overrides.

## regional-policy.yaml

The `GridNetwork` and `GridSite` fragment for per-gateway regional policy. The
operator, not the caller, resolves `region` and `sovereigntyZone` from trusted
`GridSite` objects. `affinity` keeps new work in a preferred region and permits
cross-region fallback only when explicitly enabled; `locked` makes
`allowedRegions` a hard boundary. `allowedSovereigntyZones` is a second,
independent hard boundary in both modes.

This is a topology-only example: keep the normal TLS, seed, provider, and
endpoint configuration from the deployment. Apply the policy only after the
gateway image understands serving-config `selection_group`, because it is how
Grid preserves an affinity fallback boundary before request-time scoring.

## grid-site-route.yaml

The `grid_site_route` filter block in the gateway's praxis config, with the `load_balancer`
block that always follows it: the filter sets the cluster and the load balancer
dials it. Health checks belong on the matching top-level `clusters` in
`praxis.yaml`, where Praxis runs the probes that selection demotes on. The
chart renders those declarations; inline load-balancer clusters cannot run
health checks. A user sets it through the chart's
`praxisConfig.render.gridServing.siteRoute` values (`availability` and `prefixAffinity`, rendered as
`availability` and `prefix_affinity`). Nothing needs setting: every field has a default and
the block may be empty. The example enables `shedding` and shows the default
affinity cache limits. A change is a chart value and a rollout.

The filter sets no request size limit of its own. Praxis holds the body it reads under
`body_limits.max_request_bytes`, 10 MiB unless set, and refuses a larger request with a 413.
The chart renders that limit from `praxisConfig.render.bodyLimits`.

`availability` governs how a site's availability is measured from its in-flight count, learned
soft and hard capacity bounds, and provider-reported KV-cache fullness. The fields other than
`shedding` are for a symptom in
`docs/site-selection.md`, not for a first deployment.

| Field | Default | Meaning |
|---|---|---|
| `smoothing` | 0.3 | How far one new sample moves a site's saturation toward the new reading. |
| `ceiling_floor` | 8 | The least denominator a request count is read against, so a quiet or newly restarted site does not read as full from its count alone. |
| `explore_floor` | 0.25 | A measured site's weight is at least this share of the largest ceiling. |
| `full_after_ms` | 5000 | How long backlogged samples must span before a site counts as full; it also gates a cool-cache backlog teaching the hard bound. |
| `room_after_ms` | 2000 | How long no sample may show a site at its ceiling with work waiting before a shedding model routes again. |
| `queue_full` | 1.0 | Queued work per serving unit that makes a sample backlogged for fullness and hard-bound learning. Any whole request waiting stops soft-bound teaching. |
| `shedding` | false | Whether a model whose every site is full answers 429 with Retry-After. Keep it off where the EPP's flow control is on: two layers refusing on their own signals shed twice for one overload, and the grid's 429 would arrive while the EPP is still holding the request. |

`prefix_affinity` governs how strongly a conversation keeps to the site holding its prompt.

| Field | Default | Meaning |
|---|---|---|
| `enabled` | true | Prefer the site holding a request's prompt. Off routes on load alone. |
| `threshold` | 0.8 | Share of the request's keys a site must hold to be sticky. |
| `exploration` | 0.02 | Share of requests that skip affinity, so a second site learns a shared prefix. |
| `capacity` | 16384 | Positive entry limit for each backend cluster's LRU in each gateway replica. |
| `ttl_secs` | 600 | Positive lifetime in seconds after a successful response confirms a prefix entry. |
| `prefill_tokens_per_second` | 10000 | Prompt tokens a site prefills per second, pricing the cache a match saves. |
| `queued_request_seconds` | 2.0 | Seconds one queued request adds to a wait, turning that price into queue depth. |
| `tag_key_path` | none | A file holding the key that authenticates stored-state tags. |

Cache limits reserve space separately for each backend cluster; total entry
capacity grows with the cluster count. Plugin reconfiguration resizes existing
LRUs while preserving their most recent entries. TTL changes affect subsequent
confirmations; previously recorded deadlines stay unchanged. See
[prefix affinity](../../docs/architecture/prefix-affinity.md) for the lifecycle.

Tuning order, one metric against one truth per step: the soft and hard ceiling gauges against
queue-free load and demonstrated limits, `grid_route_site_rho` against the engine queue and KV
cache,
`grid_route_selections_total{path}` mostly `two_choices`, and with shedding on
`grid_route_shedding{model}` against the 429 rate. `docs/routing.md` section 7b has the
procedure and what to move at each step.

## prefix-capacity.yaml

This optional Helm values file raises the prefix index limit to 65,536
entries per backend cluster on a gateway already using Grid serving. Pass
`-f examples/gateway/prefix-capacity.yaml` after the usual values files.
Budget 8 MiB per cluster per gateway replica. Check the [guide] to sizing
for rotating prompts before enabling it.

[guide]: ../../docs/architecture/prefix-affinity.md#sizing-for-rotating-prompts

## serving-config.json

The serving config the operator writes for each gateway and the gateway re-reads every few
seconds. A user does not edit it. It is here because the gateway and the operator share it as
a golden test, so the example is the contract between them.

| Field | Meaning |
|---|---|
| `local_site` | This gateway's own site. |
| `window_secs` | How long the store keeps each series. |
| `load_window_ms` | Freshness: a site whose newest sample is older is unmeasured. Derived from the scrape interval, the operator's peer poll and its budget. |
| `horizon_ms` | How far behind a site's newest sample selection reads worst load, a few scrapes. |
| `candidates[]` | One routable model per site: `kind` (always `inference_model`), `name`, `site`, `cluster` (the `load_balancer` cluster and the label its load is keyed on), `fresh`, and `admission` when the site takes no new requests. |
| `peers[]` | The local operator's signals endpoint, the one source the gateway polls: `site`, `addr`, `server_name` and `authority` for mutual TLS, `path`, `interval_ms`, `connect_timeout_ms`, `request_timeout_ms`, and the three identity paths. Remote sites arrive through it, each row labeled with the site the operator verified. |
