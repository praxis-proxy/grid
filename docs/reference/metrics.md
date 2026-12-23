# Metrics Reference

Every metric the grid exports, what it means, and where to scrape it. Three
components expose Prometheus endpoints and they answer different questions.

| Endpoint | Component | Serves |
|---|---|---|
| `/metrics` on `GRID_METRICS_ADDR`, default `0.0.0.0:9090` | Site operator | Reconciliation, probing, peer polling, and the provider readings this site publishes |
| `/metrics` on the gateway metrics listener, `metricsListener.enabled` in the gateway chart, port 9443, TLS with Kubernetes bearer-token authorization | Grid gateway | Site selection, shedding, serving-config reloads, and its poll of the local operator |

The gateway listener validates bearer tokens with TokenReview and checks scrape
permission with SubjectAccessReview. A NetworkPolicy is recommended to limit
which pods can reach the listener and cause those API reviews. The listener also
exports `grid_metrics_auth_total{result}` for `missing`, `allowed`,
`unauthenticated`, `forbidden`, `overloaded`, and `api_error` outcomes, plus
`grid_metrics_auth_in_flight` for concurrent Kubernetes reviews.
| `/metrics` on `OVERLAY_SYNC_HEALTH_ADDR`, default `0.0.0.0:9091` | Overlay-sync sidecar, when `overlay.sidecar.enabled` | Delivery of the serving overlay from its ConfigMap to the gateway |

The `grid-gateway` operand built with Praxis 0.7.4 serves `/metrics`, `/healthy`,
and `/ready` on `admin.metrics_address`. When upgrading from Praxis 0.7.3,
move the probe listener from `admin.address` to `admin.metrics_address`:

```yaml
admin:
  metrics_address: "127.0.0.1:9901"
```

Keep the listener address consistent with the deployment's probe commands.
`admin.address` now serves administration endpoints; configure a different
port if those are also needed. Chart defaults and operator-rendered configs
must be qualified against the selected image before rolling out the new
operand. The chart's separately released Praxis AI image has its own version
and upgrade requirements.

The operator exports each provider's resolved readings, not the raw engine
series behind them. The series a gateway routes on travel over
`/v1/site/signals`, described in [Signals](../architecture/signals.md). A series
the operator holds but does not name below never reaches `/metrics`.

A metric with labels does not appear in a scrape until its first observation, so
an idle operator exports far fewer series than this page lists. Label values are
bounded: outcomes, phases, results, and peer or provider names, never addresses,
fingerprints, or certificate content.

## Operator: provider readings

The provider's own state, as this site measured it or as a peer published it.
Both labels are always present: `grid_site` names the site the reading came
from, and `grid_provider` the provider within it.

| Metric | Type | Meaning |
|---|---|---|
| `grid_provider_ready` | gauge | 1 when the provider can serve, 0 when not. |
| `grid_provider_ready_endpoints` | gauge | Endpoints behind the provider answering with fresh metrics. |
| `grid_provider_in_flight_requests` | gauge | Requests the provider holds, running, engine-queued, and held by flow control. |
| `grid_provider_ttft_p50_seconds` | gauge | Median streaming time to first token over the last 30s. |
| `grid_provider_ttft_p90_seconds` | gauge | 90th percentile streaming time to first token over the last 30s. |
| `grid_provider_tpot_seconds` | gauge | Mean streaming time per output token over the last 30s. |
| `grid_provider_error_ratio` | gauge | Failed requests over received requests in the last 30s, reported client errors other than 429 left out. |

## Operator: scraping this site's providers

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `grid_provider_scrape_total` | counter | `grid_provider`, `result` | Provider metrics scrapes by result. |
| `grid_provider_last_scrape_success_timestamp_seconds` | gauge | `grid_provider` | Unix time of the provider's last scrape with its ready-endpoint series. |
| `grid_model_discovery_total` | counter | `provider`, `outcome` | Served-model discovery polls by outcome. |

## Operator: polling peer sites

One poll per peer per interval, so every series here is per peer. The poll path
is described in [Polling Cross-Site Load Signals](../architecture/polling-metrics.md).

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `grid_peer_poll_total` | counter | `peer`, `outcome` | Peer signal polls by outcome. |
| `grid_peer_poll_duration_seconds` | histogram | `peer` | Peer poll duration including retries. |
| `grid_peer_poll_retries_total` | counter | `peer`, `reason` | Retried peer poll attempts. |
| `grid_peer_poll_slow_total` | counter | `peer` | Peer polls exceeding the slow threshold. |
| `grid_peer_polls_in_flight` | gauge | | Peer polls currently in flight. |
| `grid_peer_response_bytes_total` | counter | `peer` | Bytes read from peer signal endpoints. |
| `grid_collection_up` | gauge | `peer` | Whether the last poll of this peer succeeded. One missed poll reads 0 here while the condition still holds. |
| `grid_peer_signals_reachable` | gauge | `peer` | 1 while the peer's `SignalsReachable` condition is True. It holds through three unanswered rounds, as the condition does, so alert on this one to agree with the status. |
| `grid_peer_last_success_timestamp_seconds` | gauge | `peer` | Unix time of the last successful poll of this peer. |
| `grid_peer_catalog_total` | counter | `peer`, `outcome` | Peer provider-catalog reads by outcome; see below. |
| `grid_peer_model_catalog_rejected_total` | counter | `reason` | Peer provider records rejected for invalid model lists, by reason. |
| `grid_peer_catalog_refused` | gauge | `peer` | 1 while the peer's last admission refused its catalog, which its `CatalogAccepted` condition reads False. |
| `grid_peer_catalog_cut` | gauge | `peer` | 1 while part of the peer's catalog waits past this site's share of the overlay ceiling. |

The `grid_peer_catalog_total` outcomes describe acceptance steps:

- `replaced`: a staged catalog was promoted, or an unversioned legacy catalog
  was accepted immediately. A scheduled legacy read can count here even when
  its records have not changed.
- `ranked_promoted`: a source-ranked catalog was promoted after its signals matched.
  The same promotion also increments `replaced`.
- `staged`: a catalog is waiting for a matching signals response. This can
  include a versioned legacy catalog; it does not establish ranked admission.
- `unchanged`: the contract, digest, and records match the accepted catalog.
- `failed`: the read was refused or unavailable.

`grid_peer_model_catalog_rejected_total` counts provider records rejected on
catalog receipt for `blank`, `too_long`, `control_char`, `duplicate`, or
`too_many` model names. Receiving the invalid record again counts another
rejection; repeated routing admissions use the validated cache and do not count
again. Its only label is the bounded reason; it has no model-name labels.

Every series labelled `peer` is removed once the peer leaves the roster, so a renamed or
deleted site does not keep stale series alive until restart.

## Operator: serving signals

The other half of the same path, where this site answers a peer's poll or
relays every site's readings to its own gateway.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `grid_peer_signals_refused_total` | counter | `peer`, `reason` | Peer observations refused at ingest. |
| `grid_signals_connections_shed_total` | counter | `limit` | Signals connections shed, by the cap that shed them: `total`, `handshake`, `source`, or `peer` for a site at its per-site cap. |
| `grid_signals_connection_cap` | gauge | | Concurrent signals connections the listener admits, sized for the declared members. |
| `grid_signals_connections_open` | gauge | | Signals connections the listener holds open, read at scrape time. |
| `grid_signals_handshake_cap` | gauge | | Signals handshakes the listener admits at once. |
| `grid_signals_handshakes_in_flight` | gauge | | Signals handshakes in progress, read at scrape time. |
| `grid_signals_handshake_source_cap` | gauge | | Handshakes one source may hold at once: `signals.maxHandshakesPerSource`, raised behind a router that hides client addresses. |
| `grid_signals_handshakes_busiest_source` | gauge | | Handshakes in progress from the busiest single source: an address or, for global IPv6, a /64 or its /48. Not labelled by address. |
| `grid_signals_ca_loaded_timestamp_seconds` | gauge | | Unix time the listener last loaded its CA bundle. It moves when the listener restarts on rotated material. |
| `grid_signals_ca_expiry_timestamp_seconds` | gauge | | Unix time the earliest loaded CA anchor expires, 0 while none is loaded. |
| `grid_signals_ca_anchors` | gauge | | Certificates in the loaded CA bundle. A rotation that adds the new anchor before dropping the old one reads 2 for its overlap. |
| `grid_signals_relay_truncated_total` | counter | `store`, `cut` | Targets dropped and lines cut from the local-gateway relay. `store="rounds",cut="line"` counts omitted poll-round metadata rows. |
| `grid_signals_relay_provider_batches_omitted_total` | counter | `store`, `reason` | Complete provider batches omitted from the local-gateway relay: `rows` and `bytes` are capacity bounds; `invalid` is an incomplete or invalid revision batch. |

In poll mode, the active publisher's `GridNetwork` reports the latest local relay
outcome in `SignalRelayCapacity`: `False/WithinBudget` means the latest response
fit, `True/RelayCapacityExceeded` means poll-round rows or provider batches were
omitted for capacity, and `Unknown/AwaitingFirstRelay` means no response has
completed yet. The condition is written only when its state changes. Provider
batch omission counters carry the reason and store (`site` or `peers`); poll-round
row omissions use `grid_signals_relay_truncated_total{store="rounds",cut="line"}`.
Invalid revision batches are counted separately and do not turn the capacity
condition True.

Alert before the listener sheds, not after; `grid_signals_connections_shed_total` says it
already did. Both fire above four fifths of a cap for five minutes:

```yaml
- alert: GridSignalsSourceHandshakesNearCap
  expr: grid_signals_handshakes_busiest_source / grid_signals_handshake_source_cap > 0.8
  for: 5m
  annotations:
    summary: one source holds most of its signals handshake cap on {{ $labels.instance }}
- alert: GridSignalsConnectionsNearCap
  expr: grid_signals_connections_open / grid_signals_connection_cap > 0.8
  for: 5m
  annotations:
    summary: the signals listener on {{ $labels.instance }} is near its connection cap
```

## Operator: reconciliation and probing

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `grid_site_phase` | gauge | `site`, `phase` | GridSite phase: 1 for the current phase, 0 for the others. |
| `grid_site_phase_transition_total` | counter | `from_phase`, `to_phase`, `reason` | GridSite phase transitions. |
| `grid_agent_tool_provider_phase_transition_total` | counter | `from_phase`, `to_phase`, `reason` | AgentToolProvider phase transitions. |
| `grid_agent_tool_provider_tools_cut` | gauge | `namespace`, `provider` | Discovered tools past the 128-per-provider routing cap, which status lists but routing leaves out. Absent while a provider is within the cap, and removed when the provider is deleted. |
| `grid_gateway_probe_total` | counter | `outcome`, `tls_mode` | Total gateway probe attempts. |
| `grid_gateway_probe_duration_seconds` | histogram | | Gateway probe duration. |
| `grid_mcp_probe_total` | counter | `outcome` | Total AgentToolProvider MCP tools/list probe attempts. |
| `grid_mcp_probe_duration_seconds` | histogram | | AgentToolProvider MCP tools/list probe duration. |
| `grid_gateway_feedback_events_total` | counter | `event` | Gateway status feedback events the operator could not apply as sent: `conflict`, `conflict_exhausted`, `overflow`, `unauthorized`, `write_failure`. |

## Operator: identity and gossip

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `grid_site_identity_expiry_timestamp_seconds` | gauge | | When the site identity certificate expires. |
| `grid_swim_unavailable` | gauge | | 1 while SWIM is configured on this site but not running; the `GridNetwork` `Swim` condition reads `False` with the cause. |
| `grid_site_identity_rotations_total` | counter | `result` | Site identity rotation attempts. |
| `grid_swim_key_pending` | gauge | | 1 while SWIM holds traffic for its key. |
| `grid_operator_config_ignored_sections` | gauge | | Top-level sections of the operator config that this operator does not read and ignores. |
| `grid_operator_lease_held` | gauge | | 1 while this replica holds the operator lease. At most one replica reports 1, and none while no replica holds it. |
| `grid_operator_routed` | gauge | | 1 while the signals and SWIM Services route to this replica. It drops before the lease is released. |
| `grid_operator_lease_waiting` | gauge | `reason` | 1 for why this replica is not contending for the lease: `unelected_replica` while a replica of the operator Deployment runs without leader election, `replicas_unreadable` while the replicas cannot be listed. |
| `grid_swim_key_pending_dropped_total` | counter | | Inbound SWIM packets dropped while the key is pending. |

Certificate expiry is the one to alert on. Renewal starts when a third of the
lifetime remains, so this falling toward now means renewal has been failing for
a while. See [Site Identity](../installation/enrollment.md).

## Gateway

One scrape per gateway replica, and each replica answers from its own learned
state, so two replicas agree only in steady state.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `grid_metrics_auth_total` | counter | `result` | Gateway metrics scrape outcomes: `missing`, `allowed`, `unauthenticated`, `forbidden`, `overloaded`, and `api_error`. |
| `grid_metrics_auth_in_flight` | gauge | | Kubernetes TokenReview and SubjectAccessReview requests currently running for scrapes. |
| `grid_route_decisions_total` | counter | `site`, `cluster`, `model`, `reason` | Requests decided per configured model and outcome. Refusals use empty site, cluster, and model labels. |
| `grid_route_selections_total` | counter | `path` | Decisions by the path that produced them. |
| `grid_route_site_rho` | gauge | `site`, `cluster` | Smoothed saturation used by the draw: the comparator for an llm-d site, otherwise in-flight over the learned ceiling. |
| `grid_route_site_rho_reported` | gauge | `site`, `cluster` | The EPP's own pool saturation, published with flow control on. For a site without an in-flight count, the comparator it is read by. Uncapped; `NaN` where neither exists. |
| `grid_route_site_rho_derived` | gauge | `site`, `cluster` | The gateway's approximation from pool averages: the larger of KV share widened by spread over 0.8 and waiting plus held per unit over 5; uncapped; `NaN` without a KV share. |
| `grid_route_site_rho_published` | gauge | `site`, `cluster` | 1 when the comparator is the EPP's published value, 0 when it is the gateway's approximation; the two use different thresholds. |
| `grid_route_site_capacity_implied` | gauge | `site`, `cluster` | Running over KV share at queue-free instants, for the dashboard only; `NaN` below a 0.15 share. |
| `grid_route_site_rho_counted` | gauge | `site`, `cluster` | In-flight over the learned ceiling; `NaN` until a hard bound makes it a reading. |
| `grid_route_site_weight` | gauge | `site`, `cluster` | Capacity the draw weights the site by. |
| `grid_route_site_ceiling` | gauge | `site`, `cluster` | Lesser of the learned soft and hard bounds, never below the floor. |
| `grid_route_site_ceiling_soft` | gauge | `site`, `cluster` | Most requests the current site size carried with nothing waiting; `NaN` until observed. |
| `grid_route_site_ceiling_hard` | gauge | `site`, `cluster` | Fewest requests held at a demonstrated limit; `NaN` until observed. |
| `grid_route_site_in_flight` | gauge | `site`, `cluster` | Requests held in the reading used by the decision. |
| `grid_route_site_full` | gauge | `site`, `cluster` | 1 after a backlog at the comparator's full point, or at the learned ceiling, spans `full_after_ms`; 0 otherwise; `NaN` without a queue signal. |
| `grid_route_site_reading_age_seconds` | gauge | `site`, `cluster` | Age of the newest sample used by the decision. |
| `grid_route_site_silent` | gauge | `site`, `cluster` | 1 while a site that has published has sent nothing within the freshness window, until it sends two new samples; it takes no request while a live site can. 0 otherwise. |
| `grid_route_site_silent_transitions_total` | counter | `site`, `cluster`, `to` | Sites entering (`silent`) or leaving (`live`) silence. A steady rate is a flapping link. |
| `grid_route_site_last_sample_age_seconds` | gauge | `site`, `cluster` | Seconds since the site's newest sample. Unlike `grid_route_site_reading_age_seconds`, which goes `NaN` once the sample leaves the freshness window, this keeps counting. |
| `grid_route_site_round_age_seconds` | gauge | `site`, `cluster` | Seconds since the operator's last poll round that tried this peer; a peer's silence is judged at that round. `NaN` for this site or when the operator reports no rounds. A growing value with the poller running is a stalled poller, under which no peer goes silent. |
| `grid_route_site_score` | gauge | `site`, `cluster` | Score the site ranks by in the current snapshot. |
| `grid_route_site_score_unavailable` | gauge | `site`, `cluster`, `reason` | One-hot reason an otherwise routable load-publishing site has no queue score: `absent`, `stale`, or `unreadable`. The current reason is 1 and the others are 0. |
| `grid_route_candidate_info` | gauge | `site`, `cluster`, `model` | 1 while the gateway lists the model as a candidate at the site's backend cluster, 0 once it no longer does. The 0 is a tombstone the exporter keeps until restart, so join with `== 1`; the triples are capped, see `grid_route_series_withheld`. A cluster serving more than one model has one series per model, so the join is `<per-site series> * on (site, cluster) group_right() (grid_route_candidate_info == 1)`, one row per model. The praxis-gateway chart's ServiceMonitor renames `cluster` to `backend`, so a dashboard behind it joins on `site` and `backend`. The `model` label puts every peer's model catalog on /metrics, readable by anyone who can query the scraping Prometheus. |
| `grid_route_series_withheld` | gauge | | `(site, cluster)` pairs and `(site, cluster, model)` triples past the series cap in the current snapshot; they still route. The gateway hands out at most 2048 pairs and 2048 triples per process; past that a new one still routes but publishes nothing. `grid_route_shedding` series are not covered by this cap. Alert while non-zero: dashboards miss those candidates until the gateway restarts. |
| `grid_route_series_withheld_total` | counter | | Distinct pairs and models first seen past the series cap; each key counted once, not once per snapshot. The tracking set is itself bounded at 2048 keys each; once full, new withheld keys are not counted, so the counter may undercount under extreme churn. The gauge remains accurate. Alert on increase to know when new keys join the withheld set. |
| `grid_route_shedding` | gauge | `model` | 1 while the gateway sheds this model, 0 otherwise. The 0 is a tombstone the exporter keeps until restart. Series accumulate per distinct model name seen in shedding and are not subject to the `grid_route_series_withheld` cap, which covers only `(site, cluster)` pairs and `(site, cluster, model)` triples. |
| `grid_route_prefix_affinity_total` | counter | `outcome` | Prefix-affinity decisions by outcome. |
| `grid_route_prefix_index_entries` | gauge | `cluster` | Prefix keys this replica holds for the backend cluster. An expired key counts until a new key displaces it or its prompt is sent again. |
| `grid_route_prefix_index_capacity` | gauge | `cluster` | Prefix keys this replica may hold for the backend cluster, `prefixAffinity.capacity`. 0 once the cluster leaves the serving config. Fill is entries over capacity. |
| `grid_route_prefix_index_evictions_total` | counter | `cluster`, `reason` | Prefix keys that left the backend cluster's index. `capacity`: a full index displaced a live key, so raise `capacity`. `ttl`: a confirmed key with nothing waiting was displaced after `ttl_secs`, or a request sent it again after that, so turns are further apart than the lifetime. `pending`: an expired key was displaced while a request still waited on it, so responses are slow or lost. `forgotten`: a failed or refused request withdrew its keys. A capacity cut sorts the keys it drops the same way. |
| `grid_serving_config_reload_total` | counter | `result` | Serving-config reloads by result. |
| `grid_serving_unbound_provider_hops` | gauge | | Provider hops the applied serving config declares that no startup-verified backend binds. Their candidates take no traffic until a serving config names the verified SNI or the gateway restarts. |
| `grid_serving_undialable_clusters` | gauge | | Dials in the applied dial file whose TLS files could not be read. Their candidates take no traffic until the files read, which re-applies the config. |
| `grid_serving_refused_dial_clusters` | gauge | | Dials in the applied dial file praxis refused, such as a private, loopback, or metadata host the dial does not trust. Their candidates take no traffic, and the rest of the file applies. |
| `grid_serving_dial_shadowed_clusters` | gauge | | Dials that replace a `load_balancer` cluster of the same name. |
| `grid_dial_down` | gauge | `cluster` | 1 while a dial is down after 2 consecutive failures to connect or 40 server errors in 50 answers, until 2 consecutive successful probes. A probe answered 503 or 504 counts neither way. A down dial is ordered last for 10 s, then one request may try it again; it is never excluded. |
| `grid_dial_failures_total` | counter | `cluster` | Dialed requests that got no response head within the connect budget. |
| `grid_dial_refusals_total` | counter | `cluster` | Requests a provider gateway refused because its site does not serve the candidate, a model or a tool, which it says in the `x-grid-refusal` response header. One orders that candidate last for 10 s, then it returns to its normal place and requests try it again, so a site that still refuses fails the requests sent in about one round trip and one health tick every 10 s. The dial and its other candidates are not affected, and the gateway logs a warning when a hold starts. A count that keeps rising means the site, or one replica of its gateway, never loads that candidate. A held candidate counts as unhealthy for shedding, like one on a down dial. |
| `grid_dial_server_errors_total` | counter | `cluster` | Dialed requests the site answered with a 5xx status other than 503 or 504, which say wait. A consumer gateway and the provider gateway behind it each count the same answer. |
| `grid_provider_requests_total` | counter | `result` | Peer requests a provider gateway served or refused: `served`, `forbidden`, `method`, `path`, `candidate`, or `malformed` (a missing, repeated, or badly formed `x-ai-routing-candidate`, answered 400). |
| `grid_provider_config_reload_total` | counter | `result` | Provider-file reloads, `applied` or `rejected`. A rejected file keeps the last good one. |

A `NaN` rho or weight means the gateway holds no reading for that site, which
distinguishes an unmeasured site from one measured at zero. A `NaN` score means
the candidate is excluded or demoted from the order. A site that leaves the
topology reads `NaN` on all four, since the exporter keeps a series until
restart.

Query the counters directly for ordinary routed and fallback selection decisions
per model and site, rather than joining `grid_route_candidate_info`. Successful
requests routed to the owner of stored state, including Responses continuations
with a tagged `previous_response_id`, do not increment these counters:

```promql
sum by (site, model) (
  rate(grid_route_decisions_total{reason=~"routed|fallback"}[5m])
)
```

Joining these counters to candidate info by site/cluster can duplicate traffic
for multi-model clusters. Existing site-only queries should aggregate over
`model`. The chart's ServiceMonitor still renames `cluster` to `backend`.

Routed and fallback counter handles are registered when a snapshot is published,
after checking the shared lifetime budgets for pairs and model triples. Each
admitted `(site, cluster, model)` triple gets two series. The 2048-triple budget
therefore allows at most 4096 routed/fallback series across configuration changes,
plus five fixed refusal buckets. Models beyond either budget still route without
registering decision counters; returning admitted models reuse their series.
Tool names are not model labels. Refusals, including unknown request models, use
an empty model label; request values never register new series.

`grid_route_site_score_unavailable` separates a provider that has published no
sample (`absent`) from one whose newest sample is outside the freshness window
(`stale`) and one with fresh samples but no recognized, valid queue value
(`unreadable`). Metric names are deliberately not labels. The three `reason`
values are fixed, while `site` and `cluster` come from the bounded serving
topology. All three series read `NaN` after the pair leaves that topology.

## Gateway: polling the local operator

Every site's load reaches the gateway through one poll of its local operator,
described in [Site Selection](../site-selection.md).

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `grid_signals_poll_total` | counter | `result` | Polls of the local operator by result. |
| `grid_signals_last_success_timestamp_seconds` | gauge | | Unix time of the last successful poll. |
| `grid_signals_response_bytes` | gauge | | Size of the last successful poll's response. |
| `grid_signals_ingest_dropped_total` | counter | `reason` | Rows the operator served that the gateway refused, by reason. |
| `grid_signals_feedback_failures_total` | counter | `reason` | Failed deliveries of gateway status feedback to the operator, by bounded reason. |

## Overlay-sync

The sidecar that delivers the serving overlay to the gateway, described in
[Routing](../architecture/routing.md). One scrape per gateway pod.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `grid_overlay_sync_ready` | gauge | | 1 once the sidecar holds a valid overlay, written or restored from the shared volume. |
| `grid_overlay_sync_degraded` | gauge | | 1 while the sidecar serves its last good overlay because the API is unreachable, the ConfigMap was deleted, or its key is missing. |
| `grid_overlay_sync_events_total` | counter | `outcome`, `reason` | Overlay events by outcome and reason. |
| `grid_overlay_sync_file_writes_total` | counter | `outcome` | Overlay file writes by outcome. |
| `grid_overlay_sync_validation_failures_total` | counter | `reason` | Overlays refused at validation, by reason. |
| `grid_overlay_sync_watch_reconnects_total` | counter | `reason` | ConfigMap watch reconnections by reason. |
| `grid_overlay_sync_last_observed_timestamp_seconds` | gauge | | Unix time of the last observed ConfigMap event. |
| `grid_overlay_sync_last_write_timestamp_seconds` | gauge | | Unix time of the last successful overlay write. |
| `grid_overlay_sync_payload_bytes` | gauge | | Size of the last written overlay. |
