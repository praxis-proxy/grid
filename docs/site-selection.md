# Cross-site site selection

How a grid gateway serving `gridServing` chooses a site for each request in
`grid_site_route`, what feeds the choice, and what you can change. The routing overlay and
the consumer `intelligent_route` filter are a separate path, described in
[routing.md](routing.md).

## Site choice

Each site's operator collects provider metrics, polls its peers, and relays
readings under the verified site identity. The gateway polls its local operator.
It learns a soft bound from the most held with nothing waiting and a hard bound
from the least held at a demonstrated limit. Saturation (rho) combines in-flight
load relative to that ceiling with direct KV-cache pressure.

Pressure tiers precede prefix affinity. Selection prefers queue-free, non-full
sites with measured pressure or an explicit empty-queue reading, then queued
sites with room, then sites not marked full. If none remain, all healthy sites
are eligible. Entirely missing telemetry stays a fallback. Affinity narrows
only within the selected tier.
Within the preferred queue-free tier, a finite `rho` crossing `1` alone does
not remove a non-full site. At or above that threshold, the preferred tier requires
an observed queue below the backlog threshold. A missing queue reading leaves the site eligible for fallback. When every remaining site has fresh, finite rho,
measured saturation is a soft preference. A site marked full or backlogged
remains in the established fallback tier while an eligible queue-free site
exists.

Within the preferred tier, selection uses pressure when every remaining site has
fresh, finite rho, even if capacity is unknown. A site's pressure preference is
`1 / (1 + rho)`, so a larger rho reduces but does not zero its share. With three
or more sites, the gateway draws two by configured capacity and weight, then
uses their relative pressure preferences to decide whether to move the request
to the second site. For example, with three equal-capacity, equally weighted sites at
pressures 0.95, 0 and 0, the first site receives about 17% of requests
(its one-third initial draw times a retention probability of 1/1.95). With two sites, it weights each by configured capacity and
weight times `1 / (1 + rho)`, with each share bounded to 10–90 percent. Unknown
capacity receives the mean known capacity, or equal weights when all capacities
are unknown. Missing or unusable rho uses the existing capacity/score fallback.
The gateway does not maintain a global in-flight reservation across requests or
gateway replicas; selection responds to the latest coherent sampled snapshot.
Selection excludes unready sites. A site demoted by gateway health checks is a last
resort if it remains admitted.

When every eligible site lacks a fresh saturation (`rho`) reading, the filter
draws by capacity. A known capacity is the learned capacity from queue-free
samples; an unknown capacity uses the mean of the known capacities, or `1` if
all are unknown. Each capacity is multiplied by the provider's candidate
`weight`. The operator carries `InferenceProvider.spec.capacityWeight` into
that field for `grid_site_route`, even when the network's `selectionPolicy` is
not set to `weightedRandom`. That GridNetwork selection mode configures the
separate `intelligent_route` path. Thus, with absent telemetry and the default
equal candidate weights, multiple candidates receive equal expected shares;
with relative weights such as `1:2:3`, the expected draws follow those weights.
This is probabilistic selection, not round robin, and a bounded request sample
does not promise an exact ratio. Missing telemetry is not treated as a measured
zero.

A site that has published and then sends nothing for the freshness window is silent.
A peer is judged at the end of the operator's last poll round that tried it, and this
site at the last read of its operator, so a stalled poller or relay pauses the judgement
rather than silencing every peer. A peer whose operator reports no poll rounds is not
judged. While any live site serves the model, a silent site takes no request, and
shedding does not wait on it. It routes again after two new samples with no full window
between them, about two peer polls, so one poll through a lossy link does not bring it
back. When every site is silent they take the request, and the pick counts as a
fallback.

A peer candidate that publishes load and has sent nothing through a full window of
rounds is silent too, so a gateway that starts during a partition does not send overflow
to the partitioned site. A candidate publishes load unless it is this site's provider
with no metrics to scrape, or a peer's provider that this operator has not received load
rows for since it started.
One that does not publish load is unmeasured, takes no overflow and never holds off
shedding. After an operator restart during a partition, the partitioned site's
candidates are unmeasured until it returns. A provider with `metricsConfig` whose
scrape fails still publishes load: it goes silent and is routed around, and its
`MetricsAvailable` condition is `False` with the scrape error.

A site that returns from a partition takes requests again once both its signals have
returned and its backend passes its health check, whichever is later. Silence clears
after two new samples, about two peer polls; a `mutual_tls` backend is probed every 3 s
and comes up after two passes. While both are down on every site, the front candidate
is tried as a last resort. Requests already sent to a site when it goes down wait out
the connect timeout, 2 s by default for a remote site, until grid#419 retries them on
another site.

Known issue: from outside its site, the operator cannot tell a peer's provider that has
no metrics from one it cannot scrape. When every candidate that publishes load is
silent, a peer candidate with no load rows takes every pick. Those picks count as
`reason="fallback"`.

With `availability.shedding` on, a model sheds once every healthy site serving it has been at
its ceiling with work waiting for `full_after_ms`, and routes again once no sample from a site
has shown that for `room_after_ms`. A shed request gets 429 with `Retry-After`. A model with
no healthy routable site gets 503.

## Inputs

These load metrics describe the llm-d EPP integration.

| Input | Series | Source |
|---|---|---|
| Running per endpoint | `llm_d_epp_average_running_requests` | The EPP, relayed as is. |
| Waiting per endpoint | `llm_d_epp_average_queue_size`, `inference_pool_per_pod_queue_size` | The EPP, relayed as is. |
| Held before scheduling | `llm_d_epp_flow_control_queue_size` | The EPP, relayed as is. |
| Ready endpoints | `llm_d_epp_ready_endpoints` | The EPP, relayed as is. Zero reads as not ready. |
| KV-cache fullness | `llm_d_epp_average_kv_cache_utilization`, `llm_d_epp_std_dev_kv_cache_utilization` | The EPP, relayed as is. Mean and spread are joined per scrape. |

The gateway concludes in-flight as running plus waiting per endpoint, times
ready endpoints, plus what flow control holds. The operator adds one
grid_provider_config_generation row per qualified batch to scope learning to a
[provider revision](architecture/polling-metrics.md#provider-revisions).
Fresh pressure remains usable without this row, but learning stays disabled.

The EPP exposes load samples at /metrics. Point metricsConfig.endpoint at
the EPP Service. A pod address can reach a standby replica that reports nothing.
The gateway keeps no count of its own requests.

## Settings

Nothing needs setting. `availability.shedding` is the one switch, off by default. The other
fields of the filter's `availability` block, set from the chart's
`praxisConfig.render.gridServing.siteRoute.availability`, have defaults, and their table and tuning order are in
[routing.md](routing.md#7b-measured-site-availability). On the operator,
`GRID_SIGNALS_SCRAPE_INTERVAL_SECS` (default 1) sets how often it scrapes its EPP, and
`metricsConfig.staleMetricsSeconds` how long a failing scrape keeps the last readiness.

## What to watch

`grid_route_site_ceiling_soft`, `grid_route_site_ceiling_hard`, `grid_route_site_ceiling`,
`grid_route_site_rho_reported`, `grid_route_site_rho_counted`, `grid_route_site_rho` and
`grid_route_site_weight` per site and
cluster; `grid_route_selections_total{path}` for which arm each request took;
`grid_route_decisions_total{site,reason}` for what was routed and what was refused and why;
`grid_route_shedding{model}` while a model is shed. Every routed response names its site and
cluster in `x-grid-site` and `x-grid-backend`.

The one poll every site's load arrives through: `grid_signals_poll_total{result}` (ok,
unreachable, unauthorized, too_large, no_date, bad_identity),
`grid_signals_last_success_timestamp_seconds`, `grid_signals_response_bytes` against the
gateway's 1 MiB read ceiling (the operator holds the relay under 768 KiB and counts omitted
provider batches in `grid_signals_relay_provider_batches_omitted_total{store,reason}` and
target/row summaries in `grid_signals_relay_truncated_total{store,cut}`, including omitted
poll-round rows as `store="rounds",cut="line"`), and
`grid_signals_ingest_dropped_total{reason}` (skew,
site_mismatch, cap, parse) for rows the operator served that the gateway
refused. `skew` is a row stamped more than a second past the operator's `Date`
or more than a day before it. The gateway logs once when the poll starts
failing and once when it recovers.

## Symptoms

| Symptom | Likely cause | Action |
|---|---|---|
| A site is never chosen | Zero ready endpoints, or its cluster has no healthy endpoint | Check `llm_d_epp_ready_endpoints` and the gateway's cluster health log line |
| A site takes nothing though its engine is up | Its signals stopped reaching the gateway, so it is silent | `grid_route_site_silent` and `grid_route_site_last_sample_age_seconds`; a steady `grid_route_site_silent_transitions_total` rate is a lossy link |
| Every remote site is unmeasured | The gateway's poll of its local operator is failing, or the operator is not collecting from peers | `grid_signals_poll_total` by result at the gateway; `grid_collection_up` and `grid_peer_signals_refused_total` at the operator |
| A site's soft bound sits far below what its engine runs | It was queued whenever it ran high, so no queue-free sample taught it | Raise `explore_floor` |
| A small or slow site takes little | Expected: picks follow measured ceilings, and pressure lowers a site's capacity-weighted share | Nothing |
| 429 under light load | Shedding is on and `full_after_ms` or `queue_full` is too low for the engine's normal queue | Raise them, or turn shedding off |
| A site answers errors fast and still takes traffic | Its dial goes down once 40 of 50 answers are server errors other than 503 or 504, then it is ordered last for 10 s and probed by one request at a time. Below that share, or when it answers only 503 or 504, a refusing site never fills and reads as the site with the most room. The dial is per provider, so models sharing a provider share its fate | Fix the site; `grid_dial_server_errors_total` and `grid_dial_down` name it |
| A few requests get 503 right after a provider is created or removed | Its site's gateway has not loaded the provider yet, or has dropped it, while this gateway still lists it. The site says so in `x-grid-refusal`, and the first such answer orders that candidate last for 10 s, then requests try it again. The site's other models and tools keep their traffic | Nothing when it stops within seconds. If `grid_dial_refusals_total` keeps rising, the site, or one replica of its gateway, never loads the provider: check the warning in this gateway's log for the candidate, and the site's provider file. When another routable candidate with a healthy score remains, the requests that discover the refusal still fail in a short burst every 10 s. If the held candidate is the only routable option, last-resort fallback keeps sending requests to it and failures may continue throughout the hold |
