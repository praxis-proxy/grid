//! The `grid_site_route` filter: pick a cross-site cluster for a request.
//!
//! Reads the model header, chooses a site for that model from the current snapshot
//! by what each provider publishes, and sets `ctx.cluster` for the downstream load
//! balancer. Each site's load, requests held over capacity (rho), is resolved when
//! the snapshot is built, so a request only filters and picks. A request for an unknown
//! model gets 404; one naming no model, or with no healthy site, gets 503 with Retry-After;
//! one for a shed model gets 429 with Retry-After. Each carries an OpenAI-style error,
//! logged at debug. Every outcome counts in
//! `grid_route_decisions_total` by site, cluster and reason. A routed response names the
//! chosen site and cluster in `x-grid-site` and `x-grid-backend`.

//! Among two or more sites with room, prefix affinity first narrows to the sites holding the
//! request's prompt, unless their queue outweighs the match; selection runs over what it keeps.
//! A request naming a stored response or conversation goes to the site that stored it.

use std::{
    collections::HashSet,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use praxis_filter::{
    BodyAccess, BodyMode, FilterAction, FilterError, HttpFilter, HttpFilterContext, Rejection, TerminalResponse,
    parse_filter_config,
};
use serde::Deserialize;

use crate::{
    control::Tuning,
    decisions::{FenceCause, Refused, SiteDecisions},
    descriptor::{AdmissionState, CapabilityKind, RouteCandidate, validate_model_header},
    geo::{Fence, FenceConfig, FenceMode, Fencing, SovereigntyConfig, Zones},
    health::{Admission, ClusterHealth},
    pin::{self, Collection, Pushed, StatePath, TagKey, Tagger},
    prefix::{self, Affinity, AffinitySettings, Api, PrefixAffinity, PrefixKeys, QueueGate, Queued},
    serving::AvailabilitySettings,
    snapshot::RouteSnapshot,
};

/// Internal request header carrying the selected candidate's stable ID.
const SELECTED_CANDIDATE_HEADER: &str = "x-ai-routing-candidate";
/// Internal request header carrying the provider-hop request correlation ID.
const PROVIDER_HOP_REQUEST_ID_HEADER: &str = "x-ai-routing-request-id";
/// Internal request header carrying the serving overlay revision.
const OVERLAY_REVISION_HEADER: &str = "x-ai-routing-revision";
/// The caller's credentials, which never leave this site: another site authorizes the hop by
/// its mutual TLS peer and candidate, so a caller's token would only leak.
const CALLER_CREDENTIAL_HEADERS: [http::header::HeaderName; 11] = [
    http::header::AUTHORIZATION,
    http::header::PROXY_AUTHORIZATION,
    http::header::COOKIE,
    http::header::HeaderName::from_static("x-api-key"),
    http::header::HeaderName::from_static("api-key"),
    http::header::HeaderName::from_static("x-goog-api-key"),
    http::header::HeaderName::from_static("ocp-apim-subscription-key"),
    http::header::HeaderName::from_static("x-amz-security-token"),
    http::header::HeaderName::from_static("x-auth-token"),
    http::header::HeaderName::from_static("x-access-token"),
    // A certificate identity only the receiving proxy may assert.
    http::header::HeaderName::from_static("x-forwarded-client-cert"),
];
/// Query parameters that carry a caller's credential, stripped from a request that leaves this
/// site for the same reason as the headers; every other parameter is kept as sent.
const CALLER_CREDENTIAL_QUERY_PARAMS: [&str; 13] = [
    "key",
    "api_key",
    "api-key",
    "apikey",
    "access_token",
    "token",
    "subscription-key",
    "client_secret",
    "sig",
    "signature",
    "x-amz-signature",
    "x-amz-security-token",
    "x-amz-credential",
];
/// Response header carrying the site selected by Grid.
const ROUTE_SITE_HEADER: &str = "x-grid-site";
/// Response header carrying the cluster selected by Grid.
const ROUTE_BACKEND_HEADER: &str = "x-grid-backend";

/// Whether the current serving revision permits a previous filter's choice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RouteDecision {
    /// An authoritative empty revision withdraws every route.
    NoRoute,
    /// Another filter already chose an upstream.
    KeepEarlier,
    /// This filter should select a candidate.
    Select,
}

/// Resolve withdrawals before preserving a prior filter's selection; scope inventory revisions to the request model.
fn route_decision(snapshot: &RouteSnapshot, earlier_selected: bool, model: Option<&str>, now_ms: i64) -> RouteDecision {
    if snapshot.candidates.is_empty() {
        RouteDecision::NoRoute
    } else if earlier_selected {
        let Some(model) = model else {
            return RouteDecision::KeepEarlier;
        };
        let matching =
            |candidate: &RouteCandidate| candidate.kind == CapabilityKind::InferenceModel && &*candidate.name == model;
        if !snapshot.candidates.iter().any(&matching) {
            RouteDecision::KeepEarlier
        } else if snapshot
            .candidates
            .iter()
            .filter(|candidate| matching(candidate))
            .all(|candidate| candidate.expired_at(now_ms))
        {
            RouteDecision::NoRoute
        } else if snapshot
            .candidates
            .iter()
            .filter(|candidate| matching(candidate))
            .all(|candidate| candidate.expires_at_ms.is_none())
        {
            RouteDecision::KeepEarlier
        } else {
            RouteDecision::Select
        }
    } else if snapshot.candidates.iter().all(|candidate| candidate.expired_at(now_ms)) {
        RouteDecision::NoRoute
    } else {
        RouteDecision::Select
    }
}

/// Request metadata `credential_inject` reads the selected credential from, as praxis-ai's
/// `routing::metadata` names it.
const CREDENTIAL_METADATA: [&str; 4] = [
    "intelligent_route.credential.strategy",
    "intelligent_route.credential.name",
    "intelligent_route.credential.namespace",
    "intelligent_route.credential.key",
];

/// `path_and_query` without the caller's credential parameters, or `None` when it carries none.
///
/// Names are matched percent-decoded and case-folded, as `url_rewrite` matches them; the
/// remaining parameters keep their order and encoding.
pub(crate) fn strip_credential_query(path_and_query: &str) -> Option<String> {
    let (path, query) = path_and_query.split_once('?')?;
    // Some backends split pairs on `;` as well as `&`, so both count as a separator.
    let separator = |byte: char| byte == '&' || byte == ';';
    let is_credential = |pair: &str| {
        let name = pair.trim_end_matches(separator).split('=').next().unwrap_or_default();
        let name = percent_encoding::percent_decode_str(name).decode_utf8_lossy();
        CALLER_CREDENTIAL_QUERY_PARAMS
            .iter()
            .any(|known| name.eq_ignore_ascii_case(known))
    };
    if !query.split(separator).any(is_credential) {
        return None;
    }
    let kept: String = query
        .split_inclusive(separator)
        .filter(|pair| !is_credential(pair))
        .collect();
    let kept = kept.trim_end_matches(separator);
    Some(if kept.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{kept}")
    })
}

/// The picked candidate's credentials: the caller's never leave this site, and a local
/// candidate's own is selected where `credential_inject` reads it.
fn write_credentials(ctx: &mut HttpFilterContext<'_>, candidate: &RouteCandidate, snapshot: &RouteSnapshot) {
    for key in CREDENTIAL_METADATA {
        ctx.filter_metadata.remove(key);
    }
    if candidate.site != snapshot.local_site || snapshot.provider_hop_clusters.contains(candidate.cluster.as_ref()) {
        strip_caller_credentials(ctx);
        return;
    }
    // A local dial sends its own token, never the caller's.
    if let Some(token) = candidate.dial.as_deref().and_then(crate::dial::Dialed::credential) {
        strip_caller_credentials(ctx);
        ctx.request_headers_to_set
            .push((http::header::AUTHORIZATION, token.clone()));
        return;
    }
    // The server authorizes this site's certificate, so the caller's token would only leak.
    if candidate.dial.as_deref().is_some_and(crate::dial::Dialed::identified) {
        strip_caller_credentials(ctx);
        return;
    }
    let Some(credential) = candidate.credential.as_ref() else {
        return;
    };
    let values = [
        &credential.strategy,
        &credential.secret_ref.name,
        &credential.secret_ref.namespace,
        &credential.secret_ref.key,
    ];
    for (key, value) in CREDENTIAL_METADATA.into_iter().zip(values) {
        ctx.filter_metadata.insert(key.to_owned(), value.clone());
    }
}

/// Drop every caller credential header and credential query parameter from the request.
fn strip_caller_credentials(ctx: &mut HttpFilterContext<'_>) {
    ctx.request_headers_to_remove.extend(CALLER_CREDENTIAL_HEADERS);
    let sent = ctx.rewritten_path.as_deref().unwrap_or_else(|| {
        ctx.request
            .uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str)
    });
    if let Some(stripped) = strip_credential_query(sent) {
        ctx.rewritten_path = Some(stripped);
    }
}

/// Set hop context only for a candidate whose backend TLS identity remains verified across reloads.
fn write_provider_context(
    ctx: &mut HttpFilterContext<'_>,
    candidate: &RouteCandidate,
    snapshot: &RouteSnapshot,
) -> Result<(), FilterError> {
    if !snapshot.provider_hop_clusters.contains(candidate.cluster.as_ref()) {
        return Ok(());
    }
    let candidate_id = http::HeaderValue::from_str(&candidate.stable_id)
        .map_err(|error| -> FilterError { format!("grid: invalid provider-hop candidate ID: {error}").into() })?;
    let request_id = ctx.id_generator.generate(ctx.time_source);
    let request_id = http::HeaderValue::from_str(&request_id)
        .map_err(|error| -> FilterError { format!("grid: invalid provider-hop request ID: {error}").into() })?;
    ctx.request_headers_to_set.push((
        http::header::HeaderName::from_static(SELECTED_CANDIDATE_HEADER),
        candidate_id,
    ));
    ctx.request_headers_to_set.push((
        http::header::HeaderName::from_static(PROVIDER_HOP_REQUEST_ID_HEADER),
        request_id,
    ));
    Ok(())
}

/// Default request header carrying the model name.
fn default_model_header() -> String {
    "X-Model".to_owned()
}

/// `grid_site_route` configuration as written in the praxis filter section.
///
/// One block per gateway: every block writes the same process-wide tuning, so a second
/// block with different settings silently replaces the first.
///
/// The model header, the declared clusters, and the plugin's tuning live here. The
/// candidate topology and the poller settings live in the grid serving config the
/// operator writes and the gateway reads, and the snapshot is injected, so the data
/// plane parses nothing about the control plane.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GridSiteRouteConfig {
    /// Request header naming the model (default `X-Model`).
    #[serde(default = "default_model_header")]
    model_header: String,

    /// The sovereignty fence: the header naming the zones a request may be served in. When
    /// set, a request naming none is refused and only sites in a named zone are routed to;
    /// in `audit` mode nothing is refused, and what would be is logged and counted.
    #[serde(default)]
    sovereignty: Option<SovereigntyConfig>,

    /// The `load_balancer` clusters this gateway declares. When set, a candidate
    /// with no peer gateway and a cluster not listed has no route and is skipped.
    #[serde(default)]
    clusters: Option<Vec<DeclaredCluster>>,

    /// Site availability tuning. Every field has a default.
    #[serde(default)]
    availability: AvailabilitySettings,

    /// How strongly a conversation keeps to the site holding its prompt.
    #[serde(default)]
    prefix_affinity: AffinitySettings,
}

/// How a cluster's endpoints are dialed, as its `load_balancer` cluster declares.
///
/// Parsed and validated but unused: nothing probes endpoints in this filter yet, and a
/// config carrying a transport must still load rather than fail the gateway's start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TransportKind {
    /// Grid mutual TLS with the site identity.
    MutualTls,
    /// Server-only TLS, verified with the cluster's CA.
    Tls,
    /// No TLS.
    Plaintext,
}

/// One declared cluster: a bare name, or a name with the transport its endpoints are dialed over.
#[derive(Debug)]
enum DeclaredCluster {
    /// Routable, not probed.
    Name(String),
    /// Routable, and carrying the transport its endpoints are dialed over.
    Probed(ProbedCluster),
}

// By hand, not untagged: untagged hides which field or transport was wrong.
impl<'de> Deserialize<'de> for DeclaredCluster {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = DeclaredCluster;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a cluster name or {name, transport}")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(DeclaredCluster::Name(v.to_owned()))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                ProbedCluster::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    .map(DeclaredCluster::Probed)
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// A declared cluster that names how its remote endpoints are dialed.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(
    dead_code,
    reason = "parsed so a config carrying a transport loads; nothing probes yet"
)]
struct ProbedCluster {
    /// The `load_balancer` cluster name.
    name: String,
    /// How the cluster dials its endpoints.
    transport: TransportKind,
    /// The CA a `tls` cluster verifies with.
    #[serde(default)]
    ca_path: Option<String>,
    /// The server name a `tls` cluster expects.
    #[serde(default)]
    sni: Option<String>,
}

impl DeclaredCluster {
    /// The cluster name.
    fn name(&self) -> &str {
        match self {
            Self::Name(name) | Self::Probed(ProbedCluster { name, .. }) => name,
        }
    }
}

/// What one request brings to a pick: its prompt's prefix keys and its geo fence.
#[derive(Clone, Copy, Default)]
struct Scope<'req> {
    /// The prompt's prefix keys, for affinity.
    keys: Option<&'req PrefixKeys>,
    /// The request's sovereignty zones, `None` when no fence is configured.
    fence: Option<&'req Fencing<'req>>,
}

/// Routes a request to a cross-site cluster by model, honouring live-load order.
#[derive(Debug)]
pub(crate) struct GridSiteRouteFilter {
    /// The resolved, pre-ordered candidate snapshot the control step swaps. Shared
    /// with the refresh loop, so every request reads the latest ordering.
    snapshot: Arc<ArcSwap<RouteSnapshot>>,

    /// Header the request carries the model name in.
    model_header: http::header::HeaderName,

    /// The sovereignty fence, `None` when none is configured.
    sovereignty: Option<FenceConfig>,

    /// The replica's prefix index and the live affinity settings.
    affinity: Arc<PrefixAffinity>,

    /// Counts requests from a random start, so gateway replicas pick independently.
    turn: AtomicUsize,

    /// Where the filter publishes Praxis's health registry for the control step.
    health: Arc<ClusterHealth>,

    /// Declared clusters, `None` when the config does not list them.
    clusters: Option<HashSet<Arc<str>>>,
}

impl GridSiteRouteFilter {
    /// Build the filter from its config section over an injected snapshot, setting
    /// the block's `availability` and `prefix_affinity` into `tuning` for the control step.
    ///
    /// The gateway owns `snapshot` and its refresh loop, and the filter only reads it.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the config fails to parse, the model header is
    /// invalid, or a tuning value is out of range.
    pub(crate) fn from_config(
        config: &serde_yaml::Value,
        snapshot: Arc<ArcSwap<RouteSnapshot>>,
        affinity: Arc<PrefixAffinity>,
        health: Arc<ClusterHealth>,
        tuning: &Tuning,
    ) -> Result<Box<dyn HttpFilter>, FilterError> {
        let cfg: GridSiteRouteConfig = parse_filter_config("grid_site_route", config)?;
        let model_header = validate_model_header(&cfg.model_header)?;
        let sovereignty = cfg
            .sovereignty
            .map(|fence| {
                validate_model_header(&fence.header).map(|header| FenceConfig {
                    header,
                    enforce: fence.mode == FenceMode::Enforce,
                })
            })
            .transpose()
            .map_err(|error| -> FilterError { format!("grid_site_route: sovereignty.header: {error}").into() })?;
        let tuned = |error: String| -> FilterError { format!("grid_site_route: {error}").into() };
        cfg.availability.validate().map_err(tuned)?;
        cfg.prefix_affinity.validate().map_err(tuned)?;
        // A tag key the block names must load here, where praxis refuses a bad config, or every
        // serving reload after it would fail on the same path.
        drop(crate::control::load_tag_key(&cfg.prefix_affinity)?);
        tuning.set(cfg.availability, cfg.prefix_affinity);
        let declared = cfg.clusters;
        tracing::info!(
            "grid_site_route: choosing sites by the nearer measured capacity or provider-reported limit: two choices among 3 or \
             more sites with room, a weighted pick between 2, and a capacity-weighted pick when none has room"
        );
        Ok(Box::new(Self {
            snapshot,
            model_header,
            sovereignty,
            affinity,
            turn: AtomicUsize::new(random_seed()),
            health,
            clusters: declared.map(|clusters| clusters.iter().map(|cluster| Arc::from(cluster.name())).collect()),
        }))
    }

    /// The site for a request for `model`, or the answer when no site can take it.
    ///
    /// Prefix affinity narrows selection to the sites holding the prompt, unless their queue
    /// outweighs the match; a new conversation keeps every site and gets the full spread.
    fn choose<'snap>(
        &self,
        snapshot: &'snap RouteSnapshot,
        model: &str,
        scope: Scope<'_>,
        skip: Option<&str>,
    ) -> Result<Pick<'snap>, FilterAction> {
        let Scope { keys, fence } = scope;
        let turn = self.turn.fetch_add(1, Ordering::Relaxed);
        let now_ms = grid_signals::now_ms();
        if snapshot.is_shedding(model, now_ms) {
            return Err(refuse(Refused::Shed, model, turn));
        }
        let routable = |candidate: &RouteCandidate| {
            !candidate.expired_at(now_ms)
                && has_route(candidate, self.clusters.as_ref())
                && skip.is_none_or(|skip| *candidate.cluster != *skip)
                && fence.is_none_or(|fence| fence.allows(candidate))
        };
        let settings = self.affinity.settings.load();
        let pick = if settings.enabled {
            let sticky = Sticky {
                affinity: Affinity {
                    index: &self.affinity.index,
                    keys,
                    settings: &settings,
                    turn,
                },
                gate: QueueGate {
                    queued_request_seconds: settings.queued_request_seconds,
                },
            };
            select_spread(snapshot, CapabilityKind::InferenceModel, model, turn, routable, &sticky)
        } else {
            select_spread(
                snapshot,
                CapabilityKind::InferenceModel,
                model,
                turn,
                routable,
                &KeepAll,
            )
        };
        pick.ok_or_else(|| {
            let reason = fenced(
                snapshot,
                model,
                fence.and_then(Fencing::enforced),
                unserved(snapshot, model, routable),
            );
            if reason == Refused::Fenced {
                FenceCause::OutsideZones.record(true);
            }
            refuse(reason, model, turn)
        })
    }

    /// Send the request to `pick`: count the decision, select its cluster, and record its prefix
    /// there for the response to confirm or withdraw.
    fn route(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        snapshot: &RouteSnapshot,
        pick: &Pick<'_>,
        keys: Option<PrefixKeys>,
    ) -> Result<(), FilterError> {
        pick.decisions.record(pick.fallback);
        let candidate = pick.candidate;
        let mut tags_state = matches!(
            pin::state_path(ctx.request.uri.path()),
            Some(StatePath::Create(Collection::Conversations))
        );
        with_state(ctx, |state| {
            tags_state |= state.responses;
            state.responses = tags_state;
            state.served = Some((Arc::clone(&candidate.site), Arc::clone(&candidate.cluster)));
            state.dialed = InFlight::of(candidate, false);
            state.hop = provider_hop(candidate, snapshot);
            if let Some(keys) = keys {
                self.affinity.index.record(&keys, &candidate.cluster);
                state.recorded = Some((keys, Arc::clone(&candidate.cluster)));
            }
        });
        if tags_state {
            // Ids are tagged in the body, so it must come back uncompressed.
            ctx.request_headers_to_remove.push(http::header::ACCEPT_ENCODING);
        }
        select_upstream(ctx, candidate);
        write_provider_context(ctx, candidate, snapshot)?;
        write_credentials(ctx, candidate, snapshot);
        Ok(())
    }

    /// The request's fence, `None` when none applies; one that refuses refuses a request naming no valid zone.
    fn fence(&self, ctx: &mut HttpFilterContext<'_>) -> Result<Option<Fencing<'_>>, FilterAction> {
        let Some(config) = self.sovereignty.as_ref() else {
            return Ok(None);
        };
        match Fence::from_headers(&ctx.request.headers, &config.header) {
            Zones::Named(fence) => {
                if config.enforce {
                    ctx.request_headers_to_set
                        .push((config.header.clone(), fence.value().clone()));
                }
                Ok(Some(Fencing::new(fence, config)))
            },
            Zones::Absent | Zones::Invalid if config.refuses(FenceCause::ZoneRequired, None) => Err(refuse(
                Refused::ZoneRequired,
                "",
                self.turn.fetch_add(1, Ordering::Relaxed),
            )),
            Zones::Absent | Zones::Invalid => Ok(None),
        }
    }

    /// Route stored state to the site that owns it, or assign an owner to a model-less conversation.
    ///
    /// `None` for a request that names none. A site no longer in the grid gets
    /// 404, since the state lives only there. An established request may continue
    /// on an `existing_only` candidate; a new conversation may not. A site that
    /// admits neither gets 503.
    fn pin(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        model: Option<&str>,
        fence: Option<&Fencing<'_>>,
    ) -> Result<Option<FilterAction>, FilterError> {
        let snapshot = self.snapshot.load();
        let now_ms = grid_signals::now_ms();
        let key = self.affinity.tag_key.load();
        if model.is_none()
            && matches!(
                pin::state_path(ctx.request.uri.path()),
                Some(StatePath::Create(Collection::Conversations))
            )
        {
            let candidate = match self.new_conversation_owner(&snapshot, fence, now_ms, None) {
                Ok(candidate) => candidate,
                Err(reason) => return Ok(Some(refuse(reason, "", self.turn.fetch_add(1, Ordering::Relaxed)))),
            };
            let (candidate, admitted) = match admission(candidate) {
                Admission::Busy => {
                    match self.new_conversation_owner(&snapshot, fence, now_ms, Some(&candidate.cluster)) {
                        Ok(other) if other.selection_group == candidate.selection_group => (other, admission(other)),
                        Ok(_) | Err(_) => (candidate, Admission::Busy),
                    }
                },
                admitted @ (Admission::Open | Admission::Probe) => (candidate, admitted),
            };
            if let Some(fence) = fence {
                fence.audit(candidate);
            }
            Self::route_pinned(ctx, &snapshot, candidate, None, admitted == Admission::Probe)?;
            return Ok(Some(FilterAction::Continue));
        }
        let Some(pinned) = pinned_site(ctx, key.as_deref()) else {
            return Ok(None);
        };
        let (holder, rewrite) = match pinned {
            Ok(pinned) => pinned,
            Err(answer) => return Ok(Some(answer)),
        };
        // A pin names where the state lives; it does not exempt the request from shedding.
        if let Some(model) = model.filter(|model| snapshot.is_shedding(model, now_ms)) {
            let turn = self.turn.fetch_add(1, Ordering::Relaxed);
            return Ok(Some(refuse(Refused::Shed, model, turn)));
        }
        let site = holder.as_ref().map(|holder| &holder.site);
        let candidate = match pinned_target(&snapshot, holder.as_ref(), model, now_ms) {
            Target::Found(candidate) => candidate,
            Target::Gone => {
                tracing::debug!(site = ?site, "grid_site_route: no live candidate matches the cluster holding the state");
                return Ok(Some(FilterAction::Reject(Rejection::status(404))));
            },
            Target::Unavailable => {
                tracing::debug!(site = ?site, "grid_site_route: the cluster holding the state cannot serve this request");
                return Ok(Some(FilterAction::Reject(
                    Rejection::status(503).with_header("retry-after", RETRY_AFTER_SECS),
                )));
            },
        };
        if fence.is_some_and(|fence| !fence.passes(candidate)) {
            tracing::debug!(site = ?site, "grid_site_route: the state lives outside the request's sovereignty zones");
            let turn = self.turn.fetch_add(1, Ordering::Relaxed);
            return Ok(Some(refuse(Refused::Fenced, model.unwrap_or_default(), turn)));
        }
        Self::route_pinned(ctx, &snapshot, candidate, rewrite, false)?;
        Ok(Some(FilterAction::Continue))
    }

    /// Select an owner for a new model-less conversation.
    ///
    /// A conversation has no stored owner yet, so regional selection applies before the local
    /// preference. A local candidate can therefore win only inside the first group that admits
    /// new work and has a healthy candidate, and the chosen candidate itself must admit that work.
    fn new_conversation_owner<'snap>(
        &self,
        snapshot: &'snap RouteSnapshot,
        fence: Option<&Fencing<'_>>,
        now_ms: i64,
        skip: Option<&str>,
    ) -> Result<&'snap RouteCandidate, Refused> {
        let new_work = |candidate: &RouteCandidate| {
            candidate.kind == CapabilityKind::InferenceModel
                && is_admitted_for_new_request(candidate.admission_state)
                && !candidate.expired_at(now_ms)
                && has_route(candidate, self.clusters.as_ref())
                && skip.is_none_or(|skip| *candidate.cluster != *skip)
        };
        let candidates = snapshot
            .candidates
            .iter()
            .zip(&snapshot.scores)
            .filter(|(candidate, _)| new_work(candidate));
        let candidates = candidates.filter(|(candidate, _)| fence.is_none_or(|fence| fence.allows(candidate)));
        let group = candidates
            .clone()
            .filter(|(_, score)| !score.is_nan())
            .map(|(candidate, _)| candidate.selection_group)
            .min()
            .or_else(|| candidates.clone().map(|(candidate, _)| candidate.selection_group).min())
            .ok_or_else(|| {
                if fence.is_some_and(|fence| fence.enforced().is_some()) && snapshot.candidates.iter().any(new_work) {
                    Refused::Fenced
                } else {
                    Refused::NotReady
                }
            })?;
        let mut candidates = candidates.filter(|(candidate, _)| candidate.selection_group == group);
        let mut healthy = candidates.clone().filter(|(_, score)| !score.is_nan());
        healthy
            .clone()
            .find(|(candidate, _)| *candidate.site == *snapshot.local_site)
            .or_else(|| healthy.next())
            .or_else(|| {
                candidates
                    .clone()
                    .find(|(candidate, _)| *candidate.site == *snapshot.local_site)
            })
            .or_else(|| candidates.next())
            .map(|(candidate, _)| candidate)
            .ok_or(Refused::NotReady)
    }

    /// Route a request to its selected state owner and enable response id tagging.
    fn route_pinned(
        ctx: &mut HttpFilterContext<'_>,
        snapshot: &RouteSnapshot,
        candidate: &RouteCandidate,
        rewrite: Option<String>,
        probe: bool,
    ) -> Result<(), FilterError> {
        with_state(ctx, |state| {
            state.responses = true;
            state.served = Some((Arc::clone(&candidate.site), Arc::clone(&candidate.cluster)));
            state.dialed = InFlight::of(candidate, probe);
            state.hop = provider_hop(candidate, snapshot);
        });
        select_upstream(ctx, candidate);
        write_provider_context(ctx, candidate, snapshot)?;
        // The pinned path is rewritten first so a credential in its query is stripped too.
        ctx.rewritten_path = rewrite.or_else(|| ctx.rewritten_path.take());
        write_credentials(ctx, candidate, snapshot);
        // Ids are tagged in the body, so it must come back uncompressed.
        ctx.request_headers_to_remove.push(http::header::ACCEPT_ENCODING);
        Ok(())
    }

    /// A tagger for the ids of the answer `state` was served by.
    fn tagger(&self, state: &RouteState) -> Option<Tagger> {
        let (site, cluster) = state.served.as_ref()?;
        Some(Tagger::new(pin::tag(
            site,
            cluster,
            self.affinity.tag_key.load().as_deref(),
        )))
    }

    /// Confirm or withdraw the recorded prefix by the response status, and start
    /// tagging a Responses API answer's ids with the site that served it.
    fn settle(&self, ctx: &mut HttpFilterContext<'_>) -> Result<(), FilterError> {
        let head = ctx.response_header.as_deref();
        let success = head.is_some_and(|response| response.status.is_success());
        // A 429 can be one tenant's quota, so only a server error speaks for the site.
        let failed = head.is_some_and(|response| response.status.is_server_error());
        // A compressed body cannot be scanned, so only an identity body is tagged.
        let identity = head.is_some_and(|response| {
            response
                .headers
                .get(http::header::CONTENT_ENCODING)
                .is_none_or(|encoding| encoding.as_bytes().eq_ignore_ascii_case(b"identity"))
        });
        let (status, reached) = (head.map(|response| response.status), ctx.upstream_reached);
        // A provider gateway that does not serve the candidate says so, apart from asking to wait.
        let refused = head.is_some_and(|response| {
            response.status == http::StatusCode::SERVICE_UNAVAILABLE
                && response
                    .headers
                    .get(crate::provider::REFUSAL_HEADER)
                    .is_some_and(|reason| reason.as_bytes() == crate::provider::UNSERVED_CANDIDATE.as_bytes())
        });
        let Some(state) = ctx.get_filter_state_mut::<RouteState>() else {
            return Ok(());
        };
        // Only a provider gateway is believed, and only about the candidate it was asked for.
        if let Some((cluster, candidate)) = state.hop.take().filter(|_| refused)
            && self.health.refuse(&cluster, &candidate)
        {
            tracing::warn!(
                cluster = %cluster,
                candidate = %candidate,
                "grid_site_route: the site does not serve this candidate; ordering it last for a cooldown"
            );
        }
        if let Some(dialed) = state.dialed.take() {
            dialed.settle(status, reached);
        }
        // Keep the selected route after releasing the mutable borrow of filter state in `ctx`.
        let served = state.served.clone();
        // A success means the site took the request, not that it cached the prompt yet:
        // headers can precede scheduling. A site that failed loses the prefix.
        if let Some((keys, cluster)) = state.recorded.take() {
            if success {
                self.affinity.index.confirm(&keys, &cluster);
            } else if failed {
                self.affinity.index.evict(&keys, &cluster);
            } else {
                self.affinity.index.forget(&keys, &cluster);
            }
        }
        let tag = (state.responses && success && identity)
            .then(|| self.tagger(state))
            .flatten();
        let tagging = tag.is_some();
        state.tagger = tag;
        finish_route_response_headers(ctx, served.as_ref(), tagging)
    }
}

/// Select `candidate`'s cluster, and its built upstream when it has one. The cluster stays set
/// for metrics and affinity.
fn select_upstream(ctx: &mut HttpFilterContext<'_>, candidate: &RouteCandidate) {
    ctx.cluster = Some(Arc::clone(&candidate.cluster));
    if let Some(dial) = candidate.dial.as_deref() {
        ctx.upstream = Some(dial.upstream().clone());
        ctx.retry_policy = Some(Arc::clone(dial.retry()));
    }
}

/// Whether a dialed request's connect worked: `None` when the dial never owned the outcome.
///
/// Any response head proves the connect and handshake. Praxis 0.7.5 hands a filter no error
/// kind, so a missing head counts only while it could still be a connect, DNS, TLS or
/// private-address failure; past the connect budget the connection was made, so a read timeout
/// is not counted. A reset right after connecting still counts.
fn dial_outcome(answered: bool, reached: bool, elapsed: Duration, budget: Duration) -> Option<bool> {
    if !reached {
        return None;
    }
    if answered {
        return Some(true);
    }
    (elapsed <= budget).then_some(false)
}

/// `candidate`'s cluster and stable ID when the request reaches it through a provider gateway,
/// over a dial or a declared cluster.
fn provider_hop(candidate: &RouteCandidate, snapshot: &RouteSnapshot) -> Option<(Arc<str>, Arc<str>)> {
    snapshot
        .provider_hop_clusters
        .contains(candidate.cluster.as_ref())
        .then(|| (Arc::clone(&candidate.cluster), Arc::clone(&candidate.stable_id)))
}

/// Whether an answer of `status` says the site itself is failing. A 503 or 504 is how a loaded
/// site says wait, and counting those would push every site out in turn under load.
fn site_failure(status: http::StatusCode) -> bool {
    status.is_server_error()
        && !matches!(
            status,
            http::StatusCode::SERVICE_UNAVAILABLE | http::StatusCode::GATEWAY_TIMEOUT
        )
}

/// A request sent over a dial, whose outcome its response records.
#[derive(Debug)]
pub(crate) struct InFlight {
    /// The longest the dial's connect attempts can take.
    budget: Duration,
    /// Whether this request holds the down dial's one probe.
    probe: bool,
    /// When the request was routed.
    sent: Instant,
    /// The dial's health.
    state: Arc<crate::health::DialState>,
}

impl InFlight {
    /// The request routed to `candidate`, `None` when it is not dialed.
    fn of(candidate: &RouteCandidate, probe: bool) -> Option<Self> {
        candidate.dial.as_deref().map(|dial| Self::over(dial, probe))
    }

    /// A request sent over `dial` now, holding its probe when `probe`.
    pub(crate) fn over(dial: &crate::dial::Dialed, probe: bool) -> Self {
        Self {
            budget: dial.connect_budget(),
            probe,
            sent: Instant::now(),
            state: Arc::clone(dial.health()),
        }
    }

    /// Record the request's outcome, answered with a head of `status` after `reached` the
    /// upstream, and hand back the probe it holds.
    pub(crate) fn settle(self, status: Option<http::StatusCode>, reached: bool) {
        // Only the probe may bring a down dial back. The dial decides that from who is asking,
        // not from a reading of its state taken here, which a concurrent demotion would outdate.
        let now_ms = crate::health::monotonic_ms();
        match (
            dial_outcome(status.is_some(), reached, self.sent.elapsed(), self.budget),
            status,
        ) {
            (Some(true), Some(status)) if !self.probe => self.state.observed(site_failure(status), now_ms),
            // A down site that now says wait has not shown it can serve.
            (Some(true), Some(status)) if site_failure(status) || !status.is_server_error() => {
                self.state.answered(site_failure(status), now_ms);
            },
            (Some(false), _) if self.probe || !self.state.down() => self.state.record(false, now_ms),
            (Some(false), _) => self.state.count_failure(),
            _ => {},
        }
        if self.probe {
            self.state.release_probe();
        }
    }
}

/// Whether a request may take `candidate`'s dial.
fn admission(candidate: &RouteCandidate) -> Admission {
    candidate
        .dial
        .as_ref()
        .map_or(Admission::Open, |dial| dial.health().admit())
}

/// Apply attribution and body-tagging header changes to the routed response.
fn finish_route_response_headers(
    ctx: &mut HttpFilterContext<'_>,
    served: Option<&(Arc<str>, Arc<str>)>,
    tagging: bool,
) -> Result<(), FilterError> {
    let Some(response) = ctx.response_header.as_mut() else {
        return Ok(());
    };
    if let Some((site, cluster)) = served {
        set_route_attribution_headers(&mut response.headers, site, cluster)?;
        ctx.response_headers_modified = true;
    }
    if tagging {
        // Tagging lengthens the body, so the length is no longer known up front.
        response.headers.remove(http::header::CONTENT_LENGTH);
        ctx.response_headers_modified = true;
    }
    Ok(())
}

/// Set trusted response attribution for the site and cluster selected by Grid.
fn set_route_attribution_headers(headers: &mut http::HeaderMap, site: &str, cluster: &str) -> Result<(), FilterError> {
    let site = http::HeaderValue::from_str(site)
        .map_err(|error| -> FilterError { format!("grid_site_route: invalid selected site header: {error}").into() })?;
    let cluster = http::HeaderValue::from_str(cluster).map_err(|error| -> FilterError {
        format!("grid_site_route: invalid selected backend header: {error}").into()
    })?;
    headers.insert(http::header::HeaderName::from_static(ROUTE_SITE_HEADER), site);
    headers.insert(http::header::HeaderName::from_static(ROUTE_BACKEND_HEADER), cluster);
    Ok(())
}

#[async_trait]
impl HttpFilter for GridSiteRouteFilter {
    fn name(&self) -> &'static str {
        "grid_site_route"
    }

    fn selects_cluster(&self) -> bool {
        true
    }

    fn request_body_access(&self) -> BodyAccess {
        // Write, to strip the site tag from a stored-state id.
        BodyAccess::ReadWrite
    }

    fn request_body_mode(&self) -> BodyMode {
        // No cap of its own: praxis clamps the buffer to `body_limits.max_request_bytes`.
        BodyMode::StreamBuffer { max_bytes: None }
    }

    fn needs_request_context(&self) -> bool {
        true
    }

    fn response_body_access(&self) -> BodyAccess {
        BodyAccess::ReadWrite
    }

    async fn on_request_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        if end_of_stream {
            let enabled = self.affinity.settings.load().enabled;
            let path = ctx.request.uri.path();
            if enabled
                && Api::from_path(path) == Some(Api::ChatCompletions)
                && self.snapshot.load().is_single_cluster()
                && !self.affinity.index.has_history()
            {
                ctx.insert_filter_state(RouteState {
                    deferred_chat: true,
                    ..RouteState::default()
                });
                return Ok(FilterAction::Continue);
            }
            let key = self.affinity.tag_key.load_full();
            let state = if body.as_ref().is_some_and(|bytes| bytes.len() > INLINE_BODY) {
                // A large body can take tens of milliseconds to key, too long for a request worker.
                let (path, mut taken) = (path.to_owned(), body.take());
                let read = tokio::task::spawn_blocking(move || {
                    let state = read_body(&path, &mut taken, enabled, key.as_deref());
                    (state, taken)
                });
                let (state, read_back) = read
                    .await
                    .map_err(|error| -> FilterError { error.to_string().into() })?;
                *body = read_back;
                state
            } else {
                read_body(path, body, enabled, key.as_deref())
            };
            ctx.insert_filter_state(state);
        }
        Ok(FilterAction::Continue)
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        self.health.observe(ctx.health_registry);
        for name in [
            SELECTED_CANDIDATE_HEADER,
            PROVIDER_HOP_REQUEST_ID_HEADER,
            OVERLAY_REVISION_HEADER,
        ] {
            ctx.request_headers_to_remove
                .push(http::header::HeaderName::from_static(name));
        }
        let mut snapshot = self.snapshot.load();
        if !snapshot.is_single_cluster()
            && ctx
                .get_filter_state::<RouteState>()
                .is_some_and(|state| state.deferred_chat)
            && self.affinity.settings.load().enabled
            && let Some(body) = &ctx.buffered_request_body
        {
            // A reload added a choice since the pre-read. Use the pipeline's buffer, then
            // refresh the snapshot so a large request cannot hold up a change in admission.
            drop(snapshot);
            let keys = deferred_chat_keys(body).await?;
            with_state(ctx, |state| {
                state.keys = keys;
                state.deferred_chat = false;
            });
            snapshot = self.snapshot.load();
        }
        let earlier_selected = ctx.cluster.is_some() || ctx.upstream.is_some();
        let model = ctx
            .request
            .headers
            .get(&self.model_header)
            .and_then(|value| value.to_str().ok());
        let fence = match self.fence(ctx) {
            Ok(fence) => fence,
            Err(answer) => return Ok(answer),
        };
        let decision = route_decision(&snapshot, earlier_selected, model, grid_signals::now_ms());
        let keeps_earlier = matches!(decision, RouteDecision::KeepEarlier) || (earlier_selected && model.is_none());
        match decision {
            RouteDecision::NoRoute => {
                return Ok(refuse(Refused::NoRoute, "", self.turn.fetch_add(1, Ordering::Relaxed)));
            },
            // A fence cannot check a cluster another filter chose, so it refuses rather than keep it.
            _ if keeps_earlier
                && fence
                    .as_ref()
                    .is_some_and(|fence| fence.config().refuses(FenceCause::EarlierRoute, None)) =>
            {
                let turn = self.turn.fetch_add(1, Ordering::Relaxed);
                return Ok(refuse(Refused::Fenced, model.unwrap_or_default(), turn));
            },
            RouteDecision::KeepEarlier => return Ok(FilterAction::Continue),
            RouteDecision::Select if keeps_earlier => return Ok(FilterAction::Continue),
            RouteDecision::Select => {
                ctx.cluster = None;
                ctx.upstream = None;
            },
        }
        if let Some(action) = self.pin(ctx, model, fence.as_ref())? {
            return Ok(action);
        }
        let Some(model) = model else {
            // Nothing after this filter selects a cluster, so answer here rather than fail in the load balancer.
            tracing::debug!(path = %ctx.request.uri.path(), "grid_site_route: no model in the request");
            Refused::NoModel.record();
            return Ok(unrouted(400));
        };

        let keys = ctx
            .get_filter_state_mut::<RouteState>()
            .and_then(|state| state.keys.take())
            .map(|keys| keys.for_model(model));
        let scope = Scope {
            keys: keys.as_ref(),
            fence: fence.as_ref(),
        };
        let pick = match self.choose(&snapshot, model, scope, None) {
            Ok(pick) => pick,
            Err(answer) => return Ok(answer),
        };
        let (pick, admitted) = match admission(pick.candidate) {
            // Another request probes this down dial: pick elsewhere when anywhere else routes.
            Admission::Busy => match self.choose(&snapshot, model, scope, Some(&pick.candidate.cluster)) {
                Ok(other) if other.candidate.selection_group == pick.candidate.selection_group => {
                    let admitted = admission(other.candidate);
                    (other, admitted)
                },
                Ok(_) | Err(_) => (pick, Admission::Busy),
            },
            admitted @ (Admission::Open | Admission::Probe) => (pick, admitted),
        };
        if let Some(fence) = fence.as_ref() {
            fence.audit(pick.candidate);
        }
        self.route(ctx, &snapshot, &pick, keys)?;
        if admitted == Admission::Probe {
            with_state(ctx, |state| {
                if let Some(dialed) = state.dialed.as_mut() {
                    dialed.probe = true;
                }
            });
        }
        Ok(FilterAction::Continue)
    }

    async fn on_response(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        self.settle(ctx)?;
        Ok(FilterAction::Continue)
    }

    fn on_response_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        if let Some(tagger) = ctx
            .get_filter_state_mut::<RouteState>()
            .and_then(|state| state.tagger.as_mut())
            && let Pushed::Replaced(tagged) = tagger.push(body.as_deref().unwrap_or_default(), end_of_stream)
        {
            *body = (!tagged.is_empty()).then_some(tagged);
        }
        Ok(FilterAction::Continue)
    }
}

/// Largest body keyed on the request worker. Keying one this size takes under a
/// millisecond; 10 MiB of tiny messages takes about 30.
const INLINE_BODY: usize = 256 << 10;

/// Seconds a client should wait before retrying a request pinned to a site that admits none now.
const RETRY_AFTER_SECS: &str = "5";

/// Chat keys for a request that gained a destination between the body and routing callbacks.
async fn deferred_chat_keys(body: &Bytes) -> Result<Option<PrefixKeys>, FilterError> {
    if body.len() <= INLINE_BODY {
        return Ok(prefix::prefix_keys(Api::ChatCompletions, body));
    }
    let shared = body.clone();
    tokio::task::spawn_blocking(move || prefix::prefix_keys(Api::ChatCompletions, &shared))
        .await
        .map_err(|error| error.to_string().into())
}

/// What the request body says: its prefix keys when `affinity` is on, or the
/// site a stored response pins it to.
fn read_body(path: &str, body: &mut Option<Bytes>, affinity: bool, key: Option<&TagKey>) -> RouteState {
    let mut state = RouteState::default();
    let Some(bytes) = body.as_ref() else {
        return state;
    };
    if pin::state_path(path) == Some(StatePath::Create(Collection::Responses)) {
        state.responses = true;
        // One parse serves both pinning and the prompt's keys.
        let Some(request) = prefix::parse_responses(bytes) else {
            return state;
        };
        let pinned = pin::pinned_fields(bytes, request.previous_response_id, request.conversation, key);
        if pinned.is_none() && affinity {
            state.keys = prefix::responses_keys(&request);
        }
        if let Some(((site, mark), stripped)) = pinned {
            *body = Some(Bytes::from(stripped));
            state.pinned = Some(Holder { site, mark: Some(mark) });
        }
        return state;
    }
    state.keys = Api::from_path(path)
        .filter(|_| affinity)
        .and_then(|api| prefix::prefix_keys(api, bytes));
    state
}

/// This filter's per-request state. Praxis keeps one state per filter, so
/// everything the response needs lives here.
#[derive(Debug, Default)]
struct RouteState {
    /// The site and cluster the request went to, for tagging stored-state ids.
    served: Option<(Arc<str>, Arc<str>)>,
    /// A chat prompt left in the pipeline buffer while the inventory offered no choice.
    deferred_chat: bool,
    /// The prompt's keys, before the model is folded in.
    keys: Option<PrefixKeys>,
    /// The keys recorded at the chosen cluster, for the response to confirm or withdraw.
    recorded: Option<(PrefixKeys, Arc<str>)>,
    /// Where a stored response pins the request.
    pinned: Option<Holder>,
    /// Whether the answer carries stored-state ids to tag.
    responses: bool,
    /// Tags the answer's ids with the site that served it.
    tagger: Option<Tagger>,
    /// The health of the dial the request was sent over, recorded once its outcome is known.
    dialed: Option<InFlight>,
    /// The cluster and stable ID a provider gateway was asked for, `None` on any other route.
    hop: Option<(Arc<str>, Arc<str>)>,
}

/// Run `change` on this request's state, created on first use.
fn with_state(ctx: &mut HttpFilterContext<'_>, change: impl FnOnce(&mut RouteState)) {
    if ctx.get_filter_state::<RouteState>().is_none() {
        ctx.insert_filter_state(RouteState::default());
    }
    if let Some(state) = ctx.get_filter_state_mut::<RouteState>() {
        change(state);
    }
}

/// Where stored state lives: its site, and its cluster's mark when an id names one.
#[derive(Clone, Debug)]
struct Holder {
    /// The site.
    site: Arc<str>,
    /// The [`pin::cluster_mark`] of the cluster, `None` for any at the site.
    mark: Option<String>,
}

impl Holder {
    /// Whether the holder names a tagged stored-state owner rather than a site for new placement.
    fn is_established(&self) -> bool {
        self.mark.is_some()
    }
}

/// Where a request's stored state pins it, and the path to send, or the answer
/// when the path names an id without a valid tag. `None` means the request
/// names no stored state and may continue through normal model selection.
#[expect(clippy::type_complexity, reason = "one private call site")]
fn pinned_site(
    ctx: &HttpFilterContext<'_>,
    key: Option<&TagKey>,
) -> Option<Result<(Option<Holder>, Option<String>), FilterAction>> {
    match pin::state_path(ctx.request.uri.path()) {
        Some(StatePath::Stored { collection, id, rest }) => Some(pin::untag(id, key).map_or_else(
            || {
                tracing::debug!("grid_site_route: a stored id without a valid tag");
                Err(FilterAction::Reject(Rejection::status(404)))
            },
            |pinned| {
                let rewrite = pin::upstream_path(collection, &pinned.upstream, rest, ctx.request.uri.query());
                let holder = Holder {
                    site: Arc::from(pinned.site),
                    mark: Some(pinned.mark.to_owned()),
                };
                Ok((Some(holder), Some(rewrite)))
            },
        )),
        // `GridSiteRouteFilter::pin` chooses new conversation owners before this stored-state path.
        Some(StatePath::Create(Collection::Conversations)) => None,
        _ => Some(Ok((Some(ctx.get_filter_state::<RouteState>()?.pinned.clone()?), None))),
    }
}

/// Where a pinned request can go.
enum Target<'snap> {
    /// A candidate at the site that admits it.
    Found(&'snap RouteCandidate),
    /// No live candidate matches the stored owner and model.
    Gone,
    /// Matching owner candidates remain, but none can serve this request.
    Unavailable,
}

/// The front candidate at `holder`, anywhere when `None`, that admits this
/// pinned request, for `model` when named.
fn pinned_target<'snap>(
    snapshot: &'snap RouteSnapshot,
    holder: Option<&Holder>,
    model: Option<&str>,
    now_ms: i64,
) -> Target<'snap> {
    let established = holder.is_some_and(Holder::is_established);
    let mut at_site = snapshot
        .candidates
        .iter()
        .filter(|candidate| {
            holder.is_none_or(|holder| {
                *candidate.site == *holder.site
                    && holder
                        .mark
                        .as_deref()
                        .is_none_or(|mark| pin::cluster_mark(&candidate.cluster) == mark)
            }) && candidate.kind == CapabilityKind::InferenceModel
                && model.is_none_or(|model| &*candidate.name == model)
                && !candidate.expired_at(now_ms)
        })
        .peekable();
    if at_site.peek().is_none() {
        return Target::Gone;
    }
    at_site
        .find(|candidate| match candidate.admission_state {
            AdmissionState::NewAndExisting => true,
            AdmissionState::ExistingOnly => established,
            AdmissionState::Excluded => false,
        })
        .map_or(Target::Unavailable, Target::Found)
}

/// Count and answer a request no candidate took.
fn refuse(reason: Refused, model: &str, turn: usize) -> FilterAction {
    tracing::debug!(model = %model, reason = ?reason, "grid_site_route: no admitted candidate");
    reason.record();
    // Known but excluded everywhere is a temporary outage, not an unknown model.
    match reason {
        Refused::UnknownModel => error_response(
            404,
            "invalid_request_error",
            "model_not_found",
            "no site serves this model",
            None,
        ),
        // Load, not an outage: 429 is what an OpenAI client backs off and retries on.
        Refused::Shed => retry_later(
            turn,
            429,
            "rate_limit_exceeded",
            "capacity_exhausted",
            "every site serving this model is at capacity",
        ),
        Refused::NoRoute => error_response(
            404,
            "invalid_request_error",
            "no_route",
            "no route serves this model",
            None,
        ),
        Refused::Fenced => error_response(
            403,
            "permission_error",
            "sovereignty_zone",
            "no site in the requested sovereignty zones serves this model",
            None,
        ),
        Refused::ZoneRequired => error_response(
            400,
            "invalid_request_error",
            "sovereignty_zone_required",
            "the request must name its sovereignty zones in one header line",
            None,
        ),
        Refused::NotReady | Refused::NoModel => retry_later(
            turn,
            503,
            "server_error",
            "no_healthy_site",
            "no healthy site serves this model now",
        ),
    }
}

/// Why no candidate took a request for `model`: unknown, unroutable, or excluded.
fn unserved(snapshot: &RouteSnapshot, model: &str, routable: impl Fn(&RouteCandidate) -> bool) -> Refused {
    let mut matches = snapshot
        .candidates
        .iter()
        .filter(|candidate| candidate.kind == CapabilityKind::InferenceModel && &*candidate.name == model)
        .peekable();
    if matches.peek().is_none() {
        return Refused::UnknownModel;
    }
    if matches.any(|candidate| is_admitted_for_new_request(candidate.admission_state) && !routable(candidate)) {
        Refused::NoRoute
    } else {
        Refused::NotReady
    }
}

/// The candidate `select_spread` chose and why.
#[derive(Debug)]
pub(crate) struct Pick<'snap> {
    /// The chosen candidate.
    pub(crate) candidate: &'snap RouteCandidate,
    /// Whether it was a fallback: a demoted site, chosen because no healthy one was left; a
    /// silent one, because every healthy site was silent; or a peer that publishes no load,
    /// because every site that does was silent.
    pub(crate) fallback: bool,
    /// The chosen site's decision counters.
    pub(crate) decisions: &'snap SiteDecisions,
}

impl<'snap> Pick<'snap> {
    /// `site` as chosen, a `fallback` when no healthy site was left.
    const fn new((candidate, decisions, _): Site<'snap>, fallback: bool) -> Self {
        Self {
            candidate,
            fallback,
            decisions,
        }
    }
}

/// The router's own answer to a request it cannot route: a response, not a rejection,
/// since praxis logs every rejection at WARN.
fn unrouted(status: u16) -> FilterAction {
    FilterAction::TerminalResponse(Box::new(TerminalResponse::new(status)))
}

/// `status` with a Retry-After picked by `turn` and an OpenAI-style error naming `code`.
fn retry_later(turn: usize, status: u16, kind: &str, code: &str, message: &str) -> FilterAction {
    let retry_after = turn
        .checked_rem(RETRY_AFTER_BACKOFF.len())
        .and_then(|index| RETRY_AFTER_BACKOFF.get(index))
        .copied()
        .unwrap_or("5");
    error_response(status, kind, code, message, Some(retry_after))
}

/// `unserved`, or `Fenced` when the model is served but no site serving it lies in the fence.
fn fenced(snapshot: &RouteSnapshot, model: &str, fence: Option<&Fence>, unserved: Refused) -> Refused {
    let Some(fence) = fence.filter(|_| unserved != Refused::UnknownModel) else {
        return unserved;
    };
    let mut served = snapshot
        .candidates
        .iter()
        .filter(|candidate| candidate.kind == CapabilityKind::InferenceModel && *candidate.name == *model);
    if served.any(|candidate| fence.admits(candidate)) {
        unserved
    } else {
        Refused::Fenced
    }
}

/// A gateway-originated error: `status`, an OpenAI-style error object, and an optional Retry-After.
fn error_response(
    status: u16,
    kind: &str,
    code: &str,
    message: &str,
    retry_after: Option<&'static str>,
) -> FilterAction {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    if let Some(retry_after) = retry_after {
        headers.insert(http::header::RETRY_AFTER, http::HeaderValue::from_static(retry_after));
    }
    // Every code and message is a constant here, so none needs JSON escaping.
    let body = format!(r#"{{"error":{{"message":"{message}","type":"{kind}","code":"{code}"}}}}"#);
    FilterAction::TerminalResponse(Box::new(
        TerminalResponse::new(status).with_headers(headers).with_body(body),
    ))
}

/// Whether a request routed to `candidate` has somewhere to go: a built dial or a declared
/// cluster. With no declared list, every cluster is assumed to exist.
fn has_route(candidate: &RouteCandidate, clusters: Option<&HashSet<Arc<str>>>) -> bool {
    candidate.dial.is_some() || clusters.is_none_or(|clusters| clusters.contains(&candidate.cluster))
}

/// One site selection may choose, as a [`Narrow`] stage sees it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SiteView<'snap> {
    /// The candidate, with its saturation and whatever else a narrowing stage reads.
    pub(crate) candidate: &'snap RouteCandidate,
    /// The site's load score, queue depth, that the affinity gate weighs a match against.
    pub(crate) queue: f64,
}

/// A per-request stage that narrows the sites with room before selection.
///
/// It may only clear entries of `keep`, which start all true, so it never adds a site
/// that health, readiness, or shedding removed. Clearing every entry keeps them all.
pub(crate) trait Narrow {
    /// Clear `keep[i]` for each of `sites` selection should not consider.
    fn keep(&self, sites: &[SiteView<'_>], keep: &mut [bool]);
}

impl Queued for SiteView<'_> {
    fn cluster(&self) -> &str {
        &self.candidate.cluster
    }

    fn queue(&self) -> f64 {
        self.queue
    }
}

/// Keeps every site: selection by load alone.
pub(crate) struct KeepAll;

impl Narrow for KeepAll {
    fn keep(&self, _sites: &[SiteView<'_>], _keep: &mut [bool]) {}
}

/// Prefix affinity as a narrowing of selection: keeps the sites holding the request's prompt
/// unless their queue outweighs the match, and records the outcome.
struct Sticky<'req> {
    /// The request's keys against the replica's prefix index.
    affinity: Affinity<'req>,
    /// Weighs a match against the queue it would join.
    gate: QueueGate,
}

impl Narrow for Sticky<'_> {
    fn keep(&self, sites: &[SiteView<'_>], keep: &mut [bool]) {
        self.affinity.narrow(sites, keep, &self.gate).record();
    }
}

/// Maximum number of eligible sites weighed for one request.
const MAX_SITES: usize = 64;

/// Bounds of either site's share when two sites with room are picked between.
const TWO_SITE_SHARE: (f64, f64) = (0.1, 0.9);

/// A candidate with its decision counters.
type Site<'snap> = (&'snap RouteCandidate, &'snap SiteDecisions, f64);

/// Up to [`MAX_SITES`] candidates that pass the filters before selection.
struct Sites<'snap> {
    /// The sites, filled from the front.
    slots: [Option<Site<'snap>>; MAX_SITES],
    /// How many slots are filled.
    len: usize,
}

impl<'snap> Sites<'snap> {
    /// The first [`MAX_SITES`] of `sites`, warning once when more pass its filters.
    fn gather(sites: impl Iterator<Item = Site<'snap>>) -> Self {
        let mut gathered = Self {
            slots: [None; MAX_SITES],
            len: 0,
        };
        for site in sites {
            let Some(slot) = gathered.slots.get_mut(gathered.len) else {
                warn_past_max_sites();
                break;
            };
            *slot = Some(site);
            gathered.len = gathered.len.saturating_add(1);
        }
        gathered
    }

    /// The filled sites in order.
    fn iter(&self) -> impl Iterator<Item = Site<'snap>> + '_ {
        self.slots.iter().take(self.len).flatten().copied()
    }

    /// The site at `index`, if filled.
    fn get(&self, index: usize) -> Option<Site<'snap>> {
        self.slots.get(..self.len)?.get(index).copied().flatten()
    }
}

/// Choose a site for `name` among the admitted, `routable` matches.
///
/// The lowest operator-assigned selection group with a candidate that can
/// accept new work is an eligibility boundary. Within that group, choose a
/// pressure tier before affinity, keeping entirely missing telemetry as
/// fallback. Spread observed room by pressure. Unknown capacity uses
/// mean-known weights. Queue-only and saturated tiers retain least-queue
/// routing.
#[expect(
    clippy::too_many_arguments,
    reason = "the request path passes its inputs directly rather than build a struct per request"
)]
pub(crate) fn select_spread<'snap>(
    snapshot: &'snap RouteSnapshot,
    kind: CapabilityKind,
    name: &str,
    turn: usize,
    routable: impl Fn(&RouteCandidate) -> bool,
    narrow: &impl Narrow,
) -> Option<Pick<'snap>> {
    let matches = matching(snapshot, kind, name, &routable);
    let selection_group = matches
        .clone()
        .filter(|(_, score, _)| !score.is_nan())
        .map(|(candidate, ..)| candidate.selection_group)
        .min()
        .or_else(|| matches.clone().map(|(candidate, ..)| candidate.selection_group).min())?;
    let matches = matches.filter(move |(candidate, ..)| candidate.selection_group == selection_group);
    let (front, front_score, front_decisions) = matches.clone().next()?;
    let site = |(candidate, score, decisions): Scored<'snap>| (candidate, decisions, score);
    let healthy = matches.clone().filter(|(_, score, _)| !score.is_nan());
    let (healthy_count, live_count, live_unmeasured_remote) = healthy.clone().fold(
        (0_usize, 0_usize, true),
        |(healthy_count, live_count, live_unmeasured_remote), (candidate, ..)| {
            if candidate.silent {
                (healthy_count.saturating_add(1), live_count, live_unmeasured_remote)
            } else {
                (
                    healthy_count.saturating_add(1),
                    live_count.saturating_add(1),
                    live_unmeasured_remote && !candidate.publishes_load && *candidate.site != *snapshot.local_site,
                )
            }
        },
    );
    if healthy_count == 0 {
        // Demotion scores a candidate NaN: every healthy site is gone, so try the front one.
        return Some(Pick::new((front, front_decisions, front_score), true));
    }
    // A silent site takes nothing while a live one can; when all are silent they take it, and the
    // pick counts as a fallback. So does a pick of a peer that publishes no load while every site
    // that does is silent: from here it cannot be told from one that cannot be scraped.
    let all_silent = live_count == 0 || (live_count < healthy_count && live_unmeasured_remote);
    let sites = healthy
        .map(site)
        .filter(move |(candidate, ..)| live_count == 0 || !candidate.silent);
    let room = Sites::gather(
        sites
            .clone()
            .filter(|(candidate, ..)| has_room(candidate) && candidate.backlog != Some(true)),
    );
    let eligible = if room.len > 0 { room } else { overflow(sites) };
    let spread = eligible.iter().all(|(candidate, ..)| has_room(candidate));
    let kept = if eligible.len == 1 {
        eligible
    } else {
        narrowed(&eligible, narrow)
    };
    let pressure_known = kept.iter().all(|(candidate, ..)| candidate.rho.is_some());
    let pool = if !spread || kept.iter().all(|(candidate, ..)| candidate.rho.is_none()) {
        let best = kept.iter().map(|(.., score)| score).fold(f64::INFINITY, f64::min);
        Sites::gather(kept.iter().filter(|(.., score)| score.total_cmp(&best).is_eq()))
    } else {
        kept
    };
    select(&pool, spread && pressure_known, turn).map(|chosen| Pick::new(chosen, all_silent))
}

/// Keep queued but unsaturated sites ahead of saturated sites, then retain the not-full fallback.
fn overflow<'snap>(healthy: impl Iterator<Item = Site<'snap>> + Clone) -> Sites<'snap> {
    let available = Sites::gather(healthy.clone().filter(|(candidate, ..)| has_room(candidate)));
    if available.len > 0 {
        return available;
    }
    // A candidate whose site publishes no load is never the overflow an unmeasured site takes.
    let open = Sites::gather(
        healthy
            .clone()
            .filter(|(candidate, ..)| candidate.full != Some(true) && candidate.publishes_load),
    );
    if open.len > 0 {
        return open;
    }
    // A full site may publish held work but no queue, tying a no-load site's unmeasured score, so
    // the last resort keeps to the sites that publish load while any remain.
    let publishing = Sites::gather(healthy.clone().filter(|(candidate, ..)| candidate.publishes_load));
    if publishing.len > 0 {
        publishing
    } else {
        Sites::gather(healthy)
    }
}

/// Seconds a client should wait before retrying a model with no admitted candidate:
/// about one operator scrape plus one peer poll, spread so retries do not arrive together.
const RETRY_AFTER_BACKOFF: [&str; 5] = ["3", "4", "5", "6", "7"];

/// A candidate with its score and decision counters.
type Scored<'snap> = (&'snap RouteCandidate, f64, &'snap SiteDecisions);

/// The admitted, `routable` candidates for `kind` and `name`, in snapshot order.
fn matching<'snap, 'req>(
    snapshot: &'snap RouteSnapshot,
    kind: CapabilityKind,
    name: &'req str,
    routable: &'req impl Fn(&RouteCandidate) -> bool,
) -> impl Iterator<Item = Scored<'snap>> + Clone + 'req
where
    'snap: 'req,
{
    let now_ms = grid_signals::now_ms();
    snapshot
        .candidates
        .iter()
        .zip(&snapshot.scores)
        .zip(&snapshot.decisions)
        .map(|((candidate, score), decisions)| (candidate, *score, decisions))
        .filter(move |(candidate, ..)| {
            candidate.kind == kind
                && &*candidate.name == name
                && is_admitted_for_new_request(candidate.admission_state)
                && !candidate.expired_at(now_ms)
                && routable(candidate)
        })
}

/// Spread observed room by pressure. Otherwise draw by capacity, with mean weights for unknowns.
fn select<'snap>(sites: &Sites<'snap>, spread: bool, turn: usize) -> Option<Site<'snap>> {
    // Registered once; counting an arm is one atomic add on the request path.
    static SELECTIONS: LazyLock<[metrics::Counter; 4]> = LazyLock::new(|| {
        ["by_capacity", "lone", "between_two", "two_choices"]
            .map(|path| metrics::counter!("grid_route_selections_total", "path" => path))
    });
    let arm = if spread { sites.len.min(3) } else { 0 };
    if let Some(counter) = SELECTIONS.get(arm) {
        counter.increment(1);
    }
    let unpublished = mean_capacity(sites);
    match arm {
        0 => weighted(sites, unit(turn, SALTS.0), None, |candidate| {
            candidate.capacity.unwrap_or(unpublished) * f64::from(candidate.weight)
        }),
        1 => sites.get(0),
        2 => Some(between_two(sites.get(0)?, sites.get(1)?, turn, unpublished)),
        _ => two_choices(sites, turn, unpublished),
    }
}

/// Whether observed pressure permits room. An entirely missing reading is only a fallback.
fn has_room(candidate: &RouteCandidate) -> bool {
    candidate.full != Some(true)
        && candidate.rho.is_none_or(|rho| rho < 1.0)
        && (candidate.rho.is_some() || candidate.backlog.is_some())
}

/// The sites `narrow` keeps of `room`, or all of them when it keeps none.
fn narrowed<'snap>(room: &Sites<'snap>, narrow: &impl Narrow) -> Sites<'snap> {
    let view = |(candidate, _, queue): Site<'snap>| SiteView { candidate, queue };
    // A stack array seeded from the first site: the room is never narrowed when empty.
    let Some(first) = room.get(0) else {
        return Sites::gather(room.iter());
    };
    let mut views = [view(first); MAX_SITES];
    for (slot, site) in views.iter_mut().zip(room.iter()) {
        *slot = view(site);
    }
    let mut keep = [true; MAX_SITES];
    if let (Some(views), Some(kept)) = (views.get(..room.len), keep.get_mut(..room.len)) {
        narrow.keep(views, kept);
    }
    if !keep.iter().take(room.len).any(|kept| *kept) {
        return Sites::gather(room.iter());
    }
    Sites::gather(room.iter().zip(keep).filter(|(_, kept)| *kept).map(|(site, _)| site))
}

/// Weight for unknown capacity: the mean of known capacities, or one when all are unknown.
fn mean_capacity(sites: &Sites<'_>) -> f64 {
    let (sum, count) = sites
        .iter()
        .filter_map(|(candidate, ..)| candidate.capacity)
        .fold((0.0_f64, 0.0_f64), |(sum, count), capacity| {
            (sum + capacity, count + 1.0)
        });
    if count > 0.0 { sum / count } else { 1.0 }
}

/// A pick between two sites by weighted capacity over 1 + rho, each share clamped to 0.1..0.9.
fn between_two<'snap>(first: Site<'snap>, second: Site<'snap>, turn: usize, unpublished: f64) -> Site<'snap> {
    let rate = |candidate: &RouteCandidate| {
        candidate.capacity.unwrap_or(unpublished) * f64::from(candidate.weight) / (1.0 + candidate.rho.unwrap_or(0.0))
    };
    let share = (rate(first.0) / (rate(first.0) + rate(second.0))).clamp(TWO_SITE_SHARE.0, TWO_SITE_SHARE.1);
    if unit(turn, SALTS.0) < share { first } else { second }
}

/// Two distinct picks from `sites` by capacity; the request moves to the second only in
/// proportion to the extra headroom it has, so a tie never moves.
///
/// Taking the lighter outright sends every request to the same site until the next sample.
fn two_choices<'snap>(sites: &Sites<'snap>, turn: usize, unpublished: f64) -> Option<Site<'snap>> {
    let capacity = |candidate: &RouteCandidate| candidate.capacity.unwrap_or(unpublished) * f64::from(candidate.weight);
    let first = weighted(sites, unit(turn, SALTS.0), None, capacity)?;
    let second = weighted(sites, unit(turn, SALTS.1), Some(first.0), capacity).unwrap_or(first);
    let headroom = |candidate: &RouteCandidate| (1.0 - candidate.rho.unwrap_or(0.0)).max(0.0);
    let (kept, other) = (headroom(first.0), headroom(second.0));
    let moved = if other > kept { 1.0 - kept / other } else { 0.0 };
    Some(if unit(turn, SALTS.2) < moved { second } else { first })
}

/// The site `point` (in 0..1) lands on when `sites` are weighted by `weight`, skipping `skip`.
fn weighted<'snap>(
    sites: &Sites<'snap>,
    point: f64,
    skip: Option<&RouteCandidate>,
    weight: impl Fn(&RouteCandidate) -> f64,
) -> Option<Site<'snap>> {
    let eligible = || {
        sites
            .iter()
            .filter(|(candidate, ..)| skip.is_none_or(|skip| !std::ptr::eq(*candidate, skip)))
    };
    let mut target = point * eligible().map(|(candidate, ..)| weight(candidate)).sum::<f64>();
    let mut last = None;
    for site in eligible() {
        last = Some(site);
        target -= weight(site.0);
        if target < 0.0 {
            return Some(site);
        }
    }
    last
}

/// Salts that make a request's two picks, and the move between them, independent.
const SALTS: (u64, u64, u64) = (0x9E37_79B9_7F4A_7C15, 0xC2B2_AE3D_27D4_EB4F, 0x1656_67B1_9E37_79F9);

/// A uniform value in [0, 1) from `turn` and `salt`, mixed so consecutive turns do not correlate.
fn unit(turn: usize, salt: u64) -> f64 {
    let mut mixed = u64::try_from(turn).unwrap_or(u64::MAX) ^ salt;
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    mixed ^= mixed >> 31;
    // The top 53 bits as a fraction, built from two exact halves.
    let bits = mixed >> 11;
    let high = u32::try_from(bits >> 21).unwrap_or(0);
    let low = u32::try_from(bits & 0x1F_FFFF).unwrap_or(0);
    (f64::from(high) * 2_f64.powi(21) + f64::from(low)) / 2_f64.powi(53)
}

/// A random starting turn, so replicas started together do not pick in step.
fn random_seed() -> usize {
    use std::hash::BuildHasher as _;
    let hashed = std::collections::hash_map::RandomState::new().hash_one(std::time::SystemTime::now());
    usize::try_from(hashed).unwrap_or_else(|_| usize::try_from(hashed >> 32).unwrap_or(0))
}

/// Log once when a selection tier exceeds the fixed request window.
fn warn_past_max_sites() {
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
        tracing::warn!(
            max = MAX_SITES,
            "grid_site_route: more eligible sites than one request weighs; later candidates are skipped"
        );
    });
}

/// Whether a candidate in this admission state accepts a new request.
fn is_admitted_for_new_request(state: AdmissionState) -> bool {
    matches!(state, AdmissionState::NewAndExisting)
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::min_ident_chars,
    clippy::type_complexity,
    clippy::arithmetic_side_effects,
    clippy::float_arithmetic,
    reason = "tests"
)]
pub(crate) mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::{
        descriptor::{CandidateConfig, validate_candidates},
        snapshot::{Inputs, Learned},
    };

    /// Fixed wall-clock instant used by routing tests.
    const TEST_NOW_MS: i64 = 1_000;

    /// The pick for `kind` and `name` over `candidates` in their given order.
    fn front(candidates: Vec<RouteCandidate>, kind: CapabilityKind, name: &str) -> Option<String> {
        let snapshot = RouteSnapshot::from_static(candidates, Arc::from("east"));
        select_spread(&snapshot, kind, name, 0, |_| true, &KeepAll).map(|pick| pick.candidate.cluster.to_string())
    }

    /// A validated one-candidate list for `model` at `site`/`cluster`.
    fn one(model: &str, site: &str, cluster: &str, admission: AdmissionState) -> Vec<RouteCandidate> {
        let mut candidates = validate_candidates(vec![CandidateConfig {
            expires_at_ms: None,
            admission: AdmissionState::default(),
            cluster: cluster.to_owned(),
            credential: None,
            fresh: true,
            kind: CapabilityKind::InferenceModel,
            name: model.to_owned(),
            publishes_load: true,
            selection_group: 0,
            site: site.to_owned(),
            stable_id: None,
            weight: None,
        }])
        .unwrap();
        candidates[0].admission_state = admission;
        candidates
    }

    #[test]
    fn selection_groups_hold_fallback_until_preferred_cannot_accept_new_work() {
        let mut preferred = one("llama", "east", "pool-east", AdmissionState::NewAndExisting);
        let mut fallback = one("llama", "west", "pool-west", AdmissionState::NewAndExisting);
        preferred[0].selection_group = 0;
        fallback[0].selection_group = 1;

        assert_eq!(
            front(
                vec![fallback.pop().unwrap(), preferred.pop().unwrap()],
                CapabilityKind::InferenceModel,
                "llama",
            ),
            Some("pool-east".to_owned()),
            "fallback load ordering must not bypass the preferred group"
        );

        let existing_only_preferred = one("llama", "east", "pool-east", AdmissionState::ExistingOnly);
        let mut fallback_after_preferred = one("llama", "west", "pool-west", AdmissionState::NewAndExisting);
        fallback_after_preferred[0].selection_group = 1;
        assert_eq!(
            front(
                vec![
                    existing_only_preferred.into_iter().next().unwrap(),
                    fallback_after_preferred.pop().unwrap(),
                ],
                CapabilityKind::InferenceModel,
                "llama",
            ),
            Some("pool-west".to_owned()),
            "new work may use the fallback only after the preferred group no longer admits it"
        );
    }

    #[test]
    fn selection_groups_skip_a_demoted_preferred_candidate_for_a_healthy_fallback() {
        let mut preferred = one("llama", "east", "pool-east", AdmissionState::NewAndExisting);
        let mut fallback = one("llama", "west", "pool-west", AdmissionState::NewAndExisting);
        preferred[0].selection_group = 0;
        fallback[0].selection_group = 1;
        let mut snapshot = RouteSnapshot::from_static(
            vec![preferred.pop().unwrap(), fallback.pop().unwrap()],
            Arc::from("east"),
        );
        snapshot.scores[0] = f64::NAN;

        let selected = select_spread(
            &snapshot,
            CapabilityKind::InferenceModel,
            "llama",
            0,
            |_| true,
            &KeepAll,
        )
        .expect("healthy fallback is selected");

        assert_eq!(selected.candidate.cluster.as_ref(), "pool-west");
    }

    /// A filter over `snapshot` with affinity at `settings`.
    fn filter(snapshot: RouteSnapshot, settings: AffinitySettings) -> GridSiteRouteFilter {
        let affinity = PrefixAffinity::default();
        affinity.settings.store(Arc::new(settings));
        GridSiteRouteFilter {
            snapshot: Arc::new(ArcSwap::from_pointee(snapshot)),
            health: Arc::default(),
            clusters: None,
            model_header: http::header::HeaderName::from_static("x-model"),
            sovereignty: None,
            affinity: Arc::new(affinity),
            turn: AtomicUsize::new(0),
        }
    }

    /// `llama` at each `(site, queue, admission)`, ordered least-loaded first as the snapshot is.
    fn queued(sites: &[(&str, f64, AdmissionState)]) -> RouteSnapshot {
        let mut sorted = sites.to_vec();
        sorted.sort_by(|left, right| left.1.total_cmp(&right.1));
        let candidates = sorted
            .iter()
            .flat_map(|(site, _, admission)| one("llama", site, &format!("pool-{site}"), *admission))
            .collect();
        let mut snapshot = RouteSnapshot::from_static(candidates, Arc::from("a"));
        snapshot.scores = sorted.iter().map(|(_, queue, _)| *queue).collect();
        snapshot
    }

    /// Affinity on, with no exploration so outcomes are deterministic.
    fn steady() -> AffinitySettings {
        AffinitySettings {
            exploration: 0.0,
            ..AffinitySettings::default()
        }
    }

    /// The site `filter` picks for a request whose prompt site `a` holds, as 40 keys.
    fn pick_for_a_prompt(filter: &GridSiteRouteFilter) -> Option<String> {
        let keys = PrefixKeys::from_keys((0..40).collect());
        filter.affinity.index.confirm(&keys, &Arc::from("pool-a"));
        let snapshot = filter.snapshot.load();
        filter
            .choose(
                &snapshot,
                "llama",
                Scope {
                    keys: Some(&keys),
                    fence: None,
                },
                None,
            )
            .ok()
            .map(|pick| pick.candidate.site.to_string())
    }

    const OPEN: AdmissionState = AdmissionState::NewAndExisting;

    /// A `llama` snapshot with room only at the listed positions.
    fn selection_window_snapshot(count: usize, room: &[usize]) -> RouteSnapshot {
        let mut candidates = Vec::with_capacity(count);
        for index in 0..count {
            let site = format!("site-{index}");
            let cluster = format!("pool-{index}");
            let mut candidate = one("llama", &site, &cluster, OPEN)
                .pop()
                .unwrap_or_else(|| std::process::abort());
            let has_room = room.contains(&index);
            candidate.rho = Some(if has_room { 0.5 } else { 1.0 });
            candidate.backlog = Some(!has_room);
            candidate.full = Some(!has_room);
            candidates.push(candidate);
        }
        RouteSnapshot::from_static(candidates, Arc::from("hub"))
    }

    /// A production-ranked snapshot with 64 full candidates before one candidate with room.
    fn full_sites_before_room_snapshot() -> RouteSnapshot {
        let store = grid_signals::LoadStore::new(Duration::from_secs(60));
        let mut candidates = Vec::with_capacity(65);
        for index in 0..65 {
            let site = format!("site-{index}");
            let cluster = format!("pool-{index}");
            candidates.extend(one("llama", &site, &cluster, OPEN));
            publish_running(&store, &site, &cluster, 100.0, 1_000);
        }
        let availability = AvailabilitySettings {
            smoothing: 1.0,
            ceiling_floor: 1.0,
            full_after_ms: 0,
            room_after_ms: 0,
            ..AvailabilitySettings::default()
        };
        let mut learned = Learned::default();
        let mut inputs = Inputs {
            signals: &store,
            now_ms: 1_000,
            window_ms: 1_500,
            horizon_ms: 1_500,
            availability: &availability,
            learned: &mut learned,
        };
        RouteSnapshot::from_store(candidates.clone(), Arc::from("hub"), &mut inputs);
        for index in 0..65 {
            let site = format!("site-{index}");
            let cluster = format!("pool-{index}");
            let held = if index < 64 { 10.0 } else { 0.0 };
            let running = if index < 64 { 100.0 } else { 50.0 };
            publish_running(&store, &site, &cluster, running, 2_000);
            if held > 0.0 {
                let labels = format!(r#"grid_site="{site}",grid_provider="{cluster}""#);
                store.ingest_at(
                    &format!("llm_d_epp_flow_control_queue_size{{{labels}}} {held} 2000"),
                    2_000,
                    2_000,
                    &site,
                );
            }
        }
        inputs.now_ms = 2_000;
        RouteSnapshot::from_store(candidates.clone(), Arc::from("hub"), &mut inputs);
        for index in 0..65 {
            if index < 64 {
                let site = format!("site-{index}");
                let cluster = format!("pool-{index}");
                publish_running(&store, &site, &cluster, 100.0, 4_000);
                let labels = format!(r#"grid_site="{site}",grid_provider="{cluster}""#);
                store.ingest_at(
                    &format!("llm_d_epp_flow_control_queue_size{{{labels}}} 10 4000"),
                    4_000,
                    4_000,
                    &site,
                );
            } else {
                publish_running(&store, "site-64", "pool-64", 50.0, 4_000);
            }
        }
        inputs.now_ms = 4_000;
        RouteSnapshot::from_store(candidates, Arc::from("hub"), &mut inputs)
    }

    /// The selected site for `turn` in a `llama` snapshot.
    fn selected_site(snapshot: &RouteSnapshot, turn: usize, routable: impl Fn(&RouteCandidate) -> bool) -> String {
        select_spread(
            snapshot,
            CapabilityKind::InferenceModel,
            "llama",
            turn,
            routable,
            &KeepAll,
        )
        .map_or_else(|| std::process::abort(), |pick| pick.candidate.site.to_string())
    }

    #[test]
    fn a_conversation_stays_on_the_site_holding_its_prompt() {
        let filter = filter(queued(&[("a", 0.1, OPEN), ("b", 0.0, OPEN)]), steady());
        assert_eq!(
            pick_for_a_prompt(&filter).as_deref(),
            Some("a"),
            "b is lighter but holds nothing"
        );
    }

    #[test]
    fn prefix_affinity_distinguishes_backend_clusters_at_the_same_site() {
        let candidates = one("llama", "local", "provider-a", OPEN)
            .into_iter()
            .chain(one("llama", "local", "provider-b", OPEN))
            .collect();
        let mut snapshot = RouteSnapshot::from_static(candidates, Arc::from("local"));
        snapshot.scores = vec![0.0, 0.0];
        let filter = filter(snapshot, steady());
        let keys = PrefixKeys::from_keys((0..4).collect());
        filter.affinity.index.confirm(&keys, &Arc::from("provider-a"));

        let live_snapshot = filter.snapshot.load();
        let picked = filter
            .choose(
                &live_snapshot,
                "llama",
                Scope {
                    keys: Some(&keys),
                    fence: None,
                },
                None,
            )
            .expect("a sticky candidate is available");

        assert_eq!(&*picked.candidate.site, "local");
        assert_eq!(&*picked.candidate.cluster, "provider-a");
    }

    #[test]
    fn a_much_deeper_queue_gives_way_to_the_lighter_site() {
        // 40 keys save 0.256s of prefill, 0.128 of a queued request at 2s each.
        let filter = filter(queued(&[("a", 1.0, OPEN), ("b", 0.0, OPEN)]), steady());
        assert_eq!(pick_for_a_prompt(&filter).as_deref(), Some("b"));
    }

    #[test]
    fn zero_queue_cost_keeps_affinity_but_not_excluded_sites() {
        let settings = AffinitySettings {
            queued_request_seconds: 0.0,
            ..steady()
        };
        let sticky = filter(queued(&[("a", 1.0, OPEN), ("b", 0.0, OPEN)]), settings.clone());
        assert_eq!(
            pick_for_a_prompt(&sticky).as_deref(),
            Some("a"),
            "a deeper queue does not reopen the match"
        );
        let excluded = filter(
            queued(&[("a", 1.0, AdmissionState::Excluded), ("b", 0.0, OPEN)]),
            settings,
        );
        assert_eq!(
            pick_for_a_prompt(&excluded).as_deref(),
            Some("b"),
            "affinity cannot restore an excluded site"
        );
    }

    #[test]
    fn a_site_that_admits_nothing_never_takes_its_conversations() {
        let filter = filter(
            queued(&[("a", 0.0, AdmissionState::Excluded), ("b", 0.5, OPEN), ("c", 0.6, OPEN)]),
            steady(),
        );
        assert_eq!(pick_for_a_prompt(&filter).as_deref(), Some("b"));
    }

    #[test]
    fn a_snapshot_edited_before_publication_does_not_skip_chat_affinity() -> Result<(), FilterError> {
        for reclaim in [false, true] {
            let mut snapshot = queued(&[("a", 0.0, OPEN), ("a", 0.0, OPEN)]);
            if reclaim {
                let shared = Arc::new(snapshot);
                assert!(shared.is_single_cluster(), "the first publication has one destination");
                snapshot = Arc::into_inner(shared).ok_or("the filter must not own the snapshot")?;
            }
            snapshot.candidates.last_mut().ok_or("second candidate")?.cluster = Arc::from("pool-b");
            assert!(
                !Arc::new(snapshot).is_single_cluster(),
                "the published inventory now has two destinations"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_single_cluster_skips_chat_keys_for_every_model_and_body_size() -> Result<(), FilterError> {
        let candidates = one("llama", "a", "pool-a", OPEN)
            .into_iter()
            .chain(one("other", "a", "pool-a", OPEN))
            .collect();
        let filter = filter(RouteSnapshot::from_static(candidates, Arc::from("a")), steady());
        let request = state_request(http::Method::POST, "/v1/chat/completions/", true);
        for size in [4096, INLINE_BODY + 1] {
            let original = chat_prompt(size);
            let mut body = Some(original.clone());
            let mut ctx = context(&request);
            assert!(matches!(
                filter.on_request_body(&mut ctx, &mut body, false).await?,
                FilterAction::Continue
            ));
            assert!(
                ctx.get_filter_state::<RouteState>().is_none(),
                "wait for the final chunk"
            );
            assert!(matches!(
                filter.on_request_body(&mut ctx, &mut body, true).await?,
                FilterAction::Continue
            ));
            assert_eq!(body.as_ref(), Some(&original), "forward the original body");
            assert!(
                ctx.get_filter_state::<RouteState>()
                    .is_some_and(|state| state.keys.is_none()),
                "no prompt work is needed for a single backend"
            );
            ctx.buffered_request_body = body;
            assert!(matches!(filter.on_request(&mut ctx).await?, FilterAction::Continue));
            assert_eq!(ctx.cluster.as_deref(), Some("pool-a"), "route to the only backend");
            assert!(!filter.affinity.index.has_history(), "no index gets allocated");
        }
        Ok(())
    }

    #[tokio::test]
    async fn expanding_the_inventory_after_pre_read_recovers_the_prompt() -> Result<(), FilterError> {
        let request = state_request(http::Method::POST, "/v1/chat/completions", true);
        for size in [4096, INLINE_BODY + 1] {
            let filter = filter(queued(&[("a", 0.0, OPEN)]), steady());
            let mut ctx = context(&request);
            let mut body = Some(chat_prompt(size));
            assert!(matches!(
                filter.on_request_body(&mut ctx, &mut body, true).await?,
                FilterAction::Continue
            ));
            let keys = prefix::prefix_keys(Api::ChatCompletions, body.as_deref().ok_or("body")?)
                .ok_or("a cacheable prompt")?
                .for_model("llama");
            ctx.buffered_request_body = body;
            filter
                .snapshot
                .store(Arc::new(queued(&[("a", 0.0, OPEN), ("b", 0.01, OPEN)])));
            filter.affinity.index.confirm(&keys, &Arc::from("pool-b"));
            assert!(matches!(filter.on_request(&mut ctx).await?, FilterAction::Continue));
            assert_eq!(
                ctx.cluster.as_deref(),
                Some("pool-b"),
                "the newly available sticky site wins"
            );
            assert_eq!(
                ctx.buffered_request_body,
                Some(chat_prompt(size)),
                "the buffer survives keying"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_lone_admitted_cluster_keeps_its_history_across_reloads() -> Result<(), FilterError> {
        let filter = filter(
            queued(&[("a", 0.0, OPEN), ("b", 0.0, AdmissionState::ExistingOnly)]),
            steady(),
        );
        let request = state_request(http::Method::POST, "/v1/chat/completions", true);
        let prompt = chat_prompt(4096);
        let keys = prefix::prefix_keys(Api::ChatCompletions, &prompt)
            .ok_or("a cacheable prompt")?
            .for_model("llama");
        for status in [http::StatusCode::OK, http::StatusCode::SERVICE_UNAVAILABLE] {
            let mut response = praxis_filter::Response {
                headers: http::HeaderMap::new(),
                status,
            };
            let mut ctx = context(&request);
            let mut body = Some(prompt.clone());
            assert!(matches!(
                filter.on_request_body(&mut ctx, &mut body, true).await?,
                FilterAction::Continue
            ));
            assert!(matches!(filter.on_request(&mut ctx).await?, FilterAction::Continue));
            assert_eq!(
                ctx.cluster.as_deref(),
                Some("pool-a"),
                "the draining peer takes no new work"
            );
            ctx.upstream_reached = true;
            ctx.response_header = Some(&mut response);
            assert!(matches!(filter.on_response(&mut ctx).await?, FilterAction::Continue));
            let expected = if status.is_success() { keys.as_slice().len() } else { 0 };
            assert_eq!(
                filter.affinity.index.depths(&keys, ["pool-a"]),
                [expected],
                "settle {status}"
            );
            filter.snapshot.store(Arc::new(queued(&[("a", 0.0, OPEN)])));
        }
        Ok(())
    }

    #[test]
    fn affinity_off_routes_on_load_alone() {
        let off = AffinitySettings {
            enabled: false,
            ..steady()
        };
        let filter = filter(queued(&[("a", 0.1, OPEN), ("b", 0.0, OPEN)]), off);
        assert_eq!(pick_for_a_prompt(&filter).as_deref(), Some("b"));
        let mut body = Some(Bytes::from_static(br#"{"messages":[{"role":"user","content":"hi"}]}"#));
        assert!(
            read_body("/v1/chat/completions", &mut body, false, None).keys.is_none(),
            "no prompt is read"
        );
    }

    /// `site`, at the cluster named `cluster` when given.
    fn holder(site: &str, cluster: Option<&str>) -> Holder {
        Holder {
            site: Arc::from(site),
            mark: cluster.map(pin::cluster_mark),
        }
    }

    /// Two inference providers at `local`, with the stored-state owner first.
    fn same_site_two_pool_filter(owner: AdmissionState, other: AdmissionState) -> GridSiteRouteFilter {
        let candidates = one("llama", "local", "pool-a", owner)
            .into_iter()
            .chain(one("llama", "local", "pool-b", other))
            .collect();
        let mut snapshot = RouteSnapshot::from_static(candidates, Arc::from("local"));
        snapshot.scores = vec![0.0, 0.0];
        filter(snapshot, AffinitySettings::default())
    }

    /// A request to an API endpoint that names stored state.
    fn state_request(method: http::Method, uri: &str, include_model: bool) -> praxis_filter::Request {
        praxis_filter::Request {
            headers: include_model
                .then_some((
                    http::header::HeaderName::from_static("x-model"),
                    http::HeaderValue::from_static("llama"),
                ))
                .into_iter()
                .collect(),
            method,
            uri: uri.parse().expect("the test URI is valid"),
        }
    }

    #[tokio::test]
    async fn a_tagged_response_continues_on_its_existing_only_owner() {
        let filter = same_site_two_pool_filter(AdmissionState::ExistingOnly, OPEN);
        let response_id = format!("resp_{}response-1", pin::tag("local", "pool-a", None));
        let request = state_request(http::Method::POST, "/v1/responses", true);
        let mut ctx = context(&request);
        let mut body = Some(Bytes::from(
            format!(r#"{{"model":"llama","input":"continue","previous_response_id":"{response_id}"}}"#).into_bytes(),
        ));

        let body_action = filter
            .on_request_body(&mut ctx, &mut body, true)
            .await
            .expect("reads the tagged Responses owner");
        assert!(matches!(body_action, FilterAction::Continue), "the body is accepted");
        let action = filter.on_request(&mut ctx).await.expect("routes the continuation");

        assert!(
            refusal(&action).is_none(),
            "the stored response remains available during drain"
        );
        assert_eq!(ctx.cluster.as_deref(), Some("pool-a"), "state never moves to pool-b");
        assert_eq!(
            body.as_deref(),
            Some(br#"{"model":"llama","input":"continue","previous_response_id":"resp_response-1"}"#.as_slice()),
            "the Grid tag is removed before forwarding to the owner"
        );
    }

    #[tokio::test]
    async fn a_tagged_conversation_read_continues_on_its_existing_only_owner() {
        let filter = same_site_two_pool_filter(AdmissionState::ExistingOnly, OPEN);
        let conversation_id = format!("conv_{}conversation-1", pin::tag("local", "pool-a", None));
        let request = state_request(
            http::Method::GET,
            &format!("/v1/conversations/{conversation_id}"),
            false,
        );
        let mut ctx = context(&request);

        let action = filter.on_request(&mut ctx).await.expect("routes the conversation read");

        assert!(
            refusal(&action).is_none(),
            "the stored conversation remains available during drain"
        );
        assert_eq!(ctx.cluster.as_deref(), Some("pool-a"), "state never moves to pool-b");
        assert_eq!(
            ctx.rewritten_path.as_deref(),
            Some("/v1/conversations/conv_conversation-1")
        );
    }

    #[tokio::test]
    async fn a_new_conversation_skips_existing_only_providers() {
        let filter = same_site_two_pool_filter(AdmissionState::ExistingOnly, OPEN);
        let request = state_request(http::Method::POST, "/v1/conversations", false);
        let mut ctx = context(&request);

        let action = filter.on_request(&mut ctx).await.expect("routes new conversation work");

        assert!(refusal(&action).is_none(), "pool-b accepts new work");
        assert_eq!(ctx.cluster.as_deref(), Some("pool-b"), "pool-a remains ExistingOnly");

        let no_new_work_filter = same_site_two_pool_filter(AdmissionState::ExistingOnly, AdmissionState::Excluded);
        let mut no_new_work_ctx = context(&request);
        let no_new_work_action = no_new_work_filter
            .on_request(&mut no_new_work_ctx)
            .await
            .expect("answers when no provider accepts new work");

        assert_eq!(refusal(&no_new_work_action).map(|(status, _)| status), Some(503));
        assert!(no_new_work_ctx.cluster.is_none(), "new work does not use pool-a");
    }

    #[tokio::test]
    async fn a_missing_conversation_owner_keeps_the_not_found_response() {
        let filter = same_site_two_pool_filter(AdmissionState::ExistingOnly, OPEN);
        let conversation_id = format!("conv_{}conversation-1", pin::tag("local", "pool-gone", None));
        let request = state_request(
            http::Method::GET,
            &format!("/v1/conversations/{conversation_id}"),
            false,
        );
        let mut ctx = context(&request);

        let action = filter.on_request(&mut ctx).await.expect("answers a missing owner");

        assert_eq!(refusal(&action).map(|(status, _)| status), Some(404));
        assert!(
            ctx.cluster.is_none(),
            "a missing owner cannot fall back to another candidate"
        );
    }

    #[tokio::test]
    async fn a_malformed_conversation_tag_remains_not_found() {
        let filter = same_site_two_pool_filter(AdmissionState::ExistingOnly, OPEN);
        let request = state_request(
            http::Method::GET,
            "/v1/conversations/conv_local.not-a-mark..conversation-1",
            false,
        );
        let mut ctx = context(&request);

        let action = filter.on_request(&mut ctx).await.expect("rejects a malformed tag");

        assert_eq!(refusal(&action).map(|(status, _)| status), Some(404));
        assert!(ctx.cluster.is_none(), "a malformed tag cannot select a candidate");
    }

    #[test]
    fn pinned_target_admission_distinguishes_established_state_from_new_placement() {
        for (admission, cluster, admitted) in [
            (OPEN, None, true),
            (OPEN, Some("pool-a"), true),
            (AdmissionState::ExistingOnly, None, false),
            (AdmissionState::ExistingOnly, Some("pool-a"), true),
            (AdmissionState::Excluded, None, false),
            (AdmissionState::Excluded, Some("pool-a"), false),
        ] {
            let snapshot = RouteSnapshot::from_static(one("llama", "local", "pool-a", admission), Arc::from("local"));
            let holder = holder("local", cluster);
            let target = pinned_target(&snapshot, Some(&holder), Some("llama"), TEST_NOW_MS);
            assert_eq!(
                matches!(target, Target::Found(_)),
                admitted,
                "admission {admission:?}, cluster {cluster:?}"
            );
            if !admitted {
                assert!(
                    matches!(target, Target::Unavailable),
                    "the owner is present but unavailable"
                );
            }
        }
    }

    #[tokio::test]
    async fn an_existing_only_owner_does_not_bypass_active_model_shedding() {
        let candidates = one("llama", "local", "pool-a", AdmissionState::ExistingOnly)
            .into_iter()
            .chain(one("llama", "local", "pool-b", OPEN))
            .collect();
        let mut snapshot = RouteSnapshot::from_static(candidates, Arc::from("local"));
        snapshot.shedding.insert(Arc::from("llama"));
        assert!(
            snapshot.is_shedding("llama", TEST_NOW_MS),
            "the model's shedding gate is active"
        );
        let filter = filter(snapshot, AffinitySettings::default());
        let conversation_id = format!("conv_{}conversation-1", pin::tag("local", "pool-a", None));
        let request = state_request(http::Method::GET, &format!("/v1/conversations/{conversation_id}"), true);
        let mut ctx = context(&request);

        let action = filter
            .on_request(&mut ctx)
            .await
            .expect("checks model shedding before routing the owner");

        assert_eq!(refusal(&action).map(|(status, _)| status), Some(429));
        assert!(
            ctx.cluster.is_none(),
            "no owner is selected while the model is shedding"
        );
        assert!(ctx.upstream.is_none(), "no upstream is contacted");
    }

    #[test]
    fn a_pinned_site_that_left_is_gone_and_one_that_admits_nothing_is_unavailable() {
        let snapshot = queued(&[("a", 0.0, OPEN), ("b", 0.0, AdmissionState::Excluded)]);
        assert!(matches!(
            pinned_target(&snapshot, Some(&holder("a", Some("pool-a"))), Some("llama"), TEST_NOW_MS),
            Target::Found(candidate) if &*candidate.site == "a"
        ));
        assert!(matches!(
            pinned_target(
                &snapshot,
                Some(&holder("b", Some("pool-b"))),
                Some("llama"),
                TEST_NOW_MS
            ),
            Target::Unavailable
        ));
        assert!(matches!(
            pinned_target(&snapshot, Some(&holder("gone", None)), None, TEST_NOW_MS),
            Target::Gone
        ));
        assert!(matches!(
            pinned_target(
                &snapshot,
                Some(&holder("a", Some("pool-a"))),
                Some("granite"),
                TEST_NOW_MS
            ),
            Target::Gone
        ));
        assert!(
            matches!(
                pinned_target(&snapshot, Some(&holder("a", Some("pool-left"))), None, TEST_NOW_MS),
                Target::Gone
            ),
            "the cluster that stored it left, though the site did not"
        );
    }

    #[test]
    fn existing_sessions_keep_an_eligible_fallback_binding_without_being_pulled_back() {
        let mut preferred = one("llama", "east", "pool-east", AdmissionState::NewAndExisting);
        let mut fallback = one("llama", "west", "pool-west", AdmissionState::ExistingOnly);
        preferred[0].selection_group = 0;
        fallback[0].selection_group = 1;
        let bound =
            RouteSnapshot::from_static([preferred, fallback].into_iter().flatten().collect(), Arc::from("east"));
        let fallback_holder = holder("west", Some("pool-west"));

        assert!(matches!(
            pinned_target(&bound, Some(&fallback_holder), Some("llama"), TEST_NOW_MS),
            Target::Found(candidate) if &*candidate.cluster == "pool-west"
        ));

        let policy_loss = RouteSnapshot::from_static(
            one("llama", "east", "pool-east", AdmissionState::NewAndExisting),
            Arc::from("east"),
        );
        assert!(matches!(
            pinned_target(&policy_loss, Some(&fallback_holder), Some("llama"), TEST_NOW_MS),
            Target::Gone
        ));
    }

    #[test]
    fn discovered_candidates_stop_routing_before_expiry_with_clock_skew_margin() {
        let mut candidates = one("llama", "a", "pool-a", AdmissionState::NewAndExisting);
        let now_ms = grid_signals::now_ms();
        if let Some(candidate) = candidates.first_mut() {
            candidate.expires_at_ms = Some(u64::try_from(now_ms.saturating_add(300_000)).unwrap_or(u64::MAX));
        }
        let snapshot = RouteSnapshot::from_static(candidates, Arc::from("a"));
        let routable_before = |candidate: &RouteCandidate| !candidate.expired_at(now_ms.saturating_add(269_999));
        let routable_after = |candidate: &RouteCandidate| !candidate.expired_at(now_ms.saturating_add(270_000));

        assert!(
            select_spread(
                &snapshot,
                CapabilityKind::InferenceModel,
                "llama",
                0,
                routable_before,
                &KeepAll,
            )
            .is_some(),
            "the route remains active before the skew-adjusted deadline"
        );
        assert!(
            select_spread(
                &snapshot,
                CapabilityKind::InferenceModel,
                "llama",
                0,
                routable_after,
                &KeepAll,
            )
            .is_none(),
            "the route is withdrawn at the deadline minus the 30-second skew margin"
        );
        assert!(matches!(
            pinned_target(
                &snapshot,
                Some(&holder("a", Some("pool-a"))),
                Some("llama"),
                now_ms.saturating_add(270_000)
            ),
            Target::Gone
        ));
    }

    #[test]
    fn a_pin_without_a_model_reaches_the_cluster_that_stored_it() {
        let mut candidates = validate_candidates(
            [("llama", "pool-llama"), ("granite", "pool-granite")]
                .into_iter()
                .map(|(name, cluster)| CandidateConfig {
                    expires_at_ms: None,
                    stable_id: None,
                    cluster: cluster.to_owned(),
                    credential: None,
                    admission: AdmissionState::default(),
                    fresh: true,
                    kind: CapabilityKind::InferenceModel,
                    name: name.to_owned(),
                    publishes_load: true,
                    selection_group: 0,
                    site: "a".to_owned(),
                    weight: None,
                })
                .collect(),
        )
        .unwrap();
        for candidate in &mut candidates {
            candidate.admission_state = OPEN;
        }
        let snapshot = RouteSnapshot::from_static(candidates, Arc::from("a"));
        let stored = holder("a", Some("pool-granite"));
        assert!(matches!(
            pinned_target(&snapshot, Some(&stored), None, TEST_NOW_MS),
            Target::Found(candidate) if &*candidate.cluster == "pool-granite"
        ));
    }
    /// Three tied candidates for `m`, at sites a, b and d.
    fn three() -> Vec<RouteCandidate> {
        ["a", "b", "d"]
            .iter()
            .flat_map(|site| one("m", site, &format!("pool-{site}"), AdmissionState::NewAndExisting))
            .collect()
    }

    fn pick(snapshot: &RouteSnapshot, turn: usize) -> String {
        select_spread(snapshot, CapabilityKind::InferenceModel, "m", turn, |_| true, &KeepAll)
            .map(|chosen| chosen.candidate.cluster.to_string())
            .unwrap()
    }

    #[test]
    fn tied_candidates_split_evenly() {
        let snapshot = RouteSnapshot::from_static(three(), Arc::from("hub"));
        let picks: Vec<String> = (0..3_000).map(|turn| pick(&snapshot, turn)).collect();
        for cluster in ["pool-a", "pool-b", "pool-d"] {
            let taken = picks.iter().filter(|p| *p == cluster).count();
            assert!((850..=1_150).contains(&taken), "{cluster} took {taken} of 3000");
        }
    }

    /// The documented filter block, as praxis hands it to the factory.
    fn documented_example() -> serde_yaml::Value {
        let yaml = include_str!("../../../../../examples/gateway/grid-site-route.yaml");
        let filters: Vec<serde_yaml::Value> = serde_yaml::from_str(yaml).expect("the example is a filter list");
        // The example also carries the load_balancer block that follows selection.
        filters
            .into_iter()
            .find(|filter| filter.get("filter").and_then(serde_yaml::Value::as_str) == Some("grid_site_route"))
            .expect("the example has a grid_site_route block")
    }

    #[test]
    fn the_documented_example_loads_with_shedding_on() {
        let cfg: GridSiteRouteConfig =
            parse_filter_config("grid_site_route", &documented_example()).expect("the example parses");
        cfg.availability
            .validate()
            .expect("the example's availability block validates");
        cfg.prefix_affinity
            .validate()
            .expect("the example's affinity block validates");
        assert!(cfg.availability.shedding, "the example shows shedding switched on");
        assert_eq!(
            cfg.availability,
            AvailabilitySettings {
                shedding: true,
                ..AvailabilitySettings::default()
            },
            "the rest is the defaults"
        );
        assert_eq!(cfg.prefix_affinity, AffinitySettings::default());
        assert_eq!(cfg.model_header, "X-Gateway-Model-Name");
    }

    #[test]
    fn the_filter_caps_no_request_body_itself() {
        let filter = build_tuned_filter("{}", &Tuning::default()).expect("an empty block builds");
        assert_eq!(
            filter.request_body_mode(),
            BodyMode::StreamBuffer { max_bytes: None },
            "praxis's body_limits clamp the buffer, not the filter"
        );
    }

    #[test]
    fn building_the_filter_sets_its_tuning_and_refuses_a_bad_value() {
        let tuning = Arc::new(Tuning::default());
        let build = |config: &serde_yaml::Value| {
            GridSiteRouteFilter::from_config(
                config,
                Arc::new(ArcSwap::from_pointee(RouteSnapshot::from_static(
                    Vec::new(),
                    Arc::from("hub"),
                ))),
                Arc::default(),
                Arc::default(),
                &tuning,
            )
        };
        assert!(build(&documented_example()).is_ok(), "the example builds");
        assert_eq!(tuning.generation(), 1);
        assert!(tuning.availability().shedding, "the block's availability is the tuning");

        let bad: serde_yaml::Value = serde_yaml::from_str("availability: {full_after_ms: -1}").expect("yaml");
        let error = build(&bad).err().expect("a value out of range is refused");
        assert!(error.to_string().contains("full_after_ms"), "{error}");
        assert_eq!(tuning.generation(), 1, "a refused block sets nothing");

        let missing: serde_yaml::Value =
            serde_yaml::from_str("prefix_affinity: {tag_key_path: /nonexistent/grid-tag-key}").expect("yaml");
        let refused = build(&missing)
            .err()
            .expect("a tag key that does not load is refused here, not at every reload");
        assert!(refused.to_string().contains("tag key"), "{refused}");
        assert_eq!(tuning.generation(), 1, "a refused block sets nothing");
    }

    #[test]
    fn a_sovereignty_header_is_optional_and_validated_like_the_model_header() {
        let parse = |yaml: &str| {
            let config: serde_yaml::Value = serde_yaml::from_str(yaml).expect("yaml");
            GridSiteRouteFilter::from_config(
                &config,
                Arc::new(ArcSwap::from_pointee(RouteSnapshot::from_static(
                    Vec::new(),
                    Arc::from("hub"),
                ))),
                Arc::default(),
                Arc::default(),
                &Tuning::default(),
            )
        };
        parse("{}").expect("no fence by default");
        parse("sovereignty: {header: x-grid-sovereignty-zone}").expect("a fence header loads");
        let error = parse("sovereignty: {header: x-praxis-zone}")
            .err()
            .expect("a reserved prefix is refused");
        assert!(error.to_string().contains("sovereignty.header"), "{error}");

        let mode = |yaml: &str| {
            let config: serde_yaml::Value = serde_yaml::from_str(yaml).expect("yaml");
            parse_filter_config::<GridSiteRouteConfig>("grid_site_route", &config)
                .map(|cfg| cfg.sovereignty.map(|fence| fence.mode))
                .map_err(|refused| refused.to_string())
        };
        assert_eq!(
            mode("sovereignty: {header: x-zone}"),
            Ok(Some(FenceMode::Enforce)),
            "enforcing by default"
        );
        assert_eq!(
            mode("sovereignty: {header: x-zone, mode: audit}"),
            Ok(Some(FenceMode::Audit))
        );
        assert!(
            mode("sovereignty: {header: x-zone, mode: off}").is_err(),
            "mode is a closed set"
        );
        assert!(mode("sovereignty: {mode: audit}").is_err(), "a mode needs a header");
        assert!(
            mode("sovereignty: {header: x-zone, enabled: false}").is_err(),
            "no second switch"
        );
    }

    /// Invalid cache limits are rejected atomically without changing previously applied plugin tuning.
    #[test]
    fn cache_settings_are_validated_before_plugin_tuning_changes() {
        let tuning = Tuning::default();
        let build = |yaml: &str| build_tuned_filter(yaml, &tuning);
        let _filter = build("prefix_affinity: {capacity: 2048, ttl_secs: 120}").expect("valid cache settings build");
        let applied = tuning.affinity();
        assert_eq!(applied.capacity.get(), 2048, "plugin capacity adopted");
        assert_eq!(applied.ttl_secs.get(), 120, "plugin ttl_secs adopted");
        for field in ["capacity", "ttl_secs"] {
            for value in ["0", "-1", "1.5", "null", "18446744073709551616"] {
                assert!(
                    build(&format!("prefix_affinity: {{{field}: {value}}}")).is_err(),
                    "{field}={value}"
                );
                assert_eq!(tuning.generation(), 1, "invalid settings cannot change the live tuning");
            }
        }
        let error = build("prefix_affinity: {ttl_secs: 18446744073709551615}")
            .err()
            .expect("unrepresentable lifetime");
        assert!(error.to_string().contains("ttl_secs"), "{error}");
        assert_eq!(tuning.generation(), 1, "invalid ttl_secs keeps tuning");
        assert_eq!(
            *tuning.affinity(),
            *applied,
            "rejections preserve every previously applied setting"
        );
    }

    #[test]
    fn a_declared_cluster_is_a_name_or_a_name_with_its_transport() {
        let cfg: GridSiteRouteConfig = serde_yaml::from_str(
            "clusters:\n  - site-a\n  - name: east\n    transport: tls\n    ca_path: /etc/ca.crt\n    sni: east.svc\n  - name: west\n    transport: plaintext\n",
        )
        .expect("a config carrying transports still loads");
        let declared = cfg.clusters.expect("declared");
        let names: Vec<&str> = declared.iter().map(DeclaredCluster::name).collect();
        assert_eq!(names, ["site-a", "east", "west"], "every declared cluster is routable");
        let unknown = serde_yaml::from_str::<GridSiteRouteConfig>("clusters:\n  - name: east\n    transport: quic\n")
            .expect_err("an unknown transport is rejected");
        assert!(unknown.to_string().contains("quic"), "{unknown}");
        assert!(
            serde_yaml::from_str::<GridSiteRouteConfig>("clusters:\n  - name: east\n    transport: tls\n    ca: /x\n")
                .is_err(),
            "an unknown key is rejected"
        );
    }

    #[test]
    fn a_candidate_with_no_peer_gateway_and_no_declared_cluster_has_no_route() {
        let mut candidates = one("llama", "site-d", "site-d", AdmissionState::NewAndExisting);
        candidates.extend(one("llama", "dagobah", "site-a", AdmissionState::NewAndExisting));
        let snapshot = RouteSnapshot::from_static(candidates, Arc::from("dagobah"));
        let declared: HashSet<Arc<str>> = HashSet::from([Arc::from("site-a")]);
        for turn in 0..4 {
            let picked = select_spread(
                &snapshot,
                CapabilityKind::InferenceModel,
                "llama",
                turn,
                |c| has_route(c, Some(&declared)),
                &KeepAll,
            )
            .expect("site-a is routable")
            .candidate;
            assert_eq!(
                &*picked.cluster, "site-a",
                "site-d is not a declared cluster, turn {turn}"
            );
        }
        assert!(
            snapshot.candidates.iter().all(|c| has_route(c, None)),
            "with no declared list, every cluster is assumed to exist"
        );
        let undeclared = one("llama", "site-d", "site-d", AdmissionState::NewAndExisting).remove(0);
        assert!(
            !has_route(&undeclared, Some(&declared)),
            "a cluster the config never declared is no route"
        );
    }

    /// Whether the pick at `turn` for `llama` over `snapshot` was a fallback.
    fn fallback(snapshot: &RouteSnapshot, turn: usize) -> Option<bool> {
        select_spread(
            snapshot,
            CapabilityKind::InferenceModel,
            "llama",
            turn,
            |_| true,
            &KeepAll,
        )
        .map(|pick| pick.fallback)
    }

    #[test]
    fn a_pick_is_a_fallback_only_when_no_healthy_site_is_left() {
        assert_eq!(fallback(&two_sites(Some(1.0), Some(5.0)), 0), Some(false));
        assert_eq!(fallback(&two_sites(Some(2.0), Some(2.0)), 1), Some(false));
        let alone = RouteSnapshot::from_static(
            one("llama", "east", "pool-a", AdmissionState::NewAndExisting),
            Arc::from("east"),
        );
        assert_eq!(fallback(&alone, 0), Some(false));
        let down = BTreeSet::from([Arc::from("pool-a"), Arc::from("pool-b")]);
        assert_eq!(fallback(&two_sites(Some(1.0), Some(5.0)).demote(&down), 0), Some(true));
        // One cluster left healthy is a routed pick, not a fallback.
        let one = BTreeSet::from([Arc::from("pool-a")]);
        assert_eq!(fallback(&two_sites(Some(1.0), Some(5.0)).demote(&one), 0), Some(false));
    }

    #[test]
    fn a_full_site_keeps_the_last_resort_from_a_site_that_publishes_no_load() {
        // East is full with work held but publishes no queue, so its score ties west's unmeasured one.
        let mut candidates = one("llama", "east", "pool-a", AdmissionState::NewAndExisting);
        candidates.extend(one("llama", "west", "pool-b", AdmissionState::NewAndExisting));
        for candidate in &mut candidates {
            if &*candidate.site == "east" {
                candidate.full = Some(true);
                candidate.backlog = Some(true);
            } else {
                candidate.publishes_load = false;
            }
        }
        let snapshot = RouteSnapshot::from_static(candidates, Arc::from("hub"));
        for turn in 0..20 {
            let pick = select_spread(
                &snapshot,
                CapabilityKind::InferenceModel,
                "llama",
                turn,
                |_| true,
                &KeepAll,
            )
            .expect("a pick");
            assert_eq!(&*pick.candidate.site, "east", "turn {turn}");
        }
    }

    #[test]
    fn an_unserved_request_names_why() {
        let mut candidates = one("llama", "east", "pool-a", AdmissionState::Excluded);
        candidates.extend(one("llama", "west", "pool-b", AdmissionState::NewAndExisting));
        let snapshot = RouteSnapshot::from_static(candidates, Arc::from("east"));
        assert_eq!(unserved(&snapshot, "granite", |_| true), Refused::UnknownModel);
        assert_eq!(unserved(&snapshot, "llama", |_| false), Refused::NoRoute);
        let excluded = RouteSnapshot::from_static(
            one("llama", "east", "pool-a", AdmissionState::Excluded),
            Arc::from("east"),
        );
        assert_eq!(unserved(&excluded, "llama", |_| false), Refused::NotReady);
    }

    #[test]
    fn expired_inventory_cannot_route_from_a_retained_snapshot() {
        let mut candidates = one("llama", "east", "expired-pool", AdmissionState::NewAndExisting);
        let now_ms = grid_signals::now_ms();
        candidates[0].expires_at_ms = Some(u64::try_from(now_ms.saturating_add(29_000)).unwrap_or(u64::MAX));
        let snapshot = RouteSnapshot::from_static(candidates.clone(), Arc::from("east"));
        assert!(
            select_spread(
                &snapshot,
                CapabilityKind::InferenceModel,
                "llama",
                0,
                |_| true,
                &KeepAll
            )
            .is_none(),
            "expired inventory cannot be selected even without a config reload"
        );
        assert!(
            matches!(pinned_target(&snapshot, None, Some("llama"), now_ms), Target::Gone),
            "stored-state pins cannot bypass inventory expiry"
        );
        assert_eq!(
            route_decision(&snapshot, true, Some("llama"), now_ms),
            RouteDecision::NoRoute,
            "an earlier filter choice cannot bypass an expired snapshot"
        );
        candidates.extend(one("llama", "west", "static-pool", AdmissionState::NewAndExisting));
        assert_eq!(
            front(candidates, CapabilityKind::InferenceModel, "llama").as_deref(),
            Some("static-pool"),
            "a static alternative remains routable after discovered inventory expires"
        );
    }

    #[test]
    fn fresh_inventory_routes_and_revalidates_an_earlier_selection() {
        let mut candidates = one("llama", "east", "discovered-pool", AdmissionState::NewAndExisting);
        let now_ms = grid_signals::now_ms();
        candidates[0].expires_at_ms = Some(u64::try_from(now_ms.saturating_add(600_000)).unwrap_or(u64::MAX));
        let snapshot = RouteSnapshot::from_static(candidates.clone(), Arc::from("east"));
        assert_eq!(
            route_decision(&snapshot, true, Some("llama"), now_ms),
            RouteDecision::Select,
            "dynamic routes require deadline-aware selection even after another filter chose a cluster"
        );
        assert_eq!(
            front(candidates, CapabilityKind::InferenceModel, "llama").as_deref(),
            Some("discovered-pool"),
            "unexpired inventory remains routable"
        );
    }

    #[test]
    fn front_match_is_selected() {
        let candidates = one("llama", "east", "pool-a", AdmissionState::NewAndExisting);
        assert_eq!(
            front(candidates, CapabilityKind::InferenceModel, "llama").as_deref(),
            Some("pool-a")
        );
    }

    #[test]
    fn a_different_model_does_not_match() {
        let candidates = one("llama", "east", "pool-a", AdmissionState::NewAndExisting);
        assert!(front(candidates, CapabilityKind::InferenceModel, "granite").is_none());
    }

    #[test]
    fn an_excluded_candidate_is_skipped() {
        let candidates = one("llama", "east", "pool-a", AdmissionState::Excluded);
        assert!(front(candidates, CapabilityKind::InferenceModel, "llama").is_none());
    }

    #[test]
    fn an_mcp_kind_does_not_match_an_inference_query() {
        let candidates = one("llama", "east", "pool-a", AdmissionState::NewAndExisting);
        assert!(front(candidates, CapabilityKind::McpTool, "llama").is_none());
    }

    /// A snapshot of `llama` on east and west, with the given queue depths.
    fn two_sites(east: Option<f64>, west: Option<f64>) -> RouteSnapshot {
        let store = grid_signals::LoadStore::new(Duration::from_secs(60));
        for (site, cluster, load) in [("east", "pool-a", east), ("west", "pool-b", west)] {
            if let Some(value) = load {
                let line = format!(
                    r#"{}{{grid_site="{site}",grid_provider="{cluster}"}} {value} 1000"#,
                    crate::signals::llm_d::QUEUE_METRIC
                );
                store.ingest_at(&line, 1_000, 1_000, site);
            }
        }
        let mut candidates = one("llama", "east", "pool-a", AdmissionState::NewAndExisting);
        candidates.extend(one("llama", "west", "pool-b", AdmissionState::NewAndExisting));
        RouteSnapshot::from_store(
            candidates,
            Arc::from("east"),
            &mut Inputs {
                signals: &store,
                now_ms: 1_000,
                window_ms: 30_000,
                horizon_ms: 30_000,
                availability: &AvailabilitySettings::default(),
                learned: &mut Learned::default(),
            },
        )
    }

    fn picks(snapshot: &RouteSnapshot) -> Vec<String> {
        (0..2_000)
            .map(|turn| {
                let chosen = select_spread(
                    snapshot,
                    CapabilityKind::InferenceModel,
                    "llama",
                    turn,
                    |_| true,
                    &KeepAll,
                )
                .unwrap()
                .candidate;
                chosen.site.to_string()
            })
            .collect()
    }

    #[test]
    fn equal_scores_spread_across_the_tied_candidates() {
        for (snapshot, case) in [
            (two_sites(None, None), "unmeasured"),
            (two_sites(Some(5.0), Some(5.0)), "measured"),
        ] {
            let east = picks(&snapshot).iter().filter(|site| *site == "east").count();
            assert!((850..=1_150).contains(&east), "{case}: east took {east} of 2000");
        }
    }

    #[test]
    fn a_better_score_always_wins() {
        assert_eq!(picks(&two_sites(Some(9.0), Some(1.0))), ["west"; 2_000]);
        assert_eq!(
            picks(&two_sites(Some(1.0), None)),
            ["east"; 2_000],
            "measured beats unmeasured"
        );
    }

    #[test]
    fn an_excluded_tie_is_never_picked() {
        let mut snapshot = two_sites(None, None);
        snapshot.candidates[1].admission_state = AdmissionState::Excluded;
        assert_eq!(picks(&snapshot), ["east"; 2_000]);
    }

    /// `value` running per endpoint on one ready endpoint at `at`, as the EPP publishes it.
    fn publish_running(store: &grid_signals::LoadStore, site: &str, cluster: &str, value: f64, at: i64) {
        let labels = format!(r#"grid_site="{site}",grid_provider="{cluster}""#);
        let line = format!(
            "llm_d_epp_average_running_requests{{{labels}}} {value} {at}\nllm_d_epp_ready_endpoints{{{labels}}} 1 {at}"
        );
        store.ingest_at(&line, at, at, site);
    }

    /// Sites publishing (in flight, capacity), each `None` to publish nothing, as one snapshot.
    fn loaded(sites: &[(&str, Option<f64>, Option<f64>)]) -> RouteSnapshot {
        loaded_with_weights(sites, &[])
    }

    /// Sites with declared weights applied before learning and exploration flooring.
    fn loaded_with_weights(sites: &[(&str, Option<f64>, Option<f64>)], weights: &[(&str, u32)]) -> RouteSnapshot {
        let store = grid_signals::LoadStore::new(Duration::from_secs(60));
        let mut candidates = Vec::new();
        for (site, in_flight, capacity) in sites {
            let cluster = format!("pool-{site}");
            // Teach the ceiling at 1s, then publish what the site holds now at 2s.
            for (value, at) in [(capacity, 1_000), (in_flight, 2_000)] {
                if let Some(value) = value {
                    publish_running(&store, site, &cluster, *value, at);
                }
            }
            candidates.extend(one("llama", site, &cluster, AdmissionState::NewAndExisting));
        }
        for candidate in &mut candidates {
            if let Some((_, weight)) = weights.iter().find(|(site, _)| *site == candidate.site.as_ref()) {
                candidate.weight = *weight;
            }
        }
        // Exact: a sample moves saturation all the way, and the floor is one request.
        let availability = AvailabilitySettings {
            smoothing: 1.0,
            ceiling_floor: 1.0,
            ..AvailabilitySettings::default()
        };
        let mut learned = Learned::default();
        let mut inputs = Inputs {
            signals: &store,
            now_ms: 1_000,
            window_ms: 500,
            horizon_ms: 500,
            availability: &availability,
            learned: &mut learned,
        };
        RouteSnapshot::from_store(candidates.clone(), Arc::from("hub"), &mut inputs);
        inputs.now_ms = 2_000;
        RouteSnapshot::from_store(candidates, Arc::from("hub"), &mut inputs)
    }

    /// How many of `requests` each site took.
    fn shares(
        snapshot: &RouteSnapshot,
        requests: usize,
        narrow: &impl Narrow,
    ) -> std::collections::BTreeMap<String, usize> {
        let mut taken = std::collections::BTreeMap::new();
        for turn in 0..requests {
            let chosen = select_spread(
                snapshot,
                CapabilityKind::InferenceModel,
                "llama",
                turn,
                |_| true,
                narrow,
            )
            .unwrap();
            *taken.entry(chosen.candidate.site.to_string()).or_insert(0) += 1;
        }
        taken
    }

    #[test]
    fn two_choices_prefer_the_lighter_site_and_never_a_full_one() {
        let snapshot = loaded(&[
            ("a", Some(2.0), Some(10.0)),
            ("b", Some(8.0), Some(10.0)),
            ("c", Some(5.0), Some(10.0)),
            ("d", Some(10.0), Some(10.0)),
        ]);
        let taken = shares(&snapshot, 3_000, &KeepAll);
        assert_eq!(taken.get("d"), None, "rho 1 has no room");
        let (a, b, c) = (taken["a"], taken["b"], taken["c"]);
        assert!(a > c && c > b, "the lighter site takes more: a {a}, c {c}, b {b}");
        assert!(b > 0, "the heaviest with room takes the least, not nothing: {b}");
    }

    /// Idle sites of equal capacity, each given the saturation it reads.
    fn reading(rhos: &[(&str, f64)]) -> RouteSnapshot {
        let idle: Vec<_> = rhos.iter().map(|(site, _)| (*site, Some(0.0), Some(10.0))).collect();
        let mut snapshot = loaded(&idle);
        for candidate in &mut snapshot.candidates {
            candidate.rho = rhos
                .iter()
                .find(|(site, _)| *site == candidate.site.as_ref())
                .map(|(_, rho)| *rho);
        }
        snapshot
    }

    #[test]
    fn a_leftover_saturation_does_not_starve_a_site_among_idle_ones() {
        for rhos in [
            [("a", 0.0), ("b", 1e-12), ("c", 0.0)],
            [("a", 1e-47), ("b", 6e-11), ("c", 8e-11)],
        ] {
            let taken = shares(&reading(&rhos), 3_000, &KeepAll);
            for (site, _) in rhos {
                assert!(
                    (800..=1_200).contains(taken.get(site).unwrap_or(&0)),
                    "{site} takes about a third of {rhos:?}: {taken:?}"
                );
            }
        }
    }

    #[test]
    fn the_second_pick_gains_only_by_the_headroom_it_has_over_the_first() {
        // Of six equally likely ordered pairs, `a` keeps the two it leads and takes half of the
        // two where it follows a site with half its headroom: a half in all, not two thirds.
        let taken = shares(&reading(&[("a", 0.0), ("b", 0.5), ("c", 0.5)]), 3_000, &KeepAll);
        assert!((1_350..=1_650).contains(&taken["a"]), "a takes about a half: {taken:?}");
        for site in ["b", "c"] {
            assert!(
                (600..=900).contains(&taken[site]),
                "{site} keeps about a quarter: {taken:?}"
            );
        }
        let near = shares(&reading(&[("a", 0.90), ("b", 0.93), ("c", 0.96)]), 3_000, &KeepAll);
        assert!(
            near["a"] > near["b"] && near["b"] > near["c"] && near["c"] > 0,
            "near the ceiling the lighter takes more and none is shut out: {near:?}"
        );
    }

    #[test]
    fn a_site_that_drained_takes_its_share_again_while_its_estimate_decays() {
        let store = grid_signals::LoadStore::new(Duration::from_secs(60));
        let mut candidates = Vec::new();
        for site in ["a", "b", "c"] {
            let cluster = format!("pool-{site}");
            publish_running(&store, site, &cluster, 10.0, 1_000);
            candidates.extend(one("llama", site, &cluster, AdmissionState::NewAndExisting));
        }
        let availability = AvailabilitySettings {
            ceiling_floor: 1.0,
            ..AvailabilitySettings::default()
        };
        let mut learned = Learned::default();
        let mut inputs = Inputs {
            signals: &store,
            now_ms: 1_000,
            window_ms: 500,
            horizon_ms: 500,
            availability: &availability,
            learned: &mut learned,
        };
        let mut snapshot = RouteSnapshot::from_store(candidates.clone(), Arc::from("hub"), &mut inputs);
        // Every site teaches the same ceiling. `a` and `c` then idle, while `b` stays full and
        // drains only for the last twelve samples.
        for step in 1..=45_i64 {
            let at = 1_000 + step * 1_000;
            for site in ["a", "b", "c"] {
                let held = if site == "b" && step <= 33 { 10.0 } else { 0.0 };
                publish_running(&store, site, &format!("pool-{site}"), held, at);
            }
            inputs.now_ms = at;
            snapshot = RouteSnapshot::from_store(candidates.clone(), Arc::from("hub"), &mut inputs);
        }
        let rho = |site: &str| {
            snapshot
                .candidates
                .iter()
                .find(|c| c.site.as_ref() == site)
                .and_then(|c| c.rho)
        };
        assert!(rho("a") < Some(1e-6), "the peers read idle: {:?}", rho("a"));
        assert!(
            rho("b") > Some(0.01) && rho("b") < Some(0.1),
            "b still remembers a little of its load: {:?}",
            rho("b")
        );
        let taken = shares(&snapshot, 3_000, &KeepAll);
        assert!(
            (800..=1_200).contains(taken.get("b").unwrap_or(&0)),
            "the drained site is back to about a third: {taken:?}"
        );
    }

    #[test]
    fn two_sites_split_by_capacity_over_load_within_a_tenth_and_nine_tenths() {
        let even = shares(
            &loaded(&[("a", Some(1.0), Some(10.0)), ("b", Some(1.0), Some(10.0))]),
            4_000,
            &KeepAll,
        );
        assert!(
            (1_800..=2_200).contains(&even["a"]),
            "equal sites split evenly: {even:?}"
        );
        let lopsided = shares(
            &loaded(&[("a", Some(0.0), Some(100.0)), ("b", Some(9.0), Some(10.0))]),
            4_000,
            &KeepAll,
        );
        assert!(
            (280..=520).contains(&lopsided["b"]),
            "the clamp keeps a tenth for the slow site: {lopsided:?}"
        );
    }

    #[test]
    fn a_lone_site_with_room_takes_every_request() {
        let snapshot = loaded(&[("a", Some(12.0), Some(10.0)), ("b", Some(3.0), Some(10.0))]);
        assert_eq!(shares(&snapshot, 200, &KeepAll).get("b"), Some(&200));
    }

    #[test]
    fn with_no_room_anywhere_the_overflow_draws_by_capacity() {
        let snapshot = loaded(&[("a", Some(30.0), Some(30.0)), ("b", Some(10.0), Some(10.0))]);
        let taken = shares(&snapshot, 4_000, &KeepAll);
        assert!(
            (2_700..=3_300).contains(&taken["a"]),
            "a has three quarters of the capacity: {taken:?}"
        );
    }

    #[test]
    fn sites_with_equal_ceilings_and_equal_load_are_drawn_evenly() {
        let snapshot = loaded(&[
            ("a", Some(50.0), Some(100.0)),
            ("b", Some(50.0), Some(100.0)),
            ("c", Some(50.0), Some(100.0)),
        ]);
        let taken = shares(&snapshot, 3_000, &KeepAll);
        for site in ["a", "b", "c"] {
            assert!(
                (850..=1_150).contains(&taken[site]),
                "equal ceilings, equal load: {taken:?}"
            );
        }
    }

    #[test]
    fn a_demoted_site_is_never_drawn_while_another_is_healthy() {
        let down = BTreeSet::from([Arc::from("pool-a")]);
        let snapshot = loaded(&[
            ("a", Some(0.0), Some(100.0)),
            ("b", Some(5.0), Some(10.0)),
            ("c", Some(5.0), Some(10.0)),
        ])
        .demote(&down);
        assert_eq!(shares(&snapshot, 500, &KeepAll).get("a"), None);
    }

    /// Keeps only site `b`, or clears everything when `all` is set.
    struct Only {
        all: bool,
    }

    impl Narrow for Only {
        fn keep(&self, sites: &[SiteView<'_>], keep: &mut [bool]) {
            for (site, kept) in sites.iter().zip(keep) {
                *kept = !self.all && &*site.candidate.site == "b" && site.candidate.rho.unwrap_or(0.0) < 1.0;
            }
        }
    }

    #[test]
    fn a_narrowing_stage_can_only_remove_sites_and_clearing_all_keeps_all() {
        let snapshot = loaded(&[
            ("a", Some(1.0), Some(10.0)),
            ("b", Some(5.0), Some(10.0)),
            ("c", Some(12.0), Some(10.0)),
        ]);
        assert_eq!(shares(&snapshot, 300, &Only { all: false }).get("b"), Some(&300));
        let taken = shares(&snapshot, 300, &Only { all: true });
        assert_eq!(taken.get("c"), None, "a full site is never added back");
        assert!(taken.contains_key("a") && taken.contains_key("b"), "{taken:?}");
    }

    #[test]
    fn a_room_site_after_the_initial_window_is_selected() {
        let snapshot = selection_window_snapshot(65, &[64]);
        assert_eq!(selected_site(&snapshot, 0, |_| true), "site-64");
    }

    #[test]
    fn a_production_ranked_snapshot_keeps_a_later_room_site_eligible() {
        let snapshot = full_sites_before_room_snapshot();
        assert_eq!(snapshot.candidates.len(), 65);
        for (index, candidate) in snapshot.candidates.iter().enumerate() {
            assert_eq!(candidate.site.as_ref(), format!("site-{index}"));
        }
        assert!(snapshot.candidates[..64].iter().all(|candidate| {
            candidate.full == Some(true)
                && candidate.backlog == Some(true)
                && candidate.rho.is_some_and(|rho| rho >= 1.0)
        }));
        assert!(snapshot.candidates[64].full != Some(true));
        assert!(
            snapshot.candidates[64].rho.is_some_and(|rho| rho < 1.0),
            "last candidate should have room: {:?}",
            snapshot.candidates[64]
        );
        assert_eq!(selected_site(&snapshot, 0, |_| true), "site-64");
    }

    #[test]
    fn room_candidates_at_the_window_boundaries_are_not_hidden() {
        for (count, room_position) in [(64, 63), (65, 64), (130, 0), (130, 63), (130, 64), (130, 129)] {
            let snapshot = selection_window_snapshot(count, &[room_position]);
            assert_eq!(
                selected_site(&snapshot, 0, |_| true),
                format!("site-{room_position}"),
                "count={count}, room_position={room_position}"
            );
        }
    }

    #[test]
    fn a_late_site_excluded_by_admission_or_region_does_not_join_the_window() {
        let mut existing_only = selection_window_snapshot(65, &[64]);
        existing_only.candidates[64].admission_state = AdmissionState::ExistingOnly;
        let after_admission = selected_site(&existing_only, 0, |_| true);
        assert_ne!(
            after_admission, "site-64",
            "ExistingOnly providers cannot enter the new-work room set"
        );

        let mut region_excluded = selection_window_snapshot(65, &[64]);
        region_excluded.candidates[64].sovereignty_zone = Some(Arc::from("outside"));
        let after_region = selected_site(&region_excluded, 0, |candidate| {
            candidate.sovereignty_zone.as_deref() != Some("outside")
        });
        assert_ne!(after_region, "site-64", "regional policy is applied before the window");
    }

    #[test]
    fn a_later_selection_group_does_not_displace_a_room_candidate_in_the_preferred_group() {
        let mut snapshot = selection_window_snapshot(66, &[64, 65]);
        snapshot.candidates[65].selection_group = 1;
        assert_eq!(selected_site(&snapshot, 0, |_| true), "site-64");
    }

    #[test]
    fn a_late_open_overflow_site_is_considered_after_the_room_tier_is_empty() {
        let mut snapshot = selection_window_snapshot(65, &[]);
        snapshot.candidates[64].full = Some(false);
        let selected = selected_site(&snapshot, 0, |_| true);
        assert_eq!(selected, "site-64");
    }

    #[test]
    fn a_late_backlogged_site_with_room_precedes_full_sites() {
        let mut snapshot = selection_window_snapshot(65, &[]);
        snapshot.candidates[64].full = Some(false);
        snapshot.candidates[64].rho = Some(0.5);
        assert_eq!(snapshot.candidates[64].backlog, Some(true));
        assert_eq!(selected_site(&snapshot, 0, |_| true), "site-64");
    }

    #[test]
    fn a_late_publishing_site_keeps_the_last_resort_from_nonpublishing_sites() {
        let mut snapshot = selection_window_snapshot(65, &[]);
        for candidate in snapshot.candidates.iter_mut().take(64) {
            candidate.publishes_load = false;
        }
        assert_eq!(selected_site(&snapshot, 0, |_| true), "site-64");
    }

    #[test]
    fn a_room_site_in_a_later_group_cannot_bypass_the_selected_group() {
        let mut snapshot = selection_window_snapshot(65, &[64]);
        snapshot.candidates[64].selection_group = 1;
        assert_ne!(selected_site(&snapshot, 0, |_| true), "site-64");
    }

    #[test]
    fn an_all_full_candidate_set_still_routes_through_its_existing_fallback() {
        let snapshot = selection_window_snapshot(130, &[]);
        let selected = selected_site(&snapshot, 0, |_| true);
        let selected = snapshot
            .candidates
            .iter()
            .find(|candidate| candidate.site.as_ref() == selected.as_str())
            .unwrap_or_else(|| std::process::abort());
        assert!(
            selected.full == Some(true),
            "a full fallback remains eligible only as a last resort"
        );
        assert!(!has_room(selected), "the fallback candidate has no preferred room");
    }

    #[test]
    fn silence_filtering_does_not_hide_a_later_live_site_with_room() {
        let mut snapshot = selection_window_snapshot(65, &[64]);
        for candidate in snapshot.candidates.iter_mut().take(64) {
            candidate.silent = true;
        }
        assert_eq!(selected_site(&snapshot, 0, |_| true), "site-64");
    }

    #[test]
    fn health_filtering_does_not_hide_a_later_healthy_site_with_room() {
        let snapshot = selection_window_snapshot(65, &[64]);
        let down: BTreeSet<_> = snapshot
            .candidates
            .iter()
            .take(64)
            .map(|candidate| Arc::clone(&candidate.cluster))
            .collect();
        let snapshot = snapshot.demote(&down);
        assert_eq!(selected_site(&snapshot, 0, |_| true), "site-64");
    }

    #[test]
    fn affinity_cannot_restore_a_full_site_outside_the_room_set() {
        let filter = filter(selection_window_snapshot(65, &[64]), steady());
        let keys = PrefixKeys::from_keys((0..40).collect());
        filter.affinity.index.confirm(&keys, &Arc::from("pool-0"));
        let snapshot = filter.snapshot.load();
        let pick = filter
            .choose(
                &snapshot,
                "llama",
                Scope {
                    keys: Some(&keys),
                    fence: None,
                },
                None,
            )
            .unwrap_or_else(|_| std::process::abort());
        assert_eq!(pick.candidate.site.as_ref(), "site-64");
    }

    #[test]
    fn pressure_tiers_precede_even_a_strong_warm_affinity() {
        for (rho, backlog, full) in [
            (Some(0.3), Some(true), Some(false)),
            (Some(1.0), Some(false), None),
            (None, Some(true), None),
            (Some(0.3), Some(false), Some(true)),
        ] {
            let mut snapshot = loaded(&[("a", Some(3.0), Some(10.0)), ("b", Some(3.0), Some(10.0))]);
            snapshot.scores = vec![0.0; 2];
            let subject = &mut snapshot.candidates[0];
            subject.rho = rho;
            subject.backlog = backlog;
            subject.full = full;
            let filter = filter(snapshot, steady());
            for _ in 0..100 {
                assert_eq!(
                    pick_for_a_prompt(&filter).as_deref(),
                    Some("b"),
                    "pressure beats a warm prompt"
                );
            }
        }
    }

    #[test]
    fn a_backlogged_pool_precedes_a_queue_free_but_kv_saturated_pool() {
        let mut snapshot = loaded(&[("a", None, None), ("b", Some(3.0), Some(10.0))]);
        for candidate in &mut snapshot.candidates {
            let saturated = candidate.site.as_ref() == "a";
            candidate.rho = Some(if saturated { 1.0 } else { 0.3 });
            candidate.backlog = Some(!saturated);
        }
        snapshot.scores = vec![0.0, 2.0];
        assert_eq!(shares(&snapshot, 300, &KeepAll).get("b"), Some(&300));
        let filter = filter(snapshot, steady());
        assert_eq!(
            pick_for_a_prompt(&filter).as_deref(),
            Some("b"),
            "affinity cannot restore the KV-full pool"
        );
    }

    #[test]
    fn queued_pools_with_room_spread_by_rho_despite_different_queues() {
        let mut snapshot = loaded(&[
            ("a", Some(7.0), Some(10.0)),
            ("b", Some(3.0), Some(10.0)),
            ("c", Some(10.0), Some(10.0)),
        ]);
        for candidate in &mut snapshot.candidates {
            candidate.backlog = Some(true);
        }
        snapshot.scores = vec![2.0, 4.0, 1.0];
        let taken = shares(&snapshot, 10_000, &KeepAll);
        assert_eq!(taken.len(), 2, "saturated pool cannot win on its smaller queue");
        assert!(taken["a"] > 0, "a non-minimal rho still receives a share");
        assert!(taken["b"] > taken["a"], "lower rho wins more despite its larger queue");
    }

    #[test]
    fn unknown_capacity_gets_a_mean_weight_not_zero_load_or_a_unit_weight() {
        for count in [2, 3, MAX_SITES] {
            let sites: Vec<_> = (0..count).map(|index| format!("s{index}")).collect();
            let specs: Vec<_> = sites
                .iter()
                .enumerate()
                .map(|(index, site)| {
                    (
                        site.as_str(),
                        (index == 0).then_some(20.0),
                        (index == 0).then_some(1_000_000.0),
                    )
                })
                .collect();
            let mut snapshot = loaded(&specs);
            for candidate in &mut snapshot.candidates {
                candidate.backlog = Some(false);
            }
            let taken = shares(&snapshot, count * 1_000, &KeepAll);
            assert_eq!(taken.len(), count, "every eligible pool participates");
            for site in &sites {
                assert!(
                    (750..=1_250).contains(&taken[site]),
                    "mean-known weight gives each pool its share: {taken:?}"
                );
            }
            assert_eq!(
                snapshot.candidates[1].rho, None,
                "selection does not invent a load reading"
            );
        }
    }

    #[test]
    fn unknown_capacity_does_not_bypass_admission_health_or_route_eligibility() {
        let mut snapshot = loaded(&[
            ("open", None, None),
            ("excluded", None, None),
            ("existing", None, None),
            ("down", None, None),
            ("unroutable", None, None),
            ("other-model", None, None),
        ]);
        for candidate in &mut snapshot.candidates {
            candidate.backlog = Some(false);
            match candidate.site.as_ref() {
                "excluded" => candidate.admission_state = AdmissionState::Excluded,
                "existing" => candidate.admission_state = AdmissionState::ExistingOnly,
                "other-model" => candidate.name = Arc::from("other"),
                _ => {},
            }
        }
        let snapshot = snapshot.demote(&BTreeSet::from([Arc::from("pool-down")]));
        for turn in 0..1_000 {
            let pick = select_spread(
                &snapshot,
                CapabilityKind::InferenceModel,
                "llama",
                turn,
                |candidate| candidate.site.as_ref() != "unroutable",
                &KeepAll,
            )
            .unwrap();
            assert_eq!(pick.candidate.site.as_ref(), "open");
        }
    }

    #[test]
    fn mixed_weights_preserve_known_capacity_ratios_in_every_candidate_order() {
        let mut snapshot = loaded(&[
            ("small", Some(3.0), Some(30.0)),
            ("large", Some(9.0), Some(90.0)),
            ("unknown-a", None, None),
            ("unknown-b", None, None),
        ]);
        for candidate in &mut snapshot.candidates {
            candidate.backlog = Some(false);
        }
        for _ in 0..4 {
            let taken = shares(&snapshot, 20_000, &KeepAll);
            for (site, expected) in [
                ("small", 2_500),
                ("large", 7_500),
                ("unknown-a", 5_000),
                ("unknown-b", 5_000),
            ] {
                assert!(
                    (expected - 400..=expected + 400).contains(&taken[site]),
                    "site={site}, draws={taken:?}"
                );
            }
            snapshot.candidates.rotate_left(1);
            snapshot.scores.rotate_left(1);
            snapshot.decisions.rotate_left(1);
        }
    }

    #[test]
    fn declared_weight_scales_draw_share() {
        let mut snapshot = two_sites(Some(5.0), Some(5.0));
        snapshot.candidates[0].weight = 3;
        snapshot.candidates[1].weight = 1;
        let east = (0..4_000)
            .filter(|&turn| {
                select_spread(
                    &snapshot,
                    CapabilityKind::InferenceModel,
                    "llama",
                    turn,
                    |_| true,
                    &KeepAll,
                )
                .unwrap()
                .candidate
                .site
                .as_ref()
                    == "east"
            })
            .count();
        assert!(
            (2_700..=3_300).contains(&east),
            "weight 3 vs 1 should give ~75% to east, got {east}/4000"
        );
    }

    #[test]
    fn declared_weight_scales_between_two_with_pressure() {
        let mut snapshot = loaded(&[("a", Some(3.0), Some(10.0)), ("b", Some(3.0), Some(10.0))]);
        for candidate in &mut snapshot.candidates {
            candidate.backlog = Some(false);
        }
        snapshot.candidates[0].weight = 3;
        snapshot.candidates[1].weight = 1;
        let taken = shares(&snapshot, 4_000, &KeepAll);
        assert!(
            (2_700..=3_300).contains(&taken["a"]),
            "weight 3 vs 1 with equal pressure should give ~75% to a, got {taken:?}"
        );
    }

    #[test]
    fn capacity_draw_preserves_exploration_after_declared_weights() {
        for (weight, expected) in [(3, 7_500), (1_000, 8_000)] {
            let snapshot = loaded_with_weights(
                &[("a", Some(2.0), Some(10.0)), ("b", Some(2.0), Some(10.0))],
                &[("a", weight), ("b", 1)],
            );
            let sites = Sites::gather(
                snapshot
                    .candidates
                    .iter()
                    .zip(&snapshot.decisions)
                    .map(|(candidate, decisions)| (candidate, decisions, 0.0)),
            );
            let heavier = (0..10_000)
                .filter(|turn| {
                    select(&sites, false, *turn).is_some_and(|(candidate, ..)| candidate.site.as_ref() == "a")
                })
                .count();
            assert!(
                (expected - 300..=expected + 300).contains(&heavier),
                "weight {weight}:1 preserves ordinary ratios and floors extreme ones: {heavier}"
            );
        }
    }

    #[test]
    fn two_choices_preserve_exploration_after_declared_weights() {
        let mut snapshot = loaded_with_weights(
            &[
                ("a", Some(2.0), Some(10.0)),
                ("b", Some(2.0), Some(10.0)),
                ("c", Some(2.0), Some(10.0)),
            ],
            &[("a", 1_000), ("b", 1), ("c", 1)],
        );
        for candidate in &mut snapshot.candidates {
            candidate.backlog = Some(false);
        }
        let taken = shares(&snapshot, 10_000, &KeepAll);
        for site in ["b", "c"] {
            assert!(
                (1_300..=2_000).contains(&taken[site]),
                "equal pressure preserves the floored first-draw share for {site}: {taken:?}"
            );
        }
    }

    #[test]
    fn two_site_exploration_survives_extreme_declared_weights() {
        for (first_weight, second_weight, expected) in [(1_000, 1, 9_000), (1, 1_000, 1_000)] {
            let mut snapshot = loaded(&[("a", Some(3.0), Some(10.0)), ("b", Some(3.0), Some(10.0))]);
            for candidate in &mut snapshot.candidates {
                candidate.backlog = Some(false);
            }
            snapshot.candidates[0].weight = first_weight;
            snapshot.candidates[1].weight = second_weight;
            let taken = shares(&snapshot, 10_000, &KeepAll);
            assert!(
                (expected - 300..=expected + 300).contains(&taken["a"]),
                "the final share stays clamped for weights {first_weight}:{second_weight}: {taken:?}"
            );
        }
    }

    #[test]
    fn declared_weight_scales_two_choices_with_pressure() {
        let mut snapshot = loaded(&[
            ("a", Some(2.0), Some(10.0)),
            ("b", Some(2.0), Some(10.0)),
            ("c", Some(2.0), Some(10.0)),
        ]);
        for candidate in &mut snapshot.candidates {
            candidate.backlog = Some(false);
        }
        snapshot.candidates[0].weight = 3;
        snapshot.candidates[1].weight = 1;
        snapshot.candidates[2].weight = 1;
        let taken = shares(&snapshot, 10_000, &KeepAll);
        assert!(
            (5_700..=6_300).contains(&taken["a"]),
            "weight 3 vs 1 vs 1 with equal pressure should give ~60% to a, got {taken:?}"
        );
    }

    #[test]
    fn complete_pressure_uses_mean_capacity_for_unknown_sites() {
        for count in [2, 3, MAX_SITES] {
            let names: Vec<_> = (0..count).map(|index| format!("s{index}")).collect();
            let specs: Vec<_> = names
                .iter()
                .enumerate()
                .map(|(index, site)| {
                    (
                        site.as_str(),
                        (index == 0).then_some(20.0),
                        (index == 0).then_some(1_000_000.0),
                    )
                })
                .collect();
            let mut snapshot = loaded(&specs);
            for candidate in &mut snapshot.candidates {
                candidate.backlog = Some(false);
                candidate.rho = Some(0.2);
            }
            let taken = shares(&snapshot, count * 1_000, &KeepAll);
            assert_eq!(taken.len(), count, "every unknown-capacity site remains eligible");
            for site in &names {
                assert!(
                    (750..=1_250).contains(&taken[site]),
                    "equal pressure and mean-known capacity must give comparable shares: {taken:?}"
                );
            }
        }
    }

    #[test]
    fn default_affinity_exploration_reaches_unknown_capacity() {
        let mut snapshot = loaded(&[("a", Some(3.0), Some(10.0)), ("b", None, None), ("c", None, None)]);
        for candidate in &mut snapshot.candidates {
            candidate.backlog = Some(false);
        }
        let filter = filter(snapshot, AffinitySettings::default());
        let mut taken = BTreeSet::new();
        for _ in 0..10_000 {
            taken.insert(pick_for_a_prompt(&filter).unwrap());
        }
        assert_eq!(taken, BTreeSet::from(["a".to_owned(), "b".to_owned(), "c".to_owned()]));
    }

    #[test]
    fn pressure_tiers_match_an_exhaustive_pairwise_oracle() {
        let states: Vec<_> = [None, Some(0.3), Some(1.0)]
            .into_iter()
            .flat_map(|rho| {
                [None, Some(false), Some(true)].into_iter().flat_map(move |backlog| {
                    [None, Some(false), Some(true)]
                        .into_iter()
                        .map(move |full| (rho, backlog, full))
                })
            })
            .collect();
        for left in &states {
            for right in &states {
                let mut snapshot = loaded(&[("a", None, None), ("b", None, None)]);
                for (candidate, &(rho, backlog, full)) in snapshot.candidates.iter_mut().zip([left, right]) {
                    candidate.rho = rho;
                    candidate.backlog = backlog;
                    candidate.full = full;
                }
                snapshot.scores = vec![0.0; 2];
                let priority =
                    |&(rho, backlog, full): &(Option<f64>, Option<bool>, Option<bool>)| match (full, rho, backlog) {
                        (Some(true), ..) => 3,
                        (_, Some(1.0), _) | (_, None, None) => 2,
                        (_, _, Some(true)) => 1,
                        _ => 0,
                    };
                let best = priority(left).min(priority(right));
                for turn in 0..32 {
                    let chosen = select_spread(
                        &snapshot,
                        CapabilityKind::InferenceModel,
                        "llama",
                        turn,
                        |_| true,
                        &KeepAll,
                    )
                    .unwrap();
                    let state = if chosen.candidate.site.as_ref() == "a" {
                        left
                    } else {
                        right
                    };
                    assert_eq!(priority(state), best, "left={left:?}, right={right:?}, turn={turn}");
                }
            }
        }
    }

    #[test]
    fn a_shed_answers_429_and_an_outage_503_each_with_an_openai_error() {
        // Load: an OpenAI client backs off on 429 and retries.
        let shed = answered(Refused::Shed);
        assert_eq!(shed.0, 429);
        assert!(shed.1, "a shed says when to come back");
        assert!(
            shed.2.contains(r#""code":"capacity_exhausted""#) && shed.2.contains(r#""type":"rate_limit_exceeded""#),
            "{}",
            shed.2
        );
        // An outage is not load, so it stays 503.
        let outage = answered(Refused::NotReady);
        assert_eq!(outage.0, 503);
        assert!(outage.1);
        assert!(
            outage.2.contains(r#""code":"no_healthy_site""#) && outage.2.contains(r#""type":"server_error""#),
            "{}",
            outage.2
        );
        // An unknown model is the caller's error, with nothing to retry.
        let unknown = answered(Refused::UnknownModel);
        assert_eq!(unknown.0, 404);
        assert!(!unknown.1, "a model that does not exist will not appear");
        assert!(unknown.2.contains(r#""code":"model_not_found""#), "{}", unknown.2);
    }

    #[test]
    fn retry_after_spreads_across_turns_so_retries_do_not_arrive_together() {
        let values: BTreeSet<String> = (0..RETRY_AFTER_BACKOFF.len())
            .map(|turn| match refuse(Refused::Shed, "llama", turn) {
                FilterAction::TerminalResponse(response) => response
                    .headers
                    .get(http::header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned)
                    .expect("a shed says when to come back"),
                FilterAction::Continue
                | FilterAction::Reject(_)
                | FilterAction::StreamingTerminalResponse(_)
                | FilterAction::Release
                | FilterAction::BodyDone => panic!("a refusal is answered here"),
            })
            .collect();
        assert_eq!(
            values.len(),
            RETRY_AFTER_BACKOFF.len(),
            "one value per turn, all different: {values:?}"
        );
        assert!(values.iter().all(|value| RETRY_AFTER_BACKOFF.contains(&value.as_str())));
    }

    /// How `reason` is answered: status, whether it says when to retry, and its body.
    fn answered(reason: Refused) -> (u16, bool, String) {
        match refuse(reason, "llama", 0) {
            FilterAction::TerminalResponse(response) => {
                let body = String::from_utf8(response.body.clone().unwrap_or_default().to_vec()).unwrap();
                (
                    response.status,
                    response.headers.contains_key(http::header::RETRY_AFTER),
                    body,
                )
            },
            FilterAction::Continue
            | FilterAction::Reject(_)
            | FilterAction::StreamingTerminalResponse(_)
            | FilterAction::Release
            | FilterAction::BodyDone => panic!("a refusal is answered here"),
        }
    }

    /// `llama` at sites `a` (zone `eu`), `b` (zone `us`) and `c` (no zone).
    fn zoned() -> GridSiteRouteFilter {
        let mut snapshot = queued(&[("a", 0.0, OPEN), ("b", 0.0, OPEN), ("c", 0.0, OPEN)]);
        for candidate in &mut snapshot.candidates {
            candidate.sovereignty_zone = match &*candidate.site {
                "a" => Some(Arc::from("eu")),
                "b" => Some(Arc::from("us")),
                _ => None,
            };
        }
        filter(snapshot, AffinitySettings::default())
    }

    /// The sites `filter` picks for `model` across many turns under `zones`.
    fn fenced_picks(filter: &GridSiteRouteFilter, model: &str, zones: &[&str]) -> Result<BTreeSet<String>, u16> {
        let config = FenceConfig {
            header: ZONE,
            enforce: true,
        };
        let fence = Fencing::new(crate::geo::tests::fence(&zones.join(",")), &config);
        let snapshot = filter.snapshot.load();
        let scope = Scope {
            keys: None,
            fence: Some(&fence),
        };
        std::iter::repeat_with(|| match filter.choose(&snapshot, model, scope, None) {
            Ok(pick) => Ok(pick.candidate.site.to_string()),
            Err(FilterAction::TerminalResponse(response)) => Err(response.status),
            Err(_) => Err(0),
        })
        .take(60)
        .collect()
    }

    #[test]
    fn a_fence_routes_only_to_sites_in_its_zones() {
        let filter = zoned();
        assert_eq!(
            fenced_picks(&filter, "llama", &["us"]),
            Ok(BTreeSet::from(["b".to_owned()]))
        );
        assert_eq!(
            fenced_picks(&filter, "llama", &["eu", "us"]),
            Ok(BTreeSet::from(["a".to_owned(), "b".to_owned()])),
            "a site with no zone never passes a fence"
        );
    }

    #[test]
    fn a_fence_no_site_lies_in_is_refused_and_an_unknown_model_stays_unknown() {
        let filter = zoned();
        assert_eq!(fenced_picks(&filter, "llama", &["ch"]), Err(403));
        assert_eq!(fenced_picks(&filter, "mistral", &["eu"]), Err(404));
        let (status, retry, body) = answered(Refused::Fenced);
        assert_eq!(status, 403);
        assert!(!retry, "the same zones will not succeed later");
        assert!(body.contains(r#""code":"sovereignty_zone""#), "{body}");
    }

    #[test]
    fn draws_are_uniform_and_seeds_differ() {
        let mean = (0..10_000).map(|turn| unit(turn, SALTS.0)).sum::<f64>() / 10_000.0;
        assert!((0.48..=0.52).contains(&mean), "{mean}");
        assert!((0..10_000).all(|turn| (0.0..1.0).contains(&unit(turn, SALTS.1))));
        let both = (0..10_000)
            .filter(|turn| unit(*turn, SALTS.0) < 0.5 && unit(*turn, SALTS.2) < 0.5)
            .count();
        assert!(
            (2_350..=2_650).contains(&both),
            "a pick and its move are independent: {both}"
        );
        assert_ne!(random_seed(), random_seed());
    }

    #[test]
    fn empty_snapshot_rejects_even_with_a_preselected_cluster() {
        let empty = RouteSnapshot::from_static(Vec::new(), Arc::from("local"));
        assert!(matches!(
            route_decision(&empty, true, Some("llama"), TEST_NOW_MS),
            RouteDecision::NoRoute
        ));

        let active = RouteSnapshot::from_static(
            one("llama", "east", "pool-a", AdmissionState::NewAndExisting),
            Arc::from("local"),
        );
        assert!(matches!(
            route_decision(&active, true, Some("llama"), TEST_NOW_MS),
            RouteDecision::KeepEarlier
        ));
    }

    #[test]
    fn routed_response_overwrites_untrusted_attribution_with_the_selected_values() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::HeaderName::from_static(ROUTE_SITE_HEADER),
            http::HeaderValue::from_static("untrusted-site"),
        );
        headers.insert(
            http::header::HeaderName::from_static(ROUTE_BACKEND_HEADER),
            http::HeaderValue::from_static("untrusted-backend"),
        );

        set_route_attribution_headers(&mut headers, "pool-a", "provider-a").unwrap();

        assert_eq!(headers.get(ROUTE_SITE_HEADER).unwrap(), "pool-a");
        assert_eq!(headers.get(ROUTE_BACKEND_HEADER).unwrap(), "provider-a");
    }

    #[test]
    fn invalid_backend_attribution_does_not_partially_modify_headers() {
        let mut headers = http::HeaderMap::new();

        assert!(set_route_attribution_headers(&mut headers, "pool-a", "provider\n-a").is_err());
        assert!(!headers.contains_key(ROUTE_SITE_HEADER));
        assert!(!headers.contains_key(ROUTE_BACKEND_HEADER));
    }

    /// Build a plugin against the supplied tuning to exercise configuration rejection and adoption.
    fn build_tuned_filter(yaml: &str, tuning: &Tuning) -> Result<Box<dyn HttpFilter>, FilterError> {
        let config = serde_yaml::from_str(yaml).map_err(|error| error.to_string())?;
        GridSiteRouteFilter::from_config(
            &config,
            Arc::new(ArcSwap::from_pointee(RouteSnapshot::from_static(
                Vec::new(),
                Arc::from("hub"),
            ))),
            Arc::default(),
            Arc::default(),
            tuning,
        )
    }
    #[test]
    fn a_credential_query_parameter_never_leaves_this_site() {
        assert_eq!(
            strip_credential_query("/v1/models?key=caller-secret&trace=1").as_deref(),
            Some("/v1/models?trace=1"),
            "the credential goes, the other parameter stays in place"
        );
        assert_eq!(
            strip_credential_query("/v1/models?trace=1&API_KEY=s&api%2Dkey=s&t=2").as_deref(),
            Some("/v1/models?trace=1&t=2"),
            "names match case-folded and percent-decoded"
        );
        assert_eq!(
            strip_credential_query("/v1/models?token=s").as_deref(),
            Some("/v1/models"),
            "a query left empty is dropped with its separator"
        );
        assert_eq!(
            strip_credential_query("/v1/models?limit=5"),
            None,
            "no credential, nothing rewritten"
        );
        assert_eq!(
            strip_credential_query("/v1/models"),
            None,
            "no query, nothing rewritten"
        );
    }

    #[test]
    fn credential_query_names_match_across_separators_and_presigned_forms() {
        assert_eq!(
            strip_credential_query("/v1/models?a=1;key=s;b=2").as_deref(),
            Some("/v1/models?a=1;b=2"),
            "a semicolon separates pairs too, and the kept pairs keep their separator"
        );
        assert_eq!(
            strip_credential_query("/v1/models?X-Amz-Signature=s&X-Amz-Credential=c&v=1").as_deref(),
            Some("/v1/models?v=1"),
            "presigned-URL credentials are stripped"
        );
        assert_eq!(
            strip_credential_query("/v1/models?client_secret=s;sig=x").as_deref(),
            Some("/v1/models"),
            "a query of only credentials is dropped whichever separator it used"
        );
    }

    /// A plaintext dial for `cluster` to `address` retried `retries` times.
    fn dial_to(cluster: &str, address: &str, retries: u32) -> Arc<crate::dial::Dialed> {
        let upstream = praxis_core::connectivity::Upstream {
            address: Arc::from(address),
            authority: None,
            base_path: None,
            connection: Arc::default(),
            tls: None,
        };
        let retry = praxis_core::config::RetryPolicy {
            max_retries: Some(retries),
            ..praxis_core::config::RetryPolicy::legacy_default()
        };
        Arc::new(crate::dial::Dialed::new(cluster, upstream, Arc::new(retry)))
    }

    /// `llama` at `site` on `cluster`, dialed at `address` when given.
    fn dialed(site: &str, cluster: &str, address: Option<&str>) -> Vec<RouteCandidate> {
        let mut candidates = one("llama", site, cluster, OPEN);
        candidates[0].dial = address.map(|address| dial_to(cluster, address, 1));
        candidates
    }

    /// The filter over `candidates` at local site `local`, affinity off, declaring `clusters`.
    fn dial_filter(candidates: Vec<RouteCandidate>, local: &str, clusters: Option<&[&str]>) -> GridSiteRouteFilter {
        let mut filter = filter(
            RouteSnapshot::from_static(candidates, Arc::from(local)),
            AffinitySettings {
                enabled: false,
                ..AffinitySettings::default()
            },
        );
        filter.clusters = clusters.map(|clusters| clusters.iter().map(|cluster| Arc::from(*cluster)).collect());
        filter
    }

    #[tokio::test]
    async fn a_request_without_a_model_keeps_an_earlier_route() {
        let mut candidates = one("llama", "east", "pool-a", OPEN);
        candidates[0].expires_at_ms = Some(u64::try_from(grid_signals::now_ms().saturating_add(60_000)).unwrap());
        let filter = filter(
            RouteSnapshot::from_static(candidates, Arc::from("local")),
            AffinitySettings::default(),
        );
        let request = praxis_filter::Request {
            headers: http::HeaderMap::new(),
            method: http::Method::POST,
            uri: http::Uri::from_static("/v1/chat/completions"),
        };
        let mut ctx = context(&request);
        let earlier_dial = dial_to("earlier-cluster", "10.0.0.8:8443", 1);
        ctx.cluster = Some(Arc::from("earlier-cluster"));
        ctx.upstream = Some(earlier_dial.upstream().clone());

        let action = filter.on_request(&mut ctx).await.expect("keeps earlier route");

        assert!(
            matches!(action, FilterAction::Continue),
            "the prior filter's route continues"
        );
        assert_eq!(
            ctx.cluster.as_deref(),
            Some("earlier-cluster"),
            "the earlier cluster remains selected"
        );
        assert_eq!(
            ctx.upstream.as_ref().map(|upstream| &*upstream.address),
            Some("10.0.0.8:8443"),
            "the earlier upstream remains selected"
        );
    }

    /// One request for `llama` at `path` carrying a caller credential.
    fn llama_request(path: &'static str) -> praxis_filter::Request {
        praxis_filter::Request {
            headers: [
                (
                    http::header::HeaderName::from_static("x-model"),
                    http::HeaderValue::from_static("llama"),
                ),
                (
                    http::header::AUTHORIZATION,
                    http::HeaderValue::from_static("Bearer caller"),
                ),
            ]
            .into_iter()
            .collect(),
            method: http::Method::POST,
            uri: http::Uri::from_static(path),
        }
    }

    /// One model-less request to create a conversation.
    fn conversation_request() -> praxis_filter::Request {
        let mut request = llama_request("/v1/conversations");
        request.headers.remove(http::header::HeaderName::from_static("x-model"));
        request
    }

    #[test]
    fn a_candidate_has_a_route_through_a_dial_or_a_declared_cluster() {
        let declared: HashSet<Arc<str>> = HashSet::from([Arc::from("pool-a")]);
        for (dial, clusters, cluster, expected) in [
            (true, None, "pool-a", true),
            (true, Some(&declared), "pool-a", true),
            (true, Some(&declared), "pool-b", true),
            (false, None, "pool-b", true),
            (false, Some(&declared), "pool-a", true),
            (false, Some(&declared), "pool-b", false),
        ] {
            let candidate = &dialed("a", cluster, dial.then_some("10.0.0.1:8080"))[0];
            assert_eq!(
                has_route(candidate, clusters),
                expected,
                "dial {dial}, declared {}, cluster {cluster}",
                clusters.is_some()
            );
        }
    }

    #[tokio::test]
    async fn a_dialed_pick_sends_to_its_upstream_and_keeps_the_cluster() {
        let filter = dial_filter(dialed("east", "east", Some("10.0.0.9:8443")), "local", Some(&[]));
        let request = llama_request("/v1/chat/completions");
        let mut ctx = context(&request);
        let action = filter.on_request(&mut ctx).await.expect("routes");
        assert!(
            matches!(action, FilterAction::Continue),
            "an undeclared dialed cluster routes"
        );
        assert_eq!(
            ctx.cluster.as_deref(),
            Some("east"),
            "the cluster stays for metrics and affinity"
        );
        assert_eq!(
            ctx.upstream.as_ref().map(|upstream| &*upstream.address),
            Some("10.0.0.9:8443"),
            "sent to the built upstream"
        );
        assert_eq!(
            ctx.retry_policy.as_ref().map(|policy| policy.effective_max_retries()),
            Some(1),
            "with the dial's retry policy"
        );
    }

    #[tokio::test]
    async fn a_pick_without_a_dial_leaves_the_upstream_to_the_load_balancer() {
        let filter = dial_filter(dialed("east", "pool-east", None), "local", None);
        let request = llama_request("/v1/chat/completions");
        let mut ctx = context(&request);
        let action = filter.on_request(&mut ctx).await.expect("routes");
        assert!(matches!(action, FilterAction::Continue), "routes");
        assert_eq!(ctx.cluster.as_deref(), Some("pool-east"));
        assert!(ctx.upstream.is_none(), "the load_balancer picks the endpoint");
        assert!(ctx.retry_policy.is_none(), "and the retry policy");
    }

    #[tokio::test]
    async fn a_remote_dial_carries_no_credential() {
        let mut candidates = dialed("east", "east", Some("10.0.0.9:8443"));
        candidates[0].credential = Some(crate::metadata::CandidateCredential {
            strategy: "bearer_token".to_owned(),
            secret_ref: crate::metadata::CredentialRef {
                key: "token".to_owned(),
                name: "grid-model-client".to_owned(),
                namespace: "models".to_owned(),
            },
        });
        let filter = dial_filter(candidates, "local", Some(&[]));
        let request = llama_request("/v1/chat/completions?key=caller&trace=1");
        let mut ctx = context(&request);
        let action = filter.on_request(&mut ctx).await.expect("routes");
        assert!(matches!(action, FilterAction::Continue), "routes");
        assert!(ctx.upstream.is_some(), "dialed");
        assert!(
            ctx.request_headers_to_remove.contains(&http::header::AUTHORIZATION),
            "the caller's credential never leaves this site"
        );
        assert!(
            CREDENTIAL_METADATA
                .iter()
                .all(|key| !ctx.filter_metadata.contains_key(*key)),
            "this site's credential is never selected for another site"
        );
        assert_eq!(ctx.rewritten_path.as_deref(), Some("/v1/chat/completions?trace=1"));
    }

    #[tokio::test]
    async fn a_local_dial_authenticated_by_certificate_sends_no_authorization() {
        praxis_tls::provider::install();
        let dir = std::env::temp_dir().join(format!("grid-route-identified-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("test io");
        let ca = certs::generate_ca("grid-ca").expect("ca");
        let leaf = certs::generate_site_cert(&ca, "local").expect("leaf");
        let path = |name: &str, pem: &str| {
            let path = dir.join(name);
            std::fs::write(&path, pem).expect("test io");
            path.to_string_lossy().into_owned()
        };
        let tls = praxis_tls::ClusterTls {
            ca: None,
            client_cert: Some(praxis_tls::CertKeyPair {
                cert_path: path("tls.crt", &leaf.cert_pem),
                default: false,
                key_path: path("tls.key", &leaf.key_pem),
                server_names: Vec::new(),
            }),
            sni: Some("serving.models.svc".to_owned()),
            verify: true,
        };
        let upstream = praxis_core::connectivity::Upstream {
            address: Arc::from("10.0.0.7:8443"),
            authority: None,
            base_path: None,
            connection: Arc::default(),
            tls: Some(praxis_tls::CachedClusterTls::try_from_config(&tls).expect("client certificate")),
        };
        let retry = Arc::new(praxis_core::config::RetryPolicy::legacy_default());
        let mut candidates = dialed("local", "local-pool", None);
        candidates[0].dial = Some(Arc::new(crate::dial::Dialed::new("local-pool", upstream, retry)));
        let _cleaned = std::fs::remove_dir_all(&dir);
        let filter = dial_filter(candidates, "local", Some(&[]));
        let request = llama_request("/v1/chat/completions?key=caller");
        let mut ctx = context(&request);
        let action = filter.on_request(&mut ctx).await.expect("routes");
        assert!(matches!(action, FilterAction::Continue), "routes");
        assert!(
            ctx.request_headers_to_remove.contains(&http::header::AUTHORIZATION),
            "the caller's credential is never forwarded"
        );
        assert!(
            ctx.request_headers_to_set
                .iter()
                .all(|(name, _)| name != http::header::AUTHORIZATION),
            "and the certificate needs no token beside it"
        );
        assert_eq!(ctx.rewritten_path.as_deref(), Some("/v1/chat/completions"));
    }

    #[tokio::test]
    async fn a_local_dial_replaces_the_callers_authorization_with_its_token() {
        let mut candidates = dialed("local", "local-pool", Some("10.0.0.7:8000"));
        let token = http::HeaderValue::from_static("Bearer site-token");
        let dial = candidates[0].dial.take().expect("dialed");
        let dial = Arc::try_unwrap(dial)
            .expect("one owner")
            .with_credential(Some(token.clone()));
        candidates[0].dial = Some(Arc::new(dial));
        let filter = dial_filter(candidates, "local", Some(&[]));
        let request = llama_request("/v1/chat/completions?key=caller");
        let mut ctx = context(&request);
        let action = filter.on_request(&mut ctx).await.expect("routes");
        assert!(matches!(action, FilterAction::Continue), "routes");
        assert!(
            ctx.request_headers_to_remove.contains(&http::header::AUTHORIZATION),
            "the caller's credential is never forwarded"
        );
        assert_eq!(
            ctx.request_headers_to_set
                .iter()
                .filter(|(name, _)| name == http::header::AUTHORIZATION)
                .map(|(_, value)| value)
                .collect::<Vec<_>>(),
            [&token],
            "the dial's own token replaces it"
        );
        assert_eq!(ctx.rewritten_path.as_deref(), Some("/v1/chat/completions"));
    }

    #[tokio::test]
    async fn a_pinned_request_is_sent_to_the_dial_that_holds_its_state() {
        let filter = dial_filter(dialed("local", "local-pool", Some("10.0.0.7:8000")), "local", Some(&[]));
        let request = llama_request("/v1/conversations");
        let mut ctx = context(&request);
        let action = filter.on_request(&mut ctx).await.expect("routes");
        assert!(
            matches!(action, FilterAction::Continue),
            "the new conversation pins locally"
        );
        assert_eq!(ctx.cluster.as_deref(), Some("local-pool"));
        assert_eq!(
            ctx.upstream.as_ref().map(|upstream| &*upstream.address),
            Some("10.0.0.7:8000"),
            "the pin sends to the built upstream"
        );
        assert!(ctx.retry_policy.is_some(), "with its retry policy");
    }

    #[tokio::test]
    async fn a_new_conversation_does_not_pin_to_an_existing_only_local_site() {
        let mut candidates = dialed("local", "local-pool", Some("10.0.0.7:8000"));
        candidates[0].admission_state = AdmissionState::ExistingOnly;
        candidates.extend(dialed("remote", "remote-pool", Some("10.0.0.8:8000")));
        let filter = dial_filter(candidates, "local", Some(&[]));
        let request = llama_request("/v1/conversations");
        let mut ctx = context(&request);

        let action = filter.on_request(&mut ctx).await.expect("routes");

        assert!(
            matches!(action, FilterAction::Continue),
            "the remote site admits new work"
        );
        assert_eq!(ctx.cluster.as_deref(), Some("remote-pool"));

        let mut only_local = dialed("local", "local-pool", Some("10.0.0.7:8000"));
        only_local[0].admission_state = AdmissionState::ExistingOnly;
        let only_local = dial_filter(only_local, "local", Some(&[]));
        let mut local_ctx = context(&request);
        let local_action = only_local.on_request(&mut local_ctx).await.expect("answers");
        assert_eq!(refusal(&local_action).map(|(status, _)| status), Some(503));
    }

    #[tokio::test]
    async fn a_model_less_conversation_routes_to_a_remote_new_work_owner() {
        let filter = dial_filter(
            dialed("remote", "remote-pool", Some("10.0.0.8:8000")),
            "local",
            Some(&[]),
        );
        let request = conversation_request();
        let mut ctx = context(&request);

        let action = filter.on_request(&mut ctx).await.expect("routes");

        assert!(
            matches!(action, FilterAction::Continue),
            "the remote owner serves a model-less conversation"
        );
        assert_eq!(ctx.cluster.as_deref(), Some("remote-pool"));
    }

    #[tokio::test]
    async fn a_model_less_conversation_uses_the_preferred_regional_group_before_locality() {
        let mut remote = dialed("remote", "remote-preferred", Some("10.0.0.8:8000"));
        remote[0].selection_group = 0;
        let mut local = dialed("local", "local-fallback", Some("10.0.0.7:8000"));
        local[0].selection_group = 1;
        remote.extend(local);
        let filter = dial_filter(remote, "local", Some(&[]));
        let request = conversation_request();
        let mut ctx = context(&request);

        let action = filter.on_request(&mut ctx).await.expect("routes");

        assert!(
            matches!(action, FilterAction::Continue),
            "the preferred group serves the conversation"
        );
        assert_eq!(ctx.cluster.as_deref(), Some("remote-preferred"));
    }

    #[tokio::test]
    async fn a_model_less_conversation_prefers_a_healthy_remote_owner_over_a_demoted_local_owner() {
        let local = one("llama", "local", "local-pool", OPEN);
        let remote = one("llama", "remote", "remote-pool", OPEN);
        let mut snapshot = RouteSnapshot::from_static(local.into_iter().chain(remote).collect(), Arc::from("local"));
        snapshot.scores[0] = f64::NAN;
        let mut filter = filter(
            snapshot,
            AffinitySettings {
                enabled: false,
                ..AffinitySettings::default()
            },
        );
        filter.clusters = Some(["local-pool", "remote-pool"].into_iter().map(Arc::from).collect());
        let request = conversation_request();
        let mut ctx = context(&request);

        let action = filter.on_request(&mut ctx).await.expect("routes");

        assert!(
            matches!(action, FilterAction::Continue),
            "the healthy owner serves the conversation"
        );
        assert_eq!(ctx.cluster.as_deref(), Some("remote-pool"));
    }

    #[tokio::test]
    async fn a_model_less_conversation_never_selects_an_existing_only_candidate() {
        let mut drained = dialed("local", "local-drained", Some("10.0.0.7:8000"));
        drained[0].admission_state = AdmissionState::ExistingOnly;
        let open = dialed("local", "local-open", Some("10.0.0.7:8001"));
        let remote = dialed("remote", "remote-open", Some("10.0.0.8:8000"));
        drained.extend(open);
        drained.extend(remote);
        let filter = dial_filter(drained, "local", Some(&[]));
        let request = conversation_request();
        let mut ctx = context(&request);

        let action = filter.on_request(&mut ctx).await.expect("routes");

        assert!(
            matches!(action, FilterAction::Continue),
            "an open owner serves the conversation"
        );
        assert_ne!(ctx.cluster.as_deref(), Some("local-drained"));
    }

    #[tokio::test]
    async fn a_modelled_conversation_is_tagged_and_returns_to_its_model_owner() {
        let mut local = one("granite", "local", "local-granite", OPEN);
        local[0].dial = Some(dial_to("local-granite", "10.0.0.7:8000", 1));
        local.extend(dialed("remote", "remote-llama", Some("10.0.0.8:8000")));
        let filter = dial_filter(local, "local", Some(&[]));
        let create = llama_request("/v1/conversations");
        let mut create_ctx = context(&create);

        let action = filter.on_request(&mut create_ctx).await.expect("routes");

        assert!(
            matches!(action, FilterAction::Continue),
            "the llama site serves the conversation"
        );
        assert_eq!(create_ctx.cluster.as_deref(), Some("remote-llama"));
        assert!(
            create_ctx
                .request_headers_to_remove
                .contains(&http::header::ACCEPT_ENCODING),
            "a state-creating response is left uncompressed for id tagging"
        );

        let mut response = praxis_filter::Response {
            headers: http::HeaderMap::new(),
            status: http::StatusCode::OK,
        };
        create_ctx.response_header = Some(&mut response);
        create_ctx.upstream_reached = true;
        drop(filter.on_response(&mut create_ctx).await.expect("settles"));
        create_ctx.response_header = None;
        let mut body = Some(Bytes::from_static(br#"{"id":"conv_abc123"}"#));
        drop(filter.on_response_body(&mut create_ctx, &mut body, true).expect("tags"));
        let tagged = format!("conv_{}abc123", pin::tag("remote", "remote-llama", None));
        assert_eq!(
            body.as_deref(),
            Some(format!(r#"{{"id":"{tagged}"}}"#).as_bytes()),
            "the returned conversation id carries its selected owner"
        );

        let mut follow_up = llama_request("/v1/conversations");
        follow_up.uri = format!("/v1/conversations/{tagged}/items")
            .parse()
            .expect("valid stored-state path");
        let mut follow_up_ctx = context(&follow_up);
        let follow_up_action = filter.on_request(&mut follow_up_ctx).await.expect("routes");
        assert!(
            matches!(follow_up_action, FilterAction::Continue),
            "the tagged conversation is accepted"
        );
        assert_eq!(follow_up_ctx.cluster.as_deref(), Some("remote-llama"));
        assert_eq!(
            follow_up_ctx.rewritten_path.as_deref(),
            Some("/v1/conversations/conv_abc123/items")
        );
    }

    #[tokio::test]
    async fn a_model_less_conversation_skips_a_busy_dial_in_its_selection_group() {
        let mut busy = dialed("east", "east", Some("10.0.0.9:8443"));
        let health = Arc::clone(busy[0].dial.as_ref().expect("dialed").health());
        health.record(false, 0);
        health.record(false, 0);
        assert_eq!(
            health.admit_at(crate::health::monotonic_ms()),
            Admission::Probe,
            "one earlier request holds the down dial's probe"
        );
        busy.extend(dialed("west", "west", Some("10.0.0.10:8443")));
        let filter = dial_filter(busy, "local", Some(&[]));
        let request = conversation_request();
        let mut ctx = context(&request);

        let action = filter.on_request(&mut ctx).await.expect("routes");

        assert!(
            matches!(action, FilterAction::Continue),
            "the healthy owner serves the conversation"
        );
        assert_eq!(ctx.cluster.as_deref(), Some("west"));
    }

    #[tokio::test]
    async fn a_model_less_conversation_records_its_half_open_dial_probe() {
        let candidates = dialed("remote", "remote-pool", Some("10.0.0.8:8000"));
        let health = Arc::clone(candidates[0].dial.as_ref().expect("dialed").health());
        health.record(false, 0);
        health.record(false, 0);
        let filter = dial_filter(candidates, "local", Some(&[]));
        let request = conversation_request();
        let mut ctx = context(&request);

        let action = filter.on_request(&mut ctx).await.expect("routes");

        assert!(matches!(action, FilterAction::Continue), "the half-open dial is probed");
        assert!(
            ctx.get_filter_state::<RouteState>()
                .and_then(|state| state.dialed.as_ref())
                .is_some_and(|dialed| dialed.probe),
            "the response path must release the dial probe"
        );
    }

    #[test]
    fn a_dial_outcome_counts_only_a_failure_to_connect() {
        let budget = Duration::from_secs(9);
        let (within, past) = (Duration::from_secs(1), Duration::from_secs(120));
        assert_eq!(
            dial_outcome(false, true, within, budget),
            Some(false),
            "no head within the connect budget: connect, DNS, TLS or private refusal"
        );
        assert_eq!(
            dial_outcome(false, true, past, budget),
            None,
            "no head past the connect budget: a read timeout on an established connection"
        );
        for elapsed in [within, past] {
            assert_eq!(
                dial_outcome(true, true, elapsed, budget),
                Some(true),
                "any head proves the dial"
            );
            assert_eq!(
                dial_outcome(true, false, elapsed, budget),
                None,
                "a local answer never reached the dial"
            );
            assert_eq!(
                dial_outcome(false, false, elapsed, budget),
                None,
                "the dial never owned the outcome"
            );
        }
    }

    #[tokio::test]
    async fn a_down_dial_probed_by_another_request_sends_the_rest_elsewhere() {
        let mut candidates = dialed("east", "east", Some("10.0.0.9:8443"));
        candidates.extend(dialed("west", "west", Some("10.0.0.10:8443")));
        let east = Arc::clone(candidates[0].dial.as_ref().expect("dialed").health());
        east.record(false, 0);
        east.record(false, 0);
        assert_eq!(
            east.admit_at(crate::health::monotonic_ms()),
            Admission::Probe,
            "another request holds the probe"
        );
        let filter = dial_filter(candidates, "local", Some(&[]));
        let request = llama_request("/v1/chat/completions");
        for sent in 1..=8 {
            let mut ctx = context(&request);
            let action = filter.on_request(&mut ctx).await.expect("routes");
            assert!(matches!(action, FilterAction::Continue), "routes");
            assert_eq!(
                ctx.cluster.as_deref(),
                Some("west"),
                "request {sent} avoids the probed dial"
            );
        }

        let only = dial_filter(dialed("east", "east", Some("10.0.0.9:8443")), "local", Some(&[]));
        let probed = Arc::clone(
            only.snapshot.load().candidates[0]
                .dial
                .as_ref()
                .expect("dialed")
                .health(),
        );
        probed.record(false, 0);
        probed.record(false, 0);
        let mut first = context(&request);
        drop(only.on_request(&mut first).await.expect("routes"));
        let mut second = context(&request);
        drop(only.on_request(&mut second).await.expect("routes"));
        assert_eq!(
            second.cluster.as_deref(),
            Some("east"),
            "a probed dial still routes when it is the only one"
        );
        first.upstream_reached = true;
        drop(only.on_response(&mut first).await.expect("settles"));
        assert_eq!(
            probed.admit_at(crate::health::monotonic_ms()),
            Admission::Probe,
            "the settled probe is handed back"
        );
    }

    #[test]
    fn only_a_server_error_that_is_not_backpressure_speaks_against_a_site() {
        for (status, failing) in [
            (http::StatusCode::OK, false),
            (http::StatusCode::TOO_MANY_REQUESTS, false),
            (http::StatusCode::INTERNAL_SERVER_ERROR, true),
            (http::StatusCode::BAD_GATEWAY, true),
            (http::StatusCode::SERVICE_UNAVAILABLE, false),
            (http::StatusCode::GATEWAY_TIMEOUT, false),
        ] {
            assert_eq!(site_failure(status), failing, "{status}");
        }
    }

    /// Send one request through `filter` and answer it with `status`.
    async fn answer(filter: &GridSiteRouteFilter, status: http::StatusCode) {
        let request = llama_request("/v1/chat/completions");
        let mut head = praxis_filter::Response {
            headers: http::HeaderMap::new(),
            status,
        };
        let mut ctx = context(&request);
        drop(filter.on_request(&mut ctx).await.expect("routes"));
        ctx.upstream_reached = true;
        ctx.response_header = Some(&mut head);
        drop(filter.on_response(&mut ctx).await.expect("settles"));
    }

    #[tokio::test]
    async fn a_site_shedding_load_keeps_its_dial_and_one_answering_500_loses_it() {
        let candidates = dialed("east", "east", Some("10.0.0.9:8443"));
        let health = Arc::clone(candidates[0].dial.as_ref().expect("dialed").health());
        let filter = dial_filter(candidates, "local", Some(&[]));
        for status in [http::StatusCode::SERVICE_UNAVAILABLE, http::StatusCode::GATEWAY_TIMEOUT] {
            for _ in 0..100 {
                answer(&filter, status).await;
            }
            assert!(!health.down(), "a hundred answers of {status} say wait, not broken");
        }
        for _ in 0..50 {
            answer(&filter, http::StatusCode::INTERNAL_SERVER_ERROR).await;
        }
        assert!(health.down(), "a window of 500 takes it down");
    }

    #[tokio::test]
    async fn only_a_provider_gateway_is_believed_about_what_its_site_serves() {
        let candidates = dialed("east", "east", Some("10.0.0.9:8443"));
        let health = Arc::clone(candidates[0].dial.as_ref().expect("dialed").health());
        let filter = dial_filter(candidates, "local", Some(&[]));
        let request = llama_request("/v1/chat/completions");
        let mut head = praxis_filter::Response {
            headers: http::HeaderMap::new(),
            status: http::StatusCode::SERVICE_UNAVAILABLE,
        };
        head.headers.insert(
            crate::provider::REFUSAL_HEADER,
            http::HeaderValue::from_static(crate::provider::UNSERVED_CANDIDATE),
        );
        let mut ctx = context(&request);
        drop(filter.on_request(&mut ctx).await.expect("routes"));
        ctx.upstream_reached = true;
        ctx.response_header = Some(&mut head);
        drop(filter.on_response(&mut ctx).await.expect("settles"));
        assert!(
            filter.health.held_at(crate::health::monotonic_ms()).is_empty(),
            "a dial that is no provider hop sent the refusal reason: from it a 503 is backpressure"
        );
        assert!(!health.down());
    }

    #[tokio::test]
    async fn a_provider_hop_through_a_declared_cluster_holds_its_refused_candidate() {
        let candidates = one("llama", "east", "pool-a", OPEN);
        let id = Arc::clone(&candidates[0].stable_id);
        assert!(candidates[0].dial.is_none(), "no dial was built for this hop");
        let mut snapshot = RouteSnapshot::from_static(candidates, Arc::from("local"));
        snapshot.provider_hop_clusters = Arc::new(BTreeSet::from(["pool-a".to_owned()]));
        let filter = filter(
            snapshot,
            AffinitySettings {
                enabled: false,
                ..AffinitySettings::default()
            },
        );
        let request = llama_request("/v1/chat/completions");
        let mut head = praxis_filter::Response {
            headers: http::HeaderMap::new(),
            status: http::StatusCode::SERVICE_UNAVAILABLE,
        };
        head.headers.insert(
            crate::provider::REFUSAL_HEADER,
            http::HeaderValue::from_static(crate::provider::UNSERVED_CANDIDATE),
        );
        let mut ctx = context(&request);
        drop(filter.on_request(&mut ctx).await.expect("routes"));
        ctx.upstream_reached = true;
        ctx.response_header = Some(&mut head);
        drop(filter.on_response(&mut ctx).await.expect("settles"));
        assert_eq!(
            filter.health.held_at(crate::health::monotonic_ms()),
            BTreeSet::from([(Arc::from("pool-a"), id)]),
            "the site said it does not serve the candidate, whichever way the hop was built"
        );
    }

    #[test]
    fn while_a_dial_is_down_only_its_probe_moves_it() {
        let candidates = dialed("east", "east", Some("10.0.0.9:8443"));
        let dial = Arc::clone(candidates[0].dial.as_ref().expect("dialed"));
        let health = Arc::clone(dial.health());
        health.record(false, 0);
        health.record(false, 0);
        for _ in 0..2 {
            InFlight::over(&dial, false).settle(Some(http::StatusCode::OK), true);
        }
        assert!(
            health.down(),
            "answers to requests sent before it went down do not bring it back"
        );
        InFlight::over(&dial, true).settle(Some(http::StatusCode::SERVICE_UNAVAILABLE), true);
        InFlight::over(&dial, true).settle(Some(http::StatusCode::GATEWAY_TIMEOUT), true);
        assert!(health.down(), "a probe told to wait has not shown the site can serve");
        assert_eq!(
            health.admit_at(crate::health::COOLDOWN_MS),
            Admission::Probe,
            "and it hands the probe back without another cooldown"
        );
        health.release_probe();
        for _ in 0..2 {
            InFlight::over(&dial, true).settle(Some(http::StatusCode::OK), true);
        }
        assert!(!health.down(), "two good probes do");
    }

    #[tokio::test]
    async fn a_busy_preferred_dial_does_not_retry_in_the_affinity_fallback() {
        let mut candidates = dialed("east", "east", Some("10.0.0.9:8443"));
        candidates[0].selection_group = 0;
        let mut fallback = dialed("west", "west", Some("10.0.0.10:8443"));
        fallback[0].selection_group = 1;
        candidates.extend(fallback);
        let east = Arc::clone(candidates[0].dial.as_ref().expect("dialed").health());
        east.record(false, 0);
        east.record(false, 0);
        let filter = dial_filter(candidates, "local", Some(&[]));
        let request = llama_request("/v1/chat/completions");
        let mut probe = context(&request);
        drop(filter.on_request(&mut probe).await.expect("routes"));
        let mut busy = context(&request);
        drop(filter.on_request(&mut busy).await.expect("routes"));

        assert_eq!(
            busy.cluster.as_deref(),
            Some("east"),
            "a busy preferred dial does not use the affinity fallback"
        );
    }

    #[tokio::test]
    async fn two_unanswered_dialed_requests_take_the_dial_down() {
        let candidates = dialed("east", "east", Some("10.0.0.9:8443"));
        let health = Arc::clone(candidates[0].dial.as_ref().expect("dialed").health());
        let filter = dial_filter(candidates, "local", Some(&[]));
        let request = llama_request("/v1/chat/completions");
        for sent in 1..=2 {
            assert!(!health.down(), "up before request {sent} fails");
            let mut ctx = context(&request);
            let action = filter.on_request(&mut ctx).await.expect("routes");
            assert!(matches!(action, FilterAction::Continue), "routes");
            ctx.upstream_reached = true;
            let settled = filter.on_response(&mut ctx).await.expect("settles");
            assert!(matches!(settled, FilterAction::Continue), "settles");
        }
        assert!(health.down(), "two unanswered requests take it down");

        let mut ctx = context(&request);
        let action = filter.on_request(&mut ctx).await.expect("routes");
        assert!(
            matches!(action, FilterAction::Continue),
            "a down dial still routes when it is the only one"
        );
        let settled = filter.on_response(&mut ctx).await.expect("settles");
        assert!(matches!(settled, FilterAction::Continue), "settles");
        assert!(
            health.down(),
            "a client that left before the upstream answered proves nothing"
        );
    }

    /// The fence header the end-to-end fence tests configure.
    const ZONE: http::header::HeaderName = http::header::HeaderName::from_static("x-zone");

    /// `filter` with the fence on.
    fn fencing(filter: GridSiteRouteFilter) -> GridSiteRouteFilter {
        fencing_as(filter, true)
    }

    /// `filter` with the fence on, refusing when `enforce` and only logging otherwise.
    fn fencing_as(mut filter: GridSiteRouteFilter, enforce: bool) -> GridSiteRouteFilter {
        filter.sovereignty = Some(FenceConfig { header: ZONE, enforce });
        filter
    }

    /// `candidates` with `site` in `zone`.
    fn in_zone(mut candidates: Vec<RouteCandidate>, zone: &str) -> Vec<RouteCandidate> {
        for candidate in &mut candidates {
            candidate.sovereignty_zone = Some(Arc::from(zone));
        }
        candidates
    }

    /// A `llama` request at `path` carrying each of `lines` as a zone header line.
    fn zoned_request(path: &'static str, lines: &[&str]) -> praxis_filter::Request {
        let mut request = llama_request(path);
        for line in lines {
            request.headers.append(ZONE, http::HeaderValue::from_str(line).unwrap());
        }
        request
    }

    /// The status and body a refusal answered, `None` when the request went on.
    fn refusal(action: &FilterAction) -> Option<(u16, String)> {
        match action {
            FilterAction::TerminalResponse(response) => Some((
                response.status,
                String::from_utf8(response.body.clone().unwrap_or_default().to_vec()).unwrap(),
            )),
            FilterAction::Reject(rejection) => Some((rejection.status, String::new())),
            FilterAction::Continue
            | FilterAction::StreamingTerminalResponse(_)
            | FilterAction::Release
            | FilterAction::BodyDone => None,
        }
    }

    /// East in `eu` and west in `us`, both dialed, the fence on.
    fn east_west() -> GridSiteRouteFilter {
        let mut candidates = in_zone(dialed("east", "east", Some("10.0.0.9:8443")), "eu");
        candidates.extend(in_zone(dialed("west", "west", Some("10.0.0.10:8443")), "us"));
        fencing(dial_filter(candidates, "local", Some(&[])))
    }

    #[tokio::test]
    async fn a_fenced_request_naming_no_valid_zone_in_one_line_is_a_bad_request() {
        let filter = east_west();
        for lines in [&[][..], &[""], &[" , "], &["eu west"], &["eu", "us"]] {
            let request = zoned_request("/v1/chat/completions", lines);
            let mut ctx = context(&request);
            let action = filter.on_request(&mut ctx).await.expect("answers");
            let (status, body) = refusal(&action).unwrap_or_else(|| panic!("{lines:?} must be refused"));
            assert_eq!(status, 400, "{lines:?}");
            assert!(
                body.contains(r#""code":"sovereignty_zone_required""#),
                "{lines:?}: {body}"
            );
            assert!(ctx.cluster.is_none(), "{lines:?} selects nothing");
        }
    }

    #[tokio::test]
    async fn a_fenced_request_goes_only_to_its_zone_and_carries_the_canonical_list_on() {
        let filter = east_west();
        let request = zoned_request("/v1/chat/completions", &[" US , us"]);
        for sent in 1..=20 {
            let mut ctx = context(&request);
            let action = filter.on_request(&mut ctx).await.expect("routes");
            assert!(refusal(&action).is_none(), "request {sent} routes");
            assert_eq!(ctx.cluster.as_deref(), Some("west"), "request {sent} stays in us");
            assert_eq!(
                ctx.request_headers_to_set
                    .iter()
                    .filter(|(name, _)| *name == ZONE)
                    .map(|(_, value)| value.as_bytes())
                    .collect::<Vec<_>>(),
                [b"us".as_slice()],
                "the caller's copy is replaced by the canonical list"
            );
        }
    }

    #[tokio::test]
    async fn a_fence_no_serving_site_lies_in_is_forbidden_and_an_unknown_model_is_not_found() {
        let filter = east_west();
        let request = zoned_request("/v1/chat/completions", &["ch"]);
        let mut ctx = context(&request);
        let (status, body) = refusal(&filter.on_request(&mut ctx).await.expect("answers")).expect("refused");
        assert_eq!(status, 403);
        assert!(body.contains(r#""code":"sovereignty_zone""#), "{body}");
        assert!(ctx.cluster.is_none(), "nothing is selected");

        let mut unknown = zoned_request("/v1/chat/completions", &["eu"]);
        unknown
            .headers
            .insert("x-model", http::HeaderValue::from_static("mistral"));
        let mut unknown_ctx = context(&unknown);
        let answered = refusal(&filter.on_request(&mut unknown_ctx).await.expect("answers")).expect("refused");
        assert_eq!(answered.0, 404, "a model no site serves is unknown, whatever the fence");
    }

    #[tokio::test]
    async fn without_a_fence_the_zone_header_is_ignored() {
        let mut filter = east_west();
        filter.sovereignty = None;
        let request = zoned_request("/v1/chat/completions", &["ch"]);
        let mut picked = BTreeSet::new();
        for _ in 0..40 {
            let mut ctx = context(&request);
            let action = filter.on_request(&mut ctx).await.expect("routes");
            assert!(refusal(&action).is_none(), "routes");
            picked.extend(ctx.cluster.as_deref().map(str::to_owned));
        }
        assert_eq!(picked, BTreeSet::from(["east".to_owned(), "west".to_owned()]));
    }

    #[tokio::test]
    async fn a_fence_refuses_a_cluster_another_filter_chose() {
        let filter = east_west();
        for model in [Some("llama"), None] {
            let mut request = zoned_request("/v1/chat/completions", &["eu"]);
            if model.is_none() {
                request.headers.remove("x-model");
            }
            let mut ctx = context(&request);
            ctx.cluster = Some(Arc::from("earlier-cluster"));
            let (status, _) = refusal(&filter.on_request(&mut ctx).await.expect("answers")).expect("refused");
            assert_eq!(
                status, 403,
                "model {model:?}: the fence cannot check another filter's pick"
            );
        }
    }

    #[tokio::test]
    async fn a_busy_in_zone_dial_is_never_traded_for_a_site_outside_the_fence() {
        let filter = east_west();
        let east = Arc::clone(
            filter.snapshot.load().candidates[0]
                .dial
                .as_ref()
                .expect("dialed")
                .health(),
        );
        east.record(false, 0);
        east.record(false, 0);
        let request = zoned_request("/v1/chat/completions", &["eu"]);
        let mut probe = context(&request);
        drop(filter.on_request(&mut probe).await.expect("routes"));
        for sent in 1..=8 {
            let mut ctx = context(&request);
            let action = filter.on_request(&mut ctx).await.expect("routes");
            assert!(refusal(&action).is_none(), "request {sent} routes");
            assert_eq!(ctx.cluster.as_deref(), Some("east"), "request {sent} stays in eu");
        }
    }

    #[tokio::test]
    async fn a_pinned_request_is_fenced_like_any_other() {
        let local = in_zone(dialed("local", "local-pool", Some("10.0.0.7:8000")), "eu");
        let filter = fencing(dial_filter(local, "local", Some(&[])));
        let outside = zoned_request("/v1/conversations", &["us"]);
        let mut ctx = context(&outside);
        let (status, _) = refusal(&filter.on_request(&mut ctx).await.expect("answers")).expect("refused");
        assert_eq!(status, 403, "state outside the fence is not reached");
        assert!(ctx.upstream.is_none(), "nothing is dialed");

        let inside = zoned_request("/v1/conversations", &["eu"]);
        let mut inside_ctx = context(&inside);
        let action = filter.on_request(&mut inside_ctx).await.expect("routes");
        assert!(refusal(&action).is_none(), "state inside the fence is reached");
        assert_eq!(inside_ctx.cluster.as_deref(), Some("local-pool"));
    }

    #[tokio::test]
    async fn a_tagged_existing_only_owner_remains_subject_to_the_sovereignty_fence() {
        let candidates = in_zone(one("llama", "local", "pool-a", AdmissionState::ExistingOnly), "eu");
        let snapshot = RouteSnapshot::from_static(candidates, Arc::from("local"));
        let filter = fencing(filter(snapshot, AffinitySettings::default()));
        let conversation_id = format!("conv_{}conversation-1", pin::tag("local", "pool-a", None));
        let path = format!("/v1/conversations/{conversation_id}");
        for (zone, allowed) in [("us", false), ("eu", true)] {
            let mut request = state_request(http::Method::GET, &path, false);
            request.headers.insert(ZONE, http::HeaderValue::from_static(zone));
            let mut ctx = context(&request);

            let action = filter
                .on_request(&mut ctx)
                .await
                .expect("checks the tagged owner's zone");

            if allowed {
                assert!(
                    refusal(&action).is_none(),
                    "the owner remains available inside its zone"
                );
                assert_eq!(ctx.cluster.as_deref(), Some("pool-a"));
            } else {
                assert_eq!(refusal(&action).map(|(status, _)| status), Some(403));
                assert!(ctx.cluster.is_none(), "the owner is not selected outside the fence");
                assert!(ctx.upstream.is_none(), "no upstream is contacted");
            }
        }
    }

    #[tokio::test]
    async fn an_auditing_fence_refuses_nothing_and_leaves_the_header_alone() {
        let mut candidates = in_zone(dialed("east", "east", Some("10.0.0.9:8443")), "eu");
        candidates.extend(in_zone(dialed("west", "west", Some("10.0.0.10:8443")), "us"));
        let filter = fencing_as(dial_filter(candidates, "local", Some(&[])), false);
        for lines in [&[][..], &["eu west"], &["eu", "us"], &["ch"], &["eu"]] {
            let request = zoned_request("/v1/chat/completions", lines);
            let mut picked = BTreeSet::new();
            for _ in 0..40 {
                let mut ctx = context(&request);
                let action = filter.on_request(&mut ctx).await.expect("routes");
                assert!(
                    refusal(&action).is_none(),
                    "{lines:?}: an auditing fence refuses nothing"
                );
                assert!(
                    ctx.request_headers_to_set.iter().all(|(name, _)| *name != ZONE),
                    "{lines:?}: an auditing fence only observes"
                );
                picked.extend(ctx.cluster.as_deref().map(str::to_owned));
            }
            assert_eq!(
                picked,
                BTreeSet::from(["east".to_owned(), "west".to_owned()]),
                "{lines:?}: routed as if unfenced"
            );
        }

        let mut ctx = {
            let request = zoned_request("/v1/chat/completions", &["eu"]);
            let mut ctx = context(&request);
            ctx.cluster = Some(Arc::from("earlier-cluster"));
            let action = filter.on_request(&mut ctx).await.expect("routes");
            assert!(refusal(&action).is_none(), "an earlier route is kept, only logged");
            ctx.cluster.clone()
        };
        assert_eq!(ctx.take().as_deref(), Some("earlier-cluster"));
    }

    #[tokio::test]
    async fn an_auditing_fence_lets_a_pin_outside_its_zones_through() {
        let local = in_zone(dialed("local", "local-pool", Some("10.0.0.7:8000")), "eu");
        let filter = fencing_as(dial_filter(local, "local", Some(&[])), false);
        let request = zoned_request("/v1/conversations", &["us"]);
        let mut ctx = context(&request);
        let action = filter.on_request(&mut ctx).await.expect("routes");
        assert!(refusal(&action).is_none(), "only logged");
        assert_eq!(ctx.cluster.as_deref(), Some("local-pool"));
    }

    // ---------------------------------------------------------------------------
    // Test Utilities
    // ---------------------------------------------------------------------------

    /// A cacheable chat prompt containing `size` bytes of text.
    fn chat_prompt(size: usize) -> Bytes {
        Bytes::from(format!(
            r#"{{"model":"llama","messages":[{{"role":"user","content":"{}"}}]}}"#,
            "x".repeat(size)
        ))
    }

    /// The filter a control step serves: reading its `snapshot`, recording dial outcomes in its
    /// `health`, affinity at its defaults, and its turn counter starting at zero.
    pub(crate) fn filter_over(
        snapshot: Arc<ArcSwap<RouteSnapshot>>,
        health: Arc<ClusterHealth>,
    ) -> GridSiteRouteFilter {
        GridSiteRouteFilter {
            snapshot,
            health,
            clusters: None,
            model_header: http::header::HeaderName::from_static("x-model"),
            sovereignty: None,
            affinity: Arc::default(),
            turn: AtomicUsize::new(0),
        }
    }

    /// The request id source every test context shares.
    static IDS: LazyLock<praxis_core::id::IdGenerator> = LazyLock::new(|| praxis_core::id::IdGenerator::with_seed(0));

    /// A context as the pipeline hands it to the first selecting filter.
    pub(crate) fn context(request: &praxis_filter::Request) -> HttpFilterContext<'_> {
        HttpFilterContext {
            buffered_request_body: None,
            body_done_indices: Vec::new(),
            branch_iterations: std::collections::HashMap::new(),
            client_addr: None,
            cluster: None,
            current_filter_id: Some(0),
            downstream_tls: false,
            metrics_route: None,
            peer_identity: None,
            extensions: praxis_filter::RequestExtensions::default(),
            executed_branch_filters: Vec::new(),
            executed_filter_indices: Vec::new(),
            extra_request_headers: Vec::new(),
            request_headers_to_remove: Vec::new(),
            request_headers_to_set: Vec::new(),
            filter_metadata: std::collections::HashMap::new(),
            grpc_completion: None,
            prior_pre_read_mutations: Vec::new(),
            pre_read_mutations: Vec::new(),
            structured_metadata: std::collections::HashMap::new(),
            filter_results: std::collections::HashMap::new(),
            filter_state: std::collections::HashMap::new(),
            health_registry: None,
            hedge_policy: None,
            id_generator: &IDS,
            kv_stores: None,
            session_stores: None,
            subrequest_client: None,
            subrequest_response_mode: praxis_filter::SubRequestResponseMode::Buffered,
            request,
            request_body_bytes: 0,
            request_body_mode: BodyMode::Stream,
            request_start: Instant::now(),
            response_body_bytes: 0,
            response_body_mode: BodyMode::Stream,
            response_header: None,
            response_headers_modified: false,
            upstream_reached: false,
            selected_endpoint_index: None,
            attempted_endpoints: Vec::new(),
            retry_policy: None,
            route_retry_policy: None,
            cluster_retry_state: None,
            cluster_retry_state_released: false,
            endpoint_reselector: None,
            pinned_endpoint_address: None,
            time_source: &praxis_core::time::SystemTimeSource,
            rewritten_path: None,
            upstream: None,
        }
    }
}
