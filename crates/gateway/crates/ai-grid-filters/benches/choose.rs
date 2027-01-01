//! Per-request selection time and allocations, with prefix affinity off.

use std::{
    collections::HashMap,
    pin::pin,
    sync::{Arc, LazyLock},
    task::{Context, Poll, Waker},
    time::Instant,
};

use ai_grid_filters::{
    AdmissionState, Binding, CandidateCredential, CapabilityKind, ClusterHealth, CredentialRef, DialConfig, Dialed,
    RouteCandidate, RouteSnapshot, load_serving_config, register_grid_filters, spawn_grid_routing,
};
use arc_swap::ArcSwap;
use divan::Bencher;
use http::{HeaderName, HeaderValue, Method, Uri};
use praxis_core::{id::IdGenerator, time::SystemTimeSource};
use praxis_filter::{
    AnyFilter, BodyMode, FilterAction, FilterError, FilterRegistry, HttpFilter, HttpFilterContext, Request,
    RequestExtensions, SubRequestResponseMode,
};

/// The request id source every call shares.
static IDS: LazyLock<IdGenerator> = LazyLock::new(|| IdGenerator::with_seed(0));

/// Count allocations only inside the benchmark's measured iterations.
#[global_allocator]
static ALLOC: divan::AllocProfiler = divan::AllocProfiler::system();

/// The normal, queued fallback, and unknown-capacity selection paths.
#[derive(Clone, Copy)]
enum Shape {
    /// Every site has measured room.
    Measured,
    /// Every site has a backlog despite low measured saturation.
    Backlogged,
    /// Only the first site has measured capacity and saturation.
    Mixed,
    /// Every site has fresh pressure but no known capacity.
    PressureOnly,
}

/// `sites` candidates serving `llama` with the selected pressure pattern.
fn snapshot(sites: u32, shape: Shape) -> RouteSnapshot {
    let candidates = (1..=sites)
        .map(|index| {
            let site: Arc<str> = Arc::from(format!("site-{index}"));
            RouteCandidate {
                expires_at_ms: None,
                admission_state: AdmissionState::NewAndExisting,
                capacity: (!matches!(shape, Shape::PressureOnly) && (!matches!(shape, Shape::Mixed) || index == 1))
                    .then_some(8.0),
                rho: (!matches!(shape, Shape::Mixed) || index == 1)
                    .then_some(f64::from(index) / f64::from(sites.saturating_add(1))),
                backlog: Some(matches!(shape, Shape::Backlogged)),
                full: None,
                relieved: None,
                silent: false,
                cluster: Arc::from(format!("pool-{index}")),
                credential: None,
                fresh: true,
                kind: CapabilityKind::InferenceModel,
                name: Arc::from("llama"),
                publishes_load: true,
                rank: None,
                selection_tier: None,
                selection_group: 0,
                site: Arc::clone(&site),
                sovereignty_zone: None,
                stable_id: site,
                dial: None,
                weight: 1,
            }
        })
        .collect();
    let mut snapshot = RouteSnapshot::from_static(candidates, Arc::from("site-1"));
    snapshot
        .scores
        .fill(if matches!(shape, Shape::Backlogged) { 2.0 } else { 0.0 });
    snapshot
}

/// The registered `grid_site_route` filter over `snapshot`, affinity off via its filter block.
fn filter(snapshot: RouteSnapshot) -> Result<Box<dyn HttpFilter>, FilterError> {
    let mut config = load_serving_config("testdata/serving-config.json")?;
    config.peers.clear();
    let runtime = spawn_grid_routing(&config, &DialConfig::default(), Binding::default())?;
    let mut registry = FilterRegistry::with_builtins();
    let snapshot = Arc::new(ArcSwap::from_pointee(snapshot));
    register_grid_filters(
        &mut registry,
        snapshot,
        runtime.affinity(),
        Arc::new(ClusterHealth::default()),
        runtime.tuning(),
    )?;
    let block: serde_yaml::Value = serde_yaml::from_str("prefix_affinity: {enabled: false}")
        .map_err(|error| -> FilterError { error.to_string().into() })?;
    // Building the filter adopts its affinity settings; the runtime's health tick stops on drop.
    let filter = match registry.create("grid_site_route", &block)? {
        AnyFilter::Http(filter) => filter,
        AnyFilter::Tcp(_) => return Err("grid_site_route is not an HTTP filter".into()),
    };
    drop(runtime);
    Ok(filter)
}

/// A context as the pipeline hands it to the first selecting filter: nothing chosen yet.
fn context(request: &Request) -> HttpFilterContext<'_> {
    HttpFilterContext {
        buffered_request_body: None,
        body_done_indices: Vec::new(),
        branch_iterations: HashMap::new(),
        client_addr: None,
        cluster: None,
        current_filter_id: Some(0),
        downstream_tls: false,
        metrics_route: None,
        peer_identity: None,
        extensions: RequestExtensions::default(),
        executed_branch_filters: Vec::new(),
        executed_filter_indices: Vec::new(),
        extra_request_headers: Vec::new(),
        request_headers_to_remove: Vec::new(),
        request_headers_to_set: Vec::new(),
        filter_metadata: HashMap::new(),
        grpc_completion: None,
        prior_pre_read_mutations: Vec::new(),
        pre_read_mutations: Vec::new(),
        structured_metadata: HashMap::new(),
        filter_results: HashMap::new(),
        filter_state: HashMap::new(),
        health_registry: None,
        hedge_policy: None,
        id_generator: &IDS,
        kv_stores: None,
        session_stores: None,
        subrequest_client: None,
        subrequest_response_mode: SubRequestResponseMode::Buffered,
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
        time_source: &SystemTimeSource,
        rewritten_path: None,
        upstream: None,
    }
}

/// One `on_request`, polled to completion, with request-local mutation buffers reset.
fn route(filter: &dyn HttpFilter, ctx: &mut HttpFilterContext<'_>) -> bool {
    // The call has no await point on this path, so one poll completes it.
    let routed = {
        let mut call = pin!(filter.on_request(ctx));
        let polled = call.as_mut().poll(&mut Context::from_waker(Waker::noop()));
        matches!(polled, Poll::Ready(Ok(FilterAction::Continue)))
    };
    let chosen = ctx.cluster.take().is_some();
    ctx.upstream = None;
    ctx.retry_policy = None;
    ctx.request_headers_to_remove.clear();
    ctx.request_headers_to_set.clear();
    routed && chosen
}

/// One request through the filter over `sites` measured sites.
#[divan::bench(args = [2, 4, 16, 64, 65, 128])]
fn choose(bencher: Bencher<'_, '_>, sites: u32) {
    measure(bencher, sites, Shape::Measured);
}

/// A single measured match in a growing inventory on the same site and cluster.
#[divan::bench(args = [1, 16, 128, 1_024])]
#[expect(clippy::expect_used, reason = "bench setup")]
fn model_inventory(bencher: Bencher<'_, '_>, models: u32) {
    let single = snapshot(1, Shape::Measured);
    let first = single.candidates.first().expect("one candidate");
    let mut candidates = vec![first.clone()];
    for index in 1..models {
        let mut other = first.clone();
        other.name = Arc::from(format!("other-{index}"));
        other.stable_id = Arc::clone(&other.name);
        candidates.push(other);
    }

    let mut inventory = RouteSnapshot::from_static(candidates, single.local_site);
    inventory.scores.fill(0.0);
    measure_fresh(bencher, inventory);
}

/// Publish a new inventory of the same size, including the work moved off the request path.
#[divan::bench(args = [1, 16, 128, 1_024])]
#[expect(clippy::expect_used, reason = "bench setup and reload must succeed")]
fn reload_inventory(bencher: Bencher<'_, '_>, models: u32) {
    let mut config = load_serving_config("testdata/serving-config.json").expect("serving fixture");
    config.peers.clear();
    config.candidates.truncate(1);
    let first = config.candidates.first().expect("one candidate").clone();
    for index in 1..models {
        let mut other = first.clone();
        other.name = format!("other-{index}");
        config.candidates.push(other);
    }
    let mut changed = config.clone();
    "replacement".clone_into(&mut changed.candidates.first_mut().expect("one candidate").name);
    let runtime = spawn_grid_routing(&config, &DialConfig::default(), Binding::default()).expect("runtime");
    let mut next = &changed;
    bencher.bench_local(|| {
        let outcome = runtime.reload(next).expect("valid inventory").expect("changed model");
        next = if std::ptr::eq(next, &config) { &changed } else { &config };
        outcome
    });
}

/// The queue fallback when no site is queue-free.
#[divan::bench(args = [2, 4, 16, 64])]
fn backlogged(bencher: Bencher<'_, '_>, sites: u32) {
    measure(bencher, sites, Shape::Backlogged);
}

/// Unknown-capacity participation beside one measured site.
#[divan::bench(args = [2, 4, 16, 64])]
fn mixed(bencher: Bencher<'_, '_>, sites: u32) {
    measure(bencher, sites, Shape::Mixed);
}

/// Fresh pressure guides the draw before any site has learned capacity.
#[divan::bench(args = [2, 4, 16, 64])]
fn pressure_only(bencher: Bencher<'_, '_>, sites: u32) {
    measure(bencher, sites, Shape::PressureOnly);
}

/// Warm up the filter before measuring requests and allocator calls.
#[expect(clippy::expect_used, reason = "bench setup")]
fn measure(bencher: Bencher<'_, '_>, sites: u32, shape: Shape) {
    let filter = filter(snapshot(sites, shape)).expect("the filter builds");
    let request = Request {
        headers: [(HeaderName::from_static("x-model"), HeaderValue::from_static("llama"))]
            .into_iter()
            .collect(),
        method: Method::POST,
        uri: Uri::from_static("/v1/chat/completions"),
    };
    let mut ctx = context(&request);
    assert!(route(filter.as_ref(), &mut ctx), "the first request routes");
    bencher.bench_local(|| route(filter.as_ref(), &mut ctx));
}

/// A local pick whose candidate carries a credential the router selects for `credential_inject`.
#[divan::bench(args = [4])]
fn local_credentialed(bencher: Bencher<'_, '_>, sites: u32) {
    let mut snapshot = snapshot(sites, Shape::Measured);
    for candidate in &mut snapshot.candidates {
        candidate.site = Arc::clone(&snapshot.local_site);
        candidate.credential = Some(CandidateCredential {
            strategy: "bearer_token".to_owned(),
            secret_ref: CredentialRef {
                key: "token".to_owned(),
                name: "grid-model-client".to_owned(),
                namespace: "models".to_owned(),
            },
        });
    }
    measure_fresh(bencher, snapshot);
}

/// A pick of another site's gateway: hop context, and the caller's credentials removed.
#[divan::bench(args = [4])]
fn provider_hop(bencher: Bencher<'_, '_>, sites: u32) {
    let mut snapshot = snapshot(sites, Shape::Measured);
    snapshot.local_site = Arc::from("local");
    snapshot.provider_hop_clusters = Arc::new(
        snapshot
            .candidates
            .iter()
            .map(|candidate| candidate.cluster.to_string())
            .collect(),
    );
    measure_fresh(bencher, snapshot);
}

/// One request per iteration on a fresh context, so growth in its buffers is counted.
#[expect(clippy::expect_used, reason = "bench setup")]
fn measure_fresh(bencher: Bencher<'_, '_>, snapshot: RouteSnapshot) {
    let filter = filter(snapshot).expect("the filter builds");
    let request = Request {
        headers: [(HeaderName::from_static("x-model"), HeaderValue::from_static("llama"))]
            .into_iter()
            .collect(),
        method: Method::POST,
        uri: Uri::from_static("/v1/chat/completions"),
    };
    assert!(
        route(filter.as_ref(), &mut context(&request)),
        "the first request routes"
    );
    bencher
        .with_inputs(|| context(&request))
        .bench_local_refs(|ctx| route(filter.as_ref(), ctx));
}

/// A pick of another site's gateway over a mutual TLS dial the gateway built.
#[divan::bench(args = [4])]
fn dialed(bencher: Bencher<'_, '_>, sites: u32) {
    measure_dialed(bencher, sites);
}

/// Mutual TLS dials to every site, checked to reuse their read TLS material across 1k requests.
#[expect(clippy::expect_used, reason = "bench setup")]
fn measure_dialed(bencher: Bencher<'_, '_>, sites: u32) {
    let (dial, built) = mutual_tls_dial().expect("the dial builds");
    let mut snapshot = snapshot(sites, Shape::Measured);
    snapshot.local_site = Arc::from("local");
    for candidate in &mut snapshot.candidates {
        candidate.dial = Some(Arc::clone(&dial));
    }
    snapshot.provider_hop_clusters = Arc::new(
        snapshot
            .candidates
            .iter()
            .map(|candidate| candidate.cluster.to_string())
            .collect(),
    );
    let filter = filter(snapshot).expect("the filter builds");
    let request = Request {
        headers: [(HeaderName::from_static("x-model"), HeaderValue::from_static("llama"))]
            .into_iter()
            .collect(),
        method: Method::POST,
        uri: Uri::from_static("/v1/chat/completions"),
    };
    for _ in 0..1_000 {
        let mut ctx = context(&request);
        let routed = {
            let mut call = pin!(filter.on_request(&mut ctx));
            let polled = call.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            matches!(polled, Poll::Ready(Ok(FilterAction::Continue)))
        };
        assert!(routed, "routes");
        let sent = ctx
            .upstream
            .as_ref()
            .and_then(|upstream| upstream.tls.as_ref())
            .and_then(|tls| tls.client_cert())
            .expect("dialed with this site's identity");
        assert!(
            Arc::ptr_eq(sent, &built),
            "the request reuses the TLS material read at apply"
        );
    }
    bencher
        .with_inputs(|| context(&request))
        .bench_local_refs(|ctx| route(filter.as_ref(), ctx));
}

/// A mutual TLS dial with a fresh grid identity, built as an apply builds it, and the certificate it read.
fn mutual_tls_dial() -> Result<(Arc<Dialed>, Arc<praxis_tls::CachedClientCert>), FilterError> {
    let dir = std::env::temp_dir().join(format!("grid-bench-dial-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|error| -> FilterError { error.to_string().into() })?;
    let ca = certs::generate_ca("grid-ca").map_err(|error| -> FilterError { error.to_string().into() })?;
    let leaf = certs::generate_site_cert(&ca, "local").map_err(|error| -> FilterError { error.to_string().into() })?;
    let write = |name: &str, pem: &str| {
        std::fs::write(dir.join(name), pem).map_err(|error| -> FilterError { error.to_string().into() })
    };
    write("ca.crt", &ca.cert_pem)?;
    write("tls.crt", &leaf.cert_pem)?;
    write("tls.key", &leaf.key_pem)?;
    praxis_tls::provider::install();
    let path = |name: &str| dir.join(name).to_string_lossy().into_owned();
    let tls = praxis_tls::ClusterTls {
        ca: Some(praxis_tls::CaConfig {
            ca_path: path("ca.crt"),
            crl_paths: Vec::new(),
        }),
        client_cert: Some(praxis_tls::CertKeyPair {
            cert_path: path("tls.crt"),
            default: false,
            key_path: path("tls.key"),
            server_names: Vec::new(),
        }),
        sni: Some("site-2.grid.internal".to_owned()),
        verify: true,
    };
    let cached = praxis_tls::CachedClusterTls::try_from_config(&tls)
        .map_err(|error| -> FilterError { error.to_string().into() })?;
    let read = cached
        .client_cert()
        .cloned()
        .ok_or_else(|| -> FilterError { "no client certificate read".into() })?;
    let upstream = praxis_core::connectivity::Upstream {
        address: Arc::from("site-2.example.com:8443"),
        authority: None,
        base_path: None,
        connection: Arc::default(),
        tls: Some(cached),
    };
    let dial = Dialed::new(
        "site-2",
        upstream,
        Arc::new(praxis_core::config::RetryPolicy::legacy_default()),
    );
    Ok((Arc::new(dial), read))
}

fn main() {
    divan::main();
}
