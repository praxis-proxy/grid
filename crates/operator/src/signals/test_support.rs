//! Shared fixtures and helpers for the signals tests.

pub(super) use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(super) use super::*;
pub(super) use crate::{
    metrics_scraper::MetricsScrapeError,
    signals::{admission::*, endpoints::*, parse::*, poll::*, render::*, store::*},
};

/// The queue metric the shared fixtures use.
pub(super) const QUEUE: &str = "llm_d_epp_average_queue_size";

pub(super) fn peer_sample(metric: &str, provider: &str, value: f64) -> Observation {
    Observation {
        metric: metric.to_owned(),
        labels: BTreeMap::from([
            (SITE_LABEL.to_owned(), "retail".to_owned()),
            (PROVIDER_LABEL.to_owned(), provider.to_owned()),
        ]),
        value,
        timestamp_ms: None,
        age: Duration::ZERO,
    }
}

pub(super) fn bound_fresh(observations: Vec<Observation>, peer: &str) -> Vec<Observation> {
    bound_peer(observations, peer, &mut Slots::default())
}

pub(super) fn ready(providers: impl IntoIterator<Item = String>) -> Vec<Observation> {
    providers
        .into_iter()
        .map(|provider| peer_sample(crate::readiness::READY_SIGNAL, &provider, 1.0))
        .collect()
}

pub(super) fn source_batch(provider: &str, uid: &str, sequence: u64, value: f64) -> Vec<Observation> {
    source_batch_generation(provider, uid, 7, sequence, value)
}

pub(super) fn source_batch_generation(
    provider: &str,
    uid: &str,
    generation: u64,
    sequence: u64,
    value: f64,
) -> Vec<Observation> {
    parse(&format!(
        "grid_provider_config_generation{{grid_site=\"retail\",grid_provider=\"{provider}\",provider_uid=\"{uid}\",publisher_epoch=\"1\",batch_sequence=\"{sequence}\",batch_samples=\"1\"}} {generation} 2000\n\
             llm_d_epp_average_queue_size{{grid_site=\"retail\",grid_provider=\"{provider}\"}} {value} 2000\n"
    ))
}

pub(super) fn source_generations(
    provider: &str,
    uid: &str,
    generation: u64,
) -> BTreeMap<String, BTreeMap<String, u64>> {
    BTreeMap::from([(provider.to_owned(), BTreeMap::from([(uid.to_owned(), generation)]))])
}

pub(super) fn source_uids(provider: &str, uid: &str) -> BTreeMap<String, BTreeMap<String, u64>> {
    source_generations(provider, uid, 7)
}

pub(super) fn ingest_relay(receiver: &grid_signals::LoadStore, observations: &[Observation]) {
    let wall = UNIX_EPOCH + Duration::from_secs(10);
    let (body, ..) = render_contract_block(observations, &[], Duration::ZERO, wall, MAX_RELAY_BYTES);
    receiver.ingest_at(&body, 10_000, 10_000, "retail");
}

pub(super) fn named(rows: &[Observation]) -> BTreeSet<&str> {
    rows.iter()
        .filter_map(|row| row.labels.get(PROVIDER_LABEL).map(String::as_str))
        .collect()
}

pub(super) fn serving() -> impl Iterator<Item = String> {
    (0..MAX_PEER_PROVIDERS).map(|i| format!("p{i:03}"))
}

pub(super) fn source_fence(provider: &str, uid: &str, sequence: u64) -> Vec<Observation> {
    source_batch(provider, uid, sequence, 0.0)
        .iter()
        .find(|row| row.metric == grid_signals::revision::METRIC)
        .map(invalidation)
        .into_iter()
        .collect()
}

pub(super) async fn held_peer(site: &'static str, release: tokio::sync::oneshot::Receiver<()>) -> PeerSite {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut request = [0_u8; 1024];
        drop(stream.read(&mut request).await);
        drop(release.await);
        let body = format!("inference_pool_average_queue_size{{grid_site=\"{site}\",grid_provider=\"pool\"}} 1\n");
        let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        drop(stream.write_all(response.as_bytes()).await);
    });
    PeerSite {
        name: site.to_owned(),
        url: format!("http://{addr}{SIGNALS_PATH}"),
        pins: Vec::new(),
        answering: true,
        alias: None,
    }
}

pub(super) async fn peer_serving(site: &str, body: String) -> PeerSite {
    PeerSite {
        name: site.to_owned(),
        url: serve_once(body).await,
        pins: Vec::new(),
        answering: true,
        alias: None,
    }
}

pub(super) async fn serve_once(body: String) -> String {
    serve_once_with(body, String::new()).await
}

pub(super) async fn serve_once_with(body: String, headers: String) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut request = [0_u8; 1024];
        drop(stream.read(&mut request).await);
        let response = format!(
            "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        drop(stream.write_all(response.as_bytes()).await);
    });
    format!("http://{addr}{SIGNALS_PATH}")
}

pub(super) fn dated(date: SystemTime) -> (String, i64) {
    let date_ms =
        i64::try_from(date.duration_since(UNIX_EPOCH).expect("after the epoch").as_millis()).expect("fits i64");
    (format!("Date: {}\r\n", httpdate::fmt_http_date(date)), date_ms)
}

pub(super) async fn stalled_peer(site: &str) -> PeerSite {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut request = [0_u8; 1024];
        drop(stream.read(&mut request).await);
        drop(
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\nload")
                .await,
        );
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    PeerSite {
        name: site.to_owned(),
        url: format!("http://{addr}{SIGNALS_PATH}"),
        pins: Vec::new(),
        answering: true,
        alias: None,
    }
}

pub(super) fn stocked(target: &str, n: usize) -> (String, Vec<Observation>) {
    let samples = (0..n)
        .map(|i| Observation {
            metric: "inference_pool_per_pod_queue_size".to_owned(),
            labels: BTreeMap::from([
                ("grid_provider".to_owned(), target.to_owned()),
                ("pod".to_owned(), format!("p{i}")),
            ]),
            value: 1.0,
            timestamp_ms: None,
            age: Duration::ZERO,
        })
        .collect();
    (target.to_owned(), samples)
}

pub(super) fn epp_provider_batch(index: usize) -> (String, Vec<Observation>) {
    let provider = format!("pool-{index:03}");
    let site = "site-a";
    let mut payload = Vec::new();
    let base_labels = || {
        BTreeMap::from([
            (PROVIDER_LABEL.to_owned(), provider.clone()),
            (SITE_LABEL.to_owned(), site.to_owned()),
        ])
    };
    for metric in [
        "grid_provider_ready",
        "grid_provider_ready_endpoints",
        "grid_provider_in_flight_requests",
        "grid_provider_ttft_p50_seconds",
        "grid_provider_ttft_p90_seconds",
        "grid_provider_tpot_seconds",
        "grid_provider_error_ratio",
        "inference_pool_average_queue_size",
        "llm_d_epp_average_queue_size",
        "inference_pool_average_running_requests",
        "llm_d_epp_average_running_requests",
        "inference_pool_average_kv_cache_utilization",
        "llm_d_epp_average_kv_cache_utilization",
        "llm_d_epp_std_dev_kv_cache_utilization",
        "llm_d_epp_ready_endpoints",
        "inference_pool_ready_pods",
        "llm_d_epp_flow_control_pool_saturation",
    ] {
        payload.push(Observation {
            metric: metric.to_owned(),
            labels: base_labels(),
            value: 1.0,
            timestamp_ms: Some(2_000),
            age: Duration::ZERO,
        });
    }
    for endpoint in 0..3 {
        let mut pod_labels = base_labels();
        pod_labels.insert("pod".to_owned(), format!("pod-{endpoint}"));
        payload.push(Observation {
            metric: "inference_pool_per_pod_queue_size".to_owned(),
            labels: pod_labels,
            value: 1.0,
            timestamp_ms: Some(2_000),
            age: Duration::ZERO,
        });
        let mut endpoint_labels = base_labels();
        endpoint_labels.insert("endpoint".to_owned(), format!("endpoint-{endpoint}"));
        payload.push(Observation {
            metric: "llm_d_epp_per_endpoint_queue_size".to_owned(),
            labels: endpoint_labels,
            value: 1.0,
            timestamp_ms: Some(2_000),
            age: Duration::ZERO,
        });
    }
    for priority in 0..3 {
        let mut labels = base_labels();
        labels.insert("priority".to_owned(), priority.to_string());
        payload.push(Observation {
            metric: "llm_d_epp_flow_control_queue_size".to_owned(),
            labels,
            value: 1.0,
            timestamp_ms: Some(2_000),
            age: Duration::ZERO,
        });
    }
    let mut metadata_labels = base_labels();
    metadata_labels.insert(grid_signals::revision::UID_LABEL.to_owned(), format!("uid-{index:03}"));
    metadata_labels.insert(grid_signals::revision::EPOCH_LABEL.to_owned(), "1".to_owned());
    metadata_labels.insert(grid_signals::revision::SEQUENCE_LABEL.to_owned(), "1".to_owned());
    metadata_labels.insert(
        grid_signals::revision::SAMPLES_LABEL.to_owned(),
        payload.len().to_string(),
    );
    payload.push(Observation {
        metric: grid_signals::revision::METRIC.to_owned(),
        labels: metadata_labels,
        value: 1.0,
        timestamp_ms: Some(2_000),
        age: Duration::ZERO,
    });
    (provider, payload)
}

pub(super) fn revision_batch(provider: &str, metric_rows: usize) -> Vec<Observation> {
    let labels = || {
        BTreeMap::from([
            (PROVIDER_LABEL.to_owned(), provider.to_owned()),
            (SITE_LABEL.to_owned(), "site-a".to_owned()),
        ])
    };
    let mut batch: Vec<_> = (0..metric_rows)
        .map(|index| {
            let mut sample_labels = labels();
            sample_labels.insert("sample".to_owned(), index.to_string());
            Observation {
                metric: "inference_pool_average_queue_size".to_owned(),
                labels: sample_labels,
                value: 1.0,
                timestamp_ms: Some(2_000),
                age: Duration::ZERO,
            }
        })
        .collect();
    let mut metadata_labels = labels();
    metadata_labels.insert(grid_signals::revision::UID_LABEL.to_owned(), format!("uid-{provider}"));
    metadata_labels.insert(grid_signals::revision::EPOCH_LABEL.to_owned(), "1".to_owned());
    metadata_labels.insert(grid_signals::revision::SEQUENCE_LABEL.to_owned(), "1".to_owned());
    metadata_labels.insert(
        grid_signals::revision::SAMPLES_LABEL.to_owned(),
        metric_rows.to_string(),
    );
    batch.push(Observation {
        metric: grid_signals::revision::METRIC.to_owned(),
        labels: metadata_labels,
        value: 1.0,
        timestamp_ms: Some(2_000),
        age: Duration::ZERO,
    });
    batch
}

pub(super) fn aged(age: Duration) -> Observation {
    Observation {
        metric: "inference_pool_average_queue_size".to_owned(),
        labels: BTreeMap::from([(PROVIDER_LABEL.to_owned(), "pool-a".to_owned())]),
        value: 1.0,
        timestamp_ms: None,
        age,
    }
}

pub(super) fn stamp_of(body: &str) -> i64 {
    body.lines()
        .next()
        .and_then(|line| line.rsplit_once(' '))
        .and_then(|(_, stamp)| stamp.parse().ok())
        .expect("a stamped line")
}

pub(super) fn read_date_ms(header: &str) -> i64 {
    let date = httpdate::parse_http_date(header).expect("an HTTP date");
    i64::try_from(date.duration_since(UNIX_EPOCH).expect("after the epoch").as_millis()).expect("fits i64")
}

pub(super) async fn relayed_through_a_poll(age_ms: i64) -> SignalStore {
    crate::init_process_crypto();
    let (date, date_ms) = dated(UNIX_EPOCH + Duration::from_secs(1_700_000_000));
    let row = format!(
        "inference_pool_average_queue_size{{grid_provider=\"pool-a\"}} 1 {}\n",
        date_ms - age_ms
    );
    let peers = SignalStore::new();
    peers.refresh(poll_one_peer("east", row, date).await, Duration::from_secs(60));
    peers
}

pub(super) async fn poll_one_peer(site: &str, body: String, headers: String) -> BTreeMap<String, Vec<Observation>> {
    one_attempt().collect(&[dated_peer(site, body, headers).await]).await
}

pub(super) async fn dated_peer(site: &str, body: String, headers: String) -> PeerSite {
    PeerSite {
        name: site.to_owned(),
        url: serve_once_with(body, headers).await,
        pins: Vec::new(),
        answering: true,
        alias: None,
    }
}

pub(super) fn one_attempt() -> PollPeers {
    PollPeers {
        attempts: 1,
        ..PollPeers::default()
    }
}

pub(super) fn refused_metric(peer: &str, reason: &str, count: u64) -> bool {
    String::from_utf8(crate::metrics::encode_metrics())
        .expect("utf-8 metrics")
        .contains(&format!(
            r#"grid_peer_signals_refused_total{{peer="{peer}",reason="{reason}"}} {count}"#
        ))
}

pub(super) fn plain(metric: &str) -> Observation {
    Observation {
        metric: metric.to_owned(),
        labels: BTreeMap::new(),
        value: 1.0,
        timestamp_ms: None,
        age: Duration::ZERO,
    }
}

pub(super) fn ingest_revision_relay(receiver: &grid_signals::LoadStore, body: &str) {
    let (aged, _) = reexpress_peer_ages(parse(body), Some(UNIX_EPOCH + Duration::from_secs(3)), "east");
    let (rendered, ..) = render_contract_block(
        &bound_fresh(aged, "east"),
        &[],
        Duration::ZERO,
        UNIX_EPOCH + Duration::from_secs(10),
        MAX_RELAY_BYTES,
    );
    receiver.ingest_at(&rendered, 10_000, 10_000, "east");
}

pub(super) fn revision_text() -> String {
    concat!(
            "grid_provider_config_generation{grid_site=\"east\",grid_provider=\"model\",provider_uid=\"u1\",publisher_epoch=\"1\",batch_sequence=\"2\",batch_samples=\"2\"} 7 2000\n",
            "llm_d_epp_average_queue_size{grid_site=\"east\",grid_provider=\"model\"} 2 2000\n",
            "llm_d_epp_ready_endpoints{grid_site=\"east\",grid_provider=\"model\"} 1 2000\n"
        ).to_owned()
}

pub(super) fn non_ok(status: u16) -> MetricsScrapeError {
    MetricsScrapeError::NonOkStatus {
        status,
        url: "https://peer/metrics".to_owned(),
    }
}

pub(super) fn test_material() -> Arc<PeerTlsMaterial> {
    let ca = certs::generate_ca("cache-ca").expect("a CA");
    let leaf = certs::generate_site_cert(&ca, "local").expect("a leaf");
    Arc::new(PeerTlsMaterial {
        ca: ca.cert_pem.into_bytes(),
        identity: Some(PeerClientIdentity {
            cert: leaf.cert_pem.into_bytes(),
            key: zeroize::Zeroizing::new(leaf.key_pem.into_bytes()),
        }),
    })
}

pub(super) fn scraped() -> Vec<Observation> {
    parse(&format!(
        "# HELP {QUEUE} depth\n# TYPE {QUEUE} gauge\n{QUEUE}{{name=\"pool-a\"}} 3\n"
    ))
}

pub(super) fn gold() -> BTreeMap<String, String> {
    BTreeMap::from([("tier".to_owned(), "gold".to_owned())])
}

pub(super) fn restricted_store() -> SignalStore {
    let store = SignalStore::new();
    store.refresh(
        BTreeMap::from([
            ("secret-pool".to_owned(), attribute(scraped(), "east", "secret-pool")),
            ("open-pool".to_owned(), attribute(scraped(), "east", "open-pool")),
        ]),
        Duration::from_secs(60),
    );
    store.set_access(BTreeMap::from([("secret-pool".to_owned(), vec![gold()])]));
    store
}
