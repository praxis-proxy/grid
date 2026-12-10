//! Stored Responses and Conversations owners across regional-policy revisions.

use std::{collections::BTreeMap, process::Command, sync::atomic::Ordering, time::Duration};

use serde::Serialize;
use serde_json::{Value, json};

use super::{LifecycleRequest, PROVIDER_RESOURCES, cluster_context};

/// Run-owned Helm release for state-capable backends in the existing clusters.
const RELEASE: &str = "regional-state";
/// Model already advertised by the provider-traffic topology.
const MODEL: &str = "Qwen/Qwen3-0.6B";

/// Original provider configuration retained before any fixture mutation.
pub(super) struct Backend {
    /// `ConfigMap` data restored even when installation or probing fails.
    config: Value,
    /// Existing provider site hosting this fixture.
    site: &'static str,
}

/// Grid-tagged IDs whose successful continuations established the owning site.
pub(super) struct Owners {
    /// Conversation created at Provider A.
    conversation: String,
    /// Stored Response created at Provider A.
    response: String,
}

/// A state API result plus independent backend identity and parsed JSON.
#[derive(Debug, Serialize)]
struct StateResponse {
    /// Backend-owned identity, independent of provider-gateway attribution.
    backend: Option<String>,
    /// JSON response, including the Grid-tagged identifier on creation.
    body: Value,
    /// HTTP status and provider-gateway identity.
    route: LifecycleRequest,
}

/// Install state mocks and exclude their proven owner while another site stays eligible.
pub(super) fn qualify_owner_exclusion(
    backends: &mut Vec<Backend>,
    facts: &mut BTreeMap<String, Value>,
    previous_revision: &str,
    previous_serving: &Value,
) -> Result<(), Box<dyn std::error::Error>> {
    install(backends)?;
    super::wait_for_embedded_attributed_request(Duration::from_secs(90))?;
    let owners = establish(facts, "affinity")?;
    let boundary = super::embedded_serving_log_boundary()?;
    super::set_regional_policy(Some(&json!({
        "mode": "locked",
        "allowedRegions": [super::QUALIFICATION_FALLBACK_REGION],
        "allowedSovereigntyZones": [super::QUALIFICATION_SOVEREIGNTY_ZONE],
    })))?;
    let clusters = ["vcr-provider-b-provider".to_owned()].into_iter().collect();
    let overlay = super::wait_for_overlay_clusters(&clusters, Some(previous_revision))?;
    super::wait_for_consumer_gateway_revision(&overlay.semantic_revision)?;
    let digest = super::serving_snapshot_digest(previous_serving)?;
    let serving = super::wait_for_grid_serving_snapshot(&clusters, Some(&digest), Duration::from_secs(180))?;
    let receipt = super::wait_for_embedded_serving_log_after(
        &serving,
        &cluster_context(super::CONSUMER_SITE),
        &boundary,
        Duration::from_secs(90),
    )?;
    facts.insert("owner_excluded_revision".to_owned(), json!(overlay.semantic_revision));
    facts.insert("owner_excluded_serving".to_owned(), serving.clone());
    facts.insert("owner_excluded_receipt".to_owned(), json!(receipt));
    let unbound = request("/v1/responses", &json!({"model": MODEL, "input": "new placement"}))?;
    require_owner(&unbound, "provider-b")?;
    facts.insert("owner_excluded_new_placement".to_owned(), json!(unbound));
    require_excluded(&owners, facts, "owner_excluded_with_fallback")?;

    let restore_boundary = super::embedded_serving_log_boundary()?;
    super::set_regional_policy(Some(&super::qualification_affinity_policy()))?;
    let restored_clusters = [
        "vcr-provider-a-provider".to_owned(),
        "vcr-provider-b-provider".to_owned(),
    ]
    .into_iter()
    .collect();
    let restored = super::wait_for_overlay_clusters(&restored_clusters, Some(&overlay.semantic_revision))?;
    super::wait_for_consumer_gateway_revision(&restored.semantic_revision)?;
    let excluded_digest = super::serving_snapshot_digest(&serving)?;
    let restored_serving =
        super::wait_for_grid_serving_snapshot(&restored_clusters, Some(&excluded_digest), Duration::from_secs(180))?;
    let restore_receipt = super::wait_for_embedded_serving_log_after(
        &restored_serving,
        &cluster_context(super::CONSUMER_SITE),
        &restore_boundary,
        Duration::from_secs(90),
    )?;
    facts.insert(
        "owner_policy_restored_revision".to_owned(),
        json!(restored.semantic_revision),
    );
    facts.insert("owner_policy_restored_serving".to_owned(), restored_serving);
    facts.insert("owner_policy_restored_receipt".to_owned(), json!(restore_receipt));
    Ok(())
}

/// Create both stored-state forms and prove that each continuation reaches Provider A.
pub(super) fn establish(
    facts: &mut BTreeMap<String, Value>,
    phase: &str,
) -> Result<Owners, Box<dyn std::error::Error>> {
    let before = backend_receipts()?;
    let response = request(
        "/v1/responses",
        &json!({"model": MODEL, "input": "store owner", "store": true}),
    )?;
    require_owner(&response, "provider-a")?;
    let response_id = tagged_id(&response.body, "resp_", "provider-a")?;
    // The additional model field supplies provider_route's exact model contract.
    let conversation = request("/v1/conversations", &json!({"model": MODEL, "metadata": {}}))?;
    require_owner(&conversation, "provider-a")?;
    let conversation_id = tagged_id(&conversation.body, "conv_", "provider-a")?;
    let owners = Owners {
        conversation: conversation_id,
        response: response_id,
    };
    let continued = continuations(&owners)?;
    for result in &continued {
        require_owner(result, "provider-a")?;
        let _id = tagged_id(&result.body, "resp_", "provider-a")?;
    }
    let after = backend_receipts()?;
    require_receipt_delta(&before, &after, "provider-a", 4)?;
    facts.insert(
        format!("{phase}_stored_owner_establishment"),
        json!({
            "response": response, "conversation": conversation, "continuations": continued,
            "backend_receipts_before": before, "backend_receipts_after": after,
        }),
    );
    Ok(owners)
}

/// Refuse both stored IDs without contacting any backend or provider gateway.
pub(super) fn require_excluded(
    owners: &Owners,
    facts: &mut BTreeMap<String, Value>,
    phase: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let before = backend_receipts()?;
    let gateways_before = gateway_counts()?;
    let results = continuations(owners)?;
    let after = backend_receipts()?;
    let gateways_after = gateway_counts()?;
    facts.insert(
        format!("{phase}_stored_owner_rejection"),
        json!({
            "requests": results, "backend_receipts_before": before, "backend_receipts_after": after,
            "provider_gateway_posts_before": gateways_before, "provider_gateway_posts_after": gateways_after,
        }),
    );
    for result in &results {
        super::require_no_route(&result.route, phase)?;
        if result.backend.is_some() {
            return Err(format!("{phase}: refused state request carries backend attribution").into());
        }
    }
    require_receipt_delta(&before, &after, "provider-a", 0)?;
    if gateways_before != gateways_after {
        return Err(format!("{phase}: stored-state rejection contacted a provider gateway").into());
    }
    Ok(())
}

/// Continue a Response and use a Conversation through the same exact inference path.
fn continuations(owners: &Owners) -> Result<[StateResponse; 2], Box<dyn std::error::Error>> {
    Ok([
        request(
            "/v1/responses",
            &json!({
                "model": MODEL, "input": "continue response", "previous_response_id": owners.response,
            }),
        )?,
        request(
            "/v1/responses",
            &json!({
                "model": MODEL, "input": "continue conversation", "conversation": owners.conversation,
            }),
        )?,
    ])
}

/// POST a state API request through the embedded consumer, retaining its JSON and attribution.
fn request(path: &str, body: &Value) -> Result<StateResponse, Box<dyn std::error::Error>> {
    let sequence = super::PROBE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let body = body.to_string();
    let request_id = format!("regional-state-{sequence}");
    let url = format!(
        "http://{}.{}.svc.cluster.local:8080{path}",
        super::GRID_SERVING_GATEWAY,
        super::GRID_SYSTEM_NS
    );
    let marker = format!("\n{}%{{http_code}}\n", super::CURL_HTTP_STATUS_MARKER);
    let header = format!("x-qualification-request-id: {request_id}");
    let output = super::run_curl_probe(
        &cluster_context(super::CONSUMER_SITE),
        "stored-owner",
        &[
            "curl",
            "--silent",
            "--show-error",
            "--include",
            "--write-out",
            &marker,
            "--header",
            "Content-Type: application/json",
            "--header",
            &header,
            "--data",
            &body,
            &url,
        ],
    )?;
    if !output.status.success() {
        return Err(format!("state API probe failed: {}", String::from_utf8_lossy(&output.stderr)).into());
    }
    parse_response(&output.stdout)
}

/// Parse a curl response, allowing empty refusal bodies but requiring JSON on success.
fn parse_response(output: &[u8]) -> Result<StateResponse, Box<dyn std::error::Error>> {
    let status = super::curl_http_status(output)?;
    let text = String::from_utf8_lossy(output).replace("\r\n", "\n");
    let (_, body) = text
        .split_once("\n\n")
        .ok_or("state API probe has no HTTP header boundary")?;
    let (body, _) = body
        .rsplit_once(super::CURL_HTTP_STATUS_MARKER)
        .ok_or("state API probe has no status marker")?;
    let body = if status == 200 {
        serde_json::from_str(body.trim())?
    } else {
        serde_json::from_str(body.trim()).unwrap_or(Value::Null)
    };
    Ok(StateResponse {
        backend: super::response_header(output, "x-grid-test-provider"),
        body,
        route: LifecycleRequest {
            status,
            provider: super::response_header(output, "x-grid-provider-traffic-provider-gateway"),
        },
    })
}

/// Require agreement between backend identity and gateway attribution for successful state work.
fn require_owner(response: &StateResponse, owner: &str) -> Result<(), Box<dyn std::error::Error>> {
    super::require_provider(&response.route, owner, "stored-state owner")?;
    if response.backend.as_deref() != Some(owner) {
        return Err(format!("stored-state backend attribution disagrees with {owner}: {response:?}").into());
    }
    Ok(())
}

/// Validate a Grid-tagged identifier rather than treating any upstream ID as an owner binding.
fn tagged_id(body: &Value, prefix: &str, owner: &str) -> Result<String, Box<dyn std::error::Error>> {
    let id = body
        .get("id")
        .and_then(Value::as_str)
        .ok_or("state response has no ID")?;
    let valid = id
        .strip_prefix(prefix)
        .and_then(|rest| rest.split_once('.'))
        .filter(|(site, _)| *site == owner)
        .and_then(|(_, rest)| rest.split_once('.'))
        .filter(|(mark, _)| is_hex(mark, 8))
        .and_then(|(_, rest)| rest.split_once('.'))
        .is_some_and(|(mac, upstream)| (mac.is_empty() || is_hex(mac, 16)) && !upstream.is_empty());
    if !valid {
        return Err(format!("state ID lacks the expected Grid {owner} tag: {id}").into());
    }
    Ok(id.to_owned())
}

/// Whether a fixed-width Grid tag component contains hexadecimal digits only.
fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Read independent, process-identified request receipts from every state backend.
fn backend_receipts() -> Result<BTreeMap<String, Value>, Box<dyn std::error::Error>> {
    PROVIDER_RESOURCES
        .iter()
        .map(|(site, _)| {
            let text = super::read_workload_http(
                site,
                &format!("service/mock-inference-regional-{site}"),
                8080,
                "/__qualification/receipts",
            )?;
            let receipt: Value = serde_json::from_str(&text)?;
            if receipt.get("provider").and_then(Value::as_str) != Some(site)
                || receipt.get("instance").and_then(Value::as_str).is_none()
                || receipt.get("total").and_then(Value::as_u64).is_none()
            {
                return Err(format!("{site}: malformed state backend receipt").into());
            }
            Ok(((*site).to_owned(), receipt))
        })
        .collect()
}

/// Require exact request deltas and stable backend processes at all sites.
fn require_receipt_delta(
    before: &BTreeMap<String, Value>,
    after: &BTreeMap<String, Value>,
    owner: &str,
    delta: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    for (site, _) in PROVIDER_RESOURCES {
        let prior = before.get(*site).ok_or("missing prior backend receipt")?;
        let next = after.get(*site).ok_or("missing final backend receipt")?;
        let expected = prior
            .get("total")
            .and_then(Value::as_u64)
            .and_then(|total| total.checked_add(if *site == owner { delta } else { 0 }));
        if prior.get("instance") != next.get("instance")
            || expected.is_none()
            || next.get("total").and_then(Value::as_u64) != expected
        {
            return Err(format!("{site}: unexpected state backend contact or restart: {prior} -> {next}").into());
        }
    }
    Ok(())
}

/// Read all provider ingress counters, including requests rejected before reaching a backend.
fn gateway_counts() -> Result<BTreeMap<String, u64>, Box<dyn std::error::Error>> {
    PROVIDER_RESOURCES
        .iter()
        .map(|(site, _)| Ok(((*site).to_owned(), super::read_provider_gateway_post_count_cold(site)?)))
        .collect()
}

/// Install the existing state-capable mock chart, preserving each provider's mTLS boundary.
fn install(backends: &mut Vec<Backend>) -> Result<(), Box<dyn std::error::Error>> {
    let image =
        std::env::var("GRID_XTASK_MOCK_PROVIDER_IMAGE").unwrap_or_else(|_| "grid-mock-providers:latest".to_owned());
    let policy = std::env::var("GRID_XTASK_IMAGE_PULL_POLICY").unwrap_or_else(|_| "Never".to_owned());
    let (repository, tag) = super::parse_image_ref(&image);
    let chart = crate::workspace_root().join("charts/grid-mock-providers");
    for (site, _) in PROVIDER_RESOURCES {
        let context = cluster_context(site);
        if policy == "Never" {
            super::require_local_image(&image)?;
            let prefix = super::RUN_CLUSTER_PREFIX.get().ok_or("missing run cluster prefix")?;
            crate::env::image_overrides::load_docker_image_into_kind(&image, &format!("{prefix}-{site}"))?;
        }
        let config = super::kubectl_get_json(&context, "configmap/provider-gateway-config")?;
        let data = config.get("data").cloned().ok_or("provider ConfigMap has no data")?;
        let rendered = state_provider_config(&data, site)?;
        backends.push(Backend { config: data, site });
        let providers = json!([{
            "name": format!("regional-{site}"), "credentialSecret": super::VCR_INFERENCE_CREDENTIAL,
            "credentialKey": "token", "env": {"MOCK_PROVIDER_SITE": site, "MOCK_ENABLE_QUALIFICATION_ENDPOINTS": "true"},
        }]).to_string();
        checked(Command::new("helm").args([
            "install",
            RELEASE,
            chart.to_str().ok_or("non-UTF8 mock chart path")?,
            "--kube-context",
            &context,
            "--namespace",
            super::GRID_SYSTEM_NS,
            "--set-string",
            &format!("image.repository={repository}"),
            "--set-string",
            &format!("image.tag={tag}"),
            "--set-string",
            &format!("image.pullPolicy={policy}"),
            "--set-json",
            &format!("providers={providers}"),
            "--wait",
            "--timeout",
            "120s",
        ]))?;
        super::kubectl_patch_merge(
            &context,
            "configmap/provider-gateway-config",
            &json!({"data": rendered}),
        )?;
        restart_gateway(&context)?;
    }
    Ok(())
}

/// Point only provider-local inference at the state mock; preserve candidate, credentials and trust.
fn state_provider_config(data: &Value, site: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let text = data
        .get("praxis.yaml")
        .and_then(Value::as_str)
        .ok_or("missing provider praxis.yaml")?;
    let mut config: Value = serde_yaml::from_str(text)?;
    let filters = config
        .pointer_mut("/filter_chains/0/filters")
        .and_then(Value::as_array_mut)
        .ok_or("provider config has no filters")?;
    let mut found_route = false;
    let mut found_backend = false;
    for filter in filters {
        match filter.get("filter").and_then(Value::as_str) {
            Some("provider_route") => {
                let routes = filter
                    .get_mut("routes")
                    .and_then(Value::as_array_mut)
                    .ok_or("provider routes missing")?;
                for route in routes {
                    route
                        .get_mut("paths")
                        .and_then(Value::as_array_mut)
                        .ok_or("provider route paths missing")?
                        .push(json!("/v1/conversations"));
                    found_route = true;
                }
            },
            Some("load_balancer") => {
                let clusters = filter
                    .get_mut("clusters")
                    .and_then(Value::as_array_mut)
                    .ok_or("backend clusters missing")?;
                for cluster in clusters {
                    if cluster.get("name").and_then(Value::as_str) == Some("vcr-backend") {
                        cluster["endpoints"] = json!([format!(
                            "mock-inference-regional-{site}.{}.svc.cluster.local:8080",
                            super::GRID_SYSTEM_NS
                        )]);
                        found_backend = true;
                    }
                }
            },
            _ => {},
        }
    }
    if !found_route || !found_backend {
        return Err("provider config lacks exact route or backend".into());
    }
    let mut rendered = data.clone();
    *rendered.get_mut("praxis.yaml").ok_or("missing rendered config key")? = serde_yaml::to_string(&config)?.into();
    Ok(rendered)
}

/// Restore every attempted fixture, continuing cleanup after individual failures.
pub(super) fn restore(backends: &[Backend]) -> Result<(), Box<dyn std::error::Error>> {
    let mut failures = Vec::new();
    for backend in backends.iter().rev() {
        let context = cluster_context(backend.site);
        let restored = super::kubectl_patch_merge(
            &context,
            "configmap/provider-gateway-config",
            &json!({"data": backend.config}),
        )
        .and_then(|()| restart_gateway(&context));
        if let Err(error) = restored {
            failures.push(format!("{} config: {error}", backend.site));
        }
        if let Err(error) = checked(Command::new("helm").args([
            "uninstall",
            RELEASE,
            "--kube-context",
            &context,
            "--namespace",
            super::GRID_SYSTEM_NS,
            "--ignore-not-found",
            "--wait",
            "--timeout",
            "120s",
        ])) {
            failures.push(format!("{} mock: {error}", backend.site));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; ").into())
    }
}

/// Restart a provider after a startup configuration update and wait for its rollout.
fn restart_gateway(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    checked(Command::new("kubectl").args([
        "--context",
        context,
        "-n",
        super::GRID_SYSTEM_NS,
        "rollout",
        "restart",
        "deployment/provider-gateway",
    ]))?;
    checked(Command::new("kubectl").args([
        "--context",
        context,
        "-n",
        super::GRID_SYSTEM_NS,
        "rollout",
        "status",
        "deployment/provider-gateway",
        "--timeout=120s",
    ]))
}

/// Require a successful fixture-management command with bounded failure diagnostics.
fn checked(command: &mut Command) -> Result<(), Box<dyn std::error::Error>> {
    let output = command.output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "state fixture command failed: {}",
            super::safe_truncate_str(&String::from_utf8_lossy(&output.stderr), 1_000)
        )
        .into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_ids_require_the_expected_site_and_grid_tag() -> Result<(), Box<dyn std::error::Error>> {
        for prefix in ["resp_", "conv_"] {
            let id = format!("{prefix}provider-a.0123abcd..provider-a-1");
            assert_eq!(tagged_id(&json!({"id": id}), prefix, "provider-a")?, id);
            for (invalid, owner) in [
                (id, "provider-b"),
                (format!("{prefix}provider-a.0123abcd.."), "provider-a"),
                (format!("{prefix}provider-a-1"), "provider-a"),
                (format!("{prefix}provider-a.not-hex..{prefix}upstream"), "provider-a"),
            ] {
                let error = tagged_id(&json!({"id": invalid}), prefix, owner)
                    .err()
                    .ok_or("invalid owner ID was accepted")?;
                assert!(error.to_string().contains("expected Grid"));
            }
        }
        Ok(())
    }

    #[test]
    fn refusal_parsing_keeps_provider_contact_evidence() -> Result<(), Box<dyn std::error::Error>> {
        let response = parse_response(b"HTTP/1.1 404 Not Found\r\nx-grid-test-provider: provider-b\r\nx-grid-provider-traffic-provider-gateway: provider-b\r\n\r\nnot found\nGRID258_HTTP_STATUS:404\n")?;
        assert_eq!(response.route.status, 404);
        assert_eq!(response.backend.as_deref(), Some("provider-b"));
        assert!(super::super::require_no_route(&response.route, "excluded").is_err());
        let local = parse_response(b"HTTP/1.1 404 Not Found\r\n\r\n\nGRID258_HTTP_STATUS:404\n")?;
        super::super::require_no_route(&local.route, "excluded")?;
        Ok(())
    }

    #[test]
    fn successful_state_probes_require_json_and_two_matching_attributions() -> Result<(), Box<dyn std::error::Error>> {
        let response = parse_response(b"HTTP/1.1 200 OK\r\nx-grid-test-provider: provider-a\r\nx-grid-provider-traffic-provider-gateway: provider-a\r\n\r\n{\"id\":\"resp_provider-a.0123abcd..provider-a-1\"}\nGRID258_HTTP_STATUS:200\n")?;
        require_owner(&response, "provider-a")?;
        let wrong_owner = require_owner(&response, "provider-b")
            .err()
            .ok_or("wrong owner accepted")?;
        assert!(wrong_owner.to_string().contains("expected HTTP 200 from provider-b"));
        let invalid_json = parse_response(b"HTTP/1.1 200 OK\r\n\r\nnot JSON\nGRID258_HTTP_STATUS:200\n")
            .err()
            .ok_or("non-JSON success accepted")?;
        assert!(invalid_json.to_string().contains("expected"));
        Ok(())
    }

    #[test]
    fn receipts_detect_rebinding_and_backend_restarts_even_when_totals_match() -> Result<(), Box<dyn std::error::Error>>
    {
        let before: BTreeMap<String, Value> = PROVIDER_RESOURCES
            .iter()
            .map(|(site, _)| ((*site).to_owned(), json!({"instance": site, "total": 10})))
            .collect();
        require_receipt_delta(&before, &before, "provider-a", 0)?;
        let mut after = before.clone();
        after.insert("provider-a".to_owned(), json!({"instance": "provider-a", "total": 14}));
        require_receipt_delta(&before, &after, "provider-a", 4)?;
        after.insert("provider-b".to_owned(), json!({"instance": "provider-b", "total": 11}));
        assert!(require_receipt_delta(&before, &after, "provider-a", 4).is_err());
        after.insert("provider-b".to_owned(), json!({"instance": "restarted", "total": 10}));
        assert!(require_receipt_delta(&before, &after, "provider-a", 4).is_err());
        Ok(())
    }

    #[test]
    fn state_fixture_preserves_provider_trust_candidate_and_credentials() -> Result<(), Box<dyn std::error::Error>> {
        let text =
            include_str!("../../../../../tests/e2e/topologies/grid-provider-traffic/configs/provider/praxis.yaml")
                .replace("SITE_PLACEHOLDER", "provider-a")
                .replace("CANDIDATE_ID_PLACEHOLDER", "stable-candidate");
        let data = json!({"praxis.yaml": text});
        let original: Value = serde_yaml::from_str(&text)?;
        let patched = state_provider_config(&data, "provider-a")?;
        let rendered: Value = serde_yaml::from_str(
            patched
                .get("praxis.yaml")
                .and_then(Value::as_str)
                .ok_or("missing rendered config")?,
        )?;
        assert_eq!(rendered.get("listeners"), original.get("listeners"));
        let mut expected = original;
        *expected
            .pointer_mut("/filter_chains/0/filters/3/routes/0/paths")
            .ok_or("missing exact paths")? = json!(["/v1/chat/completions", "/v1/responses", "/v1/conversations",]);
        *expected
            .pointer_mut("/filter_chains/0/filters/5/clusters/0/endpoints")
            .ok_or("missing backend endpoints")? =
            json!(["mock-inference-regional-provider-a.grid-system.svc.cluster.local:8080",]);
        assert_eq!(
            rendered, expected,
            "only exact state path and private backend endpoint may change"
        );
        Ok(())
    }
}
