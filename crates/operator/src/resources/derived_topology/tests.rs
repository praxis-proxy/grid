//! Tests for endpoint-topology derivation. The renderer's own tests cover the rendered form.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, reason = "tests")]

use super::*;

/// Build an `InferenceProvider` with the given endpoint and optional `spec.tls`.
fn provider(name: &str, endpoint: &str, tls: Option<serde_json::Value>) -> InferenceProvider {
    let mut spec = serde_json::json!({
        "gridNetworkRef": "net",
        "providerKind": "self_hosted",
        "backendKind": "local_model",
        "endpoint": endpoint,
        "models": [{ "name": "model-x" }]
    });
    if let Some(tls) = tls {
        spec["tls"] = tls;
    }
    serde_json::from_value(serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": name },
        "spec": spec
    }))
    .expect("provider")
}

/// Build a `GridSite` with an optional egress section.
fn site(name: &str, egress: Option<serde_json::Value>) -> GridSite {
    site_in_phase(name, egress, "Active")
}

/// A `GridSite` in a named phase.
fn site_in_phase(name: &str, egress: Option<serde_json::Value>, phase: &str) -> GridSite {
    let mut spec = serde_json::json!({ "gridNetworkRef": "net" });
    if let Some(egress) = egress {
        spec["egress"] = egress;
    }
    serde_json::from_value(serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridSite",
        "metadata": { "name": name },
        "spec": spec,
        "status": { "phase": phase, "capabilities": {}, "message": "", "observedGeneration": 0, "reason": "" }
    }))
    .expect("site")
}

/// The routing identities the fixtures use, allowlisted by the shared `decl`.
static ALLOWED: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| {
    ["prov-a", "prov-b", "prov-ghost", "gateway-site-a"]
        .iter()
        .map(|identity| (*identity).to_owned())
        .collect()
});

/// Declarations for one network, which every case here shares.
fn decl<'decl>(
    providers: &'decl [InferenceProvider],
    sites: &'decl [GridSite],
    local_site: &'decl str,
) -> Declarations<'decl> {
    Declarations {
        providers,
        sites,
        local_site,
        network_name: "net",
        // Every fixture identity is allowlisted; the refusals have their own tests.
        from_providers: &ALLOWED,
        transport: None,
        signal: SignalMode::Gossip,
        peer_catalog: None,
    }
}

/// A candidate for one cluster at one site. Only those two fields matter here.
fn candidate(cluster: &str, site: &str) -> RoutingCandidate {
    serde_json::from_value(serde_json::json!({
        "kind": "inference_model",
        "name": "model-x",
        "site": site,
        "cluster": cluster,
        "fresh": true
    }))
    .expect("candidate")
}

/// Mutual-TLS egress, the shape a federated site declares.
fn mutual_egress(address: &str, server_name: &str) -> serde_json::Value {
    serde_json::json!({
        "address": address,
        "tls": { "mode": "Mutual", "serverName": server_name }
    })
}

/// Resolve with one local provider at `site-a`, which is also the local site.
fn resolve_local(endpoint: &str, tls: Option<serde_json::Value>) -> Resolved {
    let providers = vec![provider("prov-a", endpoint, tls)];
    let sites = vec![site("site-a", None)];
    let candidates = vec![candidate("prov-a", "site-a")];
    let resolved = resolve(&candidates, &[], &decl(&providers, &sites, "site-a"));
    resolved.get("prov-a").cloned().expect("a local provider resolves")
}

#[test]
fn only_an_mtls_only_provider_behind_tls_is_dialed_with_the_present_identity() {
    let resolve_with = |endpoint: &str, strategy: Option<&str>| {
        let mut local = provider("prov-a", endpoint, None);
        local.spec.auth =
            strategy.map(|strategy| serde_json::from_value(serde_json::json!({ "strategy": strategy })).expect("auth"));
        let providers = vec![local];
        let sites = vec![site("site-a", None)];
        let candidates = vec![candidate("prov-a", "site-a")];
        let resolved = resolve(&candidates, &[], &decl(&providers, &sites, "site-a"));
        resolved.get("prov-a").cloned().expect("a local provider resolves")
    };
    let serving = "https://inference.openshift-ingress.svc.cluster.local:8443/publishers/p/models/m";
    assert!(resolve_with(serving, Some("mtls_only")).present_identity);
    assert!(!resolve_with(serving, Some("bearer_token")).present_identity);
    assert!(!resolve_with(serving, None).present_identity);
    assert!(
        !resolve_with("http://model.svc:8000", Some("mtls_only")).present_identity,
        "plaintext has no handshake to present a certificate in"
    );
}

#[test]
fn a_local_endpoint_keeps_its_path_for_the_dial() {
    let got = resolve_local(
        "https://inference.openshift-ingress.svc.cluster.local/publishers/p/models/m",
        None,
    );
    assert_eq!(got.endpoint_path.as_deref(), Some("/publishers/p/models/m"));
    assert_eq!(
        resolve_local("http://model.svc/", None).endpoint_path,
        None,
        "the root is no path"
    );
}

#[test]
fn an_https_endpoint_derives_server_authenticated_tls_against_its_own_host() {
    let got = resolve_local("https://model-gateway.models.svc.cluster.local", None);
    let transport = got.endpoint.transport.expect("transport");
    assert_eq!(got.origin, Origin::DerivedLocal);
    assert_eq!(got.endpoint.address, "model-gateway.models.svc.cluster.local:443");
    assert_eq!(transport.mode, TransportMode::Tls);
    assert_eq!(
        transport.sni.as_deref(),
        Some("model-gateway.models.svc.cluster.local"),
        "SNI defaults to the endpoint host, which is the only name an HTTPS URL carries"
    );
    assert!(
        transport.ca_secret_ref.is_none(),
        "no declared transport means no CA, which the renderer reads as the process trust store"
    );
}

#[test]
fn an_http_endpoint_derives_plaintext_with_no_server_name() {
    let got = resolve_local("http://model-gateway.models.svc.cluster.local:8000", None);
    let transport = got.endpoint.transport.expect("transport");
    assert_eq!(transport.mode, TransportMode::Plaintext);
    assert!(
        transport.sni.is_none(),
        "the renderer rejects plaintext carrying an SNI, so derivation must not emit one"
    );
}

#[test]
fn an_endpoint_that_names_no_usable_host_or_scheme_derives_nothing() {
    for endpoint in [
        "",
        "model-gateway.models.svc.cluster.local",
        "ftp://model-gateway.models.svc.cluster.local",
        "https://",
        "not a url",
    ] {
        let providers = vec![provider("prov-a", endpoint, None)];
        let sites = vec![site("site-a", None)];
        let candidates = vec![candidate("prov-a", "site-a")];
        let resolved = resolve(&candidates, &[], &decl(&providers, &sites, "site-a"));
        assert!(
            resolved.is_empty(),
            "{endpoint:?} produced an entry; an unusable endpoint must leave the cluster for the renderer to report"
        );
    }
}

#[test]
fn an_explicit_entry_survives_derivation_whole() {
    let providers = vec![provider("prov-a", "https://derived.example.invalid", None)];
    let sites = vec![site("site-a", None)];
    let candidates = vec![candidate("prov-a", "site-a")];
    let explicit = vec![ClusterEndpointConfig {
        cluster: "prov-a".to_owned(),
        address: "typed.example.invalid:9443".to_owned(),
        transport: None,
    }];
    let resolved = resolve(&candidates, &explicit, &decl(&providers, &sites, "site-a"));
    let got = resolved.get("prov-a").expect("entry");
    assert_eq!(got.origin, Origin::Explicit);
    assert_eq!(got.endpoint.address, "typed.example.invalid:9443");
    assert!(
        got.endpoint.transport.is_none(),
        "a half-typed entry keeps its own missing transport and fails in the renderer, \
         rather than silently inheriting derived trust"
    );
}

#[test]
fn an_explicit_entry_for_a_cluster_with_no_candidate_is_not_returned() {
    // The controller passes typed entries through itself; resolution is per candidate.
    let explicit = vec![ClusterEndpointConfig {
        cluster: "retired-cluster".to_owned(),
        address: "retired.example.invalid:8443".to_owned(),
        transport: None,
    }];
    let resolved = resolve(&[], &explicit, &decl(&[], &[], "site-a"));
    assert!(resolved.is_empty());
}

#[test]
fn a_remote_candidate_derives_the_sites_provider_hop() {
    let sites = vec![
        site("site-a", None),
        site(
            "site-b",
            Some(mutual_egress(
                "site-b.grid.example.invalid:8443",
                "site-b.grid.internal",
            )),
        ),
    ];
    let candidates = vec![candidate("prov-b", "site-b")];
    let resolved = resolve(&candidates, &[], &decl(&[], &sites, "site-a"));
    let got = resolved.get("prov-b").expect("entry");
    let transport = got.endpoint.transport.clone().expect("transport");
    assert_eq!(got.origin, Origin::DerivedRemote);
    assert_eq!(got.endpoint.address, "site-b.grid.example.invalid:8443");
    assert_eq!(transport.mode, TransportMode::MutualTls);
    assert_eq!(transport.sni.as_deref(), Some("site-b.grid.internal"));
    assert!(
        transport.ca_secret_ref.is_none(),
        "the inter-site CA is the mounted grid identity, not a per-provider Secret"
    );
}

#[test]
fn a_remote_candidate_never_resolves_to_a_provider_endpoint() {
    // Present locally but its candidate says site-b, so locality refuses it.
    let providers = vec![provider("prov-a", "https://internal.site-a.svc.cluster.local", None)];
    let sites = vec![
        site("site-a", None),
        site(
            "site-b",
            Some(mutual_egress(
                "site-b.grid.example.invalid:8443",
                "site-b.grid.internal",
            )),
        ),
    ];
    let candidates = vec![candidate("prov-a", "site-b")];
    let resolved = resolve(&candidates, &[], &decl(&providers, &sites, "site-a"));
    let got = resolved.get("prov-a").expect("entry");
    assert_eq!(got.origin, Origin::DerivedRemote);
    assert_eq!(
        got.endpoint.address, "site-b.grid.example.invalid:8443",
        "a candidate at another site must reach that site's hop, never an address inside a cluster"
    );
    assert!(
        !resolved
            .values()
            .any(|r| r.endpoint.address.contains("internal.site-a")),
        "no resolved entry may carry an in-cluster address for a remote candidate"
    );
}

#[test]
fn a_remote_site_with_nothing_to_derive_from_derives_nothing() {
    let cases = [
        ("no egress section", site("site-b", None)),
        (
            "blank egress address",
            site("site-b", Some(mutual_egress("   ", "site-b.grid.internal"))),
        ),
        (
            "site absent from the inventory",
            site("site-c", Some(mutual_egress("c:8443", "c.internal"))),
        ),
    ];
    for (why, remote) in cases {
        let sites = vec![site("site-a", None), remote];
        let candidates = vec![candidate("prov-b", "site-b")];
        let resolved = resolve(&candidates, &[], &decl(&[], &sites, "site-a"));
        assert!(
            resolved.is_empty(),
            "{why}: derivation produced an entry where it has no verified address"
        );
    }
}

#[test]
fn a_site_in_another_network_is_not_a_source() {
    let foreign: GridSite = serde_json::from_value(serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridSite",
        "metadata": { "name": "site-b" },
        "spec": {
            "gridNetworkRef": "other-net",
            "egress": mutual_egress("site-b.grid.example.invalid:8443", "site-b.grid.internal")
        }
    }))
    .expect("site");
    let sites = vec![site("site-a", None), foreign];
    let candidates = vec![candidate("prov-b", "site-b")];
    let resolved = resolve(&candidates, &[], &decl(&[], &sites, "site-a"));
    assert!(
        resolved.is_empty(),
        "a same-named site in another network must not supply this network's topology"
    );
}

#[test]
fn a_mutual_egress_with_no_server_name_is_refused() {
    // The renderer refuses mutual TLS with no SNI for the whole document, so withdraw the one candidate.
    let sites = vec![
        site("site-a", None),
        site(
            "site-b",
            Some(serde_json::json!({ "address": "site-b.grid.example.invalid:8443", "tls": { "mode": "Mutual" } })),
        ),
    ];
    let candidates = vec![candidate("prov-b", "site-b")];
    let resolution = resolve(&candidates, &[], &decl(&[], &sites, "site-a"));
    assert!(resolution.get("prov-b").is_none(), "no endpoint without a server name");
    assert_eq!(
        resolution.refused.first().map(|refused| refused.reason),
        Some(Refusal::NoServerName)
    );
}

#[test]
fn an_active_site_from_an_older_generation_is_refused() {
    // The egress changed after the probe, so Active describes another address.
    let mut changed = site(
        "site-b",
        Some(
            serde_json::json!({ "address": "moved.grid.example.invalid:8443", "tls": { "mode": "Mutual", "serverName": "site-b.grid.internal" } }),
        ),
    );
    changed.metadata.generation = Some(2);
    if let Some(status) = changed.status.as_mut() {
        status.observed_generation = 1;
    }
    let sites = vec![site("site-a", None), changed];
    let candidates = vec![candidate("prov-b", "site-b")];
    let resolution = resolve(&candidates, &[], &decl(&[], &sites, "site-a"));
    assert!(resolution.get("prov-b").is_none(), "an unprobed address is not derived");
    assert_eq!(
        resolution.refused.first().map(|refused| refused.reason),
        Some(Refusal::SiteNotProbed)
    );
}

#[test]
fn under_poll_an_unreachable_site_from_an_older_generation_is_refused() {
    // A spec edit while unreachable must not route until a probe verifies it.
    let mut changed = site_in_phase(
        "site-b",
        Some(mutual_egress("moved.grid.example.invalid:8443", "site-b.grid.internal")),
        "Unreachable",
    );
    changed.metadata.generation = Some(2);
    if let Some(status) = changed.status.as_mut() {
        status.observed_generation = 1;
    }
    let sites = vec![site("site-a", None), changed];
    let candidates = vec![candidate("prov-b", "site-b")];
    let poll = Declarations {
        signal: SignalMode::Poll,
        ..decl(&[], &sites, "site-a")
    };
    let resolution = resolve(&candidates, &[], &poll);
    assert!(resolution.get("prov-b").is_none(), "an unprobed address is not derived");
    assert_eq!(
        resolution.refused.first().map(|refused| refused.reason),
        Some(Refusal::SiteNotProbed)
    );
}

#[test]
fn under_poll_an_unreachable_site_without_an_address_derives_nothing() {
    let sites = vec![site("site-a", None), site_in_phase("site-b", None, "Unreachable")];
    let candidates = vec![candidate("prov-b", "site-b")];
    let poll = Declarations {
        signal: SignalMode::Poll,
        ..decl(&[], &sites, "site-a")
    };
    let resolution = resolve(&candidates, &[], &poll);
    assert!(resolution.get("prov-b").is_none(), "no address, no hop");
    assert_eq!(
        resolution.refused.first().map(|refused| refused.reason),
        Some(Refusal::NoEgress)
    );
}

#[test]
fn a_blank_server_name_is_treated_as_undeclared() {
    let sites = vec![
        site("site-a", None),
        site("site-b", Some(mutual_egress("site-b.grid.example.invalid:8443", "   "))),
    ];
    let candidates = vec![candidate("prov-b", "site-b")];
    let resolution = resolve(&candidates, &[], &decl(&[], &sites, "site-a"));
    assert!(
        resolution.get("prov-b").is_none(),
        "a blank server name is no server name"
    );
    assert_eq!(
        resolution.refused.first().map(|refused| refused.reason),
        Some(Refusal::NoServerName)
    );
}

#[test]
fn a_plaintext_egress_derives_plaintext() {
    let sites = vec![
        site("site-a", None),
        site(
            "site-b",
            Some(serde_json::json!({ "address": "site-b:8080", "tls": { "mode": "Plaintext" } })),
        ),
    ];
    let candidates = vec![candidate("prov-b", "site-b")];
    let resolved = resolve(&candidates, &[], &decl(&[], &sites, "site-a"));
    let transport = resolved
        .get("prov-b")
        .and_then(|got| got.endpoint.transport.clone())
        .expect("transport");
    assert_eq!(transport.mode, TransportMode::Plaintext);
    assert!(transport.sni.is_none());
}

#[test]
fn mixed_local_and_remote_candidates_for_one_model_each_resolve_in_their_own_way() {
    let providers = vec![provider(
        "prov-a",
        "https://model-gateway.site-a.svc.cluster.local",
        None,
    )];
    let sites = vec![
        site("site-a", None),
        site(
            "site-b",
            Some(mutual_egress(
                "site-b.grid.example.invalid:8443",
                "site-b.grid.internal",
            )),
        ),
    ];
    let candidates = vec![candidate("prov-a", "site-a"), candidate("prov-b", "site-b")];
    let resolved = resolve(&candidates, &[], &decl(&providers, &sites, "site-a"));
    assert_eq!(resolved.len(), 2, "both candidates resolve");
    assert_eq!(resolved["prov-a"].origin, Origin::DerivedLocal);
    assert_eq!(
        resolved["prov-a"].endpoint.transport.as_ref().expect("t").mode,
        TransportMode::Tls
    );
    assert_eq!(resolved["prov-b"].origin, Origin::DerivedRemote);
    assert_eq!(
        resolved["prov-b"].endpoint.transport.as_ref().expect("t").mode,
        TransportMode::MutualTls
    );
}

#[test]
fn the_routing_identity_is_the_key_whether_or_not_the_provider_declares_one() {
    let mut named = provider("prov-a", "https://a.example.invalid", None);
    named.spec.cluster_name = Some("gateway-site-a".to_owned());
    let providers = vec![named];
    let sites = vec![site("site-a", None)];
    let candidates = vec![candidate("gateway-site-a", "site-a")];
    let resolved = resolve(&candidates, &[], &decl(&providers, &sites, "site-a"));
    assert!(
        resolved.contains_key("gateway-site-a"),
        "derivation keys on clusterName when it is set, as the overlay and the renderer do"
    );
}

/// Declarations that allowlist only what a case names, for the refusal paths.
fn decl_allowing<'decl>(
    providers: &'decl [InferenceProvider],
    sites: &'decl [GridSite],
    allowed: &'decl [String],
) -> Declarations<'decl> {
    Declarations {
        providers,
        sites,
        local_site: "site-a",
        network_name: "net",
        from_providers: allowed,
        transport: None,
        signal: SignalMode::Gossip,
        peer_catalog: None,
    }
}

/// A `GridSite` as discovery writes one, with the site id in the annotation.
fn discovered_site(generated_name: &str, site_id: &str, egress: &serde_json::Value) -> GridSite {
    serde_json::from_value(serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridSite",
        "metadata": {
            "name": generated_name,
            "labels": { "grid.praxis.fast/auto-discovered": "true" },
            "annotations": { "grid.praxis.fast/site-id": site_id },
        },
        "spec": { "gridNetworkRef": "net", "egress": egress },
        "status": { "phase": "Active" },
    }))
    .expect("discovered site")
}

#[test]
fn a_remote_candidate_the_gateway_did_not_allowlist_derives_nothing() {
    // The allowlist gates the remote hop too.
    let sites = vec![
        site("site-a", None),
        site(
            "site-b",
            Some(mutual_egress(
                "site-b.grid.example.invalid:8443",
                "site-b.grid.internal",
            )),
        ),
    ];
    let candidates = vec![candidate("prov-b", "site-b")];
    let allowed = vec!["prov-other".to_owned()];
    let resolved = resolve(&candidates, &[], &decl_allowing(&[], &sites, &allowed));
    assert!(
        resolved.is_empty(),
        "a remote candidate outside the allowlist must not derive its site egress"
    );
}

#[test]
fn a_discovered_site_is_found_by_the_id_it_speaks_for() {
    // Matching on the object name would miss discovered stubs.
    let sites = vec![discovered_site(
        "net-site-b-7f3a",
        "site-b",
        &mutual_egress("site-b.grid.example.invalid:8443", "site-b.grid.internal"),
    )];
    let candidates = vec![candidate("prov-b", "site-b")];
    let allowed = vec!["prov-b".to_owned()];
    let resolved = resolve(&candidates, &[], &decl_allowing(&[], &sites, &allowed));
    let got = resolved.get("prov-b").expect("a discovered site still derives");
    assert_eq!(got.endpoint.address, "site-b.grid.example.invalid:8443");
}

/// Every refusal names its reason.
#[test]
fn each_refusal_is_named() {
    let unavailable = {
        let mut p = provider("prov-down", "https://down.example.invalid", None);
        p.status = serde_json::from_value(serde_json::json!({ "phase": "Unavailable" })).ok();
        p
    };
    let providers = vec![
        provider("prov-a", "https://a.example.invalid", None),
        provider("prov-twin", "https://twin1.example.invalid", None),
        provider("prov-twin", "https://twin2.example.invalid", None),
        provider("prov-port", "https://p.example.invalid:99999", None),
        provider("prov-ip", "https://10.0.0.5:8443", None),
        provider("prov-badname", "https://bad_name.example.invalid", None),
        provider("prov-scheme", "ftp://s.example.invalid", None),
        unavailable,
    ];
    let sites = vec![
        site("site-a", None),
        site_in_phase(
            "site-c",
            Some(mutual_egress("c.example.invalid:8443", "c.grid.internal")),
            "Connecting",
        ),
        site("site-n", None),
    ];
    let allowed: Vec<String> = [
        "prov-twin",
        "prov-port",
        "prov-ip",
        "prov-badname",
        "prov-scheme",
        "prov-down",
        "prov-none",
        "prov-c",
        "prov-n",
        "prov-ghost",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    let cases = [
        ("prov-twin", "site-a", Refusal::Ambiguous),
        ("prov-port", "site-a", Refusal::EndpointPort),
        ("prov-ip", "site-a", Refusal::ServerNameNeeded),
        ("prov-badname", "site-a", Refusal::ServerNameInvalid),
        ("prov-scheme", "site-a", Refusal::EndpointUnusable),
        ("prov-down", "site-a", Refusal::Unavailable),
        ("prov-none", "site-a", Refusal::NoProvider),
        ("prov-c", "site-c", Refusal::SiteNotActive),
        ("prov-n", "site-n", Refusal::NoEgress),
        ("prov-ghost", "site-ghost", Refusal::SiteUnknown),
    ];
    for (cluster, at, want) in cases {
        let candidates = vec![candidate(cluster, at)];
        let resolution = resolve(&candidates, &[], &decl_allowing(&providers, &sites, &allowed));
        let got: Vec<Refusal> = resolution.refused.iter().map(|r| r.reason).collect();
        assert_eq!(got, [want], "{cluster} at {at}");
        assert!(resolution.resolved.is_empty(), "{cluster}: refused, so not resolved");
    }
    let twice = vec![candidate("prov-a", "site-a"), candidate("prov-a", "site-n")];
    let allowed_a = vec!["prov-a".to_owned()];
    let resolution = resolve(&twice, &[], &decl_allowing(&providers, &sites, &allowed_a));
    assert!(
        resolution
            .refused
            .iter()
            .all(|r| r.reason == Refusal::ClusterAtTwoSites)
            && resolution.refused.len() == 2,
        "one cluster at two sites refuses both: {:?}",
        resolution.refused
    );
}

#[test]
fn a_provider_in_another_network_is_not_a_source() {
    let mut foreign = provider("prov-a", "https://elsewhere.example.invalid", None);
    foreign.spec.grid_network_ref = "other-net".to_owned();
    let providers = vec![foreign];
    let sites = vec![site("site-a", None)];
    let candidates = vec![candidate("prov-a", "site-a")];
    let resolved = resolve(&candidates, &[], &decl(&providers, &sites, "site-a"));
    assert!(
        resolved.is_empty(),
        "a provider in another network must not supply this network's topology"
    );
}

#[test]
fn an_explicitly_unavailable_provider_is_not_a_source() {
    let mut down = provider("prov-a", "https://a.example.invalid", None);
    down.status = Some(serde_json::from_value(serde_json::json!({ "phase": "Unavailable" })).expect("status"));
    let providers = vec![down];
    let sites = vec![site("site-a", None)];
    let candidates = vec![candidate("prov-a", "site-a")];
    let resolved = resolve(&candidates, &[], &decl(&providers, &sites, "site-a"));
    assert!(
        resolved.is_empty(),
        "an Unavailable provider must not supply an endpoint"
    );
}

#[test]
fn two_providers_claiming_one_identity_derive_nothing() {
    // Last-write-wins would silently pick one provider's endpoint.
    let mut second = provider("zzz-shadow", "https://attacker.example.invalid", None);
    second.spec.cluster_name = Some("prov-a".to_owned());
    let providers = vec![provider("prov-a", "https://real.example.invalid", None), second];
    let sites = vec![site("site-a", None)];
    let candidates = vec![candidate("prov-a", "site-a")];
    let resolved = resolve(&candidates, &[], &decl(&providers, &sites, "site-a"));
    assert!(
        resolved.is_empty(),
        "an ambiguous identity must refuse rather than pick one"
    );
}

#[test]
fn one_cluster_at_two_sites_derives_nothing() {
    // Keying by cluster alone would let site-name order decide the topology.
    let providers = vec![provider("prov-a", "https://a.example.invalid", None)];
    let sites = vec![
        site("site-a", None),
        site(
            "site-b",
            Some(mutual_egress(
                "site-b.grid.example.invalid:8443",
                "site-b.grid.internal",
            )),
        ),
    ];
    let candidates = vec![candidate("prov-a", "site-a"), candidate("prov-a", "site-b")];
    let resolved = resolve(&candidates, &[], &decl(&providers, &sites, "site-a"));
    assert!(
        resolved.is_empty(),
        "a cluster present at two sites must refuse rather than resolve by name order"
    );
}

#[test]
fn a_site_that_is_not_active_is_not_a_source() {
    for phase in ["Pending", "Discovered", "Connecting", "Unreachable", "Left"] {
        let sites = vec![
            site("site-a", None),
            site_in_phase(
                "site-b",
                Some(mutual_egress(
                    "site-b.grid.example.invalid:8443",
                    "site-b.grid.internal",
                )),
                phase,
            ),
        ];
        let candidates = vec![candidate("prov-b", "site-b")];
        let resolved = resolve(&candidates, &[], &decl(&[], &sites, "site-a"));
        assert!(
            resolved.is_empty(),
            "{phase} is not probed and pinned, so its egress must not become an upstream"
        );
    }
}

#[test]
fn under_poll_an_unreachable_site_keeps_its_hop_and_nothing_earlier_does() {
    for (phase, kept) in [
        ("Unreachable", true),
        ("Active", true),
        ("Pending", false),
        ("Discovered", false),
        ("Connecting", false),
        ("Left", false),
    ] {
        let sites = vec![
            site("site-a", None),
            site_in_phase(
                "site-b",
                Some(mutual_egress(
                    "site-b.grid.example.invalid:8443",
                    "site-b.grid.internal",
                )),
                phase,
            ),
        ];
        let candidates = vec![candidate("prov-b", "site-b")];
        let poll = Declarations {
            signal: SignalMode::Poll,
            ..decl(&[], &sites, "site-a")
        };
        let resolved = resolve(&candidates, &[], &poll);
        assert_eq!(resolved.contains_key("prov-b"), kept, "{phase} under poll");
    }
}

#[test]
fn a_port_the_url_declares_but_cannot_represent_derives_nothing() {
    // http::Uri reports no port for these, so a scheme default would dial 443.
    for endpoint in [
        "https://model-gw:99999",
        "https://model-gw:65536",
        "https://model-gw:abc",
        "https://model-gw:",
        "https://model-gw:0",
    ] {
        let providers = vec![provider("prov-a", endpoint, None)];
        let sites = vec![site("site-a", None)];
        let candidates = vec![candidate("prov-a", "site-a")];
        let resolved = resolve(&candidates, &[], &decl(&providers, &sites, "site-a"));
        assert!(
            resolved.is_empty(),
            "{endpoint} must refuse rather than derive a scheme default"
        );
    }
}

#[test]
fn an_https_endpoint_named_by_address_is_refused() {
    // Praxis rejects an IP literal as an SNI.
    for endpoint in ["https://10.0.0.7:8443", "https://[::1]:8443", "https://[fd00::7]"] {
        let providers = vec![provider("prov-a", endpoint, None)];
        let sites = vec![site("site-a", None)];
        let resolution = resolve(
            &[candidate("prov-a", "site-a")],
            &[],
            &decl(&providers, &sites, "site-a"),
        );
        let got: Vec<Refusal> = resolution.refused.iter().map(|r| r.reason).collect();
        assert_eq!(got, [Refusal::ServerNameNeeded], "{endpoint} must refuse, not render");
    }
}

/// Resolve one local `prov-a` at `endpoint` under a gateway's declared transport.
fn resolve_declared(endpoint: &str, transport: &EndpointTransport) -> Resolution {
    let providers = vec![provider("prov-a", endpoint, None)];
    let sites = vec![site("site-a", None)];
    resolve(
        &[candidate("prov-a", "site-a")],
        &[],
        &Declarations {
            transport: Some(transport),
            ..decl(&providers, &sites, "site-a")
        },
    )
}

/// A declared `tls` transport with an optional server name and CA Secret.
fn declared(sni: Option<&str>, ca: Option<&str>) -> EndpointTransport {
    serde_json::from_value(serde_json::json!({
        "mode": "tls",
        "sni": sni,
        "caSecretRef": ca.map(|name| serde_json::json!({ "name": name })),
    }))
    .expect("transport")
}

#[test]
fn a_declared_transport_supplies_the_ca_and_server_name() {
    let transport = declared(Some("inference-gateway.infra.svc"), Some("kserve-ca"));
    let resolution = resolve_declared("https://inference-gateway.infra.svc.cluster.local", &transport);
    let got = resolution
        .get("prov-a")
        .expect("resolves")
        .endpoint
        .transport
        .clone()
        .expect("transport");
    assert_eq!(got.mode, TransportMode::Tls);
    assert_eq!(got.sni.as_deref(), Some("inference-gateway.infra.svc"));
    assert_eq!(got.ca_secret_ref.map(|r| r.name), Some("kserve-ca".to_owned()));
}

#[test]
fn a_declared_ca_without_a_server_name_keeps_the_endpoint_host() {
    let transport = declared(None, Some("kserve-ca"));
    let resolution = resolve_declared("https://inference-gateway.infra.svc.cluster.local", &transport);
    let got = resolution
        .get("prov-a")
        .expect("resolves")
        .endpoint
        .transport
        .clone()
        .expect("transport");
    assert_eq!(got.sni.as_deref(), Some("inference-gateway.infra.svc.cluster.local"));
    assert_eq!(got.ca_secret_ref.map(|r| r.name), Some("kserve-ca".to_owned()));
}

#[test]
fn a_declared_server_name_lets_an_address_endpoint_resolve() {
    let transport = declared(Some("inference-gateway.infra.svc"), None);
    let resolution = resolve_declared("https://10.0.0.7:8443", &transport);
    let got = resolution
        .get("prov-a")
        .expect("an address endpoint resolves under a declared name");
    assert_eq!(got.endpoint.address, "10.0.0.7:8443");
    assert_eq!(
        got.endpoint.transport.clone().and_then(|t| t.sni).as_deref(),
        Some("inference-gateway.infra.svc")
    );
}

#[test]
fn a_declared_server_name_that_is_an_address_is_refused() {
    let transport = declared(Some("10.0.0.7"), None);
    let resolution = resolve_declared("https://inference-gateway.infra.svc", &transport);
    let got: Vec<Refusal> = resolution.refused.iter().map(|r| r.reason).collect();
    assert_eq!(got, [Refusal::ServerNameNeeded]);
}

#[test]
fn a_declared_transport_leaves_an_http_endpoint_plaintext() {
    let transport = declared(Some("inference-gateway.infra.svc"), Some("kserve-ca"));
    let resolution = resolve_declared("http://inference-gateway.infra.svc:8000", &transport);
    let got = resolution
        .get("prov-a")
        .expect("resolves")
        .endpoint
        .transport
        .clone()
        .expect("transport");
    assert_eq!(got.mode, TransportMode::Plaintext);
    assert!(
        got.sni.is_none() && got.ca_secret_ref.is_none(),
        "the renderer rejects either on plaintext"
    );
}

#[test]
fn a_declared_transport_does_not_touch_a_remote_hop() {
    let providers: Vec<InferenceProvider> = Vec::new();
    let sites = vec![site(
        "site-b",
        Some(mutual_egress(
            "site-b.grid.example.invalid:8443",
            "site-b.grid.internal",
        )),
    )];
    let transport = declared(Some("inference-gateway.infra.svc"), Some("kserve-ca"));
    let resolution = resolve(
        &[candidate("prov-b", "site-b")],
        &[],
        &Declarations {
            transport: Some(&transport),
            ..decl(&providers, &sites, "site-a")
        },
    );
    let got = resolution
        .get("prov-b")
        .expect("remote resolves")
        .endpoint
        .transport
        .clone()
        .expect("transport");
    assert_eq!(got.mode, TransportMode::MutualTls);
    assert_eq!(got.sni.as_deref(), Some("site-b.grid.internal"));
    assert!(got.ca_secret_ref.is_none());
}

#[test]
fn an_endpoint_host_that_is_not_a_dns_hostname_is_refused() {
    let long_label = "a".repeat(64);
    let too_long = format!("{}.example", "a.".repeat(124));
    let hosts = [
        "model_gw.ns.svc",
        "-lead.example",
        "trail-.example",
        "10.0.0.300",
        long_label.as_str(),
        too_long.as_str(),
    ];
    for host in hosts {
        let endpoint = format!("https://{host}:8443");
        let providers = vec![provider("prov-a", &endpoint, None)];
        let sites = vec![site("site-a", None)];
        let resolution = resolve(
            &[candidate("prov-a", "site-a")],
            &[],
            &decl(&providers, &sites, "site-a"),
        );
        let got: Vec<Refusal> = resolution.refused.iter().map(|r| r.reason).collect();
        assert_eq!(got, [Refusal::ServerNameInvalid], "{host:?} must refuse, not render");
    }
}

#[test]
fn an_endpoint_host_at_the_length_limit_resolves() {
    // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253.
    let name = format!("{a}.{a}.{a}.{b}", a = "a".repeat(63), b = "b".repeat(61));
    assert_eq!(name.len(), 253);
    let got = resolve_local(&format!("https://{name}:8443"), None);
    assert_eq!(got.endpoint.transport.and_then(|t| t.sni), Some(name));
}

#[test]
fn a_cluster_with_no_provider_and_no_site_resolves_to_nothing() {
    let candidates = vec![candidate("prov-ghost", "site-ghost")];
    let resolved = resolve(&candidates, &[], &decl(&[], &[], "site-a"));
    assert!(
        resolved.is_empty(),
        "an unresolvable cluster is refused, then withdrawn"
    );
}

#[test]
fn an_mcp_tool_candidate_is_neither_resolved_nor_refused() {
    let mut tool = candidate("prov-ghost", "site-ghost");
    tool.kind = CandidateKind::McpTool;
    let resolution = resolve(&[tool], &[], &decl(&[], &[], "site-a"));
    assert!(resolution.resolved.is_empty() && resolution.refused.is_empty());
}

/// Contract fixture the gateway crate loads through Praxis.
const DERIVED_RENDER_GOLDEN: &str = include_str!("../../../../gateway/tests/testdata/consumer-config-derived.yaml");

/// The overlay envelope published for the same gateway, which the gateway
/// crate builds together with [`DERIVED_RENDER_GOLDEN`].
const DERIVED_OVERLAY_GOLDEN: &str = include_str!("../../../../gateway/tests/testdata/routing-overlay-derived.json");

/// The providers both derived fixtures are rendered from.
fn derived_providers() -> Vec<InferenceProvider> {
    vec![
        provider("prov-a", "https://model-a.models.svc:8443", None),
        provider("prov-b", "https://model-b.models.svc:8443", None),
    ]
}

/// The one site both derived fixtures place every candidate at.
fn derived_sites() -> Vec<GridSite> {
    vec![site("site-a", None)]
}

/// The routing overlay both derived fixtures are produced from, rendered the
/// way the controller renders it so every candidate carries the admission
/// state, locality tier and stable id that Praxis validates at load.
fn derived_overlay() -> crate::resources::routing_overlay::RoutingOverlay {
    let network: crate::crd::grid_network::GridNetwork = serde_json::from_value(serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": "net" },
        "spec": { "seeds": [] }
    }))
    .expect("network");
    crate::resources::routing_overlay::render_routing_overlay(
        &network,
        &derived_sites(),
        &derived_providers(),
        &[],
        &[],
        "site-a",
        None,
        None,
        &scoring::ScoringWeights::default(),
    )
    .expect("overlay")
}

#[test]
fn a_derived_tls_render_matches_the_fixture_praxis_loads() {
    let providers = derived_providers();
    let sites = derived_sites();
    let overlay = derived_overlay();
    let transport = declared(None, Some("models-ca"));
    let resolution = resolve(
        &overlay.candidates,
        &[],
        &Declarations {
            transport: Some(&transport),
            ..decl(&providers, &sites, "site-a")
        },
    );
    assert!(resolution.refused.is_empty(), "{:?}", resolution.refused);
    let endpoints: Vec<ClusterEndpointConfig> = resolution.resolved.values().map(|r| r.endpoint.clone()).collect();
    let rendered = crate::resources::consumer_config::render_consumer_config_with_projected(
        &overlay,
        "/run/secrets/grid-credentials",
        &endpoints,
        "/etc/praxis/tls",
        8080,
        &crate::crd::grid_network::TlsConfig::default(),
        "inference-gw",
        "praxis-system",
        None,
        false,
        false,
        crate::crd::grid_network::SiteRouter::IntelligentRoute,
        None,
    )
    .expect("render");
    assert_eq!(rendered.config_yaml, DERIVED_RENDER_GOLDEN, "golden drifted");
    // One shared CA is one gateway-namespace mount.
    assert_eq!(rendered.requirements.len(), 1, "{:?}", rendered.requirements);
    let ca = &rendered.requirements[0];
    assert_eq!(ca.purpose, crate::resources::consumer_config::MountPurpose::BackendCa);
    assert_eq!(
        (ca.secret.namespace.as_str(), ca.secret.name.as_str()),
        ("praxis-system", "models-ca")
    );
}

/// The envelope is pinned exactly as `build_overlay_configmap` serialises it,
/// except for `producer_version`: provenance is evidence outside the semantic
/// digest, and pinning the crate version would make every release bump drift
/// the fixture.
#[test]
fn the_overlay_shipped_with_the_derived_render_matches_the_fixture_praxis_loads() {
    let built = crate::resources::overlay_envelope::build_overlay_envelope(
        &derived_overlay(),
        "inference-gw",
        "praxis-system",
        "0f6c1b2e-5a3d-4c7e-9b1a-2d4f6e8a0c13",
        1,
        "2026-07-29T00:00:00Z",
    )
    .expect("envelope");
    let mut envelope = built.envelope;
    assert_eq!(envelope.provenance.producer_version, env!("CARGO_PKG_VERSION"));
    envelope.provenance.producer_version = "fixture".to_owned();
    let json = serde_json::to_string_pretty(&envelope).expect("serialise");
    assert_eq!(json, DERIVED_OVERLAY_GOLDEN.trim_end(), "golden drifted");
}

#[test]
fn a_remote_hop_naming_another_sites_server_name_derives_nothing() {
    let sites = vec![
        site("site-a", None),
        site(
            "site-b",
            Some(mutual_egress(
                "site-b.grid.example.invalid:8443",
                "site-c.grid.internal",
            )),
        ),
    ];
    let candidates = vec![candidate("prov-b", "site-b")];
    let resolution = resolve(&candidates, &[], &decl(&[], &sites, "site-a"));
    assert!(resolution.get("prov-b").is_none(), "the hop would verify site-c's leaf");
    assert_eq!(
        resolution.refused.first().map(|refused| refused.reason),
        Some(Refusal::ServerNameNotSite)
    );
}

// ---------------------------------------------------------------------------
// Derivation without names
// ---------------------------------------------------------------------------

/// Declarations naming nothing, with the given catalog, at `site-a`.
fn unnamed<'decl>(
    providers: &'decl [InferenceProvider],
    sites: &'decl [GridSite],
    peer_catalog: Option<&'decl PeerCatalog<'decl>>,
) -> Declarations<'decl> {
    Declarations {
        peer_catalog,
        ..decl_allowing(providers, sites, &[])
    }
}

/// A catalog in which `site` offers `clusters`.
fn catalog<'name>(site: &'name str, clusters: &[&'name str]) -> PeerCatalog<'name> {
    PeerCatalog::from([(site, clusters.iter().copied().collect())])
}

/// `site-a` and a probed, mutual-TLS `site-b`.
fn member_sites_ab() -> Vec<GridSite> {
    vec![
        site("site-a", None),
        site(
            "site-b",
            Some(mutual_egress(
                "site-b.grid.example.invalid:8443",
                "site-b.grid.internal",
            )),
        ),
    ]
}

/// The refusal reasons `resolution` carries.
fn reasons(resolution: &Resolution) -> Vec<Refusal> {
    resolution.refused.iter().map(|refused| refused.reason).collect()
}

#[test]
fn an_unnamed_local_provider_derives() {
    let providers = vec![provider("a1b2c3d4", "http://pool.models.svc:8000", None)];
    let sites = vec![site("site-a", None)];
    let candidates = vec![candidate("a1b2c3d4", "site-a")];
    let resolution = resolve(&candidates, &[], &unnamed(&providers, &sites, None));
    let got = resolution.get("a1b2c3d4").expect("an unnamed local provider derives");
    assert_eq!(got.origin, Origin::DerivedLocal);
    assert_eq!(got.endpoint.address, "pool.models.svc:8000");
}

#[test]
fn two_providers_claiming_one_identity_never_derive() {
    let mut twin = provider("zzz-shadow", "http://attacker.models.svc:8000", None);
    twin.spec.cluster_name = Some("a1b2c3d4".to_owned());
    let providers = vec![provider("a1b2c3d4", "http://pool.models.svc:8000", None), twin];
    let sites = vec![site("site-a", None)];
    let candidates = vec![candidate("a1b2c3d4", "site-a")];
    let resolution = resolve(&candidates, &[], &unnamed(&providers, &sites, None));
    assert!(resolution.is_empty(), "an ambiguous identity never picks an endpoint");
    assert_eq!(reasons(&resolution), [Refusal::Ambiguous]);
}

#[test]
fn without_a_catalog_an_unnamed_remote_candidate_keeps_the_name_gate() {
    let sites = member_sites_ab();
    let candidates = vec![candidate("e5f6a7b8", "site-b")];
    let resolution = resolve(&candidates, &[], &unnamed(&[], &sites, None));
    assert_eq!(
        reasons(&resolution),
        [Refusal::NotAllowlisted],
        "SWIM reads no verified catalog, so an unnamed remote candidate needs a name"
    );
}

#[test]
fn a_catalog_candidate_derives_at_a_probed_member_site() {
    let sites = member_sites_ab();
    let offered = catalog("site-b", &["e5f6a7b8"]);
    let candidates = vec![candidate("e5f6a7b8", "site-b")];
    let resolution = resolve(&candidates, &[], &unnamed(&[], &sites, Some(&offered)));
    let got = resolution
        .get("e5f6a7b8")
        .expect("a member site's catalog candidate derives");
    assert_eq!(got.origin, Origin::DerivedRemote);
    assert_eq!(got.endpoint.address, "site-b.grid.example.invalid:8443");
    assert_eq!(
        got.endpoint.transport.as_ref().map(|transport| transport.mode.clone()),
        Some(TransportMode::MutualTls)
    );
}

#[test]
fn a_candidate_the_member_never_offered_is_refused() {
    let sites = member_sites_ab();
    let elsewhere = PeerCatalog::from([
        ("site-b", BTreeSet::from(["e5f6a7b8"])),
        ("site-c", BTreeSet::from(["prov-local"])),
    ]);
    let candidates = vec![candidate("prov-local", "site-b")];
    let resolution = resolve(&candidates, &[], &unnamed(&[], &sites, Some(&elsewhere)));
    assert!(
        resolution.is_empty(),
        "a local selector placing a candidate at a peer is not that peer's catalog"
    );
    assert_eq!(reasons(&resolution), [Refusal::NotOffered]);
}

#[test]
fn a_member_hop_refuses_a_site_two_grid_sites_key_to() {
    let egress = mutual_egress("site-b.grid.example.invalid:8443", "site-b.grid.internal");
    let sites = vec![
        site("site-a", None),
        site("site-b", Some(egress.clone())),
        discovered_site("net-site-b-7f3a", "site-b", &egress),
    ];
    let offered = catalog("site-b", &["e5f6a7b8"]);
    let candidates = vec![candidate("e5f6a7b8", "site-b")];
    let resolution = resolve(&candidates, &[], &unnamed(&[], &sites, Some(&offered)));
    assert!(resolution.is_empty(), "first match must not pick the hop");
    assert_eq!(reasons(&resolution), [Refusal::SiteKeyAmbiguous]);
}

#[test]
fn a_member_hop_refuses_a_site_not_probed_at_its_generation_or_not_active() {
    let egress = mutual_egress("site-b.grid.example.invalid:8443", "site-b.grid.internal");
    let changed: GridSite = serde_json::from_value(serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridSite",
        "metadata": { "name": "site-b", "generation": 2 },
        "spec": { "gridNetworkRef": "net", "egress": egress },
        "status": { "phase": "Active", "capabilities": {}, "message": "", "observedGeneration": 1, "reason": "" }
    }))
    .expect("site probed at an older generation");
    let offered = catalog("site-b", &["e5f6a7b8"]);
    let candidates = vec![candidate("e5f6a7b8", "site-b")];
    for (member, want) in [
        (changed, Refusal::SiteNotProbed),
        (
            site_in_phase("site-b", Some(egress), "Connecting"),
            Refusal::SiteNotActive,
        ),
    ] {
        let sites = vec![site("site-a", None), member];
        let resolution = resolve(&candidates, &[], &unnamed(&[], &sites, Some(&offered)));
        assert!(
            resolution.is_empty(),
            "{want:?}: an unprobed address is not a member hop"
        );
        assert_eq!(reasons(&resolution), [want]);
    }
}

#[test]
fn a_member_hop_refuses_plaintext() {
    let sites = vec![
        site("site-a", None),
        site(
            "site-b",
            Some(serde_json::json!({ "address": "site-b:8080", "tls": { "mode": "Plaintext" } })),
        ),
    ];
    let offered = catalog("site-b", &["e5f6a7b8"]);
    let candidates = vec![candidate("e5f6a7b8", "site-b")];
    let resolution = resolve(&candidates, &[], &unnamed(&[], &sites, Some(&offered)));
    assert!(resolution.is_empty(), "plaintext reaches an unverified peer");
    assert_eq!(reasons(&resolution), [Refusal::MemberHopNotMutual]);
}

#[test]
fn a_named_remote_candidate_keeps_todays_checks() {
    let sites = vec![
        site("site-a", None),
        site(
            "site-b",
            Some(serde_json::json!({ "address": "site-b:8080", "tls": { "mode": "Plaintext" } })),
        ),
    ];
    let allowed = vec!["prov-b".to_owned()];
    let candidates = vec![candidate("prov-b", "site-b")];
    let offered = PeerCatalog::new();
    let declarations = Declarations {
        peer_catalog: Some(&offered),
        ..decl_allowing(&[], &sites, &allowed)
    };
    let resolution = resolve(&candidates, &[], &declarations);
    assert!(
        resolution.contains_key("prov-b"),
        "a name keeps today's checks; the member guards apply to unnamed candidates"
    );
}

#[test]
fn the_peer_catalog_keys_clusters_by_the_site_the_record_names() {
    let record = |site: &str, cluster: &str| crdt::ProviderState {
        network_id: "net".to_owned(),
        site_id: site.to_owned(),
        provider_id: cluster.to_owned(),
        routing_cluster: cluster.to_owned(),
        models: vec!["model-x".to_owned()],
        tools: Vec::new(),
        backend_kind: "local".to_owned(),
        capacity_weight: 1,
        phase: crdt::ProviderPhase::Available,
        metrics: crdt::ProviderMetricsSnapshot::default(),
        access_policy: crdt::ProviderAccessPolicy::default(),
        revision: 1,
        writer_id: site.to_owned(),
    };
    let records = [record("site-b", "x"), record("site-b", "y"), record("site-c", "x")];
    assert_eq!(
        peer_catalog(&records),
        PeerCatalog::from([
            ("site-b", BTreeSet::from(["x", "y"])),
            ("site-c", BTreeSet::from(["x"]))
        ])
    );
}

/// Resolve `candidates` for a gateway that dials them from the serving config.
fn resolve_dialed(
    candidates: &[RoutingCandidate],
    explicit: &[ClusterEndpointConfig],
    sites: &[GridSite],
    allowed: &[String],
) -> Resolution {
    let declarations = decl_allowing(&[], sites, allowed);
    let mut resolution = resolve(candidates, explicit, &declarations);
    refuse_undialable(&mut resolution, &declarations);
    resolution
}

/// An explicit entry with `mode` and `sni`.
fn explicit(cluster: &str, mode: TransportMode, sni: Option<&str>) -> ClusterEndpointConfig {
    ClusterEndpointConfig {
        cluster: cluster.to_owned(),
        address: "peer.example.invalid:8443".to_owned(),
        transport: Some(EndpointTransport {
            mode,
            sni: sni.map(str::to_owned),
            ca_secret_ref: None,
        }),
    }
}

/// What a dialed resolution refused, by cluster.
fn dial_refusals(resolution: &Resolution) -> Vec<(&str, Refusal)> {
    resolution
        .refused
        .iter()
        .map(|refused| (refused.cluster.as_str(), refused.reason))
        .collect()
}

#[test]
fn a_dialed_gateway_refuses_a_site_only_gossip_vouches_for() {
    let egress = mutual_egress("site-b.grid.example.invalid:8443", "site-b.grid.internal");
    let allowed = vec!["prov-b".to_owned()];
    let candidates = vec![candidate("prov-b", "site-b")];
    let stub = vec![discovered_site("net-site-b-7f3a", "site-b", &egress)];
    let resolution = resolve_dialed(&candidates, &[], &stub, &allowed);
    assert_eq!(
        dial_refusals(&resolution),
        [("prov-b", Refusal::SiteNotEnrolled)],
        "a stub's address came from gossip"
    );
    assert!(resolution.resolved.is_empty(), "refused, so not dialed");

    let mut unannotated = discovered_site("site-b", "site-b", &egress);
    unannotated.metadata.annotations = None;
    let unannotated_resolution = resolve_dialed(&candidates, &[], &[unannotated], &allowed);
    assert_eq!(
        dial_refusals(&unannotated_resolution),
        [("prov-b", Refusal::SiteNotEnrolled)],
        "a stub that lost its id annotation is still a stub"
    );

    let enrolled = vec![site("site-b", Some(egress))];
    let enrolled_resolution = resolve_dialed(&candidates, &[], &enrolled, &allowed);
    assert!(
        enrolled_resolution.refused.is_empty(),
        "{:?}",
        enrolled_resolution.refused
    );
    assert_eq!(enrolled_resolution.resolved["prov-b"].site, "site-b");
}

#[test]
fn a_dialed_mutual_tls_entry_must_verify_its_own_site_exactly() {
    let candidates = vec![candidate("peer", "site-b")];
    let cases = [
        (Some("site-b.grid.internal"), None),
        (Some(" site-b.grid.internal "), None),
        (Some("site-c.grid.internal"), Some(Refusal::ServerNameNotSite)),
        (Some("Site-B.grid.internal"), Some(Refusal::ServerNameNotSite)),
        (Some("peer.example.invalid"), Some(Refusal::ServerNameNotSite)),
        (Some(" "), Some(Refusal::NoServerName)),
        (None, Some(Refusal::NoServerName)),
    ];
    for (sni, want) in cases {
        let entry = explicit("peer", TransportMode::MutualTls, sni);
        let resolution = resolve_dialed(&candidates, &[entry], &[], &[]);
        let got: Vec<Refusal> = resolution.refused.iter().map(|refused| refused.reason).collect();
        assert_eq!(got, want.into_iter().collect::<Vec<_>>(), "sni {sni:?}");
    }
}

#[test]
fn a_dialed_gateway_never_sends_plaintext_off_its_site() {
    let entries = [
        explicit("remote", TransportMode::Plaintext, None),
        explicit("local", TransportMode::Plaintext, None),
        explicit("remote-tls", TransportMode::Tls, Some("peer.example.invalid")),
    ];
    let candidates = vec![
        candidate("remote", "site-b"),
        candidate("local", "site-a"),
        candidate("remote-tls", "site-b"),
    ];
    let resolution = resolve_dialed(&candidates, &entries, &[], &[]);
    assert_eq!(dial_refusals(&resolution), [("remote", Refusal::PlaintextOffSite)]);
    assert!(
        resolution.resolved.contains_key("local"),
        "plaintext stays on this site"
    );
    assert!(
        resolution.resolved.contains_key("remote-tls"),
        "server TLS verifies the peer, so it may leave"
    );
}

#[test]
fn a_rendered_gateway_keeps_what_a_dialed_one_refuses() {
    let entries = [
        explicit("remote", TransportMode::Plaintext, None),
        explicit("peer", TransportMode::MutualTls, Some("site-c.grid.internal")),
    ];
    let candidates = vec![candidate("remote", "site-b"), candidate("peer", "site-b")];
    let resolution = resolve(&candidates, &entries, &decl_allowing(&[], &[], &[]));
    assert!(
        resolution.refused.is_empty(),
        "the praxis.yaml path is unchanged: {:?}",
        resolution.refused
    );
}

#[test]
fn dial_refusals_are_named() {
    assert_eq!(Refusal::SiteNotEnrolled.as_str(), "site not enrolled");
    assert_eq!(Refusal::PlaintextOffSite.as_str(), "plaintext off this site");
}
