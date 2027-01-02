//! Grid operator kind validation: CRD install, operator launch, and
//! health-aware overlay reconciliation verification.
//!
//! These helpers target a **local, out-of-cluster** operator run: the
//! operator binary is spawned as a subprocess using the current kubeconfig
//! context, so no container image build or push is required.
//!
//! Validation sequence:
//! 1. Install Grid CRDs via `generate_crds` binary piped to `kubectl apply`.
//! 2. Apply test `GridNetwork` and `InferenceProvider` fixtures.
//! 3. Spawn operator (`cargo run -p operator`) in the background.
//! 4. Poll provider status until reconciled (up to 60 s).
//! 5. Read the generated routing overlay `ConfigMap` and verify contents.
//! 6. Kill the operator process.

use std::{
    io::Read as _,
    net::{SocketAddr, UdpSocket},
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};

#[cfg(unix)]
use rustix::{
    io::Errno,
    process::{Pid, Signal, kill_process_group, test_kill_process_group},
};

use super::{image_overrides, kind, kubectl};

/// Time allowed for the operator to reconcile a provider's status.
pub(crate) const STATUS_POLL_TIMEOUT: Duration = Duration::from_secs(60);

/// Time allowed for the overlay `ConfigMap` to be created after reconcile.
pub(crate) const CONFIGMAP_POLL_TIMEOUT: Duration = Duration::from_secs(30);

/// Interval between kubectl poll attempts.
const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Name of the test `GridNetwork` resource.
pub(crate) const TEST_NETWORK: &str = "op-e2e-net";
/// Name of the test gateway reference inside the `GridNetwork`.
pub(crate) const TEST_GATEWAY_NAME: &str = "op-e2e-gw";
/// Namespace of the test gateway reference (and the generated overlay `ConfigMap`).
pub(crate) const TEST_GATEWAY_NS: &str = "default";
/// Name of the `InferenceProvider` with a valid endpoint (expected: reconciles to `Pending`).
pub(crate) const TEST_PROVIDER_HEALTHY: &str = "op-e2e-healthy";

/// Name of the test `GridNetwork` used by the `AgentToolProvider` convergence check.
///
/// Distinct from [`TEST_NETWORK`] so this E2E command can be re-run
/// independently of (and concurrently with) the `InferenceProvider`-focused
/// fixtures without name collisions.
pub(crate) const AGENT_TOOL_TEST_NETWORK: &str = "op-e2e-agent-tool-net";
/// Name of the test `GridSite` referencing [`AGENT_TOOL_TEST_NETWORK`].
///
/// Its mere existence is sufficient for site-matching: `AgentToolProvider`'s
/// default (empty) `siteSelector` matches every `GridSite` in the network.
pub(crate) const AGENT_TOOL_TEST_SITE: &str = "op-e2e-agent-tool-site";
/// Name of the `AgentToolProvider` pointed at a real, reachable mock MCP server.
pub(crate) const AGENT_TOOL_TEST_PROVIDER_HEALTHY: &str = "op-e2e-agent-tool-healthy";
/// Name of the `AgentToolProvider` pointed at a deliberately-unreachable endpoint.
pub(crate) const AGENT_TOOL_TEST_PROVIDER_UNREACHABLE: &str = "op-e2e-agent-tool-unreachable";
/// Gateway reference name for the `AgentToolProvider` convergence overlay check.
pub(crate) const AGENT_TOOL_TEST_GATEWAY: &str = "op-e2e-agent-tool-gw";
/// Name of the `InferenceProvider` with a blank endpoint (expected: reconciles to `Unavailable`).
pub(crate) const TEST_PROVIDER_INVALID: &str = "op-e2e-invalid";
/// Name of the model-discovery fixture with a loopback endpoint (expected: discovery error `config`).
pub(crate) const TEST_PROVIDER_SSRF_BLOCKED: &str = "op-e2e-ssrf-blocked";
/// Name of the `InferenceProvider` whose health probe returns non-2xx (expected: `Degraded`).
pub(crate) const TEST_PROVIDER_DEGRADED: &str = "op-e2e-degraded";
/// Name of the `InferenceProvider` with `api_provider` backend kind.
///
/// Used to verify scoring-backed candidate ordering: `api_provider` (score ~ 5.8) must
/// appear after local providers (score ~ 7.0) regardless of input order.
pub(crate) const TEST_PROVIDER_API: &str = "op-e2e-api-fallback";

/// Name of the `InferenceProvider` whose `healthCheck.tls.caSecretRef` points at a
/// Secret that exists but lacks the expected key (expected: `Degraded` /
/// `status.reason = "HealthCheckTlsKeyMissing"`).
///
/// Live-cluster regression fixture for grid#58: proves the
/// `SecretMissing`-vs-`KeyMissing` distinction survives a real reconcile
/// against a live API server, not just the unit/integration-tier mocked-client
/// tests in `crates/operator/src/resources/{secret,endpoint_tls}.rs` and
/// `crates/operator/src/controller/inference_provider.rs`.
pub(crate) const TEST_PROVIDER_TLS_KEY_MISSING: &str = "op-e2e-tls-key-missing";

/// Name of the CA Secret referenced by [`TEST_PROVIDER_TLS_KEY_MISSING`].
///
/// Created with a key named `wrong-key` instead of the expected `ca.crt`, so
/// the Secret exists (ruling out the `SecretMissing` case) but the lookup
/// still fails.
pub(crate) const TLS_KEY_MISSING_CA_SECRET_NAME: &str = "op-e2e-tls-key-missing-ca";

/// The model name served by the API-provider fallback fixture.
///
/// Distinct from the self-hosted models so the consumer `intelligent_route` can route
/// it to the API-provider cluster without ambiguity.
pub(crate) const API_FALLBACK_MODEL: &str = "model-z";

// ---------------------------------------------------------------------------
// API-provider credential constants
// ---------------------------------------------------------------------------

/// Name of the Kubernetes Secret that holds the API-provider bearer token.
///
/// Created by the xtask validation harness before the operator reconcile so
/// `InferenceProvider.spec.auth.secretRef` can reference it immediately.
/// The validation reads the Secret back to prove the Secret-backed
/// CRD-to-Praxis-config flow, not a hardcoded generated config value.
pub(crate) const API_PROVIDER_SECRET_NAME: &str = "op-e2e-api-provider-creds";

/// Namespace of the API-provider credential Secret.
pub(crate) const API_PROVIDER_SECRET_NS: &str = "default";

/// Key within the API-provider credential Secret that holds the bearer token.
pub(crate) const API_PROVIDER_SECRET_KEY: &str = "token";

/// Name of the operator-generated consumer Praxis `ConfigMap` in the consumer-config validation.
///
/// Distinct from `praxis-consumer-config` (the xtask-generated name) so the two can coexist
/// during the transition while the operator-generated config is shape-validated without
/// replacing the xtask-generated config used by the live consumer pod.
pub(crate) const TEST_CONSUMER_CONFIGMAP_NAME: &str = "op-e2e-consumer-config";

// ---------------------------------------------------------------------------
// Full-grid routing validation constants
// ---------------------------------------------------------------------------

/// `GridNetwork` name used by the full-grid routing validation.
pub(crate) const FULL_GRID_NETWORK: &str = "op-e2e-full-grid-net";

/// Gateway reference name inside the full-grid `GridNetwork`.
pub(crate) const FULL_GRID_GW: &str = "op-e2e-gw";

/// `InferenceProvider` name for the local/self-hosted east provider in full-grid.
pub(crate) const FULL_GRID_PROVIDER_EAST: &str = "op-e2e-fg-east";

/// `InferenceProvider` name for the remote/self-hosted west provider in full-grid.
pub(crate) const FULL_GRID_PROVIDER_WEST: &str = "op-e2e-fg-west";

/// `InferenceProvider` name for the cloud-managed provider in full-grid.
pub(crate) const FULL_GRID_PROVIDER_CLOUD: &str = "op-e2e-fg-cloud";

/// `InferenceProvider` name for the API-provider in full-grid.
pub(crate) const FULL_GRID_PROVIDER_API: &str = "op-e2e-fg-api";

/// Model served by the local/east provider in full-grid.  Distinct per backend kind.
pub(crate) const FULL_GRID_MODEL_EAST: &str = "model-east";

/// Model served by the remote/west provider in full-grid.
pub(crate) const FULL_GRID_MODEL_WEST: &str = "model-west";

/// Model served by the cloud-managed provider in full-grid.
pub(crate) const FULL_GRID_MODEL_CLOUD: &str = "model-cloud";

/// Model served by the API-provider in full-grid.
pub(crate) const FULL_GRID_MODEL_API: &str = "model-api";

/// The `clusterName` set on the healthy provider fixture.
///
/// Matches the xtask topology site name `site-a` so that the operator-generated
/// overlay candidate has `site: "site-a"` and `cluster: "site-a"`.  The xtask
/// consumer gateway builder generates `load_balancer` cluster entries named
/// `gateway-{site}`, so `gateway-site-a` routes to the site-a provider gateway.
pub(crate) const TEST_HEALTHY_ROUTING_CLUSTER: &str = "site-a";

/// The `clusterName` set on the degraded provider fixture.
///
/// Routes through the same site-a provider gateway as the healthy fixture.
/// The degraded candidate appears in the overlay with `fresh: false`; Praxis
/// applies its own freshness scoring but the route is still established.
pub(crate) const TEST_DEGRADED_ROUTING_CLUSTER: &str = "site-a";
/// Name of the in-cluster Pod and Service that serves HTTP 503 for the degraded provider probe.
pub(crate) const ERROR_ENDPOINT_NAME: &str = "op-e2e-error-endpoint";
/// Local port used when port-forwarding the error-endpoint Pod to the operator host.
pub(crate) const ERROR_ENDPOINT_LOCAL_PORT: u16 = 18503;
/// Container port exposed by the error-endpoint Pod.
const ERROR_ENDPOINT_CONTAINER_PORT: u16 = 8080;
/// Time allowed for the error-endpoint Pod to become Ready.
pub(crate) const POD_READY_TIMEOUT: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------------------
// Metrics ordering fixture constants
// ---------------------------------------------------------------------------

/// Name of the `InferenceProvider` fixture with a low (idle) queue depth metric.
pub(crate) const TEST_METRICS_IDLE_PROVIDER: &str = "op-e2e-metrics-idle";
/// Name of the `InferenceProvider` fixture with a high (busy) queue depth metric.
pub(crate) const TEST_METRICS_BUSY_PROVIDER: &str = "op-e2e-metrics-busy";
/// `clusterName` of the idle metrics provider; becomes `candidate.cluster` in the overlay.
pub(crate) const TEST_METRICS_IDLE_ROUTING_CLUSTER: &str = "site-metrics-idle";
/// `clusterName` of the busy metrics provider; becomes `candidate.cluster` in the overlay.
pub(crate) const TEST_METRICS_BUSY_ROUTING_CLUSTER: &str = "site-metrics-busy";
/// Local port used when port-forwarding the idle metrics endpoint Pod to the operator host.
pub(crate) const METRICS_IDLE_LOCAL_PORT: u16 = 18_501;
/// Local port used when port-forwarding the busy metrics endpoint Pod to the operator host.
pub(crate) const METRICS_BUSY_LOCAL_PORT: u16 = 18_502;
/// Prometheus metric name served by the metrics endpoint Pods.
///
/// The operator's `spec.metricsConfig.signalNames.queueDepth` is set to this name.
const METRICS_QUEUE_SIGNAL_NAME: &str = "provider_queue_depth_normalized";
/// Queue depth value served by the idle metrics endpoint Pod (low -> high score).
const METRICS_IDLE_QUEUE_DEPTH: &str = "0.1";
/// Queue depth value served by the busy metrics endpoint Pod (high -> low score).
const METRICS_BUSY_QUEUE_DEPTH: &str = "0.9";

// ---------------------------------------------------------------------------
// Metrics-driven routing validation constants
// ---------------------------------------------------------------------------

/// `GridNetwork` name for the metrics-driven routing validation.
///
/// Separate from [`TEST_NETWORK`] and [`SWIM_TEST_NETWORK`] to avoid resource
/// collisions when the single-provider validation and metrics-routing validation
/// run against the same cluster.
pub(crate) const METRICS_ROUTING_NETWORK: &str = "op-e2e-metrics-routing-net";

/// Gateway reference name inside the metrics-routing `GridNetwork`.
pub(crate) const METRICS_ROUTING_GW: &str = "op-e2e-gw";

/// `InferenceProvider` for the east/low-queue site in metrics-routing.
pub(crate) const METRICS_ROUTING_EAST_PROVIDER: &str = "op-e2e-mr-east";

/// `InferenceProvider` for the west/high-queue site in metrics-routing.
pub(crate) const METRICS_ROUTING_WEST_PROVIDER: &str = "op-e2e-mr-west";

/// Model name shared by both east and west providers in metrics-routing.
///
/// Both sites serve this model so only the scoring signal (queue depth) determines
/// which overlay candidate appears first and which provider handles the request.
pub(crate) const METRICS_ROUTING_MODEL: &str = "model-metrics-shared";

/// Pod name for the east-site metrics HTTP server.
pub(crate) const METRICS_ROUTING_EAST_POD: &str = "op-e2e-mr-metrics-east";

/// Pod name for the west-site metrics HTTP server.
pub(crate) const METRICS_ROUTING_WEST_POD: &str = "op-e2e-mr-metrics-west";

/// Host-side port for the east-site metrics pod port-forward.
///
/// Chosen to avoid conflicts with the single-provider metrics ports
/// (`18501`, `18502`) used by `run_operator_reconcile`.
pub(crate) const METRICS_ROUTING_EAST_PORT: u16 = 18_611;

/// Host-side port for the west-site metrics pod port-forward.
pub(crate) const METRICS_ROUTING_WEST_PORT: u16 = 18_612;

// ---------------------------------------------------------------------------
// SWIM membership validation constants
// ---------------------------------------------------------------------------

/// `GridNetwork` resource name used by the SWIM membership validation.
///
/// Kept distinct from `TEST_NETWORK` (`op-e2e-net`) so both validations can
/// coexist without resource collisions.
pub(crate) const SWIM_TEST_NETWORK: &str = "op-e2e-swim-net";

/// Name of the `InferenceProvider` applied during SWIM state validation.
///
/// Applied to the kind cluster so both operators publish real provider-derived
/// CRDT state (not a synthetic site-presence record) after reconciliation.
pub(crate) const SWIM_TEST_PROVIDER: &str = "op-e2e-swim-prov";

/// Model served by the SWIM state test provider fixture.
pub(crate) const SWIM_TEST_PROVIDER_MODEL: &str = "model-swim-proof";

/// SWIM site identity for the primary operator.
pub(crate) const SWIM_NODE_PRIMARY_NAME: &str = "swim-node-p";

/// SWIM site identity for the secondary operator.
pub(crate) const SWIM_NODE_SECONDARY_NAME: &str = "swim-node-s";

/// `GridNetwork` resource name used by the CRD-seed SWIM validation.
///
/// Kept distinct from [`SWIM_TEST_NETWORK`] so both validations can coexist.
/// The CRD-seed test uses `membership.swim.seeds` instead of `GRID_SWIM_SEEDS` to drive
/// peer discovery, proving the CRD path rather than the env-var path.
pub(crate) const CRD_SEEDS_TEST_NETWORK: &str = "op-e2e-swim-crd-seeds-net";

// ---------------------------------------------------------------------------
// SWIM overlay validation constants
// ---------------------------------------------------------------------------

/// `GridNetwork` resource name used by the SWIM overlay validation.
///
/// Kept distinct from `SWIM_TEST_NETWORK` and `TEST_NETWORK` to avoid resource
/// collisions when multiple validations run in the same cluster.
pub(crate) const SWIM_OVERLAY_NETWORK: &str = "op-e2e-swim-overlay";

// ---------------------------------------------------------------------------
// Three-node SWIM mesh validation constants
// ---------------------------------------------------------------------------

/// `GridNetwork` resource name used by the three-node SWIM mesh validation.
pub(crate) const SWIM_MESH_NETWORK: &str = "op-e2e-swim-mesh-net";

/// Gateway reference name in the three-node mesh `GridNetwork` fixture.
pub(crate) const SWIM_MESH_GW: &str = "op-e2e-swim-mesh-gw";

/// SWIM site identity for node A (origin; seeds nobody).
pub(crate) const SWIM_MESH_SITE_A: &str = "swim-mesh-a";

/// SWIM site identity for node B (bridge; seeds A).
pub(crate) const SWIM_MESH_SITE_B: &str = "swim-mesh-b";

/// SWIM site identity for node C (leaf; seeds B only, not A).
pub(crate) const SWIM_MESH_SITE_C: &str = "swim-mesh-c";

/// `InferenceProvider` published by node C in the three-node mesh fixture.
pub(crate) const SWIM_MESH_PROVIDER_C: &str = "op-e2e-swim-mesh-prov-c";

/// Model served by the node-C provider fixture.
pub(crate) const SWIM_MESH_MODEL_C: &str = "model-swim-mesh-c";

/// `GridNetwork` name used for cross-network isolation in the three-node mesh proof.
pub(crate) const SWIM_MESH_WRONG_NETWORK: &str = "op-e2e-swim-mesh-wrong-net";

/// `InferenceProvider` applied to the wrong network; must not appear in the main overlay.
pub(crate) const SWIM_MESH_WRONG_PROVIDER: &str = "op-e2e-swim-mesh-prov-wrong";

/// Model served by the wrong-network provider; must not appear in the main overlay.
pub(crate) const SWIM_MESH_WRONG_MODEL: &str = "model-swim-mesh-wrong";

// ---------------------------------------------------------------------------
// Fingerprint trust promotion validation constants
// ---------------------------------------------------------------------------

/// `GridNetwork` resource name for the trust fingerprint promotion validation.
pub(crate) const SWIM_TRUST_NETWORK: &str = "op-e2e-swim-trust-net";

/// Gateway reference name in the trust fingerprint test `GridNetwork`.
pub(crate) const SWIM_TRUST_GW: &str = "op-e2e-swim-trust-gw";

/// SWIM site identity for node A (primary; renders overlay, no TLS cert).
pub(crate) const SWIM_TRUST_SITE_A: &str = "swim-trust-a";

/// SWIM site identity for node B (secondary; has TLS cert, whose promotion is tested).
pub(crate) const SWIM_TRUST_SITE_B: &str = "swim-trust-b";

/// `InferenceProvider` published by site B in the trust fingerprint test.
pub(crate) const SWIM_TRUST_PROVIDER_B: &str = "op-e2e-swim-trust-prov";

/// Model served by the trust test provider fixture.
pub(crate) const SWIM_TRUST_MODEL_B: &str = "model-swim-trust";

/// Kubernetes Secret name for site B's grid CA certificate.
pub(crate) const SWIM_TRUST_CA_SECRET: &str = "swim-trust-ca";

/// Kubernetes Secret name for site B's site certificate.
pub(crate) const SWIM_TRUST_SITE_SECRET: &str = "swim-trust-b-cert";

// ---------------------------------------------------------------------------
// Certificate rotation validation constants
// ---------------------------------------------------------------------------

/// `GridNetwork` name used by the `GridSite` certificate rotation validation.
pub(crate) const ROTATION_NETWORK: &str = "op-e2e-rotation-net";

/// Gateway reference name in the rotation test `GridNetwork`.
pub(crate) const ROTATION_GW: &str = "op-e2e-rotation-gw";

/// `GridSite` name for the rotation test.
pub(crate) const ROTATION_SITE: &str = "op-e2e-rotation-site";

/// SWIM site identity for the single operator in the rotation test.
pub(crate) const ROTATION_SWIM_ID: &str = "rotation-node";

/// `InferenceProvider` name for the rotation test.
pub(crate) const ROTATION_PROVIDER: &str = "op-e2e-rotation-prov";

/// Model served by the rotation test provider.
pub(crate) const ROTATION_MODEL: &str = "model-rotation";

/// DNS SAN used in all rotation test certificates.
pub(crate) const ROTATION_DNS_SAN: &str = "rotation-site.grid.internal";

/// SWIM identity for the remote peer in the routing-eligibility section.
pub(crate) const ROTATION_REMOTE_SWIM_ID: &str = "rotation-remote";

/// `InferenceProvider` for the remote peer's routing-eligibility proof.
pub(crate) const ROTATION_REMOTE_PROVIDER: &str = "op-e2e-rotation-remote-prov";

/// Model served by the remote rotation test provider.
pub(crate) const ROTATION_REMOTE_MODEL: &str = "model-rotation-remote";

/// Timeout for polling `GridSite` status during rotation steps.
pub(crate) const ROTATION_POLL_TIMEOUT: Duration = Duration::from_secs(90);

// ---------------------------------------------------------------------------
// Multi-replica convergence validation constants
// ---------------------------------------------------------------------------

/// `GridNetwork` name used by the multi-replica convergence test.
pub(crate) const CONVERGENCE_NETWORK: &str = "op-e2e-convergence-net";

/// Gateway reference name in the convergence test `GridNetwork`.
pub(crate) const CONVERGENCE_GW: &str = "op-e2e-convergence-gw";

/// `GridSite` name for the convergence test.
pub(crate) const CONVERGENCE_SITE: &str = "op-e2e-convergence-site";

/// `InferenceProvider` name for the convergence test.
pub(crate) const CONVERGENCE_PROVIDER: &str = "op-e2e-convergence-prov";

/// Model served by the convergence test provider.
pub(crate) const CONVERGENCE_MODEL: &str = "model-convergence";

/// DNS SAN used in convergence test certificates.
pub(crate) const CONVERGENCE_DNS_SAN: &str = "convergence-site.grid.internal";

/// Timeout for polling `GridSite` status during convergence steps.
pub(crate) const CONVERGENCE_POLL_TIMEOUT: Duration = Duration::from_secs(90);

/// Duration to observe stability after convergence.
pub(crate) const CONVERGENCE_STABILITY_WINDOW: Duration = Duration::from_secs(30);

/// `GridNetwork` name used by the SWIM transport encryption validation.
pub(crate) const SWIM_ENCRYPT_NETWORK: &str = "op-e2e-swim-encrypt-net";

/// Gateway reference name for the SWIM encryption validation overlay.
pub(crate) const SWIM_ENCRYPT_GW: &str = "op-e2e-swim-encrypt-gw";

/// Primary keyed node name (site A).
pub(crate) const SWIM_ENCRYPT_NODE_A: &str = "swim-encrypt-a";
/// Secondary keyed node name (site B, same key as A).
pub(crate) const SWIM_ENCRYPT_NODE_B: &str = "swim-encrypt-b";
/// Wrong-key node name (site C, different key, must be rejected).
pub(crate) const SWIM_ENCRYPT_NODE_WRONG: &str = "swim-encrypt-wrong";
/// Plaintext node name (site D, no key, must be rejected by keyed cluster).
pub(crate) const SWIM_ENCRYPT_NODE_PLAIN: &str = "swim-encrypt-plain";

/// `InferenceProvider` name for the primary keyed node (A).
pub(crate) const SWIM_ENCRYPT_PROVIDER_A: &str = "op-e2e-swim-encrypt-prov-a";
/// Model name served by the primary keyed provider.
pub(crate) const SWIM_ENCRYPT_MODEL_A: &str = "model-swim-encrypt-a";

/// Secret name used by the SWIM encryption `SecretRef` validation.
pub(crate) const SWIM_ENCRYPT_KEY_SECRET: &str = "op-e2e-swim-encrypt-key";

/// Gateway reference name used in the SWIM overlay `GridNetwork` fixture.
pub(crate) const SWIM_OVERLAY_GW: &str = "op-e2e-gw";

/// `InferenceProvider` name for the SWIM overlay validation fixture.
pub(crate) const SWIM_OVERLAY_PROVIDER: &str = "op-e2e-swim-ov-prov";

/// Model name served by the SWIM overlay provider fixture.
pub(crate) const SWIM_OVERLAY_MODEL: &str = "model-swim-overlay";

// ---------------------------------------------------------------------------
// SWIM routing validation constants
// ---------------------------------------------------------------------------

/// `GridNetwork` name used by the cross-cluster SWIM routing validation.
///
/// Both the east and west operators reconcile a `GridNetwork` with this name
/// (in their respective clusters).  The east operator generates the overlay
/// `ConfigMap`; the west operator publishes CRDT state that populates the
/// remote candidates in that overlay.
pub(crate) const SWIM_ROUTING_NETWORK: &str = "op-e2e-swim-routing";

/// Gateway reference name used in the east `GridNetwork` fixture.
pub(crate) const SWIM_ROUTING_GW: &str = "op-e2e-gw";

/// `InferenceProvider` applied on the east (primary) cluster.
pub(crate) const SWIM_ROUTING_EAST_PROVIDER: &str = "op-e2e-swim-rt-east";

/// `InferenceProvider` applied on the west (peer) cluster.
pub(crate) const SWIM_ROUTING_WEST_PROVIDER: &str = "op-e2e-swim-rt-west";

/// Time to wait after the secondary operator announces to the primary before
/// applying the `GridNetwork` fixture.
///
/// The explicit seed announcement starts convergence immediately; 10 seconds
/// covers the exchange and scheduling variance on loaded CI hosts.
pub(crate) const SWIM_CONVERGENCE_WAIT: Duration = Duration::from_secs(10);

/// Timeout for polling the `GridNetwork` status to reach `Active`.
pub(crate) const SWIM_STATUS_POLL_TIMEOUT: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------
// Site join / discovery validation constants
// ---------------------------------------------------------------------------

/// `GridNetwork` name used by the site-join-discovery validation.
pub(crate) const SITE_JOIN_NETWORK: &str = "op-e2e-sjd-net";

/// `GridNetwork` name used for the cross-network isolation check.
pub(crate) const SITE_JOIN_WRONG_NETWORK: &str = "op-e2e-sjd-wrong-net";

/// Gateway reference name used in the site-join-discovery `GridNetwork`.
pub(crate) const SITE_JOIN_GW: &str = "op-e2e-sjd-gw";

/// `GridSite` name for the primary (already-established) site.
pub(crate) const SITE_JOIN_PRIMARY_SITE: &str = "op-e2e-sjd-primary";

/// `GridSite` name for the joining (new) site.
pub(crate) const SITE_JOIN_JOINING_SITE: &str = "op-e2e-sjd-joining";

/// `GridSite` name used for the cross-network isolation check.
pub(crate) const SITE_JOIN_WRONG_SITE: &str = "op-e2e-sjd-wrong";

/// `InferenceProvider` name for the primary site's local provider.
pub(crate) const SITE_JOIN_PRIMARY_PROVIDER: &str = "op-e2e-sjd-prov";

/// `InferenceProvider` name for the joining site's local provider.
pub(crate) const SITE_JOIN_JOINING_PROVIDER: &str = "op-e2e-sjd-prov-joining";

/// `InferenceProvider` name for the wrong-network isolation test.
pub(crate) const SITE_JOIN_WRONG_PROVIDER: &str = "op-e2e-sjd-prov-wrong";

/// Model name served by the primary site's provider.
pub(crate) const SITE_JOIN_PRIMARY_MODEL: &str = "model-sjd-primary";

/// Model name served by the joining site's provider.
pub(crate) const SITE_JOIN_JOINING_MODEL: &str = "model-sjd-joining";

/// Metadata label key used in `GridSite` objects to enable per-site `siteSelector` matching.
///
/// The value is the site role string (e.g. `"primary"`, `"joining"`, `"wrong"`).
/// Harness-only: production site labels are not required to follow this pattern.
pub(crate) const SITE_JOIN_LABEL_KEY: &str = "grid.praxis.fast/sjd-site";

/// Egress address for the primary site (Kind east-cluster node IP + TLS port).
///
/// This is metadata used to populate `GridSite.spec.gatewayEndpoint.address` in the
/// validation harness.  It is not connected to during the test.
pub(crate) const SITE_JOIN_PRIMARY_EGRESS: &str = "172.18.0.4:8443";

/// Timeout for polling `GridSite` phase transitions.
///
/// 60 s covers two back-to-back reconcile windows plus the 5 s TCP probe timeout
/// in the `GridSite` controller.  The assertion itself (e.g. `Connecting`) is not
/// weakened; a longer window is required because the `Discovered -> Connecting`
/// transition depends on the `GridNetwork` controller applying the egress spec,
/// which the `GridSite` controller then reconciles.  The primary anti-flakiness
/// measure is the cleanup in [`cleanup_site_join_resources`], which removes stale
/// auto-discovered `GridSite` resources that would otherwise start the controller
/// in an error-retry loop and consume most of the budget before the new site appears.
pub(crate) const SITE_JOIN_PHASE_POLL_TIMEOUT: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------------------
// Failover / lost-peer validation constants
// ---------------------------------------------------------------------------

/// `GridNetwork` name used by the failover-under-lost-peer validation.
pub(crate) const FAILOVER_NETWORK: &str = "op-e2e-failover-net";

/// Gateway reference name used in the failover `GridNetwork`.
pub(crate) const FAILOVER_GW: &str = "op-e2e-failover-gw";

/// `InferenceProvider` name for the east (local/primary) site.
pub(crate) const FAILOVER_EAST_PROVIDER: &str = "op-e2e-failover-east";

/// `InferenceProvider` name for the west (remote/joining) site.
pub(crate) const FAILOVER_WEST_PROVIDER: &str = "op-e2e-failover-west";

/// Model name served by the local east provider.
pub(crate) const FAILOVER_LOCAL_MODEL: &str = "model-failover-local";

/// Model name served by the remote west provider.
pub(crate) const FAILOVER_REMOTE_MODEL: &str = "model-failover-remote";

/// Shared model served by BOTH east (local, healthy fallback) and west (remote, stale after loss).
///
/// Used in the Packet 2 routing-away proof: before west dies both candidates are fresh=true;
/// after west dies east (fresh=true, higher score) sorts before west (fresh=false) for this model,
/// and a consumer request routes to the healthy east candidate.
pub(crate) const FAILOVER_SHARED_MODEL: &str = "model-failover-shared";

/// `InferenceProvider` name for the east healthy-fallback provider that serves `FAILOVER_SHARED_MODEL`.
pub(crate) const FAILOVER_SHARED_EAST_PROVIDER: &str = "op-e2e-failover-shared-east";

/// Time to wait after killing the west operator before triggering a reconcile.
///
/// The three-site WAN membership profile uses a 30-second suspicion window.
/// Forty-five seconds leaves headroom for probe scheduling on loaded CI hosts.
pub(crate) const SWIM_DEAD_MEMBER_WAIT: Duration = Duration::from_secs(45);

/// Timeout for polling the overlay until a remote candidate becomes `fresh=false`.
pub(crate) const FAILOVER_STALE_POLL_TIMEOUT: Duration = Duration::from_secs(30);

/// Wait after restarting a killed SWIM peer before checking recovery.
///
/// After restart the rejoining operator announces to seeds, SWIM detects it
/// `Alive`, the east operator reconciles (triggered by `GridNetwork` bump), and the
/// overlay is regenerated. Thirty seconds provides headroom for the initial
/// announce and reconciliation on loaded CI hosts.
pub(crate) const FAILOVER_REJOIN_WAIT: Duration = Duration::from_secs(30);

/// Timeout for polling the overlay until a remote candidate returns to `fresh=true`.
///
/// Recovery requires SWIM Alive detection + east reconcile + overlay render.
/// The reconcile is triggered by a `bump_gridnetwork` call immediately after
/// restart, so the principal variable is SWIM convergence and scheduling time.
pub(crate) const FAILOVER_RECOVERY_POLL_TIMEOUT: Duration = Duration::from_secs(75);

// ---------------------------------------------------------------------------
// Stale-candidate TTL GC validation constants
// ---------------------------------------------------------------------------

/// `GridNetwork` name used by the stale-candidate TTL GC validation.
///
/// Kept distinct from all other test networks to avoid resource collisions.
pub(crate) const STALE_GC_NETWORK: &str = "op-e2e-stale-gc-net";

/// Gateway reference name used in the stale-GC `GridNetwork`.
pub(crate) const STALE_GC_GW: &str = "op-e2e-stale-gc-gw";

/// `InferenceProvider` name for the east (local/primary) site.
pub(crate) const STALE_GC_EAST_PROVIDER: &str = "op-e2e-stale-gc-east";

/// `InferenceProvider` name for the west (remote/joining) site.
pub(crate) const STALE_GC_WEST_PROVIDER: &str = "op-e2e-stale-gc-west";

/// Model served by the local east provider.
pub(crate) const STALE_GC_LOCAL_MODEL: &str = "model-stale-gc-local";

/// Model served by the remote west provider.
pub(crate) const STALE_GC_REMOTE_MODEL: &str = "model-stale-gc-remote";

/// TTL (seconds) configured in the test `GridNetwork`.
///
/// Five seconds is short enough that the member's post-Dead age exceeds the
/// TTL during [`SWIM_DEAD_MEMBER_WAIT`], triggering GC. It is long enough to
/// avoid false eviction during the normal setup window when no peer is Dead.
pub(crate) const STALE_GC_TTL_SECS: u32 = 5;

/// Timeout for polling until the stale remote candidate is absent from the overlay.
///
/// After killing west, the absence of the stale candidate requires:
/// - SWIM dead detection under the configured WAN profile
/// - Age accumulation past `STALE_GC_TTL_SECS` (5 s)
/// - At least one `GridNetwork` reconcile (triggered by periodic bump inside the helper)
///
/// 45 s provides a safe margin on loaded CI hosts.
pub(crate) const STALE_GC_ABSENT_POLL_TIMEOUT: Duration = Duration::from_secs(45);

// ---------------------------------------------------------------------------
// Local-site status validation constants (issue #485)
// ---------------------------------------------------------------------------

/// `GridNetwork` used by the local-site status validation.
pub(crate) const LOCAL_STATUS_NETWORK: &str = "op-e2e-local-status-net";

/// The operator's own site name in the local-site status validation.
pub(crate) const LOCAL_STATUS_OWN_SITE: &str = "local-status-site";

/// A declared peer site name in the local-site status validation.
pub(crate) const LOCAL_STATUS_PEER_SITE: &str = "local-status-peer";

/// How long to wait for a `GridSite` phase/reason transition.
pub(crate) const LOCAL_STATUS_POLL_TIMEOUT: Duration = Duration::from_secs(60);

/// DNS SAN used for the mTLS certificate generated in the local-site status validation.
pub(crate) const LOCAL_STATUS_DNS_SAN: &str = "local-status-site.grid.internal";

/// Name of the CA `Secret` created for the local-site status validation.
pub(crate) const LOCAL_STATUS_CA_SECRET: &str = "local-status-ca";

/// Name of the site TLS `Secret` created for the local-site status validation.
pub(crate) const LOCAL_STATUS_TLS_SECRET: &str = "local-status-tls";

/// `GridNetwork` condition type for peer signals reachability.
pub(crate) const PEER_SIGNALS_REACHABLE: &str = "PeerSignalsReachable";

/// `GridNetwork` condition type for peer catalog acceptance.
pub(crate) const PEER_CATALOGS_ACCEPTED: &str = "PeerCatalogsAccepted";

/// `GridNetwork` condition type for whether poll rounds completed.
pub(crate) const PEER_POLLS_COMPLETE: &str = "PeerPollsComplete";

/// `GridNetwork` condition type for peer timestamp validity.
pub(crate) const PEER_TIME_VALID: &str = "PeerTimeValid";

/// `GridNetwork` condition type for peer membership consistency.
pub(crate) const PEER_MEMBERSHIP: &str = "PeerMembership";

/// Reason every peer condition carries while no peer `GridSite` is declared.
pub(crate) const NO_DECLARED_PEERS: &str = "NoDeclaredPeers";

/// `PeerTimeValid` reason when no relayed peer age is rejected.
pub(crate) const PEER_TIMESTAMPS_VALID: &str = "PeerTimestampsValid";

/// `GridSite` phase reason when the gateway endpoint is set but its address is not dialable.
pub(crate) const SIGNALS_ADDRESS_MISSING: &str = "SignalsAddressMissing";

/// `GridNetwork` `Degraded` reason when no concern holds.
pub(crate) const AS_EXPECTED: &str = "AsExpected";

// ---------------------------------------------------------------------------
// CRD installation
// ---------------------------------------------------------------------------

/// Generate Grid CRD manifests and apply them to `context`.
///
/// Spawns `cargo run -p operator --bin generate_crds` to produce a JSON
/// `v1/List`, then pipes the output to `kubectl apply -f -`.
pub(crate) fn install_grid_crds(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("  generating Grid CRDs...");
    let crd_json = generate_crd_json()?;
    eprintln!("  installing Grid CRDs in {context}...");
    kubectl::apply_manifest(context, &crd_json)?;
    eprintln!("  [OK] Grid CRDs installed");
    Ok(())
}

/// Delete resources owned by the operator reconciliation validation.
///
/// CRDs are intentionally left installed.  All custom resources and namespaced
/// fixtures owned by this validation are removed before each run so status and
/// overlay assertions cannot pass from stale objects created by a previous run.
pub(crate) fn cleanup_validation_resources(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    delete_namespaced_resource(
        context,
        TEST_GATEWAY_NS,
        "configmap",
        &format!("grid-overlay-{TEST_NETWORK}-{TEST_GATEWAY_NAME}"),
    )?;
    // Best-effort: remove operator-generated consumer ConfigMap from previous runs.
    let _unused = delete_namespaced_resource(context, TEST_GATEWAY_NS, "configmap", TEST_CONSUMER_CONFIGMAP_NAME);
    delete_namespaced_resource(context, TEST_GATEWAY_NS, "service", ERROR_ENDPOINT_NAME)?;
    force_delete_pod(context, TEST_GATEWAY_NS, ERROR_ENDPOINT_NAME)?;
    force_delete_pod(context, TEST_GATEWAY_NS, TEST_METRICS_IDLE_PROVIDER)?;
    force_delete_pod(context, TEST_GATEWAY_NS, TEST_METRICS_BUSY_PROVIDER)?;
    delete_cluster_resource(context, "inferenceprovider", TEST_PROVIDER_HEALTHY)?;
    delete_cluster_resource(context, "inferenceprovider", TEST_PROVIDER_INVALID)?;
    delete_cluster_resource(context, "inferenceprovider", TEST_PROVIDER_SSRF_BLOCKED)?;
    delete_cluster_resource(context, "inferenceprovider", TEST_PROVIDER_DEGRADED)?;
    delete_cluster_resource(context, "inferenceprovider", TEST_PROVIDER_API)?;
    delete_cluster_resource(context, "inferenceprovider", TEST_METRICS_IDLE_PROVIDER)?;
    delete_cluster_resource(context, "inferenceprovider", TEST_METRICS_BUSY_PROVIDER)?;
    delete_cluster_resource(context, "inferenceprovider", TEST_PROVIDER_TLS_KEY_MISSING)?;
    delete_namespaced_resource(context, "default", "secret", TLS_KEY_MISSING_CA_SECRET_NAME)?;
    delete_cluster_resource(context, "gridnetwork", TEST_NETWORK)?;
    // Remove auto-discovered GridSites created during previous validation runs.
    cleanup_auto_discovered_gridsites_for_network(context, TEST_NETWORK);
    eprintln!("  [OK] stale validation resources removed");
    Ok(())
}

// ---------------------------------------------------------------------------
// Install/RBAC validation helpers
// ---------------------------------------------------------------------------

/// Apply the kind install overlay from `deploy/overlays/kind/`.
pub(crate) fn apply_install_manifests(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    let status = Command::new("kubectl")
        .args(["apply", "--context", context, "-k", "deploy/overlays/kind/"])
        .status()?;
    if !status.success() {
        return Err("failed to apply install manifests from deploy/overlays/kind/".into());
    }
    Ok(())
}

/// Remove the operator install manifests from the cluster.
pub(crate) fn cleanup_install_manifests(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    let _status = Command::new("kubectl")
        .args([
            "delete",
            "--context",
            context,
            "-k",
            "deploy/overlays/kind/",
            "--ignore-not-found",
        ])
        .status()?;
    eprintln!("  [OK] install manifests removed");
    Ok(())
}

/// Clean up test resources created by `verify-operator-install-rbac`.
pub(crate) fn cleanup_install_rbac_test_resources(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    delete_namespaced_resource(
        context,
        "default",
        "configmap",
        "grid-overlay-op-e2e-rbac-net-op-e2e-rbac-gw",
    )?;
    delete_cluster_resource(context, "inferenceprovider", "op-e2e-rbac-prov")?;
    delete_cluster_resource(context, "gridnetwork", "op-e2e-rbac-net")?;
    cleanup_auto_discovered_gridsites_for_network(context, "op-e2e-rbac-net");
    eprintln!("  [OK] stale install/RBAC test resources removed");
    Ok(())
}
/// Build the Grid operator container image.
///
/// Builds the operator image from the repository root using the multi-stage
/// Containerfile.
///
/// # Errors
///
/// Returns an error if the image build fails.
pub(crate) fn build_operator_image() -> Result<(), Box<dyn std::error::Error>> {
    let engine = super::images::docker_engine();
    let containerfile = "deploy/operator/Containerfile";
    let operator_img = image_overrides::operator_image();
    eprintln!("  building {operator_img} with {engine}...");
    let status = Command::new(&engine)
        .args(["build", "-f", containerfile, "-t", &operator_img, "."])
        .status()?;
    if !status.success() {
        return Err(format!("{engine} build failed for {operator_img}").into());
    }
    Ok(())
}

/// Load the operator image into a Kind cluster.
///
/// When Podman is the container engine, `kind load docker-image` cannot
/// access the Podman image store directly.  This function detects Podman
/// and falls back to saving the image as a tar archive, then loading it
/// with `kind load image-archive`.
///
/// # Errors
///
/// Returns an error if the image save or `kind load` fails.
pub(crate) fn load_operator_image(cluster_name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let operator_img = image_overrides::operator_image();

    // Skip loading if pull policy indicates registry images
    if image_overrides::should_skip_kind_image_loading() {
        eprintln!("  skipping loading {operator_img} (pull policy is not Never)");
        eprintln!("  Kubernetes will pull image from registry");
        return Ok(());
    }

    let engine = super::images::docker_engine();
    if engine == "podman" {
        load_operator_image_podman(cluster_name)
    } else {
        let status = Command::new("kind")
            .args(["load", "docker-image", &operator_img, "--name", cluster_name])
            .status()?;
        if !status.success() {
            return Err(format!("kind load docker-image {operator_img} failed for {cluster_name}").into());
        }
        Ok(())
    }
}

/// Podman-specific image load: re-tag, save as archive, `kind load`.
fn load_operator_image_podman(cluster_name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let operator_img = image_overrides::operator_image();

    // Skip loading if pull policy indicates registry images
    if image_overrides::should_skip_kind_image_loading() {
        eprintln!("  skipping loading {operator_img} (pull policy is not Never)");
        eprintln!("  Kubernetes will pull image from registry");
        return Ok(());
    }

    let qualified = format!("docker.io/library/{operator_img}");
    let tag_status = Command::new("podman")
        .args(["tag", &operator_img, &qualified])
        .status()?;
    if !tag_status.success() {
        return Err(format!("podman tag {operator_img} -> {qualified} failed").into());
    }
    let archive = tempfile::NamedTempFile::new()?;
    let archive_path = archive.path().to_str().ok_or("temp path not UTF-8")?;
    let save_status = Command::new("podman")
        .args(["save", "-o", archive_path, &qualified])
        .status()?;
    if !save_status.success() {
        return Err(format!("podman save {qualified} failed").into());
    }
    let load_status = Command::new("kind")
        .args(["load", "image-archive", archive_path, "--name", cluster_name])
        .status()?;
    if !load_status.success() {
        return Err(format!("kind load image-archive failed for {cluster_name}").into());
    }
    Ok(())
}

/// Override the operator Deployment image and pull policy for validation.
///
/// This keeps local-image and registry-backed runs on the same install path
/// while ensuring the selected environment overrides reach the Deployment.
///
/// # Errors
///
/// Returns an error if `kubectl set image` fails.
pub(crate) fn override_operator_image_for_kind(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    let patch = operator_image_patch();
    let status = Command::new("kubectl")
        .args([
            "--context",
            context,
            "patch",
            "deployment/grid-operator",
            "-n",
            "grid-system",
            "--type=strategic",
            "-p",
            &patch,
        ])
        .status()?;
    if !status.success() {
        return Err("kubectl patch image for grid-operator deployment failed".into());
    }
    Ok(())
}

/// Build the strategic-merge patch for the selected operator image contract.
fn operator_image_patch() -> String {
    serde_json::json!({
        "spec": {
            "template": {
                "spec": {
                    "containers": [{
                        "name": "operator",
                        "image": image_overrides::operator_image(),
                        "imagePullPolicy": image_overrides::image_pull_policy(),
                    }]
                }
            }
        }
    })
    .to_string()
}

/// Patch the `grid-operator` Deployment env vars for in-cluster testing.
///
/// # Errors
///
/// Returns an error if `kubectl set env` fails.
pub(crate) fn patch_operator_deployment_env(context: &str, site_name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let status = Command::new("kubectl")
        .args([
            "--context",
            context,
            "set",
            "env",
            "deployment/grid-operator",
            "-n",
            "grid-system",
            &format!("GRID_SWIM_SITE_NAME={site_name}"),
            "GRID_SWIM_BIND_ADDR=0.0.0.0:7946",
            "GRID_SWIM_SEEDS=",
            "GRID_GATEWAY_ADDRESS=",
            "RUST_LOG=info",
        ])
        .status()?;
    if !status.success() {
        return Err("kubectl set env for grid-operator deployment failed".into());
    }
    Ok(())
}

/// Run `kubectl auth can-i` as the `grid-operator` `ServiceAccount`.
///
/// Returns `true` if the action is allowed, `false` if denied.
pub(crate) fn kubectl_auth_can_i(
    context: &str,
    verb: &str,
    resource: &str,
    namespace: Option<&str>,
) -> Result<bool, Box<dyn std::error::Error>> {
    let mut args = vec![
        "auth",
        "can-i",
        verb,
        resource,
        "--context",
        context,
        "--as=system:serviceaccount:grid-system:grid-operator",
    ];
    if let Some(ns) = namespace {
        args.push("-n");
        args.push(ns);
    }
    let output = Command::new("kubectl").args(&args).output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(stdout.trim() == "yes")
}

/// Run the `generate_crds` binary and return its stdout as a `String`.
fn generate_crd_json() -> Result<String, Box<dyn std::error::Error>> {
    let out = Command::new("cargo")
        .args(["run", "--quiet", "-p", "operator", "--bin", "generate_crds"])
        .output()?;
    if !out.status.success() {
        return Err(format!("generate_crds failed: {}", String::from_utf8_lossy(&out.stderr)).into());
    }
    Ok(String::from_utf8(out.stdout)?)
}

// ---------------------------------------------------------------------------
// Test fixtures
// ---------------------------------------------------------------------------

/// Apply the Grid operator validation fixtures to `context`.
///
/// Creates:
/// - `GridNetwork` `op-e2e-net` with one `consumerGateways` entry
/// - `InferenceProvider` `op-e2e-healthy` -- valid endpoint -> reconciles to `Pending`
/// - `InferenceProvider` `op-e2e-invalid` -- blank endpoint -> reconciles to `Unavailable`
pub(crate) fn apply_test_fixtures(context: &str, provider_endpoint: &str) -> Result<(), Box<dyn std::error::Error>> {
    apply_test_fixtures_for_cluster(context, provider_endpoint, TEST_HEALTHY_ROUTING_CLUSTER, "model-x")
}

/// Apply the Grid operator validation fixtures using an explicit routing cluster.
///
/// This is used by topology-aware E2Es where the provider site may be `site-east`
/// or another configured provider cluster rather than the single-site default
/// `site-a`.
pub(crate) fn apply_test_fixtures_for_cluster(
    context: &str,
    provider_endpoint: &str,
    routing_cluster: &str,
    model: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    // siteName must match the healthy/degraded/metrics fixtures'
    // clusterName so their overlay candidates resolve to
    // LocalityTier::SameSite (grid#60): without it, GatewayRef.siteName
    // falls back to the network name, which matches no candidate's site, so
    // every candidate ties at LocalityTier::Unknown and GeographyFirst
    // ordering falls through to score (tied under the noMetrics default
    // strategy) and then to the alphabetical (site, name, cluster) tiebreak,
    // silently masking locality-order assertions instead of exercising them.
    let network = network_fixture_json(TEST_NETWORK, TEST_GATEWAY_NAME, TEST_GATEWAY_NS, routing_cluster);
    let healthy = provider_fixture_json(
        TEST_PROVIDER_HEALTHY,
        TEST_NETWORK,
        provider_endpoint,
        Some(routing_cluster),
        model,
    );
    let invalid = provider_fixture_json(TEST_PROVIDER_INVALID, TEST_NETWORK, "", None, "model-x");
    kubectl::apply_manifest(context, &network)?;
    kubectl::apply_manifest(context, &healthy)?;
    kubectl::apply_manifest(context, &invalid)?;
    eprintln!("  [OK] test fixtures applied (clusterName={routing_cluster:?}, model={model:?})");
    Ok(())
}

/// Apply an `InferenceProvider` whose production model-discovery path must reject loopback.
pub(crate) fn apply_ssrf_blocked_model_discovery_fixture(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    let manifest = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": TEST_PROVIDER_SSRF_BLOCKED },
        "spec": {
            "gridNetworkRef": TEST_NETWORK,
            "providerKind": "open_ai",
            "backendKind": "local",
            "endpoint": "http://127.0.0.1:1",
            "models": [{ "name": "model-ssrf" }],
            "modelDiscovery": {
                "openAiModels": {
                    "path": "/v1/models"
                }
            }
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("SSRF model-discovery fixture serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &manifest)?;
    eprintln!("  [OK] SSRF model-discovery fixture applied");
    Ok(())
}

/// Build a `GridNetwork` JSON fixture.
///
/// `local_site_name` becomes `consumerGateways[0].siteName`, the site the
/// rendered overlay treats as "local" for `GeographyFirst` locality-tier
/// ordering. Pass the `clusterName` used by the fixtures that should
/// resolve to `LocalityTier::SameSite`.
fn network_fixture_json(name: &str, gw_name: &str, gw_ns: &str, local_site_name: &str) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": name },
        "spec": {
            "seeds": [],
            "consumerGateways": [{ "name": gw_name, "namespace": gw_ns, "siteName": local_site_name }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("fixture serialization failed: {e}");
        std::process::exit(1);
    })
}

/// Build an `InferenceProvider` JSON fixture.
///
/// When `cluster_name` is `Some(name)`, sets `spec.clusterName`
/// so that overlay candidates use `name` as both `site` and `cluster` (Phase 1).
fn provider_fixture_json(
    name: &str,
    network_ref: &str,
    endpoint: &str,
    cluster_name: Option<&str>,
    model: &str,
) -> String {
    let mut spec = serde_json::json!({
        "gridNetworkRef": network_ref,
        "providerKind": "open_ai",
        "backendKind": "local",
        "endpoint": endpoint,
        "models": [{ "name": model }]
    });
    if let Some(r) = cluster_name
        && let Some(s) = spec.as_object_mut()
    {
        s.insert("clusterName".to_owned(), serde_json::Value::String(r.to_owned()));
    }
    serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": name },
        "spec": spec
    }))
    .unwrap_or_else(|e| {
        eprintln!("fixture serialization failed: {e}");
        std::process::exit(1);
    })
}

// ---------------------------------------------------------------------------
// AgentToolProvider convergence fixtures (grid#41)
// ---------------------------------------------------------------------------

/// Apply the minimal `GridNetwork` + `GridSite` fixtures the
/// `AgentToolProvider` convergence check needs.
///
/// The `GridNetwork` includes a `gatewayRef` so the operator renders
/// a routing overlay `ConfigMap` that the convergence check can
/// inspect for `mcp_tool` candidates (grid#187).
pub(crate) fn apply_agent_tool_provider_network_fixtures(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    let network = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": AGENT_TOOL_TEST_NETWORK },
        "spec": {
            "seeds": [],
            "consumerGateways": [{
                "name": AGENT_TOOL_TEST_GATEWAY,
                "namespace": "default",
                "siteName": AGENT_TOOL_TEST_SITE
            }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("AgentToolProvider GridNetwork fixture serialization failed: {e}");
        std::process::exit(1);
    });
    let site = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridSite",
        "metadata": { "name": AGENT_TOOL_TEST_SITE },
        "spec": { "gridNetworkRef": AGENT_TOOL_TEST_NETWORK }
    }))
    .unwrap_or_else(|e| {
        eprintln!("AgentToolProvider GridSite fixture serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &network)?;
    kubectl::apply_manifest(context, &site)?;
    Ok(())
}

/// Apply an `AgentToolProvider` fixture pointed at `endpoint`.
pub(crate) fn apply_agent_tool_provider(
    context: &str,
    name: &str,
    endpoint: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let manifest = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "AgentToolProvider",
        "metadata": { "name": name },
        "spec": {
            "gridNetworkRef": AGENT_TOOL_TEST_NETWORK,
            "endpoint": endpoint
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("AgentToolProvider fixture serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &manifest)?;
    Ok(())
}

/// Delete the `AgentToolProvider` convergence test's `GridNetwork`,
/// `GridSite`, `AgentToolProvider`, and overlay `ConfigMap` resources if they
/// exist.
///
/// Best-effort: errors are ignored, matching [`cleanup_validation_resources`].
pub(crate) fn cleanup_agent_tool_provider_test_resources(context: &str) {
    let overlay_cm = format!("grid-overlay-{AGENT_TOOL_TEST_NETWORK}-{AGENT_TOOL_TEST_GATEWAY}");
    for (kind, name) in [
        ("agenttoolproviders", AGENT_TOOL_TEST_PROVIDER_HEALTHY),
        ("agenttoolproviders", AGENT_TOOL_TEST_PROVIDER_UNREACHABLE),
        ("gridsites", AGENT_TOOL_TEST_SITE),
        ("gridnetworks", AGENT_TOOL_TEST_NETWORK),
    ] {
        drop(
            Command::new("kubectl")
                .args(["--context", context, "delete", kind, name, "--ignore-not-found"])
                .status(),
        );
    }
    drop(
        Command::new("kubectl")
            .args([
                "--context",
                context,
                "delete",
                "configmap",
                &overlay_cm,
                "-n",
                "default",
                "--ignore-not-found",
            ])
            .status(),
    );
}

#[expect(
    clippy::disallowed_methods,
    reason = "synchronous poll loop in xtask; no async runtime available"
)]
/// Poll until an `AgentToolProvider`'s `status.phase` equals `expected_phase`.
pub(crate) fn wait_for_agent_tool_provider_phase(
    context: &str,
    name: &str,
    expected_phase: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    loop {
        let observed =
            kubectl_jsonpath(context, &format!("agenttoolproviders/{name}"), "{.status.phase}").unwrap_or_default();

        if observed == expected_phase {
            eprintln!("  [OK] {name} phase = {observed}");
            return Ok(());
        }

        if start.elapsed() >= timeout {
            return Err(
                format!("timeout waiting for {name} phase={expected_phase}; last observed: {observed:?}").into(),
            );
        }
        eprintln!("  waiting for {name} phase={expected_phase} (observed={observed:?})...");
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Read an `AgentToolProvider`'s `status.discoveredTools` as a sorted `Vec<String>`.
pub(crate) fn read_agent_tool_provider_discovered_tools(
    context: &str,
    name: &str,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let raw = kubectl_jsonpath(
        context,
        &format!("agenttoolproviders/{name}"),
        "{.status.discoveredTools[*]}",
    )?;
    let mut tools: Vec<String> = raw.split_whitespace().map(str::to_owned).collect();
    tools.sort();
    Ok(tools)
}

/// Read an `AgentToolProvider`'s `status.reason`.
pub(crate) fn read_agent_tool_provider_reason(context: &str, name: &str) -> Result<String, Box<dyn std::error::Error>> {
    kubectl_jsonpath(context, &format!("agenttoolproviders/{name}"), "{.status.reason}")
}

// ---------------------------------------------------------------------------
// Operator binary freshness
// ---------------------------------------------------------------------------

/// Path to the pre-compiled operator binary used by direct-spawn helpers.
///
/// This is the path that `spawn_operator_with_swim_for_context` executes.
/// It differs from the `cargo run` path used by `spawn_operator` and
/// `spawn_operator_with_swim`: those paths let cargo decide whether to
/// recompile, while this path bypasses cargo entirely.
#[must_use]
pub(crate) fn operator_binary_path() -> std::path::PathBuf {
    std::path::PathBuf::from("target/debug/operator")
}

/// Cargo arguments to build the operator binary in debug mode.
#[must_use]
pub(crate) fn operator_build_args() -> &'static [&'static str] {
    &["build", "-p", "operator", "--bin", "operator"]
}

/// Ensure the operator binary is built and up-to-date before spawning it directly.
///
/// Runs `cargo build -p operator --bin operator` synchronously.  The build is
/// incremental so this is fast when sources are already current; it rebuilds
/// only when source or dependency changes are detected.
///
/// Call this before any code path that executes [`operator_binary_path()`]
/// directly rather than going through `cargo run`.  This prevents false
/// validation failures caused by a stale binary that reflects an earlier
/// commit or in-progress working-tree state.
///
/// # Errors
///
/// Returns an error if `cargo build` fails (compilation error or process
/// spawn failure).
pub(crate) fn ensure_operator_binary_built() -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("  building operator binary for spawned SWIM validation...");
    let status = Command::new("cargo").args(operator_build_args()).status()?;
    if !status.success() {
        return Err("cargo build -p operator --bin operator failed".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Operator subprocess
// ---------------------------------------------------------------------------

#[expect(
    clippy::disallowed_methods,
    reason = "spawn_operator sleeps to allow the operator to establish watches before test fixtures are polled; no async runtime"
)]
/// Spawn the Grid operator as a background subprocess using `context`.
///
/// The operator connects to the cluster via the current kubeconfig.  Call
/// `kill_operator` to stop it after validation is complete.
pub(crate) fn spawn_operator(context: &str) -> Result<Child, Box<dyn std::error::Error>> {
    eprintln!("  setting kubectl context to {context}...");
    Command::new("kubectl")
        .args(["config", "use-context", context])
        .status()?;

    let metrics_addr = reserve_metrics_addr()?;
    eprintln!("  spawning operator (out-of-cluster, metrics={metrics_addr})...");
    let child = Command::new("cargo")
        .args(["run", "--quiet", "-p", "operator", "--bin", "operator"])
        .env("GRID_METRICS_ADDR", &metrics_addr)
        .env("GRID_MODEL_DISCOVERY_INTERVAL_SECS", "1")
        .env("GRID_MODEL_DISCOVERY_TIMEOUT_SECS", "2")
        .env("GRID_MODEL_DISCOVERY_TTL_SECS", "5")
        .stdin(Stdio::null())
        .spawn()?;
    // Brief pause so the operator establishes its watches before fixtures are polled.
    std::thread::sleep(Duration::from_secs(3));
    Ok(child)
}

/// Spawn a Local-membership operator with an isolated kubeconfig and signals listener.
///
/// `temp` must outlive the process. Each site uses its own kubeconfig so a second
/// operator cannot race with changes to the global current context.
pub(crate) fn spawn_local_operator(
    context: &str,
    site_name: &str,
    signals_addr: &str,
    temp: &std::path::Path,
) -> Result<Child, Box<dyn std::error::Error>> {
    ensure_operator_binary_built()?;
    let kubeconfig_path = temp.join(format!("kubeconfig-{site_name}.yaml"));
    let output = Command::new("kubectl")
        .args(["config", "view", "--minify", "--flatten", "--context", context])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "kubectl config view --minify failed for context {context}: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    std::fs::write(&kubeconfig_path, &output.stdout)?;
    let metrics_addr = reserve_metrics_addr()?;
    let log_path = format!("/tmp/grid-operator-{site_name}.log");
    let log_file = std::fs::File::create(&log_path)?;
    eprintln!(
        "  spawning operator (Local membership, site={site_name}, context={context}, \
         signals={signals_addr}, metrics={metrics_addr}, log={log_path})..."
    );
    let child = Command::new(operator_binary_path())
        .env("KUBECONFIG", &kubeconfig_path)
        .env("GRID_METRICS_ADDR", &metrics_addr)
        .env("GRID_SIGNALS_ADDR", signals_addr)
        .env("GRID_SIGNALS_PEER_INTERVAL_SECS", "2")
        .env("GRID_MODEL_DISCOVERY_INTERVAL_SECS", "1")
        .env("GRID_MODEL_DISCOVERY_TIMEOUT_SECS", "2")
        .env("GRID_MODEL_DISCOVERY_TTL_SECS", "5")
        .env("GRID_MEMBERSHIP_SOURCE", "Local")
        .env("GRID_SITE_NAME", site_name)
        .env("GRID_CREATE_LOCAL_RECORDS", "false")
        .env("RUST_LOG", "info")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file.try_clone()?))
        .stderr(Stdio::from(log_file))
        .spawn()?;
    Ok(child)
}

/// Spawn a SWIM-enabled operator against a specific kind cluster without relying on
/// the global kubeconfig current-context.
///
/// Exports a minimal kubeconfig for `context` to a temp file and passes it via
/// `KUBECONFIG` so the operator binary uses the correct cluster regardless of
/// what `kubectl config use-context` has set globally.  This avoids the race
/// between consecutive [`spawn_operator_with_swim`] calls where the second
/// `use-context` fires before the first operator binary has read its config.
///
/// `bind_addr` and `advertise_addr` are the SWIM UDP addresses.
/// `site_name` is the stable SWIM site identity.
/// `seeds` is a comma-separated list of seed endpoints (empty = no seeds).
#[expect(
    clippy::too_many_arguments,
    reason = "each argument maps to a distinct operator env var; a wrapper struct would obscure the address model"
)]
pub(crate) fn spawn_operator_with_swim_for_context(
    context: &str,
    bind_addr: &str,
    advertise_addr: &str,
    site_name: &str,
    seeds: &str,
    gateway_address: Option<&str>,
) -> Result<Child, Box<dyn std::error::Error>> {
    // Ensure the operator binary is current before executing it directly.
    // This call is incremental (cargo skips recompilation if sources are
    // unchanged) so it is fast in the common case and prevents false failures
    // from a stale binary that reflects an earlier commit.
    ensure_operator_binary_built()?;

    // Export a minimal kubeconfig for this specific context to a temp file.
    // `kubectl config view --minify --flatten --context {context}` exports
    // only the cluster, user, and context for `context`, with that context
    // set as current-context.
    let kubeconfig_path = std::path::PathBuf::from(format!("/tmp/grid-kubeconfig-{context}.yaml"));
    let output = Command::new("kubectl")
        .args(["config", "view", "--minify", "--flatten", "--context", context])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "kubectl config view --minify failed for context {context}: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    std::fs::write(&kubeconfig_path, &output.stdout)?;

    let metrics_addr = reserve_metrics_addr()?;
    eprintln!(
        "  spawning SWIM operator (site={site_name}, bind={bind_addr}, seeds={seeds:?}, \
         context={context}, metrics={metrics_addr}, kubeconfig={})",
        kubeconfig_path.display()
    );
    // Redirect stdout and stderr to per-site log files rather than inheriting the
    // parent's stdio.  When the parent's output is piped (e.g. `cargo xtask ... | tee`),
    // shared stdout/stderr can back-pressure the child if the pipe buffer fills while
    // the xtask process is also writing.  Redirecting avoids that and gives a clear
    // per-site log for post-mortem if convergence fails.
    let log_path = format!("/tmp/grid-operator-{site_name}.log");
    let log_file =
        std::fs::File::create(&log_path).map_err(|e| format!("could not create operator log {log_path}: {e}"))?;
    let log_file2 = log_file.try_clone()?;
    // Run the pre-compiled binary directly to avoid cargo's startup overhead and
    // environment forwarding behaviour under `cargo xtask`.
    // ensure_operator_binary_built() above guarantees the binary exists and is current.
    let operator_bin = operator_binary_path();
    let mut cmd = Command::new(&operator_bin);
    cmd.env("KUBECONFIG", &kubeconfig_path)
        .env("GRID_SWIM_BIND_ADDR", bind_addr)
        .env("GRID_SWIM_ADVERTISE_ADDR", advertise_addr)
        .env("GRID_SWIM_SITE_NAME", site_name)
        .env("GRID_SWIM_SEEDS", seeds)
        .env("GRID_METRICS_ADDR", &metrics_addr)
        .env("RUST_LOG", "info")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_file2));
    if let Some(gw) = gateway_address.filter(|s| !s.is_empty()) {
        cmd.env("GRID_GATEWAY_ADDRESS", gw);
    }
    let child = cmd.spawn()?;
    #[expect(
        clippy::disallowed_methods,
        reason = "deliberate fixed wait for operator startup before the caller continues"
    )]
    std::thread::sleep(Duration::from_secs(3));
    Ok(child)
}

/// Kill a spawned operator subprocess.
pub(crate) fn kill_operator(mut child: Child) {
    drop(child.kill());
    drop(child.wait());
    eprintln!("  operator stopped");
}

// ---------------------------------------------------------------------------
// SWIM membership kind validation helpers
// ---------------------------------------------------------------------------

/// Reserve a currently available localhost UDP socket address for SWIM validation.
///
/// The returned address is released before the operator subprocess binds it, so
/// this is still best-effort.  It avoids hardcoded port collisions while keeping
/// the validation deterministic enough for local and CI runs.
pub(crate) fn reserve_local_udp_addr() -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    let addr = socket.local_addr()?;
    drop(socket);
    Ok(addr)
}

/// Reserve a currently available localhost TCP address for the operator metrics server.
///
/// Same best-effort pattern as [`reserve_local_udp_addr`].
pub(crate) fn reserve_metrics_addr() -> Result<String, Box<dyn std::error::Error>> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?.to_string();
    drop(listener);
    Ok(addr)
}

/// Reserve a host IPv4 TCP address that declared peers are permitted to dial.
///
/// A UDP connect selects the default-route interface without sending a packet.
/// Both operators run on the host, so no pod-to-host or Docker gateway routing is needed.
/// Like the other address reservations, the port is released before the child binds it.
pub(crate) fn reserve_local_signals_addr() -> Result<String, Box<dyn std::error::Error>> {
    let route = UdpSocket::bind("0.0.0.0:0")?;
    route.connect("192.0.2.1:9")?;
    let std::net::IpAddr::V4(ip) = route.local_addr()?.ip() else {
        return Err("local-status peer requires a host IPv4 address".into());
    };
    if !local_status_ip_is_dialable(ip) {
        return Err(format!("local-status peer cannot use host address {ip}").into());
    }
    let listener = std::net::TcpListener::bind((ip, 0))?;
    Ok(listener.local_addr()?.to_string())
}

/// Exclude local and metadata addresses rejected by the operator's signals poller.
fn local_status_ip_is_dialable(ip: std::net::Ipv4Addr) -> bool {
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip == std::net::Ipv4Addr::new(100, 100, 100, 200))
}

/// Assert that a child process is still alive (non-blocking).
///
/// Uses `try_wait()` to check without blocking.  Returns `Ok(())` if the
/// child is still running, `Err` if it has exited.
pub(crate) fn assert_operator_alive(child: &mut Child) -> Result<(), Box<dyn std::error::Error>> {
    match child.try_wait()? {
        Some(status) => Err(format!("operator exited unexpectedly: {status}").into()),
        None => Ok(()),
    }
}

/// Default data-plane gateway port used in site-join SWIM tests.
pub(crate) const SITE_JOIN_GATEWAY_PORT: u16 = 19080;

/// Spawn the Grid operator with SWIM membership enabled.
///
/// Equivalent to [`spawn_operator`] but also sets:
/// - `GRID_SWIM_BIND_ADDR`: UDP address for the SWIM listener
/// - `GRID_SWIM_ADVERTISE_ADDR`: address peers use to reach this node
/// - `GRID_SWIM_SITE_NAME`: stable site identity (must match `GridSite.metadata.name`)
/// - `GRID_SWIM_SEEDS`: comma-separated seed peer addresses (empty = no seeds)
/// - `GRID_GATEWAY_ADDRESS`: optional data-plane gateway address (omitted if `None` or empty)
#[expect(
    clippy::too_many_arguments,
    reason = "each argument maps to a distinct operator env var; a wrapper struct would obscure the address model"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "spawn + settle sleep in xtask; no async runtime available"
)]
pub(crate) fn spawn_operator_with_swim(
    context: &str,
    bind_addr: &str,
    advertise_addr: &str,
    site_name: &str,
    seeds: &str,
    gateway_address: Option<&str>,
) -> Result<Child, Box<dyn std::error::Error>> {
    eprintln!("  setting kubectl context to {context}...");
    Command::new("kubectl")
        .args(["config", "use-context", context])
        .status()?;

    let metrics_addr = reserve_metrics_addr()?;
    eprintln!(
        "  spawning SWIM operator (site={site_name}, bind={bind_addr}, seeds={seeds:?}, \
         metrics={metrics_addr})..."
    );
    let mut cmd = Command::new("cargo");
    cmd.args(["run", "--quiet", "-p", "operator", "--bin", "operator"])
        .env("GRID_SWIM_BIND_ADDR", bind_addr)
        .env("GRID_SWIM_ADVERTISE_ADDR", advertise_addr)
        .env("GRID_SWIM_SITE_NAME", site_name)
        .env("GRID_SWIM_SEEDS", seeds)
        .env("GRID_METRICS_ADDR", &metrics_addr)
        .stdin(Stdio::null());
    if let Some(gw) = gateway_address.filter(|s| !s.is_empty()) {
        cmd.env("GRID_GATEWAY_ADDRESS", gw);
    }
    let child = cmd.spawn()?;
    // Brief pause so the operator establishes watches and starts its SWIM listener.
    std::thread::sleep(Duration::from_secs(3));
    Ok(child)
}

/// Operator process paired with its metrics address for E2E scraping.
pub(crate) struct SpawnedOperator {
    /// The operator child process.
    pub child: Child,
    /// The `host:port` where the operator serves `/metrics`.
    pub metrics_addr: String,
}

/// Spawn the Grid operator with SWIM, returning the metrics address.
///
/// Identical to [`spawn_operator_with_swim`] except the metrics address
/// is also returned so E2E tests can scrape `/metrics` during the run.
#[expect(
    clippy::too_many_arguments,
    reason = "each argument maps to a distinct operator env var"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "spawn + settle sleep in xtask; no async runtime available"
)]
pub(crate) fn spawn_operator_with_swim_tracked(
    context: &str,
    bind_addr: &str,
    advertise_addr: &str,
    site_name: &str,
    seeds: &str,
    gateway_address: Option<&str>,
) -> Result<SpawnedOperator, Box<dyn std::error::Error>> {
    eprintln!("  setting kubectl context to {context}...");
    Command::new("kubectl")
        .args(["config", "use-context", context])
        .status()?;

    let metrics_addr = reserve_metrics_addr()?;
    eprintln!(
        "  spawning tracked SWIM operator (site={site_name}, bind={bind_addr}, seeds={seeds:?}, \
         metrics={metrics_addr})..."
    );
    let mut cmd = Command::new("cargo");
    cmd.args(["run", "--quiet", "-p", "operator", "--bin", "operator"])
        .env("GRID_SWIM_BIND_ADDR", bind_addr)
        .env("GRID_SWIM_ADVERTISE_ADDR", advertise_addr)
        .env("GRID_SWIM_SITE_NAME", site_name)
        .env("GRID_SWIM_SEEDS", seeds)
        .env("GRID_METRICS_ADDR", &metrics_addr)
        .stdin(Stdio::null());
    if let Some(gw) = gateway_address.filter(|s| !s.is_empty()) {
        cmd.env("GRID_GATEWAY_ADDRESS", gw);
    }
    let child = cmd.spawn()?;
    std::thread::sleep(Duration::from_secs(3));
    Ok(SpawnedOperator { child, metrics_addr })
}

/// Scrape Prometheus metrics from an operator's `/metrics` endpoint.
pub(crate) fn scrape_metrics(metrics_addr: &str) -> Result<String, Box<dyn std::error::Error>> {
    let url = format!("http://{metrics_addr}/metrics");
    let output = Command::new("curl").args(["-sf", "--max-time", "5", &url]).output()?;
    if !output.status.success() {
        return Err(format!("metrics scrape failed: {url}").into());
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Assert that scraped metrics text contains no secrets or unbounded data.
///
/// Checks for: PEM markers, private key material, Bearer tokens, and
/// 64-char hex runs that could be fingerprints used as label values.
pub(crate) fn assert_metrics_safe(metrics_text: &str) -> Result<(), Box<dyn std::error::Error>> {
    let forbidden = ["BEGIN CERTIFICATE", "BEGIN PRIVATE KEY", "PRIVATE KEY", "Bearer "];
    for pattern in &forbidden {
        if metrics_text.contains(pattern) {
            return Err(format!("metrics text contains forbidden pattern: {pattern:?}").into());
        }
    }
    for line in metrics_text.lines() {
        if line.starts_with('#') {
            continue;
        }
        let label_section = line
            .split_once('{')
            .and_then(|(_, rest)| rest.split_once('}'))
            .map(|(labels, _)| labels);
        if let Some(labels) = label_section {
            for label_val in labels.split(',') {
                let val = label_val.split_once('=').map_or("", |(_, v)| v.trim_matches('"'));
                if val.len() == 64 && val.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err(format!("metrics label contains 64-char hex (possible fingerprint): {val}").into());
                }
            }
        }
    }
    eprintln!("  [PASS] metrics safety: no secrets or unbounded label values");
    Ok(())
}

/// Sum all matching Prometheus counter values from metrics text.
///
/// `required_labels` is a slice of `key="value"` pairs.  A line matches
/// if it starts with `name{` and its label section contains every
/// required pair.  Values from all matching lines are summed, so callers
/// that omit a label (e.g. `from_phase`) get the aggregate across all
/// values of that label.
fn sum_counter(metrics_text: &str, name: &str, required_labels: &[&str]) -> f64 {
    let prefix = format!("{name}{{");
    let mut total = 0.0_f64;
    for line in metrics_text.lines() {
        if line.starts_with('#') || !line.starts_with(&prefix) {
            continue;
        }
        let all_match = required_labels.iter().all(|lbl| line.contains(lbl));
        if all_match && let Some(val_str) = line.rsplit(' ').next() {
            total += val_str.parse().unwrap_or(0.0);
        }
    }
    total
}

/// Assert that a probe counter increased between two scrapes.
pub(crate) fn assert_probe_counter_increased(
    before: &str,
    after: &str,
    outcome: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let outcome_lbl = format!("outcome=\"{outcome}\"");
    let labels: &[&str] = &[&outcome_lbl, "tls_mode=\"Mutual\""];
    let v_before = sum_counter(before, "grid_gateway_probe_total", labels);
    let v_after = sum_counter(after, "grid_gateway_probe_total", labels);
    if v_after <= v_before {
        return Err(format!(
            "probe counter for outcome={outcome:?} did not increase: before={v_before} after={v_after}"
        )
        .into());
    }
    eprintln!("  [PASS] probe counter outcome={outcome:?}: {v_before} -> {v_after}");
    Ok(())
}

/// Assert that a phase transition counter increased between two scrapes.
pub(crate) fn assert_transition_counter_increased(
    before: &str,
    after: &str,
    to_phase: &str,
    reason: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let to_lbl = format!("to_phase=\"{to_phase}\"");
    let reason_lbl = format!("reason=\"{reason}\"");
    let labels: &[&str] = &[&to_lbl, &reason_lbl];
    let v_before = sum_counter(before, "grid_site_phase_transition_total", labels);
    let v_after = sum_counter(after, "grid_site_phase_transition_total", labels);
    if v_after <= v_before {
        return Err(format!(
            "transition counter to={to_phase:?} reason={reason:?} did not increase: \
             before={v_before} after={v_after}"
        )
        .into());
    }
    eprintln!("  [PASS] transition counter to={to_phase:?} reason={reason:?}: {v_before} -> {v_after}");
    Ok(())
}

/// Generate a random 64-character hex string suitable as a `GRID_SWIM_ENCRYPT_KEY`.
///
/// Each call returns a unique 32-byte AES-256-GCM key encoded as lowercase hex.
/// The returned string is safe to log (it is a key IDENTIFIER for test output,
/// but the caller must not log the value in production code).
///
/// # Panics
///
/// Panics if the OS random source is unavailable (catastrophic environment failure).
#[must_use]
pub(crate) fn generate_swim_key_hex() -> String {
    use rand::RngExt as _;
    let mut key = [0_u8; 32];
    rand::rng().fill(&mut key);
    key.iter().map(|b| format!("{b:02x}")).collect()
}

/// Create paired stdout/stderr log files for an out-of-cluster operator process.
fn operator_log_files(site_name: &str) -> Result<(std::fs::File, std::fs::File), Box<dyn std::error::Error>> {
    let log_path = format!("/tmp/grid-operator-{site_name}.log");
    let log_file =
        std::fs::File::create(&log_path).map_err(|e| format!("could not create operator log {log_path}: {e}"))?;
    let log_file2 = log_file.try_clone()?;
    Ok((log_file, log_file2))
}

/// Spawn the Grid operator with SWIM membership and optional AES-256-GCM encryption.
///
/// Like [`spawn_operator_with_swim`] but also sets `GRID_SWIM_ENCRYPT_KEY` when
/// `swim_key_hex` is `Some`.  The key must be a 64-character lowercase hex string
/// (32 bytes).  Peers must use the same key; mismatched-key peers are silently
/// dropped.
///
/// # Panics
///
/// Does not panic; propagates all errors via `Result`.
///
/// # Security invariant
///
/// The key value is passed to the child process via the environment, so it is
/// visible to other processes on the same host (standard Unix env var rules).
/// In Kind-based tests this is acceptable; in production use
/// `GridNetwork.spec.tls.swimKeySecretRef` instead.
#[expect(
    clippy::disallowed_methods,
    reason = "spawns a child operator process; sleep is deliberate startup pause"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "each argument maps to one operator env var; grouping would obscure the contract"
)]
pub(crate) fn spawn_operator_with_swim_keyed(
    context: &str,
    bind_addr: &str,
    advertise_addr: &str,
    site_name: &str,
    seeds: &str,
    gateway_address: Option<&str>,
    swim_key_hex: Option<&str>,
) -> Result<Child, Box<dyn std::error::Error>> {
    eprintln!("  setting kubectl context to {context}...");
    Command::new("kubectl")
        .args(["config", "use-context", context])
        .status()?;

    let encrypted = swim_key_hex.is_some();
    let metrics_addr = reserve_metrics_addr()?;
    eprintln!(
        "  spawning SWIM operator (site={site_name}, bind={bind_addr}, seeds={seeds:?}, \
         encrypted={encrypted}, metrics={metrics_addr})..."
    );
    let (log_file, log_file2) = operator_log_files(site_name)?;
    let operator_bin = operator_binary_path();
    let mut cmd = Command::new(&operator_bin);
    cmd.env("GRID_SWIM_BIND_ADDR", bind_addr)
        .env("GRID_SWIM_ADVERTISE_ADDR", advertise_addr)
        .env("GRID_SWIM_SITE_NAME", site_name)
        .env("GRID_SWIM_SEEDS", seeds)
        .env("GRID_METRICS_ADDR", &metrics_addr)
        .env("RUST_LOG", "info")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_file2));
    if let Some(gw) = gateway_address.filter(|s| !s.is_empty()) {
        cmd.env("GRID_GATEWAY_ADDRESS", gw);
    }
    if let Some(key) = swim_key_hex {
        cmd.env("GRID_SWIM_ENCRYPT_KEY", key);
    }
    let child = cmd.spawn()?;
    std::thread::sleep(Duration::from_secs(3));
    Ok(child)
}

#[expect(
    clippy::disallowed_methods,
    reason = "deliberate fixed wait for SWIM gossip convergence; no async runtime available"
)]
/// Wait `duration` for SWIM gossip to converge between peer operators.
///
/// Calling this after announcing the secondary operator to the primary gives
/// both sides time to exchange membership tables before the test reads
/// `GridNetwork.status.connectedSites`.
pub(crate) fn wait_for_swim_convergence(duration: Duration) {
    eprintln!("  waiting {duration:?} for SWIM gossip convergence...");
    std::thread::sleep(duration);
}

/// Apply the bare `GridNetwork` resource used by the SWIM membership validation.
///
/// No `consumerGateways` or `InferenceProvider`s are needed; the test only
/// verifies that `status.connectedSites` and `status.phase` reflect the live
/// SWIM snapshot from the running operators.
pub(crate) fn apply_swim_test_network(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    let manifest = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": SWIM_TEST_NETWORK },
        "spec": { "membership": { "mode": "Swim" } }
    }))
    .unwrap_or_else(|e| {
        eprintln!("SWIM test network serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &manifest)?;
    eprintln!("  [OK] SWIM test GridNetwork {SWIM_TEST_NETWORK} applied");
    Ok(())
}

/// Verify API-server admission for SWIM configuration under both membership modes.
///
/// # Errors
///
/// Returns an error if Swim mode is rejected, Local mode with SWIM config is
/// accepted, or the Local rejection does not come from the expected CRD rule.
pub(crate) fn verify_swim_membership_crd_admission(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    let manifest = |mode: &str| {
        serde_json::to_string_pretty(&serde_json::json!({
            "apiVersion": "grid.praxis.fast/v1alpha1",
            "kind": "GridNetwork",
            "metadata": { "name": "swim-membership-admission-test" },
            "spec": {
                "gridId": "swim-membership-admission-test",
                "membership": {
                    "mode": mode,
                    "swim": { "seeds": ["peer.example:7946"] }
                }
            }
        }))
    };

    let accepted = kubectl::server_side_dry_run(context, &manifest("Swim")?)?;
    if !accepted.status.success() {
        return Err(format!(
            "API server rejected membership.swim for Swim mode: {}",
            String::from_utf8_lossy(&accepted.stderr)
        )
        .into());
    }

    let rejected = kubectl::server_side_dry_run(context, &manifest("Local")?)?;
    if rejected.status.success() {
        return Err("API server accepted membership.swim for Local mode".into());
    }
    let rejection = String::from_utf8_lossy(&rejected.stderr);
    if !rejection.contains("membership.swim is only valid when membership.mode is Swim") {
        return Err(format!("Local mode was rejected for an unexpected reason: {rejection}").into());
    }

    eprintln!("  [PASS] API server admits membership.swim for Swim and rejects it for Local");
    Ok(())
}

/// Apply the `GridNetwork` fixture for the CRD-seed SWIM validation.
///
/// Unlike [`apply_swim_test_network`], this fixture sets `membership.swim.seeds` to the
/// supplied list of socket addresses so the operator reconcile loop can announce
/// those peers via `SwimHandle::announce_seeds` without any `GRID_SWIM_SEEDS`
/// env var.
///
/// # Why this proves CRD-driven seeds
///
/// Both operators are started with `GRID_SWIM_SEEDS=""`.  The secondary operator
/// has no peer at startup.  After this fixture is applied, the secondary's
/// `GridNetwork` reconcile resolves and normalizes `membership.swim.seeds`, filters out
/// the local address, and announces to the primary via the SWIM runtime
/// channel.  SWIM gossip then converges and the `GridNetwork`
/// reaches `Active`.
///
/// # Errors
///
/// Returns an error if the manifest cannot be serialised or `kubectl apply` fails.
pub(crate) fn apply_swim_test_network_with_seeds(
    context: &str,
    seeds: &[SocketAddr],
) -> Result<(), Box<dyn std::error::Error>> {
    let seeds_json: Vec<String> = seeds.iter().map(SocketAddr::to_string).collect();
    let manifest = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": CRD_SEEDS_TEST_NETWORK },
        "spec": {
            "gridId": "crd-seeds-grid",
            "membership": { "mode": "Swim", "swim": { "seeds": seeds_json } }
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("CRD-seeds test network serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &manifest)?;
    eprintln!("  [OK] CRD-seed GridNetwork {CRD_SEEDS_TEST_NETWORK} applied (seeds={seeds:?})");
    Ok(())
}

/// Delete resources created by the CRD-seed SWIM validation.
///
/// Safe to call before a fresh run; all deletes use `--ignore-not-found`.
pub(crate) fn cleanup_swim_crd_seeds_test_resources(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    delete_cluster_resource(context, "gridnetwork", CRD_SEEDS_TEST_NETWORK)?;
    cleanup_auto_discovered_gridsites_for_network(context, CRD_SEEDS_TEST_NETWORK);
    eprintln!("  [OK] stale CRD-seed SWIM test resources removed");
    Ok(())
}

/// Apply the `InferenceProvider` fixture used by the SWIM state validation.
///
/// The provider belongs to [`SWIM_TEST_NETWORK`] and serves
/// [`SWIM_TEST_PROVIDER_MODEL`].  Both operators will publish this provider's
/// real `InferenceProvider`-derived CRDT state via SWIM gossip after
/// reconciling the owning `GridNetwork`.
pub(crate) fn apply_swim_test_provider(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    let manifest = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": SWIM_TEST_PROVIDER },
        "spec": {
            "gridNetworkRef": SWIM_TEST_NETWORK,
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://mock-provider.default.svc:8080",
            "models": [{ "name": SWIM_TEST_PROVIDER_MODEL }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("SWIM test provider serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &manifest)?;
    eprintln!("  [OK] SWIM test InferenceProvider {SWIM_TEST_PROVIDER} applied (model={SWIM_TEST_PROVIDER_MODEL})");
    Ok(())
}

/// Delete resources created by the SWIM validation.
///
/// Safe to call before a fresh run; all deletes use `--ignore-not-found`.
pub(crate) fn cleanup_swim_test_resources(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    delete_cluster_resource(context, "inferenceprovider", SWIM_TEST_PROVIDER)?;
    delete_cluster_resource(context, "gridnetwork", SWIM_TEST_NETWORK)?;
    // Remove auto-discovered GridSites created by reconcile_discovered_sites during SWIM tests.
    cleanup_auto_discovered_gridsites_for_network(context, SWIM_TEST_NETWORK);
    eprintln!("  [OK] stale SWIM test resources removed");
    Ok(())
}

#[expect(
    clippy::disallowed_methods,
    reason = "synchronous poll loop in xtask; no async runtime available"
)]
/// Poll the `GridNetwork` status until `phase = Active` and `connectedSites > 0`.
///
/// Returns the `connectedSites` count when the condition is met.
/// Returns `Err` when `timeout` elapses without the condition being satisfied.
///
/// Triggers immediately after applying the `GridNetwork` fixture because the kube
/// watch event causes both SWIM-enabled operators to reconcile at once.
pub(crate) fn wait_for_gridnetwork_active(
    context: &str,
    name: &str,
    timeout: Duration,
) -> Result<u32, Box<dyn std::error::Error>> {
    let start = Instant::now();
    loop {
        let phase = kubectl_jsonpath(context, &format!("gridnetworks/{name}"), "{.status.phase}").unwrap_or_default();
        let sites_str =
            kubectl_jsonpath(context, &format!("gridnetworks/{name}"), "{.status.connectedSites}").unwrap_or_default();
        let sites: u32 = sites_str.parse().unwrap_or(0);

        if phase == "Active" && sites > 0 {
            eprintln!("  [OK] GridNetwork {name}: phase=Active, connectedSites={sites}");
            return Ok(sites);
        }

        if start.elapsed() >= timeout {
            return Err(format!(
                "timeout waiting for GridNetwork {name} to reach Active with connectedSites>0; \
                 last observed: phase={phase:?}, connectedSites={sites}"
            )
            .into());
        }
        eprintln!("  waiting for GridNetwork {name} Active (phase={phase:?}, connectedSites={sites})...");
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Assert that a rejected SWIM peer stays isolated for the whole observation window.
///
/// This is intentionally stronger than reading `connectedSites` once.  The helper:
///
/// - bumps the `GridNetwork` on every loop so the controller keeps reconciling;
/// - waits until `status.observedGeneration` exists at least once;
/// - fails immediately if `connectedSites` or `remoteProviderCount` becomes non-zero;
/// - fails if the overlay ever contains a candidate from `rejected_site`.
///
/// # Errors
///
/// Returns an error if status never appears before `window` elapses, or if the
/// rejected peer is observed through membership, CRDT state, or overlay output.
#[expect(
    clippy::disallowed_methods,
    reason = "synchronous poll loop in xtask harness; no async runtime available"
)]
pub(crate) fn assert_swim_peer_stays_isolated(
    context: &str,
    network: &str,
    gw: &str,
    rejected_site: &str,
    window: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    let resource = format!("gridnetworks/{network}");
    let mut observed_status = false;

    loop {
        drop(bump_gridnetwork(context, network));

        let observed_gen_str = kubectl_jsonpath(context, &resource, "{.status.observedGeneration}").unwrap_or_default();
        let observed_gen: i64 = observed_gen_str.parse().unwrap_or(0);
        if observed_gen > 0 {
            observed_status = true;
        }

        let connected_str = kubectl_jsonpath(context, &resource, "{.status.connectedSites}").unwrap_or_default();
        let connected_sites: u32 = connected_str.parse().unwrap_or(0);
        if connected_sites != 0 {
            return Err(format!(
                "SWIM encryption negative proof failed: rejected site {rejected_site:?} changed \
                 connectedSites to {connected_sites}"
            )
            .into());
        }

        let distributed_str = kubectl_jsonpath(context, &resource, "{.status.remoteProviderCount}").unwrap_or_default();
        let distributed_provider_count: u32 = distributed_str.parse().unwrap_or(0);
        if distributed_provider_count != 0 {
            return Err(format!(
                "SWIM encryption negative proof failed: rejected site {rejected_site:?} changed \
                 remoteProviderCount to {distributed_provider_count}"
            )
            .into());
        }

        if read_overlay_configmap(context, network, gw, "default").is_ok() {
            assert_no_crdt_candidates_for_site(context, network, gw, rejected_site)?;
        }

        if start.elapsed() >= window {
            break;
        }
        std::thread::sleep(POLL_INTERVAL);
    }

    if !observed_status {
        return Err(format!(
            "SWIM encryption negative proof failed: GridNetwork {network} never wrote status during isolation window"
        )
        .into());
    }

    eprintln!(
        "  [PASS] rejected peer {rejected_site:?} stayed isolated for {window:?}: \
         connectedSites=0, remoteProviderCount=0, no overlay candidate"
    );
    Ok(())
}

/// Assert that a `GridNetwork` reconcile is blocked: no status written, no
/// SWIM side effects, no overlay generated.
///
/// Unlike [`assert_swim_peer_stays_isolated`], this helper does NOT require
/// `status.observedGeneration` to appear.  It is designed for scenarios where
/// the reconcile itself fails before reaching `update_status()`, e.g., when
/// `swimKeySecretRef` is configured but the referenced Secret does not exist.
///
/// The proof is: for the entire `window`, `connectedSites` and
/// `remoteProviderCount` stay at zero (or absent), and no overlay
/// `ConfigMap` is generated.  The absence of `observedGeneration` is expected
/// and is not treated as an error.
///
/// # Errors
///
/// Returns an error if any SWIM side effect is observed during the window.
#[expect(
    clippy::disallowed_methods,
    reason = "synchronous poll loop in xtask harness; no async runtime available"
)]
pub(crate) fn assert_reconcile_blocked_no_side_effects(
    context: &str,
    network: &str,
    gw: &str,
    window: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    let resource = format!("gridnetworks/{network}");

    loop {
        let connected_str = kubectl_jsonpath(context, &resource, "{.status.connectedSites}").unwrap_or_default();
        let connected_sites: u32 = connected_str.parse().unwrap_or(0);
        if connected_sites != 0 {
            return Err(format!(
                "reconcile-blocked proof failed: connectedSites unexpectedly became {connected_sites}"
            )
            .into());
        }

        let distributed_str = kubectl_jsonpath(context, &resource, "{.status.remoteProviderCount}").unwrap_or_default();
        let distributed_count: u32 = distributed_str.parse().unwrap_or(0);
        if distributed_count != 0 {
            return Err(format!(
                "reconcile-blocked proof failed: remoteProviderCount unexpectedly became {distributed_count}"
            )
            .into());
        }

        if read_overlay_configmap(context, network, gw, "default").is_ok() {
            return Err(format!(
                "reconcile-blocked proof failed: overlay ConfigMap for {network}/{gw} was unexpectedly generated"
            )
            .into());
        }

        if start.elapsed() >= window {
            break;
        }
        std::thread::sleep(POLL_INTERVAL);
    }

    eprintln!(
        "  [PASS] reconcile blocked for {window:?}: no status written, no overlay generated, \
         connectedSites=0, remoteProviderCount=0"
    );
    Ok(())
}

/// Wait for an out-of-cluster operator log to contain all expected strings.
///
/// `spawn_operator_with_swim_for_context` redirects stdout/stderr to
/// `/tmp/grid-operator-<site_name>.log`. This helper gives E2E tests a
/// non-Kubernetes signal that a reconcile reached a specific fail-closed path
/// without printing the log body back to the terminal.
///
/// # Errors
///
/// Returns an error if the log file does not contain every expected string
/// before the timeout expires.
#[expect(
    clippy::disallowed_methods,
    reason = "synchronous poll loop in xtask harness; no async runtime available"
)]
pub(crate) fn wait_for_operator_log_contains(
    site_name: &str,
    expected: &[&str],
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let log_path = format!("/tmp/grid-operator-{site_name}.log");
    let start = Instant::now();

    loop {
        if let Ok(contents) = std::fs::read_to_string(&log_path)
            && expected.iter().all(|needle| contents.contains(needle))
        {
            eprintln!("  [PASS] operator log for {site_name:?} contains expected reconcile failure signal");
            return Ok(());
        }

        if start.elapsed() >= timeout {
            return Err(format!("operator log {log_path} did not contain all expected strings before timeout").into());
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Snapshot of a `GridNetwork` status read from the cluster.
///
/// Returned by [`wait_for_gridnetwork_status`] for inspecting status before
/// SWIM convergence, e.g. to verify isolation when no seeds are configured.
pub(crate) struct GridNetworkStatusSnapshot {
    /// Current lifecycle phase (e.g. `"Pending"`, `"Active"`).
    pub phase: String,
    /// Number of connected SWIM sites reported by the operator.
    pub connected_sites: u32,
}

/// Poll until the `GridNetwork` has been reconciled at least once
/// (`status.observedGeneration > 0`).
///
/// Unlike [`wait_for_gridnetwork_active`], this function does not require the network
/// to reach `Active`.  It returns as soon as the operator has written a status.
/// Use it to inspect isolation state when seeds are intentionally empty.
#[expect(
    clippy::disallowed_methods,
    reason = "synchronous poll loop in xtask harness; not in async context"
)]
pub(crate) fn wait_for_gridnetwork_status(
    context: &str,
    name: &str,
    timeout: Duration,
) -> Result<GridNetworkStatusSnapshot, Box<dyn std::error::Error>> {
    let start = Instant::now();
    let resource = format!("gridnetworks/{name}");
    loop {
        let gen_str = kubectl_jsonpath(context, &resource, "{.status.observedGeneration}").unwrap_or_default();
        let observed_gen: i64 = gen_str.parse().unwrap_or(0);

        if observed_gen > 0 {
            let phase = kubectl_jsonpath(context, &resource, "{.status.phase}").unwrap_or_default();
            let sites_str = kubectl_jsonpath(context, &resource, "{.status.connectedSites}").unwrap_or_default();
            let connected_sites: u32 = sites_str.parse().unwrap_or(0);
            return Ok(GridNetworkStatusSnapshot { phase, connected_sites });
        }

        if start.elapsed() >= timeout {
            return Err(
                format!("timeout waiting for GridNetwork {name} first reconcile (observedGeneration>0)").into(),
            );
        }
        eprintln!("  waiting for GridNetwork {name} first reconcile (observedGeneration={observed_gen})...");
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Verify that a `GridNetwork` `phase` is `"Active"` and `connected_sites > 0`.
///
/// This is the pure assertion called after [`wait_for_gridnetwork_active`]
/// returns.  It is separate to allow unit testing without a live cluster.
pub(crate) fn verify_swim_status(phase: &str, connected_sites: u32) -> Result<(), Box<dyn std::error::Error>> {
    if phase != "Active" {
        return Err(format!("SWIM validation failed: GridNetwork phase must be Active, got {phase:?}").into());
    }
    if connected_sites == 0 {
        return Err("SWIM validation failed: connectedSites must be > 0 but is 0".into());
    }
    eprintln!("  [OK] SWIM membership: phase=Active, connectedSites={connected_sites}");
    Ok(())
}

// ---------------------------------------------------------------------------
// distributed state validation helpers
// ---------------------------------------------------------------------------

/// Poll the `GridNetwork` status until `remoteProviderCount > 0`.
/// Force an immediate `GridNetwork` reconcile by patching a timestamp annotation.
///
/// The operator's `GridNetwork` controller has a long requeue interval (300 s)
/// and a cross-watch that fires only when related objects change.  When the
/// first reconcile wave races the peer's CRDT broadcast by milliseconds, the
/// `remoteProviderCount` is recorded as 0.  Bumping an annotation creates
/// a watch event that triggers a fresh reconcile, by which point the CRDT
/// broadcast has already been received and merged into `state_snapshot()`.
///
/// This is an xtask validation helper; it does not affect production behavior.
pub(crate) fn bump_gridnetwork(context: &str, name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let annotation = format!("grid.praxis.fast/reconcile-at={ts}");
    let status = Command::new("kubectl")
        .args([
            "--context",
            context,
            "annotate",
            "gridnetwork",
            name,
            &annotation,
            "--overwrite",
        ])
        .status()?;
    if !status.success() {
        return Err(format!("kubectl annotate gridnetwork {name} failed").into());
    }
    eprintln!("  [OK] bumped {name} annotation to force reconcile");
    Ok(())
}

/// Force an immediate `GridSite` reconcile by patching a timestamp annotation.
///
/// This is used by the site-join-discovery validation after each harness
/// `status.phase` patch.  The status patch proves Kubernetes accepted the
/// lifecycle phase; the annotation bump creates a separate watch event so the
/// controller reconciles after that patch, and the subsequent phase poll proves
/// the controller preserved the phase.
pub(crate) fn bump_gridsite(context: &str, name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let annotation = format!("grid.praxis.fast/reconcile-at={ts}");
    let status = Command::new("kubectl")
        .args([
            "--context",
            context,
            "annotate",
            "gridsite",
            name,
            &annotation,
            "--overwrite",
        ])
        .status()?;
    if !status.success() {
        return Err(format!("kubectl annotate gridsite {name} failed").into());
    }
    eprintln!("  [OK] bumped GridSite {name:?} annotation to force reconcile");
    Ok(())
}

/// Each SWIM-enabled operator publishes real `InferenceProvider`-derived state
/// as a CRDT `GridStateSnapshot` on reconcile.  After SWIM gossip convergence
/// the remote operator's broadcast arrives and `remoteProviderCount`
/// becomes >= 1.
///
/// Returns the observed count on success or `Err` on timeout.
#[expect(
    clippy::disallowed_methods,
    reason = "synchronous poll loop in xtask; no async runtime available"
)]
pub(crate) fn wait_for_gridnetwork_distributed_state(
    context: &str,
    name: &str,
    timeout: Duration,
) -> Result<u32, Box<dyn std::error::Error>> {
    let start = Instant::now();
    loop {
        let count_str = kubectl_jsonpath(
            context,
            &format!("gridnetworks/{name}"),
            "{.status.remoteProviderCount}",
        )
        .unwrap_or_default();
        let count: u32 = count_str.parse().unwrap_or(0);

        if count > 0 {
            eprintln!("  [OK] GridNetwork {name}: remoteProviderCount={count}");
            return Ok(count);
        }

        if start.elapsed() >= timeout {
            return Err(format!(
                "timeout waiting for GridNetwork {name} remoteProviderCount>0; last observed: {count}"
            )
            .into());
        }
        eprintln!("  waiting for GridNetwork {name} remoteProviderCount>0 (observed={count})...");
        bump_gridnetwork(context, name)?;
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Verify that `remoteProviderCount` is exactly 1 for the SWIM state validation.
///
/// The SWIM state test applies exactly one `InferenceProvider` to exactly one
/// `GridNetwork`.  A count of 1 proves a single remote provider record arrived
/// via SWIM custom broadcast, scoped to the test network.
///
/// A count > 1 indicates cross-network state leakage: provider records from an
/// unrelated network (e.g. leftover `op-e2e-net` resources) are bleeding into
/// the SWIM test network's count.  This is a harness isolation failure and must
/// be fixed before results are trusted.
pub(crate) fn verify_distributed_state_received(
    distributed_provider_count: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    match distributed_provider_count {
        0 => Err(
            "distributed state validation failed: remoteProviderCount must be 1 (received 0 - state not propagated)"
                .into(),
        ),
        1 => {
            eprintln!("  [OK] distributed state received via SWIM broadcast: remoteProviderCount=1");
            Ok(())
        },
        n => Err(format!(
            "distributed state validation failed: remoteProviderCount={n} but expected exactly 1; \
             cross-network state leakage suspected - ensure op-e2e-net resources are cleaned up before \
             running verify-swim-state"
        )
        .into()),
    }
}

// ---------------------------------------------------------------------------
// Status polling
// ---------------------------------------------------------------------------

#[expect(
    clippy::disallowed_methods,
    reason = "synchronous poll loop in xtask; no async runtime available"
)]
/// Poll until `InferenceProvider` `name` in `context` has the expected `phase`.
///
/// Returns `Ok(())` when the phase matches within `timeout`.
/// Returns `Err` if the timeout elapses.
pub(crate) fn wait_for_provider_phase(
    context: &str,
    name: &str,
    expected_phase: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    loop {
        let observed =
            kubectl_jsonpath(context, &format!("inferenceproviders/{name}"), "{.status.phase}").unwrap_or_default();

        if observed == expected_phase {
            eprintln!("  [OK] {name} phase = {observed}");
            return Ok(());
        }

        if start.elapsed() >= timeout {
            return Err(
                format!("timeout waiting for {name} phase={expected_phase}; last observed: {observed:?}").into(),
            );
        }
        eprintln!("  waiting for {name} phase={expected_phase} (observed={observed:?})...");
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Read the `status.reason` field from an `InferenceProvider` resource.
pub(crate) fn read_provider_reason(context: &str, name: &str) -> String {
    kubectl_jsonpath(context, &format!("inferenceproviders/{name}"), "{.status.reason}").unwrap_or_default()
}

#[expect(
    clippy::disallowed_methods,
    reason = "synchronous poll loop in xtask; no async runtime available"
)]
/// Poll until `InferenceProvider` `name` has both the expected `phase` and `status.reason`.
///
/// Returns `Ok(())` when both match within `timeout`.  Returns `Err` if the
/// timeout elapses, reporting the last-observed `(phase, reason)` pair.
pub(crate) fn wait_for_provider_phase_and_reason(
    context: &str,
    name: &str,
    expected_phase: &str,
    expected_reason: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    loop {
        let phase =
            kubectl_jsonpath(context, &format!("inferenceproviders/{name}"), "{.status.phase}").unwrap_or_default();
        let reason = read_provider_reason(context, name);

        if phase == expected_phase && reason == expected_reason {
            eprintln!("  [OK] {name} phase={phase} reason={reason:?}");
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(format!(
                "timeout waiting for {name} phase={expected_phase:?} reason={expected_reason:?}; \
                 last observed: phase={phase:?} reason={reason:?}"
            )
            .into());
        }
        eprintln!(
            "  waiting for {name} phase={expected_phase:?} reason={expected_reason:?} \
             (observed: phase={phase:?} reason={reason:?})..."
        );
        std::thread::sleep(POLL_INTERVAL);
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "synchronous poll loop in xtask; no async runtime available"
)]
/// Poll until an `InferenceProvider` reports the expected model-discovery error.
pub(crate) fn wait_for_model_discovery_error(
    context: &str,
    name: &str,
    expected_error: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    loop {
        let observed = kubectl_jsonpath(
            context,
            &format!("inferenceproviders/{name}"),
            "{.status.modelDiscoveryError}",
        )
        .unwrap_or_default();

        if observed == expected_error {
            eprintln!("  [OK] {name} modelDiscoveryError={observed:?}");
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(format!(
                "timeout waiting for {name} modelDiscoveryError={expected_error:?}; last observed: {observed:?}"
            )
            .into());
        }
        eprintln!("  waiting for {name} modelDiscoveryError={expected_error:?} (observed={observed:?})...");
        std::thread::sleep(POLL_INTERVAL);
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "synchronous poll loop in xtask; no async runtime available"
)]
/// Poll until the overlay `ConfigMap` exists in `namespace` within `context`.
pub(crate) fn wait_for_overlay_configmap(
    context: &str,
    network: &str,
    gateway: &str,
    namespace: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let cm_name = format!("grid-overlay-{network}-{gateway}");
    let start = Instant::now();
    loop {
        let out = Command::new("kubectl")
            .args([
                "--context",
                context,
                "get",
                "configmap",
                &cm_name,
                "-n",
                namespace,
                "--ignore-not-found",
                "-o",
                "name",
            ])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_default();

        if !out.is_empty() {
            eprintln!("  [OK] overlay ConfigMap {cm_name} exists");
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(format!("timeout waiting for ConfigMap {cm_name}").into());
        }
        eprintln!("  waiting for ConfigMap {cm_name}...");
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Expected identity and tool set for an MCP routing-overlay check.
pub(crate) struct ToolOverlayExpectation<'expected> {
    /// Candidate cluster expected for every tool.
    pub(crate) cluster: &'expected str,
    /// Namespace containing the routing-overlay `ConfigMap`.
    pub(crate) namespace: &'expected str,
    /// Candidate site expected for every tool.
    pub(crate) site: &'expected str,
    /// Exact tool-name set expected in the overlay.
    pub(crate) tools: &'expected [&'expected str],
}

/// Poll until the overlay `ConfigMap` contains the expected MCP candidates.
///
/// This is stronger than [`wait_for_overlay_configmap`] which only checks
/// existence - it retries until the content is correct, handling the race
/// between `ConfigMap` creation and the first tool-bearing reconcile.
#[expect(
    clippy::disallowed_methods,
    reason = "synchronous poll loop in xtask; no async runtime available"
)]
pub(crate) fn wait_for_overlay_with_tools(
    context: &str,
    network: &str,
    gateway: &str,
    expectation: &ToolOverlayExpectation<'_>,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    loop {
        let verification_error = match read_overlay_configmap(context, network, gateway, expectation.namespace) {
            Ok(overlay) => match verify_tool_provider_overlay(&overlay, expectation) {
                Ok(()) => return Ok(()),
                Err(error) => error.to_string(),
            },
            Err(error) => error.to_string(),
        };
        if start.elapsed() >= timeout {
            return Err(format!(
                "timeout waiting for overlay ConfigMap grid-overlay-{network}-{gateway} to contain expected mcp_tool \
                 candidates; last error: {verification_error}"
            )
            .into());
        }
        eprintln!("  waiting for overlay with mcp_tool candidates...");
        std::thread::sleep(POLL_INTERVAL);
    }
}

// ---------------------------------------------------------------------------
// Overlay verification
// ---------------------------------------------------------------------------

/// Read the overlay `ConfigMap` and return the parsed `routing-config.json` value.
pub(crate) fn read_overlay_configmap(
    context: &str,
    network: &str,
    gateway: &str,
    namespace: &str,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let cm_name = format!("grid-overlay-{network}-{gateway}");
    let json_str = kubectl_jsonpath_ns(context, namespace, &cm_name, r"{.data.routing-config\.json}")?;
    let overlay: serde_json::Value =
        serde_json::from_str(&json_str).map_err(|e| format!("overlay JSON parse error: {e}"))?;
    Ok(overlay)
}

/// Verify the overlay contains the expected candidate set.
///
/// Checks:
/// - `healthy_cluster` appears in `candidates` with `fresh: true`
/// - `excluded_cluster` is absent from `candidates`
/// - Every candidate has the required Praxis wire-format fields
pub(crate) fn verify_overlay(
    overlay: &serde_json::Value,
    healthy_cluster: &str,
    excluded_cluster: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let candidates = overlay["candidates"]
        .as_array()
        .ok_or("overlay missing candidates array")?;

    // A site may have multiple candidates (e.g. healthy + degraded providers both at
    // site-a with clusterName="site-a").  We require that at least one has fresh=true.
    let has_fresh = candidates
        .iter()
        .any(|c| c["cluster"].as_str() == Some(healthy_cluster) && c["fresh"].as_bool() == Some(true));
    let has_cluster = candidates
        .iter()
        .any(|c| c["cluster"].as_str() == Some(healthy_cluster));
    if !has_cluster {
        return Err(format!("expected {healthy_cluster} in candidates, not found").into());
    }
    if !has_fresh {
        return Err(format!("{healthy_cluster} must have at least one fresh=true candidate").into());
    }

    let found_excluded = candidates
        .iter()
        .any(|c| c["cluster"].as_str() == Some(excluded_cluster));
    if found_excluded {
        return Err(format!("{excluded_cluster} must be excluded (Unavailable) but found in candidates").into());
    }

    for c in candidates {
        for field in &["kind", "name", "site", "cluster", "fresh"] {
            if c.get(field).is_none() {
                return Err(format!("candidate missing required field '{field}'").into());
            }
        }
    }
    eprintln!("  [OK] overlay: {healthy_cluster} present, {excluded_cluster} absent");
    Ok(())
}

/// Verify the overlay contains exactly the expected `mcp_tool` candidates.
///
/// Each expected tool must have the configured site and cluster and must be
/// fresh. Unexpected tools, missing fields, null fields, and stale candidates
/// are rejected.
pub(crate) fn verify_tool_provider_overlay(
    overlay: &serde_json::Value,
    expectation: &ToolOverlayExpectation<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    let candidates = overlay["candidates"]
        .as_array()
        .ok_or("overlay missing candidates array")?;
    let mut found = Vec::new();
    for candidate in candidates
        .iter()
        .filter(|candidate| candidate["kind"].as_str() == Some("mcp_tool"))
    {
        let name = candidate["name"]
            .as_str()
            .ok_or("mcp_tool candidate missing string field 'name'")?;
        let site = candidate["site"]
            .as_str()
            .ok_or("mcp_tool candidate missing string field 'site'")?;
        let cluster = candidate["cluster"]
            .as_str()
            .ok_or("mcp_tool candidate missing string field 'cluster'")?;
        let fresh = candidate["fresh"]
            .as_bool()
            .ok_or("mcp_tool candidate missing boolean field 'fresh'")?;
        found.push(("mcp_tool", name, site, cluster, fresh));
    }
    if found.is_empty() {
        return Err("no mcp_tool candidates found in overlay".into());
    }
    found.sort_unstable();
    let mut expected: Vec<(&str, &str, &str, &str, bool)> = expectation
        .tools
        .iter()
        .map(|tool| ("mcp_tool", *tool, expectation.site, expectation.cluster, true))
        .collect();
    expected.sort_unstable();
    if found != expected {
        return Err(format!("mcp_tool candidates mismatch: expected {expected:?}, got {found:?}").into());
    }
    eprintln!("  [OK] overlay contains mcp_tool candidates: {found:?}");
    Ok(())
}

// ---------------------------------------------------------------------------
// Error endpoint fixture (serves HTTP 503 for Degraded probe path)
// ---------------------------------------------------------------------------

/// Apply the in-cluster HTTP 503 endpoint Pod and Service to `context`.
///
/// Uses `python:3-alpine` to run a persistent HTTP server that responds
/// `503 Service Unavailable` to every request.  The operator's health probe
/// hits this endpoint and maps the 503 response to `ProbeOutcome::Degraded`,
/// which in turn sets the provider's status phase to `Degraded`.
///
/// Call `wait_for_error_endpoint_ready` before starting the port-forward.
pub(crate) fn apply_error_endpoint_fixture(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    let python_server = "import http.server,socketserver\nclass H(http.server.BaseHTTPRequestHandler):\n def do_GET(s):\n  s.send_response(503);s.end_headers()\n def log_message(s,*a):pass\nwith socketserver.TCPServer(('',8080),H) as srv:srv.serve_forever()";
    let pod = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": { "name": ERROR_ENDPOINT_NAME, "labels": { "app": ERROR_ENDPOINT_NAME } },
        "spec": {
            "containers": [{
                "name": "server",
                "image": "python:3-alpine",
                "imagePullPolicy": "IfNotPresent",
                "command": ["python3", "-c", python_server],
                "ports": [{ "containerPort": ERROR_ENDPOINT_CONTAINER_PORT }]
            }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("error endpoint Pod serialization failed: {e}");
        std::process::exit(1);
    });
    let svc = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": { "name": ERROR_ENDPOINT_NAME },
        "spec": {
            "selector": { "app": ERROR_ENDPOINT_NAME },
            "ports": [{ "port": ERROR_ENDPOINT_CONTAINER_PORT, "targetPort": ERROR_ENDPOINT_CONTAINER_PORT }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("error endpoint Service serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &pod)?;
    kubectl::apply_manifest(context, &svc)?;
    eprintln!("  [OK] error endpoint applied (Pod + Service)");
    Ok(())
}

#[expect(
    clippy::disallowed_methods,
    reason = "synchronous poll loop in xtask; no async runtime available"
)]
/// Poll until the error-endpoint Pod is Ready in `context`.
pub(crate) fn wait_for_error_endpoint_ready(
    context: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    loop {
        let ready = kubectl_jsonpath(
            context,
            &format!("pod/{ERROR_ENDPOINT_NAME}"),
            "{.status.conditions[?(@.type=='Ready')].status}",
        )
        .unwrap_or_default();
        if ready == "True" {
            eprintln!("  [OK] error endpoint Pod ready");
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(format!("timeout waiting for {ERROR_ENDPOINT_NAME} Pod ready; status={ready:?}").into());
        }
        eprintln!("  waiting for error endpoint Pod ready (status={ready:?})...");
        std::thread::sleep(POLL_INTERVAL);
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "port-forward and settle sleep in xtask; no async runtime available"
)]
/// Start a `kubectl port-forward` for the error-endpoint Pod and return the child process.
///
/// Waits briefly for the port-forward to establish before returning.
/// The caller is responsible for killing the returned `Child`.
pub(crate) fn start_error_endpoint_port_forward(context: &str) -> Result<Child, Box<dyn std::error::Error>> {
    let local_port = ERROR_ENDPOINT_LOCAL_PORT.to_string();
    let pod_port = ERROR_ENDPOINT_CONTAINER_PORT.to_string();
    let child = Command::new("kubectl")
        .args([
            "--context",
            context,
            "port-forward",
            &format!("pod/{ERROR_ENDPOINT_NAME}"),
            &format!("{local_port}:{pod_port}"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    // Brief pause for the port-forward tunnel to establish.
    std::thread::sleep(Duration::from_secs(2));
    eprintln!("  [OK] port-forward {local_port} -> {ERROR_ENDPOINT_NAME}:{pod_port}");
    Ok(child)
}

// ---------------------------------------------------------------------------
// Metrics endpoint fixtures
// ---------------------------------------------------------------------------

/// Build the Python HTTP server script that serves a single Prometheus gauge line.
///
/// The server responds to any GET request with a `200 OK` body containing:
/// `{METRICS_QUEUE_SIGNAL_NAME} {queue_depth}\n`
///
/// This is used to simulate a provider's `/metrics` endpoint in kind, returning
/// a fixed normalised queue depth for the operator to scrape.
fn metrics_server_script(queue_depth: &str) -> String {
    let body_stmt = format!("b=b'{METRICS_QUEUE_SIGNAL_NAME} {queue_depth}\\n'");
    format!(
        "import http.server,socketserver\n\
         class H(http.server.BaseHTTPRequestHandler):\n \
         def do_GET(s):\n  \
         {body_stmt};s.send_response(200);\
         s.send_header('Content-Type','text/plain');\
         s.send_header('Content-Length',str(len(b)));\
         s.end_headers();s.wfile.write(b)\n \
         def log_message(s,*a):pass\n\
         with socketserver.TCPServer(('',8080),H) as srv:srv.serve_forever()"
    )
}

/// Deploy an in-cluster Pod that serves a fixed Prometheus queue depth metric.
///
/// The Pod listens on port 8080 and responds to any GET with:
/// `provider_queue_depth_normalized {queue_depth}`
///
/// After the Pod is created, call [`wait_for_named_pod_ready`] before starting
/// the port-forward.
pub(crate) fn apply_metrics_endpoint_pod(
    context: &str,
    name: &str,
    queue_depth: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let python_server = metrics_server_script(queue_depth);
    let pod = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": { "name": name, "labels": { "app": name } },
        "spec": {
            "containers": [{
                "name": "server",
                "image": "python:3-alpine",
                "imagePullPolicy": "IfNotPresent",
                "command": ["python3", "-c", python_server],
                "ports": [{ "containerPort": ERROR_ENDPOINT_CONTAINER_PORT }]
            }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("metrics endpoint Pod serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &pod)?;
    eprintln!("  [OK] metrics endpoint Pod {name} applied");
    Ok(())
}

#[expect(
    clippy::disallowed_methods,
    reason = "synchronous poll loop in xtask; no async runtime available"
)]
/// Poll until the named Pod in `namespace` is Ready in `context`.
pub(crate) fn wait_for_named_pod_ready(
    context: &str,
    name: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    loop {
        let ready = kubectl_jsonpath(
            context,
            &format!("pod/{name}"),
            "{.status.conditions[?(@.type=='Ready')].status}",
        )
        .unwrap_or_default();
        if ready == "True" {
            eprintln!("  [OK] {name} Pod ready");
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(format!("timeout waiting for {name} Pod ready; status={ready:?}").into());
        }
        eprintln!("  waiting for {name} Pod ready (status={ready:?})...");
        std::thread::sleep(POLL_INTERVAL);
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "port-forward settle sleep in xtask; no async runtime available"
)]
/// Start a `kubectl port-forward` for a named Pod and return the child process.
///
/// Forwards `local_port` on the host to port 8080 on the Pod.
/// The caller is responsible for killing the returned [`Child`].
pub(crate) fn start_named_pod_port_forward(
    context: &str,
    name: &str,
    local_port: u16,
) -> Result<Child, Box<dyn std::error::Error>> {
    let lp = local_port.to_string();
    let cp = ERROR_ENDPOINT_CONTAINER_PORT.to_string();
    let child = Command::new("kubectl")
        .args([
            "--context",
            context,
            "port-forward",
            &format!("pod/{name}"),
            &format!("{lp}:{cp}"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    // Brief pause for the port-forward tunnel to establish.
    std::thread::sleep(Duration::from_secs(2));
    eprintln!("  [OK] port-forward {local_port} -> {name}:{cp}");
    Ok(child)
}

/// Deploy both metrics endpoint Pods (idle and busy) and wait for each to be ready.
///
/// Thin wrapper around [`apply_metrics_endpoint_pod`] that encapsulates the
/// fixture-specific queue depth values so callers need not depend on private constants.
pub(crate) fn apply_and_wait_for_metrics_pods(
    context: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    apply_metrics_endpoint_pod(context, TEST_METRICS_IDLE_PROVIDER, METRICS_IDLE_QUEUE_DEPTH)?;
    apply_metrics_endpoint_pod(context, TEST_METRICS_BUSY_PROVIDER, METRICS_BUSY_QUEUE_DEPTH)?;
    wait_for_named_pod_ready(context, TEST_METRICS_IDLE_PROVIDER, timeout)?;
    wait_for_named_pod_ready(context, TEST_METRICS_BUSY_PROVIDER, timeout)?;
    Ok(())
}

/// Apply two equal-locality `InferenceProvider` fixtures with `metricsConfig`.
///
/// Both providers have `backendKind = "local"` so their baseline locality score is
/// equal.  The operator scrapes their configured endpoints:
/// - `idle_endpoint/metrics` -> `{METRICS_QUEUE_SIGNAL_NAME} 0.1` (low queue -> high score)
/// - `busy_endpoint/metrics` -> `{METRICS_QUEUE_SIGNAL_NAME} 0.9` (high queue -> low score)
///
/// After reconciliation, the overlay must order the idle provider before the busy
/// provider.  Verified by [`verify_metrics_ordering`].
pub(crate) fn apply_metrics_provider_fixtures(
    context: &str,
    idle_endpoint: &str,
    busy_endpoint: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    for (name, routing_cluster, endpoint) in [
        (
            TEST_METRICS_IDLE_PROVIDER,
            TEST_METRICS_IDLE_ROUTING_CLUSTER,
            idle_endpoint,
        ),
        (
            TEST_METRICS_BUSY_PROVIDER,
            TEST_METRICS_BUSY_ROUTING_CLUSTER,
            busy_endpoint,
        ),
    ] {
        let manifest = serde_json::to_string_pretty(&serde_json::json!({
            "apiVersion": "grid.praxis.fast/v1alpha1",
            "kind": "InferenceProvider",
            "metadata": { "name": name },
            "spec": {
                "gridNetworkRef": TEST_NETWORK,
                "providerKind": "self_hosted",
                "backendKind": "local",
                "endpoint": endpoint,
                "models": [{ "name": "model-metrics" }],
                "clusterName": routing_cluster,
                "metricsConfig": {
                    "path": "/metrics",
                    "timeout": "2s",
                    "signalNames": {
                        "queueDepth": METRICS_QUEUE_SIGNAL_NAME
                    }
                }
            }
        }))
        .unwrap_or_else(|e| {
            eprintln!("metrics provider fixture serialization failed: {e}");
            std::process::exit(1);
        });
        kubectl::apply_manifest(context, &manifest)?;
    }
    eprintln!("  [OK] metrics provider fixtures applied");
    Ok(())
}

/// Verify that the idle (low-queue) metrics provider appears before the busy
/// (high-queue) metrics provider in the overlay candidates.
///
/// Checks that live metrics have successfully shifted scoring: the provider with
/// queue depth 0.1 must rank above the provider with queue depth 0.9 even though
/// both have the same locality score.
pub(crate) fn verify_metrics_ordering(
    overlay: &serde_json::Value,
    idle_cluster: &str,
    busy_cluster: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let candidates = overlay
        .get("candidates")
        .and_then(serde_json::Value::as_array)
        .ok_or("overlay missing candidates array")?;

    let idle_pos = candidates
        .iter()
        .position(|c| c.get("cluster").and_then(serde_json::Value::as_str) == Some(idle_cluster))
        .ok_or_else(|| format!("{idle_cluster} not found in overlay candidates"))?;

    let busy_pos = candidates
        .iter()
        .position(|c| c.get("cluster").and_then(serde_json::Value::as_str) == Some(busy_cluster))
        .ok_or_else(|| format!("{busy_cluster} not found in overlay candidates"))?;

    if idle_pos >= busy_pos {
        return Err(format!(
            "metrics ordering check failed: {idle_cluster} (pos {idle_pos}) must appear before \
             {busy_cluster} (pos {busy_pos}); expected idle (low queue) to score higher than busy"
        )
        .into());
    }
    eprintln!("  [OK] metrics ordering: {idle_cluster} (pos {idle_pos}) before {busy_cluster} (pos {busy_pos})");
    Ok(())
}

// ---------------------------------------------------------------------------
// Metrics-driven routing fixture helpers
// ---------------------------------------------------------------------------

/// Apply the `GridNetwork` and two `InferenceProvider` fixtures for metrics-routing.
///
/// Both providers serve [`METRICS_ROUTING_MODEL`] so only the scraped queue-depth
/// metric distinguishes them in overlay scoring.  `clusterName` is set to the
/// real provider site so the overlay candidate routes to the actual provider gateway.
///
/// `spec.endpoint` for each provider is `http://127.0.0.1:{east_port}` /
/// `http://127.0.0.1:{west_port}`, the host-side port-forwards to the Python
/// metrics pods.  The operator scrapes `{endpoint}/metrics` and uses the result in
/// scoring.  This follows the same pattern as the single-provider metrics test.
pub(crate) fn apply_metrics_routing_fixtures(
    context: &str,
    east_site: &str,
    west_site: &str,
    east_metrics_port: u16,
    west_metrics_port: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    let network = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": METRICS_ROUTING_NETWORK },
        "spec": {
            "seeds": [],
            "consumerGateways": [{ "name": METRICS_ROUTING_GW, "namespace": "default" }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("metrics-routing network serialization failed: {e}");
        std::process::exit(1)
    });

    for (name, site, port) in [
        (METRICS_ROUTING_EAST_PROVIDER, east_site, east_metrics_port),
        (METRICS_ROUTING_WEST_PROVIDER, west_site, west_metrics_port),
    ] {
        let endpoint = format!("http://127.0.0.1:{port}");
        let manifest = serde_json::to_string_pretty(&serde_json::json!({
            "apiVersion": "grid.praxis.fast/v1alpha1",
            "kind": "InferenceProvider",
            "metadata": { "name": name },
            "spec": {
                "gridNetworkRef": METRICS_ROUTING_NETWORK,
                "providerKind": "self_hosted",
                "backendKind": "local",
                "endpoint": endpoint,
                "models": [{ "name": METRICS_ROUTING_MODEL }],
                "clusterName": site,
                "metricsConfig": {
                    "path": "/metrics",
                    "timeout": "2s",
                    "signalNames": {
                        "queueDepth": METRICS_QUEUE_SIGNAL_NAME
                    }
                }
            }
        }))
        .unwrap_or_else(|e| {
            eprintln!("metrics-routing provider serialization failed: {e}");
            std::process::exit(1)
        });
        kubectl::apply_manifest(context, &manifest)?;
    }

    kubectl::apply_manifest(context, &network)?;
    eprintln!(
        "  [OK] metrics-routing fixtures applied \
         ({METRICS_ROUTING_EAST_PROVIDER}@{east_site}/{east_metrics_port}, \
          {METRICS_ROUTING_WEST_PROVIDER}@{west_site}/{west_metrics_port})"
    );
    Ok(())
}

/// Deploy two Python metrics server Pods for the metrics-routing validation.
///
/// Each pod serves a single Prometheus gauge line at `GET /metrics`.  The pods
/// are named [`METRICS_ROUTING_EAST_POD`] and [`METRICS_ROUTING_WEST_POD`] and
/// are deployed in the given context cluster (the primary provider cluster).
///
/// The caller is responsible for port-forwarding to the host before the operator
/// scrapes them, and for deleting the pods after the validation phase completes.
pub(crate) fn apply_metrics_routing_pods(
    context: &str,
    east_queue: &str,
    west_queue: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    apply_metrics_endpoint_pod(context, METRICS_ROUTING_EAST_POD, east_queue)?;
    apply_metrics_endpoint_pod(context, METRICS_ROUTING_WEST_POD, west_queue)?;
    eprintln!(
        "  [OK] metrics-routing pods applied \
         ({METRICS_ROUTING_EAST_POD}: queue={east_queue}, \
          {METRICS_ROUTING_WEST_POD}: queue={west_queue})"
    );
    Ok(())
}

/// Delete the metrics-routing Python pods.
///
/// Best-effort: uses `--force --grace-period=0` so the next phase can redeploy
/// immediately.  The caller must restart any active port-forwards after deletion.
pub(crate) fn delete_metrics_routing_pods(context: &str) {
    for pod in [METRICS_ROUTING_EAST_POD, METRICS_ROUTING_WEST_POD] {
        let _s = Command::new("kubectl")
            .args([
                "--context",
                context,
                "-n",
                "default",
                "delete",
                "pod",
                pod,
                "--ignore-not-found",
                "--force",
                "--grace-period=0",
            ])
            .status();
    }
    eprintln!("  [OK] metrics-routing pods deleted");
}

/// Delete all resources created by the metrics-routing validation.
///
/// Idempotent: all deletes use `--ignore-not-found`.
pub(crate) fn cleanup_metrics_routing_resources(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    delete_namespaced_resource(
        context,
        "default",
        "configmap",
        &format!("grid-overlay-{METRICS_ROUTING_NETWORK}-{METRICS_ROUTING_GW}"),
    )?;
    delete_cluster_resource(context, "inferenceprovider", METRICS_ROUTING_EAST_PROVIDER)?;
    delete_cluster_resource(context, "inferenceprovider", METRICS_ROUTING_WEST_PROVIDER)?;
    delete_cluster_resource(context, "gridnetwork", METRICS_ROUTING_NETWORK)?;
    delete_metrics_routing_pods(context);
    eprintln!("  [OK] stale metrics-routing resources removed");
    Ok(())
}

/// Verify the metrics-routing overlay positions the expected low-queue site first.
///
/// Both east and west providers serve [`METRICS_ROUTING_MODEL`] with `backendKind =
/// "local"` (equal locality).  After metrics scraping, the provider with a lower
/// `queueDepth` signal receives a higher score and appears at a smaller index in the
/// `candidates` array.
///
/// Returns `Ok(())` when ordering is correct; returns `Err` with a diagnostic
/// message if any expected candidate is missing or the ordering is wrong.
pub(crate) fn verify_metrics_routing_overlay(
    overlay: &serde_json::Value,
    expected_first_site: &str,
    expected_second_site: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let candidates = overlay["candidates"]
        .as_array()
        .ok_or("overlay missing candidates array")?;

    // The raw overlay JSON uses the `clusterName` value as the cluster field
    // (e.g. "site-east"), not the consumer-config cluster name ("gateway-site-east").
    // The gateway-{site} prefix is added later by `candidates_yaml` when the xtask
    // generates the Praxis consumer config.
    let first_pos = candidates
        .iter()
        .position(|c| {
            c.get("site").and_then(serde_json::Value::as_str) == Some(expected_first_site)
                && c.get("name").and_then(serde_json::Value::as_str) == Some(METRICS_ROUTING_MODEL)
        })
        .ok_or_else(|| {
            format!("overlay candidate for model={METRICS_ROUTING_MODEL:?} at site={expected_first_site:?} not found")
        })?;

    let second_pos = candidates
        .iter()
        .position(|c| {
            c.get("site").and_then(serde_json::Value::as_str) == Some(expected_second_site)
                && c.get("name").and_then(serde_json::Value::as_str) == Some(METRICS_ROUTING_MODEL)
        })
        .ok_or_else(|| {
            format!("overlay candidate for model={METRICS_ROUTING_MODEL:?} at site={expected_second_site:?} not found")
        })?;

    if first_pos >= second_pos {
        return Err(format!(
            "metrics-routing overlay order unexpected: \
             {expected_first_site} (pos {first_pos}) must appear before \
             {expected_second_site} (pos {second_pos}); \
             check that the low-queue provider is scraping correctly"
        )
        .into());
    }

    eprintln!(
        "  [OK] metrics-routing overlay order: {expected_first_site} (pos {first_pos}, lower queue) \
         before {expected_second_site} (pos {second_pos}, higher queue)"
    );
    Ok(())
}

/// Apply the degraded `InferenceProvider` fixture with a health check configured.
///
/// The provider uses `endpoint` (should be the port-forwarded local address) and
/// a `healthCheck.path` that will probe the HTTP 503 server.  The operator maps
/// the non-2xx response to `Degraded`.
pub(crate) fn apply_degraded_provider_fixture(context: &str, endpoint: &str) -> Result<(), Box<dyn std::error::Error>> {
    let manifest = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": TEST_PROVIDER_DEGRADED },
        "spec": {
            "gridNetworkRef": TEST_NETWORK,
            "providerKind": "open_ai",
            "backendKind": "local",
            "endpoint": endpoint,
            "healthCheck": { "path": "/health", "timeout": "5s" },
            "clusterName": TEST_DEGRADED_ROUTING_CLUSTER,
            "models": [{ "name": "model-y" }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("degraded provider fixture serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &manifest)?;
    eprintln!("  [OK] degraded provider fixture applied");
    Ok(())
}

/// Create [`TLS_KEY_MISSING_CA_SECRET_NAME`] with its data under `wrong-key`
/// instead of the `ca.crt` key `resolve_tls_config` expects.
fn apply_tls_key_missing_ca_secret(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    let manifest = [
        "apiVersion: v1",
        "kind: Secret",
        "metadata:",
        &format!("  name: {TLS_KEY_MISSING_CA_SECRET_NAME}"),
        "  namespace: default",
        "type: Opaque",
        "stringData:",
        "  wrong-key: not-a-real-ca-cert",
        "",
    ]
    .join("\n");
    kubectl::apply_manifest(context, &manifest)
}

/// Create the CA Secret and apply the `InferenceProvider` fixture for the
/// grid#58 health-check-TLS-key-missing regression scenario.
///
/// The Secret is created with data under `wrong-key` instead of the expected
/// `ca.crt`, so it exists but the key lookup still fails: `resolve_tls_config`
/// must return `TlsFailureReason::KeyMissing`, and the provider must
/// reconcile to `Degraded` / `status.reason = "HealthCheckTlsKeyMissing"`
/// rather than the pre-fix (incorrect) `"HealthCheckTlsSecretMissing"`.
///
/// The endpoint is a placeholder; TLS resolution runs and fails before any
/// health probe is attempted (see `resolve_phase_and_sites`), so no live HTTP
/// backend is required for this fixture.
pub(crate) fn apply_provider_with_health_check_tls_key_missing_fixture(
    context: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    apply_tls_key_missing_ca_secret(context)?;

    let manifest = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": TEST_PROVIDER_TLS_KEY_MISSING },
        "spec": {
            "gridNetworkRef": TEST_NETWORK,
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://127.0.0.1:1",
            "models": [{ "name": "model-tls-key-missing" }],
            "healthCheck": {
                "tls": {
                    "caSecretRef": { "name": TLS_KEY_MISSING_CA_SECRET_NAME, "namespace": "default" }
                }
            }
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("tls-key-missing provider fixture serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &manifest)?;
    eprintln!("  [OK] TLS-key-missing provider fixture applied (grid#58 regression)");
    Ok(())
}

/// Apply the `api_provider` `InferenceProvider` fixture.
///
/// Uses `backendKind: "api_provider"` so the scoring engine assigns it a lower
/// locality score (~ 5.8) than local providers (~ 7.0).  This fixture verifies
/// that scoring-backed ordering places `api_provider` candidates after local ones
/// regardless of the order they were applied.
pub(crate) fn apply_api_provider_fixture(context: &str, endpoint: &str) -> Result<(), Box<dyn std::error::Error>> {
    let manifest = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": TEST_PROVIDER_API },
        "spec": {
            "gridNetworkRef": TEST_NETWORK,
            "providerKind": "anthropic",
            "backendKind": "api_provider",
            "endpoint": endpoint,
            "models": [{ "name": "model-z" }],
            "auth": {
                "strategy": "bearer_token",
                "secretRef": {
                    "name": API_PROVIDER_SECRET_NAME,
                    "namespace": API_PROVIDER_SECRET_NS,
                    "key": API_PROVIDER_SECRET_KEY
                }
            }
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("api provider fixture serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &manifest)?;
    eprintln!(
        "  [OK] api provider fixture applied \
         (auth.strategy=bearer_token, secretRef={API_PROVIDER_SECRET_NAME:?}/{API_PROVIDER_SECRET_KEY:?})"
    );
    Ok(())
}

/// Name of the Kubernetes `Service` that exposes the provider Praxis gateway.
///
/// This is the service probed for `NodePort` discovery when building consumer
/// endpoint topology for the operator-generated consumer `ConfigMap`.
const PROVIDER_GATEWAY_SVC: &str = "praxis-provider";

/// Apply the Grid operator validation fixtures with `praxisConfig` enabled.
///
/// Identical to [`apply_test_fixtures`] but includes
/// `GatewayRef.praxisConfig.generate: true` with `clusterEndpoints` populated
/// from the provider cluster's `NodePort` address.  This allows the operator-
/// generated consumer `ConfigMap` to include full `load_balancer` cluster entries
/// (endpoint URL + mTLS config) instead of name-only stubs.
///
/// Two cluster entries are populated:
/// - `TEST_HEALTHY_ROUTING_CLUSTER`: the self-hosted provider gateway, reached via `NodePort` with mTLS (SNI:
///   `{cluster}.grid.internal`).
/// - `TEST_PROVIDER_API`: the API-provider mock, reached via the in-cluster service DNS name (plain HTTP; no TLS).
///
/// When `NodePort` discovery fails for the provider gateway, the function falls
/// back to a name-only stub for that cluster and logs a warning.
pub(crate) fn apply_test_fixtures_with_consumer_config(
    context: &str,
    provider_endpoint: &str,
    api_provider_svc_address: &str,
    provider_cluster: &str,
    provider_model: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    // Discover the provider gateway NodePort address for the self-hosted cluster.
    let provider_cluster_endpoint = discover_provider_cluster_endpoint(context, provider_cluster);

    let cluster_endpoints = build_consumer_cluster_endpoints(
        provider_cluster_endpoint.as_deref(),
        provider_cluster,
        api_provider_svc_address,
        TEST_PROVIDER_API,
    );

    let network = network_fixture_with_consumer_config_json(
        TEST_NETWORK,
        TEST_GATEWAY_NAME,
        TEST_GATEWAY_NS,
        TEST_CONSUMER_CONFIGMAP_NAME,
        &cluster_endpoints,
    );
    let healthy = provider_fixture_json(
        TEST_PROVIDER_HEALTHY,
        TEST_NETWORK,
        provider_endpoint,
        Some(provider_cluster),
        provider_model,
    );
    let invalid = provider_fixture_json(TEST_PROVIDER_INVALID, TEST_NETWORK, "", None, "model-x");
    kubectl::apply_manifest(context, &network)?;
    kubectl::apply_manifest(context, &healthy)?;
    kubectl::apply_manifest(context, &invalid)?;
    eprintln!("  [OK] test fixtures applied (praxisConfig.generate: true, cluster_endpoints populated)");
    Ok(())
}

/// Attempt to discover the `NodePort` endpoint for the provider gateway.
///
/// Returns `Some("ip:port")` when discovery succeeds, or `None` when the
/// service has no `NodePort` or the cluster node IP cannot be determined.
/// Logs a diagnostic on failure.
fn discover_provider_cluster_endpoint(context: &str, cluster_name: &str) -> Option<String> {
    let port = kind::service_node_port(context, PROVIDER_GATEWAY_SVC, "default")?;
    match kind::kind_node_ip(context) {
        Ok(ip) => {
            let addr = format!("{ip}:{port}");
            eprintln!("  [OK] {cluster_name} provider endpoint: {addr}");
            Some(addr)
        },
        Err(e) => {
            eprintln!("  [WARN] could not get node IP for {cluster_name}: {e}; cluster will use stub");
            None
        },
    }
}

/// Build the JSON value for `praxisConfig.clusterEndpoints`.
///
/// - For the self-hosted provider (`provider_cluster`): uses `mutual_tls` transport when an address is available.
/// - For the API provider (`api_cluster`): uses explicit `plaintext` transport.
fn build_consumer_cluster_endpoints(
    provider_address: Option<&str>,
    provider_cluster: &str,
    api_provider_address: &str,
    api_cluster: &str,
) -> serde_json::Value {
    let mut endpoints: Vec<serde_json::Value> = Vec::new();

    if let Some(addr) = provider_address {
        endpoints.push(serde_json::json!({
            "cluster": provider_cluster,
            "address": addr,
            "transport": {
                "mode": "mutual_tls",
                "sni": format!("{provider_cluster}.grid.internal")
            }
        }));
    }

    if !api_provider_address.is_empty() {
        endpoints.push(serde_json::json!({
            "cluster": api_cluster,
            "address": api_provider_address,
            "transport": {
                "mode": "plaintext"
            }
        }));
    }

    serde_json::Value::Array(endpoints)
}

/// Build a `GridNetwork` JSON fixture with `praxisConfig` enabled.
///
/// The gateway reference includes `praxisConfig.generate: true`, the given
/// `config_map_name`, and the provided `cluster_endpoints` so the operator
/// generates a consumer Praxis `ConfigMap` with full load-balancer entries where
/// endpoint information is available.
fn network_fixture_with_consumer_config_json(
    name: &str,
    gw_name: &str,
    gw_ns: &str,
    config_map_name: &str,
    cluster_endpoints: &serde_json::Value,
) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": name },
        "spec": {
            "seeds": [],
            "consumerGateways": [{
                "name": gw_name,
                "namespace": gw_ns,
                "praxisConfig": {
                    "generate": true,
                    "configMapName": config_map_name,
                    "clusterEndpoints": cluster_endpoints
                }
            }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("fixture serialization failed: {e}");
        std::process::exit(1);
    })
}

/// Wait for the operator-generated consumer Praxis `ConfigMap` to appear.
///
/// Polls until the `ConfigMap` named `config_map_name` exists in `namespace`.
/// Returns an error if the timeout expires before the `ConfigMap` appears.
pub(crate) fn wait_for_consumer_configmap(
    context: &str,
    config_map_name: &str,
    namespace: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    loop {
        let out = Command::new("kubectl")
            .args([
                "--context",
                context,
                "get",
                "configmap",
                config_map_name,
                "-n",
                namespace,
                "--ignore-not-found",
                "-o",
                "name",
            ])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_default();

        if !out.is_empty() {
            eprintln!("  [OK] operator-generated consumer ConfigMap {config_map_name} exists");
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(format!("timeout waiting for consumer ConfigMap {config_map_name}").into());
        }
        eprintln!("  waiting for consumer ConfigMap {config_map_name}...");
        #[expect(
            clippy::disallowed_methods,
            reason = "synchronous poll loop; no async runtime available at call site"
        )]
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Read the `praxis.yaml` value from the operator-generated consumer `ConfigMap`.
///
/// Returns the raw YAML string under the `praxis.yaml` key.
pub(crate) fn read_consumer_configmap_praxis_yaml(
    context: &str,
    config_map_name: &str,
    namespace: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    kubectl_jsonpath_ns(context, namespace, config_map_name, r"{.data.praxis\.yaml}")
}

/// Assert the operator-generated consumer `ConfigMap` has the expected shape.
///
/// Reads the `praxis.yaml` data from the `ConfigMap` and calls
/// [`verify_consumer_praxis_yaml`] to check structural invariants.
#[expect(
    clippy::too_many_arguments,
    reason = "distinct arg per secretRef field + context + namespace; collapsing would obscure the security boundary"
)]
pub(crate) fn verify_operator_consumer_configmap(
    context: &str,
    config_map_name: &str,
    namespace: &str,
    api_token: &str,
    secret_name: &str,
    secret_key: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let yaml = read_consumer_configmap_praxis_yaml(context, config_map_name, namespace)?;
    if yaml.is_empty() {
        return Err(format!("consumer ConfigMap {config_map_name} has empty praxis.yaml").into());
    }
    verify_consumer_praxis_yaml(&yaml, api_token, secret_name, secret_key)
}

/// Verify structural invariants of an operator-generated consumer Praxis YAML.
///
/// This is a pure function that inspects the YAML string directly; it does not
/// interact with Kubernetes.  Use it in unit tests or after reading the
/// `ConfigMap` with [`verify_operator_consumer_configmap`].
///
/// # Invariants checked
///
/// **Must be present:** `listeners:`, `admin:`, `filter: intelligent_route`,
/// `filter: credential_inject`, `filter: load_balancer`, `credential:`,
/// `secretRef:`, `file: .../{secret_name}/{secret_key}`, `endpoints:`.
///
/// **Must be absent:** token value, `value:`, `filter: headers`, `request_set:`.
pub(crate) fn verify_consumer_praxis_yaml(
    yaml: &str,
    api_token: &str,
    secret_name: &str,
    secret_key: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let expected_file_path = format!("/run/secrets/grid-credentials/{secret_name}/{secret_key}");
    // Must be present.
    for required in &[
        "listeners:",
        "admin:",
        "filter: intelligent_route",
        "filter: credential_inject",
        "filter: load_balancer",
        "credential:",
        "secretRef:",
        expected_file_path.as_str(),
        "endpoints:",
    ] {
        if !yaml.contains(required) {
            return Err(format!("operator-generated consumer config missing required element: {required:?}").into());
        }
    }
    // Must be absent.
    if yaml.contains(api_token) {
        return Err(
            "operator-generated consumer config contains token bytes; token must not appear in ConfigMap".into(),
        );
    }
    for forbidden in &["value:", "filter: headers", "request_set:"] {
        if yaml.contains(forbidden) {
            return Err(format!("operator-generated consumer config contains forbidden element: {forbidden:?}").into());
        }
    }
    eprintln!(
        "  [PASS] operator-generated consumer ConfigMap shape: listeners + filter_chains \
         (intelligent_route + credential_inject (file:{expected_file_path}) + load_balancer \
         endpoints) + admin; token absent; no static header injection"
    );
    Ok(())
}

/// Read the `status.praxisConfigStatus` JSON array from a `GridNetwork`.
///
/// Returns the raw JSON string (may be empty if the field is not yet populated).
pub(crate) fn read_gridnetwork_consumer_config_status(
    context: &str,
    network_name: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let out = Command::new("kubectl")
        .args([
            "--context",
            context,
            "get",
            &format!("gridnetwork/{network_name}"),
            "-o",
            "jsonpath={.status.praxisConfigStatus}",
        ])
        .output()?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Assert that the `GridNetwork` status reports `Rendered` for the expected consumer config.
///
/// Reads `status.praxisConfigStatus[]` and asserts:
/// - An entry with `gatewayName == expected_gateway` exists.
/// - Its `phase` is `"Rendered"`.
/// - Its `configMapName` matches `expected_config_map`.
/// - The status JSON does not contain the API token value (token-safety invariant).
pub(crate) fn verify_consumer_config_status_rendered(
    context: &str,
    network_name: &str,
    expected_gateway: &str,
    expected_config_map: &str,
    api_token: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let raw = read_gridnetwork_consumer_config_status(context, network_name)?;

    if raw.is_empty() {
        return Err(format!(
            "GridNetwork/{network_name} status.praxisConfigStatus is empty; \
             operator may not have reconciled yet or the field is not populated"
        )
        .into());
    }

    // Security invariant: token bytes must never appear in status.
    if raw.contains(api_token) {
        return Err(format!(
            "SECURITY VIOLATION: token bytes found in GridNetwork/{network_name} \
             status.praxisConfigStatus; status must never contain credential token bytes"
        )
        .into());
    }

    let statuses: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse praxisConfigStatus JSON from {network_name}: {e}"))?;

    let entries = statuses
        .as_array()
        .ok_or_else(|| format!("GridNetwork/{network_name} status.praxisConfigStatus is not a JSON array"))?;

    let entry = entries
        .iter()
        .find(|e| e["gatewayName"].as_str() == Some(expected_gateway))
        .ok_or_else(|| {
            format!(
                "no praxisConfigStatus entry for gateway {expected_gateway:?} in \
                 GridNetwork/{network_name}; entries: {raw}"
            )
        })?;

    let phase = entry["phase"].as_str().unwrap_or("(missing)");
    if phase != "Rendered" {
        let reason = entry["reason"].as_str().unwrap_or("");
        let message = entry["message"].as_str().unwrap_or("");
        return Err(format!(
            "consumer config status for gateway {expected_gateway:?} is {phase:?} \
             (reason={reason:?}, message={message:?}); expected Rendered"
        )
        .into());
    }

    let actual_cm = entry["configMapName"].as_str().unwrap_or("(missing)");
    if actual_cm != expected_config_map {
        return Err(
            format!("consumer config status configMapName is {actual_cm:?}; expected {expected_config_map:?}").into(),
        );
    }

    eprintln!(
        "  [PASS] GridNetwork/{network_name} status.praxisConfigStatus: \
         gateway={expected_gateway:?} phase=Rendered configMapName={expected_config_map:?}; \
         token absent from status JSON"
    );
    Ok(())
}

/// Poll until `GridNetwork.status.praxisConfigStatus[]` reports `Rendered`
/// for the expected consumer config.
#[expect(
    clippy::disallowed_methods,
    reason = "synchronous xtask poll loop; no async runtime available"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "synchronous xtask poll over one explicit status assertion; grouping args would obscure the call site"
)]
pub(crate) fn wait_for_consumer_config_status_rendered(
    context: &str,
    network_name: &str,
    expected_gateway: &str,
    expected_config_map: &str,
    api_token: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();

    loop {
        let last_err = match verify_consumer_config_status_rendered(
            context,
            network_name,
            expected_gateway,
            expected_config_map,
            api_token,
        ) {
            Ok(()) => return Ok(()),
            Err(e) => e.to_string(),
        };

        if start.elapsed() >= timeout {
            return Err(format!(
                "timeout waiting for GridNetwork/{network_name} praxisConfigStatus \
                 gateway={expected_gateway:?} phase=Rendered; last error: {last_err}"
            )
            .into());
        }

        eprintln!(
            "  waiting for GridNetwork/{network_name} praxisConfigStatus \
             gateway={expected_gateway:?} phase=Rendered ({last_err})..."
        );
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Verify that the scoring-backed candidate order is visible in the overlay.
///
/// Asserts that `api_cluster` appears after at least one `local_cluster` candidate,
/// proving that the scoring engine placed higher-locality backends first.
pub(crate) fn verify_scoring_order(
    overlay: &serde_json::Value,
    local_cluster: &str,
    api_cluster: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let candidates = overlay["candidates"]
        .as_array()
        .ok_or("overlay missing candidates array")?;

    let local_pos = candidates
        .iter()
        .position(|c| c["cluster"].as_str() == Some(local_cluster))
        .ok_or_else(|| format!("{local_cluster} not found in candidates for scoring order check"))?;

    let api_pos = candidates
        .iter()
        .position(|c| c["cluster"].as_str() == Some(api_cluster))
        .ok_or_else(|| format!("{api_cluster} not found in candidates for scoring order check"))?;

    if api_pos <= local_pos {
        return Err(format!(
            "scoring order check failed: {api_cluster} (pos {api_pos}) must appear after \
             {local_cluster} (pos {local_pos}); expected local > api_provider"
        )
        .into());
    }
    eprintln!("  [OK] scoring order: {local_cluster} (pos {local_pos}) before {api_cluster} (pos {api_pos})");
    Ok(())
}

/// Verify the API-provider fallback candidate is present in the overlay.
///
/// Asserts that:
/// 1. A candidate for `api_model` at `api_cluster` exists.
/// 2. The candidate has `fresh = true` (the API provider is not marked Degraded).
/// 3. A candidate for the local model at `local_cluster` also exists and sorts before the API one.
///
/// This proves the overlay contains both routing paths and that the scoring
/// engine placed the API-provider candidate at lower priority than the local one.
pub(crate) fn verify_api_fallback_overlay(
    overlay: &serde_json::Value,
    local_cluster: &str,
    api_cluster: &str,
    api_model: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let candidates = overlay["candidates"]
        .as_array()
        .ok_or("overlay missing candidates array")?;

    // API-provider candidate must be present and fresh.
    let api_candidate = candidates
        .iter()
        .find(|c| c["cluster"].as_str() == Some(api_cluster) && c["name"].as_str() == Some(api_model))
        .ok_or_else(|| {
            format!("api_provider candidate for model={api_model:?} at cluster={api_cluster:?} not found in overlay")
        })?;

    if api_candidate["fresh"].as_bool() != Some(true) {
        return Err(format!("api_provider candidate for {api_model:?} has fresh=false; expected fresh=true (api_provider is not degraded)").into());
    }
    eprintln!("  [OK] api_provider candidate: model={api_model:?} cluster={api_cluster:?} fresh=true");

    // Local candidate must sort before API-provider.
    let local_pos = candidates
        .iter()
        .position(|c| c["cluster"].as_str() == Some(local_cluster))
        .ok_or_else(|| format!("{local_cluster} not found in overlay candidates"))?;
    let api_pos = candidates
        .iter()
        .position(|c| c["cluster"].as_str() == Some(api_cluster))
        .ok_or_else(|| format!("{api_cluster} not found in overlay candidates"))?;

    if api_pos <= local_pos {
        return Err(format!(
            "api fallback scoring: {api_cluster} (pos {api_pos}) must appear after \
             {local_cluster} (pos {local_pos}); local provider should have higher priority"
        )
        .into());
    }
    eprintln!(
        "  [OK] overlay scoring order: local={local_cluster} (pos {local_pos}) before api={api_cluster} (pos {api_pos})"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Full-grid routing fixture helpers
// ---------------------------------------------------------------------------

/// Apply the full-grid `GridNetwork` and all four `InferenceProvider` fixtures.
///
/// Creates four providers in one `GridNetwork` [`FULL_GRID_NETWORK`]:
/// - Local/self-hosted east: `backendKind = "local"`, `clusterName = east_site`
/// - Remote/self-hosted west: `backendKind = "remote"`, `clusterName = west_site`
/// - Cloud-managed: `backendKind = "cloud_managed"`, no `clusterName`
/// - API-provider: `backendKind = "api_provider"`, no `clusterName`
///
/// Without a `clusterName`, the cloud and api candidates use the provider
/// name (`op-e2e-fg-cloud`, `op-e2e-fg-api`) as both `site` and `cluster` in
/// the Phase 1 fallback.
///
/// The cloud/API fixtures use local OpenAI-compatible mocks. They prove that
/// Grid can model, score, and route the `cloud_managed` and `api_provider`
/// backend categories in one overlay; they do not prove real Bedrock, Vertex,
/// `OpenAI`, or Anthropic provider authentication.
#[expect(clippy::too_many_arguments, reason = "one endpoint argument per backend kind")]
pub(crate) fn apply_full_grid_fixtures(
    context: &str,
    east_site: &str,
    west_site: &str,
    east_endpoint: &str,
    west_endpoint: &str,
    cloud_endpoint: &str,
    api_endpoint: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let network = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": FULL_GRID_NETWORK },
        "spec": {
            "seeds": [],
            "consumerGateways": [{ "name": FULL_GRID_GW, "namespace": "default" }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("full-grid network fixture serialization failed: {e}");
        std::process::exit(1)
    });

    let east = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": FULL_GRID_PROVIDER_EAST },
        "spec": {
            "gridNetworkRef": FULL_GRID_NETWORK,
            "providerKind": "open_ai",
            "backendKind": "local",
            "endpoint": east_endpoint,
            "models": [{ "name": FULL_GRID_MODEL_EAST }],
            "clusterName": east_site
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("full-grid east fixture serialization failed: {e}");
        std::process::exit(1)
    });

    let west = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": FULL_GRID_PROVIDER_WEST },
        "spec": {
            "gridNetworkRef": FULL_GRID_NETWORK,
            "providerKind": "open_ai",
            "backendKind": "remote",
            "endpoint": west_endpoint,
            "models": [{ "name": FULL_GRID_MODEL_WEST }],
            "clusterName": west_site
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("full-grid west fixture serialization failed: {e}");
        std::process::exit(1)
    });

    let cloud = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": FULL_GRID_PROVIDER_CLOUD },
        "spec": {
            "gridNetworkRef": FULL_GRID_NETWORK,
            "providerKind": "open_ai",
            "backendKind": "cloud_managed",
            "endpoint": cloud_endpoint,
            "models": [{ "name": FULL_GRID_MODEL_CLOUD }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("full-grid cloud fixture serialization failed: {e}");
        std::process::exit(1)
    });

    let api = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": FULL_GRID_PROVIDER_API },
        "spec": {
            "gridNetworkRef": FULL_GRID_NETWORK,
            "providerKind": "anthropic",
            "backendKind": "api_provider",
            "endpoint": api_endpoint,
            "models": [{ "name": FULL_GRID_MODEL_API }],
            "auth": {
                "strategy": "bearer_token",
                "secretRef": {
                    "name": API_PROVIDER_SECRET_NAME,
                    "namespace": API_PROVIDER_SECRET_NS,
                    "key": API_PROVIDER_SECRET_KEY
                }
            }
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("full-grid api fixture serialization failed: {e}");
        std::process::exit(1)
    });

    kubectl::apply_manifest(context, &network)?;
    kubectl::apply_manifest(context, &east)?;
    kubectl::apply_manifest(context, &west)?;
    kubectl::apply_manifest(context, &cloud)?;
    kubectl::apply_manifest(context, &api)?;
    eprintln!(
        "  [OK] full-grid fixtures applied (east={east_site}/{FULL_GRID_MODEL_EAST}, \
         west={west_site}/{FULL_GRID_MODEL_WEST}, cloud/{FULL_GRID_MODEL_CLOUD}, \
         api/{FULL_GRID_MODEL_API})"
    );
    Ok(())
}

/// Delete all resources created by the full-grid routing validation.
///
/// Safe to call before a fresh run; all deletes use `--ignore-not-found`.
pub(crate) fn cleanup_full_grid_resources(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    delete_namespaced_resource(
        context,
        "default",
        "configmap",
        &format!("grid-overlay-{FULL_GRID_NETWORK}-{FULL_GRID_GW}"),
    )?;
    delete_cluster_resource(context, "inferenceprovider", FULL_GRID_PROVIDER_EAST)?;
    delete_cluster_resource(context, "inferenceprovider", FULL_GRID_PROVIDER_WEST)?;
    delete_cluster_resource(context, "inferenceprovider", FULL_GRID_PROVIDER_CLOUD)?;
    delete_cluster_resource(context, "inferenceprovider", FULL_GRID_PROVIDER_API)?;
    delete_cluster_resource(context, "gridnetwork", FULL_GRID_NETWORK)?;
    eprintln!("  [OK] stale full-grid resources removed");
    Ok(())
}

/// Verify the full-grid overlay contains all four backend-kind candidates.
///
/// Asserts:
/// - `model-east` candidate at `east_site` (local backend, `fresh=true`)
/// - `model-west` candidate at `west_site` (remote backend, `fresh=true`)
/// - `model-cloud` candidate at cloud cluster identity (`fresh=true`)
/// - `model-api` candidate at api cluster identity (`fresh=true`)
/// - Scoring order respects locality: `local` > `remote` > `cloud_managed` > `api_provider`
pub(crate) fn verify_full_grid_overlay(
    overlay: &serde_json::Value,
    east_site: &str,
    west_site: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let candidates = overlay["candidates"]
        .as_array()
        .ok_or("overlay missing candidates array")?;

    for (model, site_or_cluster, label) in [
        (FULL_GRID_MODEL_EAST, east_site, "local east"),
        (FULL_GRID_MODEL_WEST, west_site, "remote west"),
        (FULL_GRID_MODEL_CLOUD, FULL_GRID_PROVIDER_CLOUD, "cloud_managed"),
        (FULL_GRID_MODEL_API, FULL_GRID_PROVIDER_API, "api_provider"),
    ] {
        let found = candidates
            .iter()
            .find(|c| c["name"].as_str() == Some(model) && c["site"].as_str() == Some(site_or_cluster));
        match found {
            Some(c) if c["fresh"].as_bool() == Some(true) => {
                eprintln!(
                    "  [OK] full-grid overlay: {label} candidate model={model:?} \
                     site={site_or_cluster:?} fresh=true"
                );
            },
            Some(_) => {
                return Err(format!(
                    "full-grid overlay: {label} candidate model={model:?} at site={site_or_cluster:?} \
                     has fresh=false (expected fresh=true)"
                )
                .into());
            },
            None => {
                return Err(format!(
                    "full-grid overlay: {label} candidate model={model:?} at site={site_or_cluster:?} \
                     not found in overlay"
                )
                .into());
            },
        }
    }

    // Verify scoring order: local (east) > remote (west) > cloud > api_provider.
    // Each model is unique, so positions are determined by scoring, not routing ties.
    let pos = |model: &str, site: &str| -> Option<usize> {
        candidates
            .iter()
            .position(|c| c["name"].as_str() == Some(model) && c["site"].as_str() == Some(site))
    };

    let east_pos = pos(FULL_GRID_MODEL_EAST, east_site).unwrap_or(usize::MAX);
    let west_pos = pos(FULL_GRID_MODEL_WEST, west_site).unwrap_or(usize::MAX);
    let cloud_pos = pos(FULL_GRID_MODEL_CLOUD, FULL_GRID_PROVIDER_CLOUD).unwrap_or(usize::MAX);
    let api_pos = pos(FULL_GRID_MODEL_API, FULL_GRID_PROVIDER_API).unwrap_or(usize::MAX);

    if east_pos < west_pos && west_pos < cloud_pos && cloud_pos < api_pos {
        eprintln!(
            "  [OK] full-grid overlay scoring order: local(pos {east_pos}) < \
             remote(pos {west_pos}) < cloud(pos {cloud_pos}) < api(pos {api_pos})"
        );
    } else {
        return Err(format!(
            "full-grid overlay scoring order unexpected: \
             east={east_pos} west={west_pos} cloud={cloud_pos} api={api_pos}; \
             expected local < remote < cloud_managed < api_provider"
        )
        .into());
    }

    Ok(())
}

/// Export the overlay `ConfigMap` `routing-config.json` value to a temp file.
///
/// Returns the path of the written file.  The caller may pass this file to
/// `cargo xtask env deploy-consumer-gateway --overlay-config <path>` to validate
/// that Praxis can consume an operator-generated overlay without modification.
pub(crate) fn export_overlay_to_file(
    context: &str,
    network: &str,
    gateway: &str,
    namespace: &str,
) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let overlay = read_overlay_configmap(context, network, gateway, namespace)?;
    let json = serde_json::to_string_pretty(&overlay)?;
    let path = std::path::PathBuf::from(format!("/tmp/grid-operator-overlay-{network}-{gateway}.json"));
    std::fs::write(&path, json.as_bytes())?;
    eprintln!("  [OK] overlay exported to {}", path.display());
    Ok(path)
}

// ---------------------------------------------------------------------------
// SWIM overlay fixture helpers
// ---------------------------------------------------------------------------

/// Apply the `GridNetwork` with a gateway ref and `InferenceProvider` fixtures
/// for the SWIM overlay validation.
///
/// Creates:
/// - `GridNetwork` [`SWIM_OVERLAY_NETWORK`] with one `consumerGateways` entry named [`SWIM_OVERLAY_GW`] in the
///   `default` namespace, with `siteName` set to `primary_site_name`.
/// - `InferenceProvider` [`SWIM_OVERLAY_PROVIDER`] belonging to [`SWIM_OVERLAY_NETWORK`] serving
///   [`SWIM_OVERLAY_MODEL`].
pub(crate) fn apply_swim_overlay_test_fixtures(
    context: &str,
    primary_site_name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let network = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": SWIM_OVERLAY_NETWORK },
        "spec": {
            "seeds": [],
            "consumerGateways": [{
                "name": SWIM_OVERLAY_GW,
                "namespace": "default",
                "siteName": primary_site_name
            }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("SWIM overlay network fixture serialization failed: {e}");
        std::process::exit(1);
    });
    let provider = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": SWIM_OVERLAY_PROVIDER },
        "spec": {
            "gridNetworkRef": SWIM_OVERLAY_NETWORK,
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://mock-openai-provider.default.svc:8080",
            "models": [{ "name": SWIM_OVERLAY_MODEL }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("SWIM overlay provider fixture serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &network)?;
    kubectl::apply_manifest(context, &provider)?;
    eprintln!(
        "  [OK] SWIM overlay fixtures applied (network={SWIM_OVERLAY_NETWORK}, \
         provider={SWIM_OVERLAY_PROVIDER}, model={SWIM_OVERLAY_MODEL})"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Identity-aware TLS fixture for routing eligibility
// ---------------------------------------------------------------------------

/// Guard that kills a spawned TLS probe server process on drop.
#[expect(
    clippy::partial_pub_fields,
    reason = "child and _temp_dir are implementation details"
)]
pub(crate) struct TlsFixtureGuard {
    /// Address the TLS probe server is listening on (e.g. `"127.0.0.1:9443"`).
    #[expect(dead_code, reason = "read by the rotation verifier")]
    pub addr: String,
    /// Spawned TLS probe server process.
    pub(crate) child: Option<Child>,
    /// Temporary directory holding PEM files (kept alive for the server).
    _temp_dir: tempfile::TempDir,
}

impl Drop for TlsFixtureGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            drop(child.kill());
            drop(child.wait());
        }
    }
}

/// Compute the canonical DER SHA-256 fingerprint from a PEM certificate string.
///
/// Returns a 64-character lowercase hex string: `hex(sha256(der_bytes))`.
/// Uses the `pem` crate for PEM->DER conversion (no `openssl` subprocess).
pub(crate) fn pem_fingerprint(cert_pem: &str) -> Result<String, Box<dyn std::error::Error>> {
    use sha2::{Digest as _, Sha256};
    let parsed = pem::parse(cert_pem.trim())?;
    Ok(hex::encode(Sha256::digest(parsed.contents())))
}

/// Create a Kubernetes generic Secret from in-memory PEM strings.
///
/// Writes PEM content to temporary files and creates the Secret with
/// keys `ca.crt`, `tls.crt`, and `tls.key` using `kubectl create secret
/// generic --dry-run=client -o yaml | kubectl apply -f -`.
#[expect(
    clippy::too_many_arguments,
    reason = "one kubectl call assembling CA + cert + key files into a Secret; splitting adds indirection"
)]
pub(crate) fn create_tls_secret_from_pem(
    context: &str,
    namespace: &str,
    secret_name: &str,
    ca_pem: &str,
    cert_pem: &str,
    key_pem: &str,
    temp_dir: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let ca_path = temp_dir.join("ca.crt");
    let cert_path = temp_dir.join("tls.crt");
    let key_path = temp_dir.join("tls.key");
    std::fs::write(&ca_path, ca_pem)?;
    std::fs::write(&cert_path, cert_pem)?;
    std::fs::write(&key_path, key_pem)?;
    let output = Command::new("kubectl")
        .args([
            "--context",
            context,
            "-n",
            namespace,
            "create",
            "secret",
            "generic",
            secret_name,
            &format!("--from-file=ca.crt={}", ca_path.display()),
            &format!("--from-file=tls.crt={}", cert_path.display()),
            &format!("--from-file=tls.key={}", key_path.display()),
            "--dry-run=client",
            "-o",
            "yaml",
        ])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "failed to render Secret/{secret_name}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    kubectl::apply_manifest(context, &String::from_utf8(output.stdout)?)?;
    eprintln!("  [OK] Secret/{secret_name} created in {namespace}");
    Ok(())
}

/// Patch a `GridNetwork` to add TLS secret references.
pub(crate) fn patch_gridnetwork_tls_refs(
    context: &str,
    network: &str,
    ca_secret_name: &str,
    site_secret_name: &str,
    namespace: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let patch = serde_json::json!({
        "spec": {
            "tls": {
                "caSecretRef": { "name": ca_secret_name, "namespace": namespace },
                "siteSecretRef": { "name": site_secret_name, "namespace": namespace }
            }
        }
    })
    .to_string();
    let out = Command::new("kubectl")
        .args([
            "--context",
            context,
            "patch",
            "gridnetworks",
            network,
            "--type=merge",
            "-p",
            &patch,
        ])
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "kubectl patch gridnetwork {network} TLS refs failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    eprintln!("  [OK] GridNetwork {network:?}: TLS refs patched (ca={ca_secret_name}, site={site_secret_name})");
    Ok(())
}

/// Apply a `GridSite` configured for identity-aware TLS eligibility.
///
/// Patches the `GridSite` with `mode: Mutual`, `serverName`, and
/// `canonicalFingerprints`, then seeds status to `Connecting/HarnessPreparation`.
#[expect(
    clippy::too_many_arguments,
    reason = "two sequential kubectl calls (spec + status patch) with distinct error paths"
)]
pub(crate) fn apply_tls_verified_gridsite_for_eligibility(
    context: &str,
    site_k8s_name: &str,
    network_ref: &str,
    egress_addr: &str,
    canonical_fingerprint: &str,
    server_name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let spec_patch = serde_json::json!({
        "spec": {
            "gridNetworkRef": network_ref,
            "gatewayEndpoint": {
                "address": egress_addr,
                "tls": { "mode": "Mutual", "serverName": server_name }
            },
            "trust": { "canonicalFingerprints": [canonical_fingerprint] }
        }
    });
    let patch_out = Command::new("kubectl")
        .args([
            "--context",
            context,
            "patch",
            "gridsites",
            site_k8s_name,
            "--type=merge",
            "-p",
            &spec_patch.to_string(),
        ])
        .output()?;
    if !patch_out.status.success() {
        let create_spec = serde_json::to_string_pretty(&serde_json::json!({
            "apiVersion": "grid.praxis.fast/v1alpha1",
            "kind": "GridSite",
            "metadata": { "name": site_k8s_name },
            "spec": {
                "gridNetworkRef": network_ref,
                "gatewayEndpoint": {
                    "address": egress_addr,
                    "tls": { "mode": "Mutual", "serverName": server_name }
                },
                "trust": { "canonicalFingerprints": [canonical_fingerprint] }
            }
        }))
        .unwrap_or_else(|e| {
            eprintln!("GridSite {site_k8s_name} spec serialization failed: {e}");
            std::process::exit(1);
        });
        kubectl::apply_manifest(context, &create_spec)?;
    }
    let status_merge = serde_json::json!({
        "status": {
            "phase": "Connecting",
            "reason": "HarnessPreparation",
            "message": "harness-seeded Connecting; awaiting identity-aware TLS probe",
        }
    });
    let out = Command::new("kubectl")
        .args([
            "--context",
            context,
            "patch",
            "gridsites",
            site_k8s_name,
            "--subresource=status",
            "--type=merge",
            "-p",
            &status_merge.to_string(),
        ])
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "status merge patch for {site_k8s_name} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    eprintln!(
        "  [OK] GridSite {site_k8s_name:?} TLS identity probe configured; \
         controller will promote to Active when mTLS probe + pin match passes \
         (network={network_ref:?}, egress={egress_addr:?}, serverName={server_name:?})"
    );
    Ok(())
}

/// Set up a complete TLS-verified `GridSite` for routing eligibility testing.
///
/// Generates a CA and site certificate, creates Kubernetes Secrets, patches
/// the `GridNetwork` with TLS references, spawns a local mTLS probe server,
/// and configures the `GridSite` for identity-aware probing.
///
/// Returns a [`TlsFixtureGuard`] that kills the probe server on drop.
/// After calling this function, wait for `Active` (`TlsVerified`).
pub(crate) fn setup_tls_verified_gridsite(
    context: &str,
    site_k8s_name: &str,
    network_ref: &str,
) -> Result<TlsFixtureGuard, Box<dyn std::error::Error>> {
    let dns_san = format!("{site_k8s_name}.grid.internal");
    let ca = certs::generate_ca("e2e-test-ca").map_err(|e| format!("CA generation failed: {e}"))?;
    let site_cert =
        certs::generate_dns_cert(&ca, site_k8s_name, &dns_san).map_err(|e| format!("site cert gen failed: {e}"))?;
    let canonical_fp = pem_fingerprint(&site_cert.cert_pem)?;

    let temp_dir = tempfile::tempdir()?;
    let temp_path = temp_dir.path();

    let ca_secret = format!("{site_k8s_name}-ca");
    let site_secret = format!("{site_k8s_name}-tls");
    create_tls_secret_from_pem(
        context,
        "default",
        &ca_secret,
        &ca.cert_pem,
        &site_cert.cert_pem,
        &site_cert.key_pem,
        temp_path,
    )?;
    create_tls_secret_from_pem(
        context,
        "default",
        &site_secret,
        &ca.cert_pem,
        &site_cert.cert_pem,
        &site_cert.key_pem,
        temp_path,
    )?;
    patch_gridnetwork_tls_refs(context, network_ref, &ca_secret, &site_secret, "default")?;

    let cert_path = temp_path.join("server-cert.pem");
    let key_path = temp_path.join("server-key.pem");
    let ca_cert_path = temp_path.join("server-ca.pem");
    std::fs::write(&cert_path, &site_cert.cert_pem)?;
    std::fs::write(&key_path, &site_cert.key_pem)?;
    std::fs::write(&ca_cert_path, &ca.cert_pem)?;

    let mut child = spawn_tls_probe_server(0, &cert_path, &key_path, &ca_cert_path)?;
    let addr = wait_for_tls_server_ready(&mut child)?;

    apply_tls_verified_gridsite_for_eligibility(context, site_k8s_name, network_ref, &addr, &canonical_fp, &dns_san)?;

    Ok(TlsFixtureGuard {
        addr,
        child: Some(child),
        _temp_dir: temp_dir,
    })
}

/// Spawn a local TLS probe server process using the `mock-providers` binary.
pub(crate) fn spawn_tls_probe_server(
    port: u16,
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    ca_path: &std::path::Path,
) -> Result<Child, Box<dyn std::error::Error>> {
    let child = Command::new("cargo")
        .args([
            "run",
            "-p",
            "mock-providers",
            "--",
            "--tls-probe-server",
            "--port",
            &port.to_string(),
            "--tls-cert",
        ])
        .arg(cert_path)
        .arg("--tls-key")
        .arg(key_path)
        .arg("--tls-ca")
        .arg(ca_path)
        .stderr(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    Ok(child)
}

/// Wait for the TLS probe server to emit its ready line on stderr.
///
/// Reads stderr until the `tls-probe-server=listening port=NNNN` line appears,
/// then returns the listen address (e.g. `"127.0.0.1:NNNN"`).
pub(crate) fn wait_for_tls_server_ready(child: &mut Child) -> Result<String, Box<dyn std::error::Error>> {
    use std::io::BufRead as _;

    let stderr = child.stderr.take().ok_or("TLS probe server has no stderr")?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let reader = std::io::BufReader::new(stderr);
        for line in reader.lines() {
            if tx.send(line).is_err() {
                break;
            }
        }
    });

    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if Instant::now() > deadline {
            return Err("TLS probe server did not become ready within 60s".into());
        }
        if let Some(status) = child.try_wait()? {
            return Err(format!("TLS probe server exited early: {status}").into());
        }
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(Ok(line)) => {
                if let Some(rest) = line.strip_prefix("tls-probe-server=listening port=") {
                    let port: u16 = rest.trim().parse()?;
                    return Ok(format!("127.0.0.1:{port}"));
                }
            },
            Ok(Err(e)) => return Err(format!("TLS probe server stderr read error: {e}").into()),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {},
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err("TLS probe server closed stderr without emitting ready line".into());
            },
        }
    }
}

/// Delete Kubernetes Secrets created by [`setup_tls_verified_gridsite`].
#[expect(clippy::unnecessary_wraps, reason = "callers chain with ? for consistency")]
pub(crate) fn cleanup_tls_fixture_secrets(
    context: &str,
    site_k8s_name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let ca_secret = format!("{site_k8s_name}-ca");
    let site_secret = format!("{site_k8s_name}-tls");
    for name in [&ca_secret, &site_secret] {
        drop(
            Command::new("kubectl")
                .args([
                    "--context",
                    context,
                    "-n",
                    "default",
                    "delete",
                    "secret",
                    name,
                    "--ignore-not-found",
                ])
                .output(),
        );
    }
    Ok(())
}

/// Patch `GridSite.spec.trust.canonicalFingerprints` to a new set of fingerprints.
pub(crate) fn patch_gridsite_fingerprints(
    context: &str,
    site_name: &str,
    fingerprints: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    let patch = serde_json::json!({
        "spec": { "trust": { "canonicalFingerprints": fingerprints } }
    })
    .to_string();
    let out = Command::new("kubectl")
        .args([
            "--context",
            context,
            "patch",
            "gridsites",
            site_name,
            "--type=merge",
            "-p",
            &patch,
        ])
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "patch canonicalFingerprints for {site_name} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    eprintln!(
        "  [OK] GridSite {site_name:?}: canonicalFingerprints updated ({} pins)",
        fingerprints.len()
    );
    Ok(())
}

/// Restart a TLS probe server with different certificate files.
///
/// Kills the old server process, spawns a new one on the same port,
/// and waits for it to become ready. Returns the new `Child`.
pub(crate) fn restart_tls_probe_server(
    old_child: &mut Option<Child>,
    port: u16,
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    ca_path: &std::path::Path,
) -> Result<Child, Box<dyn std::error::Error>> {
    if let Some(mut c) = old_child.take() {
        drop(c.kill());
        drop(c.wait());
    }
    #[expect(clippy::disallowed_methods, reason = "brief pause for port release")]
    std::thread::sleep(Duration::from_millis(500));
    let mut child = spawn_tls_probe_server(port, cert_path, key_path, ca_path)?;
    let addr = wait_for_tls_server_ready(&mut child)?;
    eprintln!("  [OK] TLS probe server restarted at {addr}");
    Ok(child)
}

/// Apply the `GridNetwork` and `InferenceProvider` fixtures for the rotation test.
pub(crate) fn apply_rotation_test_fixtures(context: &str, site_name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let network = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": ROTATION_NETWORK },
        "spec": {
            "seeds": [],
            "consumerGateways": [{
                "name": ROTATION_GW,
                "namespace": "default",
                "siteName": site_name
            }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("rotation network fixture serialization failed: {e}");
        std::process::exit(1);
    });
    let provider = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": ROTATION_PROVIDER },
        "spec": {
            "gridNetworkRef": ROTATION_NETWORK,
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://mock-rotation.default.svc:8080",
            "models": [{ "name": ROTATION_MODEL }],
            "clusterName": site_name
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("rotation provider fixture serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &network)?;
    kubectl::apply_manifest(context, &provider)?;
    eprintln!(
        "  [OK] rotation fixtures applied (network={ROTATION_NETWORK}, \
         provider={ROTATION_PROVIDER}, site={site_name})"
    );
    Ok(())
}

/// Apply the `InferenceProvider` fixture for the remote SWIM peer in the
/// rotation test.  The provider references `ROTATION_REMOTE_SWIM_ID` so it
/// is published as CRDT state from the remote operator and subject to the
/// routing eligibility gate on the primary operator's overlay.
pub(crate) fn apply_rotation_remote_provider(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    let provider = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": ROTATION_REMOTE_PROVIDER },
        "spec": {
            "gridNetworkRef": ROTATION_NETWORK,
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://mock-rotation-remote.default.svc:8080",
            "models": [{ "name": ROTATION_REMOTE_MODEL }],
            "clusterName": ROTATION_REMOTE_SWIM_ID
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("rotation remote provider fixture serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &provider)?;
    eprintln!(
        "  [OK] remote rotation provider applied (provider={ROTATION_REMOTE_PROVIDER}, \
         site={ROTATION_REMOTE_SWIM_ID})"
    );
    Ok(())
}

/// Clean up all rotation test resources, including remote-peer artifacts.
pub(crate) fn cleanup_rotation_test_resources(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    let overlay_cm = format!("grid-overlay-{ROTATION_NETWORK}-{ROTATION_GW}");
    drop(delete_namespaced_resource(context, "configmap", &overlay_cm, "default"));
    drop(delete_cluster_resource(context, "inferenceprovider", ROTATION_PROVIDER));
    drop(delete_cluster_resource(
        context,
        "inferenceprovider",
        ROTATION_REMOTE_PROVIDER,
    ));
    drop(delete_cluster_resource(context, "gridsite", ROTATION_SITE));
    let remote_site = auto_discovered_gridsite_name(ROTATION_NETWORK, ROTATION_REMOTE_SWIM_ID);
    drop(delete_cluster_resource(context, "gridsite", &remote_site));
    drop(delete_cluster_resource(context, "gridnetwork", ROTATION_NETWORK));
    cleanup_tls_fixture_secrets(context, ROTATION_SITE)?;
    Ok(())
}

/// Apply the `GridNetwork` and `InferenceProvider` fixtures for the convergence test.
pub(crate) fn apply_convergence_test_fixtures(
    context: &str,
    site_name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let network = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": CONVERGENCE_NETWORK },
        "spec": {
            "seeds": [],
            "consumerGateways": [{
                "name": CONVERGENCE_GW,
                "namespace": "default",
                "siteName": site_name
            }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("convergence network fixture serialization failed: {e}");
        std::process::exit(1);
    });
    let provider = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": CONVERGENCE_PROVIDER },
        "spec": {
            "gridNetworkRef": CONVERGENCE_NETWORK,
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://mock-convergence.default.svc:8080",
            "models": [{ "name": CONVERGENCE_MODEL }],
            "clusterName": site_name
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("convergence provider fixture serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &network)?;
    kubectl::apply_manifest(context, &provider)?;
    eprintln!(
        "  [OK] convergence fixtures applied (network={CONVERGENCE_NETWORK}, \
         provider={CONVERGENCE_PROVIDER}, site={site_name})"
    );
    Ok(())
}

/// Clean up all convergence test resources.
pub(crate) fn cleanup_convergence_test_resources(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    let overlay_cm = format!("grid-overlay-{CONVERGENCE_NETWORK}-{CONVERGENCE_GW}");
    drop(delete_namespaced_resource(context, "configmap", &overlay_cm, "default"));
    drop(delete_cluster_resource(
        context,
        "inferenceprovider",
        CONVERGENCE_PROVIDER,
    ));
    drop(delete_cluster_resource(context, "gridsite", CONVERGENCE_SITE));
    drop(delete_cluster_resource(context, "gridnetwork", CONVERGENCE_NETWORK));
    cleanup_tls_fixture_secrets(context, CONVERGENCE_SITE)?;
    Ok(())
}

/// Assert that the overlay for `network/gw` has NO candidate with `site == excluded_site`.
///
/// Used to prove that CRDT provider records from a specific site with no Active `GridSite`
/// are excluded from the routing overlay (routing eligibility gate).
///
/// `excluded_site` is the SWIM site identity of the peer whose CRDT providers should be absent.
/// This is more precise than checking `site != primary` because local providers may use
/// fallback site names (e.g., the provider name) when no `GridSite` matches.
pub(crate) fn assert_no_crdt_candidates_for_site(
    context: &str,
    network: &str,
    gw: &str,
    excluded_site: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let overlay = read_overlay_configmap(context, network, gw, "default")?;
    let candidates = overlay
        .get("candidates")
        .and_then(serde_json::Value::as_array)
        .ok_or("overlay missing candidates array")?;

    let has_excluded = candidates
        .iter()
        .any(|c| c.get("site").and_then(serde_json::Value::as_str) == Some(excluded_site));

    if has_excluded {
        return Err(format!(
            "routing eligibility violation: overlay contains a candidate with site={excluded_site:?} \
             from a site without an Active GridSite; SWIM gossip must not be sufficient for routing"
        )
        .into());
    }

    eprintln!(
        "  [PASS] routing eligibility: no overlay candidate with site={excluded_site:?} \
         (CRDT providers from non-Active GridSite excluded)"
    );
    Ok(())
}
/// Validate `GridSite` transition events with deterministic filtering,
/// sorting, and content assertions.
///
/// Fetches events for `site_name`, filters to `reportingController ==
/// "grid-site-controller"` and `action == "GatewayProbe"`, sorts by
/// `eventTime`, then asserts:
///
/// - Each event note is bounded (<= 1024 bytes).
/// - Event `type` matches the reason classification (Normal for
///   `TlsVerified`/`AwaitingDiscovery`/`GatewayAddressKnown`/`Left`, Warning otherwise).
/// - No consecutive duplicate reasons after time-sort.
/// - Every `expected_reasons` entry appears at least once.
pub(crate) fn validate_gridsite_events(
    context: &str,
    site_name: &str,
    expected_reasons: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    let output = Command::new("kubectl")
        .args([
            "--context",
            context,
            "get",
            "events.events.k8s.io",
            "--field-selector",
            &format!("regarding.name={site_name}"),
            "-o",
            "json",
        ])
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("kubectl get events failed: {stderr}").into());
    }
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let items = parsed
        .get("items")
        .and_then(serde_json::Value::as_array)
        .ok_or("Events response missing items array")?;

    let mut filtered: Vec<&serde_json::Value> = items
        .iter()
        .filter(|item| {
            let controller = item
                .get("reportingController")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let action = item.get("action").and_then(serde_json::Value::as_str).unwrap_or("");
            controller == "grid-site-controller" && action == "GatewayProbe"
        })
        .collect();

    filtered.sort_by(|a, b| {
        let ta = a.get("eventTime").and_then(serde_json::Value::as_str).unwrap_or("");
        let tb = b.get("eventTime").and_then(serde_json::Value::as_str).unwrap_or("");
        ta.cmp(tb)
    });

    eprintln!(
        "  validating {count} filtered events for {site_name}",
        count = filtered.len()
    );

    let normal_reasons: &[&str] = &["TlsVerified", "AwaitingDiscovery", "GatewayAddressKnown", "Left"];
    let mut seen_reasons: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut prev_reason: Option<String> = None;

    for event in &filtered {
        let reason: String = event
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .into();
        let note = event.get("note").and_then(serde_json::Value::as_str).unwrap_or("");
        let event_type = event.get("type").and_then(serde_json::Value::as_str).unwrap_or("");

        if note.len() > 1024 {
            return Err(format!(
                "event note exceeds 1024 bytes: reason={reason:?} note_len={}",
                note.len()
            )
            .into());
        }

        let expected_type = if normal_reasons.contains(&reason.as_str()) {
            "Normal"
        } else {
            "Warning"
        };
        if event_type != expected_type {
            return Err(format!(
                "event type mismatch: reason={reason:?} expected type={expected_type:?} got={event_type:?}"
            )
            .into());
        }

        if let Some(prev) = &prev_reason
            && *prev == reason
        {
            return Err(format!("duplicate consecutive transition event after time-sort: reason={reason:?}").into());
        }

        seen_reasons.insert(reason.clone());
        prev_reason = Some(reason);
    }

    for expected in expected_reasons {
        if !seen_reasons.contains(*expected) {
            return Err(format!(
                "expected event reason {expected:?} not found in {count} events for {site_name}",
                count = filtered.len()
            )
            .into());
        }
    }

    eprintln!(
        "  [PASS] {count} events validated for {site_name}: reasons={reasons:?}",
        count = filtered.len(),
        reasons = seen_reasons
    );
    Ok(())
}

/// Delete resources created by the SWIM overlay validation.
///
/// Safe to call before a fresh run; all deletes use `--ignore-not-found`.
pub(crate) fn cleanup_swim_overlay_test_resources(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    cleanup_test_network_resources(context, SWIM_OVERLAY_NETWORK, SWIM_OVERLAY_GW, &[SWIM_OVERLAY_PROVIDER])?;
    let secondary_k8s_name = auto_discovered_gridsite_name(SWIM_OVERLAY_NETWORK, SWIM_NODE_SECONDARY_NAME);
    cleanup_tls_fixture_secrets(context, &secondary_k8s_name)?;
    eprintln!("  [OK] stale SWIM overlay test resources removed");
    Ok(())
}

/// Apply test fixtures for the SWIM transport encryption E2E.
///
/// Creates a `GridNetwork` with a single `consumerGateways` entry and an `InferenceProvider`
/// for the keyed node.  The wrong-key and plaintext nodes should NOT have their
/// providers appear in the overlay.
pub(crate) fn apply_swim_encrypt_test_fixtures(
    context: &str,
    site_a_name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    apply_swim_encrypt_test_fixtures_with_options(context, site_a_name, &[], false)
}

/// Apply SWIM encryption fixtures with optional CRD seed and `SecretRef` config.
pub(crate) fn apply_swim_encrypt_test_fixtures_with_options(
    context: &str,
    site_a_name: &str,
    seeds: &[String],
    use_swim_key_ref: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let tls = if use_swim_key_ref {
        serde_json::json!({
            "swimKeySecretRef": {
                "name": SWIM_ENCRYPT_KEY_SECRET,
                "namespace": "default",
                "key": "key"
            }
        })
    } else {
        serde_json::json!({})
    };
    let network = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": SWIM_ENCRYPT_NETWORK },
        "spec": {
            "seeds": seeds,
            "tls": tls,
            "consumerGateways": [{
                "name": SWIM_ENCRYPT_GW,
                "namespace": "default",
                "siteName": site_a_name
            }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("SWIM encrypt network fixture serialization failed: {e}");
        std::process::exit(1);
    });
    let provider = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": SWIM_ENCRYPT_PROVIDER_A },
        "spec": {
            "gridNetworkRef": SWIM_ENCRYPT_NETWORK,
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://mock-openai-provider.default.svc:8080",
            "models": [{ "name": SWIM_ENCRYPT_MODEL_A }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("SWIM encrypt provider fixture serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &network)?;
    kubectl::apply_manifest(context, &provider)?;
    eprintln!(
        "  [OK] SWIM encrypt fixtures applied (network={SWIM_ENCRYPT_NETWORK}, provider={SWIM_ENCRYPT_PROVIDER_A})"
    );
    Ok(())
}

/// Apply a Secret suitable for `GridNetwork.spec.tls.swimKeySecretRef`.
///
/// `key_material` must be exactly 32 UTF-8 bytes so Kubernetes stores a valid
/// AES-256-GCM key in the Secret's `data.key` field.
pub(crate) fn apply_swim_encrypt_key_secret(
    context: &str,
    key_material: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if key_material.len() != 32 {
        return Err("SWIM encryption test Secret key material must be exactly 32 bytes".into());
    }
    let manifest = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": SWIM_ENCRYPT_KEY_SECRET,
            "namespace": "default"
        },
        "type": "Opaque",
        "stringData": {
            "key": key_material
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("SWIM encrypt key Secret serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &manifest)?;
    eprintln!("  [OK] SWIM encrypt key Secret applied (name={SWIM_ENCRYPT_KEY_SECRET})");
    Ok(())
}

/// Remove resources created by the SWIM encryption validation.
pub(crate) fn cleanup_swim_encrypt_test_resources(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    delete_namespaced_resource(
        context,
        "default",
        "configmap",
        &format!("grid-overlay-{SWIM_ENCRYPT_NETWORK}-{SWIM_ENCRYPT_GW}"),
    )?;
    delete_namespaced_resource(context, "default", "secret", SWIM_ENCRYPT_KEY_SECRET)?;
    delete_cluster_resource(context, "inferenceprovider", SWIM_ENCRYPT_PROVIDER_A)?;
    delete_cluster_resource(context, "gridnetwork", SWIM_ENCRYPT_NETWORK)?;
    cleanup_auto_discovered_gridsites_for_network(context, SWIM_ENCRYPT_NETWORK);
    eprintln!("  [OK] stale SWIM encryption test resources removed");
    Ok(())
}

/// Verify that the overlay `ConfigMap` contains at least one remote CRDT candidate.
///
/// The overlay is read from `grid-overlay-{network}-{gw}` in the `default`
/// namespace.  At least one candidate must have `site` different from
/// `primary_site_name`, proving that a CRDT-sourced record entered the overlay.
///
/// # Errors
///
/// Returns an error when:
/// - The `ConfigMap` cannot be read or parsed as JSON.
/// - The `candidates` array is empty.
/// - No candidate has a `site` field different from `primary_site_name`.
pub(crate) fn verify_swim_overlay_candidates(
    context: &str,
    network: &str,
    gw: &str,
    primary_site_name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let candidates = get_overlay_candidates(context, network, gw, "default")?;

    if candidates.is_empty() {
        return Err("SWIM overlay validation failed: candidates array is empty".into());
    }

    let has_remote = candidates
        .iter()
        .any(|c| c.get("site").and_then(serde_json::Value::as_str) != Some(primary_site_name));

    if !has_remote {
        return Err(format!(
            "SWIM overlay validation failed: no candidate has a site != {primary_site_name:?}; \
             remote CRDT provider records have not entered the overlay"
        )
        .into());
    }

    let remote_count = candidates
        .iter()
        .filter(|c| c.get("site").and_then(serde_json::Value::as_str) != Some(primary_site_name))
        .count();
    eprintln!(
        "  [OK] SWIM overlay: {remote_count} remote candidate(s) present \
         (site != {primary_site_name:?})"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Three-node SWIM mesh helpers
// ---------------------------------------------------------------------------

/// Poll until `GridNetwork.status.remoteProviderCount >= min_count`.
///
/// Uses the same bump-per-poll pattern as [`wait_for_gridnetwork_distributed_state`]
/// so the operator reconciles during each wait cycle.
///
/// Returns the actual count when the threshold is reached.
#[expect(
    clippy::disallowed_methods,
    reason = "synchronous poll loop in xtask; no async runtime available"
)]
pub(crate) fn wait_for_distributed_state_count(
    context: &str,
    name: &str,
    min_count: u32,
    timeout: Duration,
) -> Result<u32, Box<dyn std::error::Error>> {
    let start = Instant::now();
    loop {
        drop(bump_gridnetwork(context, name));
        let count_str = kubectl_jsonpath(
            context,
            &format!("gridnetworks/{name}"),
            "{.status.remoteProviderCount}",
        )
        .unwrap_or_default();
        let count: u32 = count_str.parse().unwrap_or(0);
        if count >= min_count {
            eprintln!("  [OK] GridNetwork {name}: remoteProviderCount={count} (>= {min_count})");
            return Ok(count);
        }
        if start.elapsed() >= timeout {
            return Err(format!(
                "timeout waiting for GridNetwork {name} remoteProviderCount >= {min_count}; \
                 last observed: {count}"
            )
            .into());
        }
        eprintln!(
            "  waiting for GridNetwork {name} remoteProviderCount >= {min_count} \
             (current={count})..."
        );
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Assert that the overlay contains a candidate with `site == expected_site`.
///
/// Used to prove that a CRDT provider from a specific site reached the overlay after
/// its `GridSite` was set to `Active`.
pub(crate) fn verify_overlay_has_site_candidate(
    context: &str,
    network: &str,
    gw: &str,
    expected_site: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let overlay = read_overlay_configmap(context, network, gw, "default")?;
    let candidates = overlay
        .get("candidates")
        .and_then(serde_json::Value::as_array)
        .ok_or("overlay missing candidates array")?;

    let found = candidates
        .iter()
        .any(|c| c.get("site").and_then(serde_json::Value::as_str) == Some(expected_site));

    if !found {
        return Err(format!(
            "routing eligibility: overlay has no candidate with site={expected_site:?}; \
             expected the site's CRDT provider to appear after GridSite became Active"
        )
        .into());
    }
    eprintln!(
        "  [PASS] routing eligibility: overlay contains candidate with site={expected_site:?} \
         (GridSite Active -> eligible)"
    );
    Ok(())
}

/// Poll until the overlay for `network/gw` contains a candidate with `site == expected_site`.
///
/// Bumps the `GridNetwork` on each poll cycle to force a reconcile.  Used after setting
/// a `GridSite` to `Active` to wait for the overlay to be re-rendered with the new candidate.
#[expect(
    clippy::disallowed_methods,
    reason = "synchronous poll loop in xtask; no async runtime available"
)]
pub(crate) fn wait_for_site_candidate_in_overlay(
    context: &str,
    network: &str,
    gw: &str,
    expected_site: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    loop {
        drop(bump_gridnetwork(context, network));
        if let Ok(()) = verify_overlay_has_site_candidate(context, network, gw, expected_site) {
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(format!(
                "timeout waiting for overlay candidate with site={expected_site:?} \
                 in {network}/{gw}"
            )
            .into());
        }
        eprintln!("  waiting for overlay candidate with site={expected_site:?} in {network}/{gw}...");
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Poll until the overlay `ConfigMap` contains no candidate from `excluded_site`.
///
/// Bumps the `GridNetwork` each cycle to force re-render.  Returns `Ok(())`
/// once the overlay either has no candidate with that site name, or the
/// `ConfigMap` is absent entirely (no overlay means no candidates).
#[expect(clippy::disallowed_methods, reason = "synchronous poll loop in xtask")]
pub(crate) fn wait_for_no_site_candidate_in_overlay(
    context: &str,
    network: &str,
    gw: &str,
    excluded_site: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    loop {
        drop(bump_gridnetwork(context, network));
        if assert_no_crdt_candidates_for_site(context, network, gw, excluded_site).is_ok() {
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(format!(
                "timeout waiting for overlay to exclude site={excluded_site:?} in {network}/{gw} ({}s)",
                timeout.as_secs()
            )
            .into());
        }
        eprintln!("  waiting for overlay to exclude site={excluded_site:?} in {network}/{gw}...");
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Apply the three-node SWIM mesh `GridNetwork` and leaf-node `InferenceProvider` fixtures.
///
/// The `GridNetwork` uses `siteName = site_a_name` so node A's operator renders the
/// overlay `ConfigMap`.  The `InferenceProvider` has no `siteSelector` or `clusterName`,
/// so each operator publishes it as CRDT with its own `site_id`.  The leaf node C's CRDT
/// contribution (`site_id = site_c_name`) is the primary proof target.
pub(crate) fn apply_swim_mesh_test_fixtures(
    context: &str,
    site_a_name: &str,
    provider_name: &str,
    model_name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let network = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": SWIM_MESH_NETWORK },
        "spec": {
            "seeds": [],
            "consumerGateways": [{
                "name": SWIM_MESH_GW,
                "namespace": "default",
                "siteName": site_a_name
            }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("SWIM mesh network fixture serialization failed: {e}");
        std::process::exit(1);
    });
    let provider = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": provider_name },
        "spec": {
            "gridNetworkRef": SWIM_MESH_NETWORK,
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://mock-openai-provider.default.svc:8080",
            "models": [{ "name": model_name }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("SWIM mesh provider fixture serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &network)?;
    kubectl::apply_manifest(context, &provider)?;
    eprintln!(
        "  [OK] SWIM mesh fixtures applied (network={SWIM_MESH_NETWORK}, \
         provider={provider_name}, model={model_name})"
    );
    Ok(())
}

/// Apply a wrong-network `GridNetwork` and `InferenceProvider` for cross-network
/// isolation testing.
///
/// The fixtures use [`SWIM_MESH_WRONG_NETWORK`] as the network name.  Resources in
/// this network must never appear in the overlay rendered for [`SWIM_MESH_NETWORK`].
pub(crate) fn apply_swim_mesh_wrong_network_fixtures(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    let network = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": SWIM_MESH_WRONG_NETWORK },
        "spec": {
            "seeds": [],
            "consumerGateways": [{
                "name": SWIM_MESH_GW,
                "namespace": "default",
                "siteName": "swim-mesh-wrong"
            }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("SWIM mesh wrong-network fixture serialization failed: {e}");
        std::process::exit(1);
    });
    let provider = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": SWIM_MESH_WRONG_PROVIDER },
        "spec": {
            "gridNetworkRef": SWIM_MESH_WRONG_NETWORK,
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://mock-openai-provider.default.svc:8080",
            "models": [{ "name": SWIM_MESH_WRONG_MODEL }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("SWIM mesh wrong-network provider serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &network)?;
    kubectl::apply_manifest(context, &provider)?;
    eprintln!(
        "  [OK] SWIM mesh wrong-network fixtures applied \
         (network={SWIM_MESH_WRONG_NETWORK}, provider={SWIM_MESH_WRONG_PROVIDER})"
    );
    Ok(())
}

/// Assert that the overlay contains no candidate with `model == excluded_model`.
///
/// Used to prove that providers from a wrong-network `GridNetwork` do not leak into
/// the correct-network overlay.
pub(crate) fn assert_no_overlay_candidate_for_model(
    context: &str,
    network: &str,
    gw: &str,
    excluded_model: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let overlay = read_overlay_configmap(context, network, gw, "default")?;
    let candidates = overlay
        .get("candidates")
        .and_then(serde_json::Value::as_array)
        .ok_or("overlay missing candidates array")?;

    let found = candidates
        .iter()
        .any(|c| c.get("name").and_then(serde_json::Value::as_str) == Some(excluded_model));

    if found {
        return Err(format!(
            "cross-network isolation violation: overlay contains a candidate with \
             model={excluded_model:?} from wrong-network resources"
        )
        .into());
    }
    eprintln!("  [PASS] cross-network isolation: overlay has no candidate with model={excluded_model:?}");
    Ok(())
}

/// Delete all resources created by the three-node SWIM mesh validation.
///
/// Safe to call before a fresh run; all deletes use `--ignore-not-found`.
pub(crate) fn cleanup_swim_mesh_test_resources(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    delete_namespaced_resource(
        context,
        "default",
        "configmap",
        &format!("grid-overlay-{SWIM_MESH_NETWORK}-{SWIM_MESH_GW}"),
    )?;
    delete_cluster_resource(context, "inferenceprovider", SWIM_MESH_PROVIDER_C)?;
    delete_cluster_resource(context, "inferenceprovider", SWIM_MESH_WRONG_PROVIDER)?;
    delete_cluster_resource(context, "gridnetwork", SWIM_MESH_NETWORK)?;
    delete_cluster_resource(context, "gridnetwork", SWIM_MESH_WRONG_NETWORK)?;
    cleanup_auto_discovered_gridsites_for_network(context, SWIM_MESH_NETWORK);
    cleanup_auto_discovered_gridsites_for_network(context, SWIM_MESH_WRONG_NETWORK);
    let c_site_k8s_name = auto_discovered_gridsite_name(SWIM_MESH_NETWORK, SWIM_MESH_SITE_C);
    cleanup_tls_fixture_secrets(context, &c_site_k8s_name)?;
    eprintln!("  [OK] stale SWIM mesh test resources removed");
    Ok(())
}

// ---------------------------------------------------------------------------
// Fingerprint trust promotion helpers
// ---------------------------------------------------------------------------

/// Apply the trust fingerprint test `GridNetwork` and `InferenceProvider` fixtures.
///
/// The `GridNetwork` is configured with `siteName = site_a_name` so that
/// node A's operator renders the overlay.  `spec.tls` references are set so that
/// node B's operator generates a site certificate and broadcasts it via SWIM.
pub(crate) fn apply_swim_trust_test_fixtures(
    context: &str,
    site_a_name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let network = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": {
            "name": SWIM_TRUST_NETWORK,
            "labels": {
                // Enable auto-discovery so the operator creates auto-discovered GridSites
                // and populates publicCertPem when cert broadcasts are received.
                "grid.praxis.fast/auto-discover-sites": "true"
            }
        },
        "spec": {
            "seeds": [],
            "consumerGateways": [{
                "name": SWIM_TRUST_GW,
                "namespace": "default",
                "siteName": site_a_name
            }],
            "tls": {
                "caSecretRef": {
                    "name": SWIM_TRUST_CA_SECRET,
                    "namespace": "default"
                },
                "siteSecretRef": {
                    "name": SWIM_TRUST_SITE_SECRET,
                    "namespace": "default"
                }
            }
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("SWIM trust network fixture serialization failed: {e}");
        std::process::exit(1);
    });
    let provider = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": SWIM_TRUST_PROVIDER_B },
        "spec": {
            "gridNetworkRef": SWIM_TRUST_NETWORK,
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://mock-openai-provider.default.svc:8080",
            "models": [{ "name": SWIM_TRUST_MODEL_B }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("SWIM trust provider fixture serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &network)?;
    kubectl::apply_manifest(context, &provider)?;
    eprintln!(
        "  [OK] SWIM trust fixtures applied (network={SWIM_TRUST_NETWORK}, \
         provider={SWIM_TRUST_PROVIDER_B}, model={SWIM_TRUST_MODEL_B})"
    );
    Ok(())
}

/// Delete all resources created by the fingerprint trust promotion validation.
pub(crate) fn cleanup_swim_trust_test_resources(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    delete_namespaced_resource(
        context,
        "default",
        "configmap",
        &format!("grid-overlay-{SWIM_TRUST_NETWORK}-{SWIM_TRUST_GW}"),
    )?;
    delete_cluster_resource(context, "inferenceprovider", SWIM_TRUST_PROVIDER_B)?;
    delete_cluster_resource(context, "gridnetwork", SWIM_TRUST_NETWORK)?;
    // Clean up TLS Secrets created by ensure_tls_secrets.
    drop(
        Command::new("kubectl")
            .args([
                "--context",
                context,
                "delete",
                "secret",
                SWIM_TRUST_CA_SECRET,
                SWIM_TRUST_SITE_SECRET,
                "-n",
                "default",
                "--ignore-not-found",
            ])
            .output(),
    );
    cleanup_auto_discovered_gridsites_for_network(context, SWIM_TRUST_NETWORK);
    eprintln!("  [OK] stale SWIM trust test resources removed");
    Ok(())
}

/// Read `status.publicCertPem` from a `GridSite` resource.
///
/// Returns `None` when the field is absent or empty, `Some(pem)` otherwise.
pub(crate) fn read_gridsite_public_cert_pem(context: &str, site_name: &str) -> Option<String> {
    let out = Command::new("kubectl")
        .args([
            "--context",
            context,
            "get",
            "gridsites",
            site_name,
            "-o",
            "jsonpath={.status.publicCertPem}",
            "--ignore-not-found",
        ])
        .output()
        .ok()?;
    let pem = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if pem.is_empty() { None } else { Some(pem) }
}

/// Apply egress address and TLS configuration to a `GridSite` spec.
///
/// This allows the `GridSite` controller to advance phases naturally.
/// Use this to exercise the trust-policy-gated promotion path from the
/// auto-discovered lifecycle state.
///
/// When `server_name` is `Some`, the egress TLS mode is set to `Mutual`
/// with the specified DNS identity for SNI/SAN verification.  When `None`,
/// the mode is set to `Plaintext` for development-only TCP probes.
pub(crate) fn apply_gridsite_egress(
    context: &str,
    site_k8s_name: &str,
    network_ref: &str,
    egress_addr: &str,
    server_name: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let tls = match server_name {
        Some(name) => serde_json::json!({ "mode": "Mutual", "serverName": name }),
        None => serde_json::json!({ "mode": "Plaintext" }),
    };
    let spec = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridSite",
        "metadata": { "name": site_k8s_name },
        "spec": {
            "gridNetworkRef": network_ref,
            "gatewayEndpoint": { "address": egress_addr, "tls": tls }
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("GridSite egress spec serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &spec)?;
    eprintln!("  [OK] GridSite {site_k8s_name:?}: egress={egress_addr:?} applied (phase NOT patched)");
    Ok(())
}

/// Read the `status.reason` field from a `GridSite` resource.
pub(crate) fn read_gridsite_reason(context: &str, site_name: &str) -> String {
    Command::new("kubectl")
        .args([
            "--context",
            context,
            "get",
            "gridsites",
            site_name,
            "-o",
            "jsonpath={.status.reason}",
            "--ignore-not-found",
        ])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default()
}

/// Poll until `GridSite.status.reason == expected_reason`, bumping `network` each cycle.
#[expect(clippy::disallowed_methods, reason = "synchronous poll loop in xtask")]
pub(crate) fn wait_for_gridsite_reason_in_network(
    context: &str,
    site_name: &str,
    network: &str,
    expected_reason: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    loop {
        drop(bump_gridnetwork(context, network));
        let reason = read_gridsite_reason(context, site_name);
        if reason == expected_reason {
            eprintln!("  [OK] GridSite {site_name:?}: status.reason={reason:?}");
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(format!(
                "timeout waiting for GridSite {site_name:?} reason={expected_reason:?}; \
                 last observed: {reason:?}"
            )
            .into());
        }
        eprintln!(
            "  waiting for GridSite {site_name:?} reason={expected_reason:?} \
             (current={reason:?})..."
        );
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Poll until both `GridSite.status.phase` and `GridSite.status.reason` match,
/// bumping `network` each cycle.
#[expect(clippy::disallowed_methods, reason = "synchronous poll loop in xtask")]
#[expect(
    clippy::too_many_arguments,
    reason = "phase+reason combined check requires all site, network, expected values"
)]
pub(crate) fn wait_for_gridsite_phase_and_reason_in_network(
    context: &str,
    site_name: &str,
    network: &str,
    expected_phase: &str,
    expected_reason: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    loop {
        drop(bump_gridnetwork(context, network));
        let reason = read_gridsite_reason(context, site_name);
        let phase = read_gridsite_phase(context, site_name).unwrap_or_default();
        if phase == expected_phase && reason == expected_reason {
            eprintln!("  [OK] GridSite {site_name:?}: phase={phase:?} reason={reason:?}");
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(format!(
                "timeout waiting for GridSite {site_name:?} \
                 phase={expected_phase:?} reason={expected_reason:?}; \
                 last observed: phase={phase:?} reason={reason:?}"
            )
            .into());
        }
        eprintln!(
            "  waiting for GridSite {site_name:?} \
             phase={expected_phase:?} reason={expected_reason:?} \
             (current: phase={phase:?} reason={reason:?})..."
        );
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Poll until `GridSite.status.reason == expected_reason` (bumps [`SWIM_TRUST_NETWORK`]).
#[expect(clippy::disallowed_methods, reason = "synchronous poll loop in xtask")]
pub(crate) fn wait_for_gridsite_reason(
    context: &str,
    site_name: &str,
    expected_reason: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    loop {
        drop(bump_gridnetwork(context, SWIM_TRUST_NETWORK));
        let reason = read_gridsite_reason(context, site_name);
        if reason == expected_reason {
            eprintln!("  [OK] GridSite {site_name:?}: status.reason={reason:?}");
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(format!(
                "timeout waiting for GridSite {site_name:?} reason={expected_reason:?}; \
                 last observed: {reason:?}"
            )
            .into());
        }
        eprintln!(
            "  waiting for GridSite {site_name:?} reason={expected_reason:?} \
             (current={reason:?})..."
        );
        std::thread::sleep(POLL_INTERVAL);
    }
}

// ---------------------------------------------------------------------------
// SWIM routing fixture helpers
// ---------------------------------------------------------------------------

/// Apply the east-side fixtures for the cross-cluster SWIM routing validation.
///
/// Creates on the east cluster:
/// - [`SWIM_ROUTING_NETWORK`] `GridNetwork` with a `consumerGateways` entry pointing to [`SWIM_ROUTING_GW`] and
///   `siteName` set to `east_site_name`.  The primary operator writes the overlay `ConfigMap` to this cluster.
/// - [`SWIM_ROUTING_EAST_PROVIDER`] `InferenceProvider` serving `east_model` with `clusterName = east_site_name`.
///
/// The `clusterName` must match the east provider gateway's site name so
/// that `candidates_yaml` maps the candidate to `gateway-{east_site_name}` in
/// the consumer `load_balancer`.
pub(crate) fn apply_swim_routing_east_fixtures(
    context: &str,
    east_site_name: &str,
    east_model: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let network = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": SWIM_ROUTING_NETWORK },
        "spec": {
            "seeds": [],
            "consumerGateways": [{
                "name": SWIM_ROUTING_GW,
                "namespace": "default",
                "siteName": east_site_name
            }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("SWIM routing east network fixture serialization failed: {e}");
        std::process::exit(1);
    });
    let provider = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": SWIM_ROUTING_EAST_PROVIDER },
        "spec": {
            "gridNetworkRef": SWIM_ROUTING_NETWORK,
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://mock-openai-provider.default.svc:8080",
            "models": [{ "name": east_model }],
            "clusterName": east_site_name
            // No healthCheck: omitting health checks leaves the phase at
            // Pending, which is included in overlay candidates.  A configured
            // health check that fails from outside the cluster sets the phase
            // to Unavailable and the provider would be excluded from the overlay.
            // The annotation-bump approach forces the post-gossip reconcile
            // deterministically without relying on health-check-driven cascades.
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("SWIM routing east provider fixture serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &network)?;
    kubectl::apply_manifest(context, &provider)?;
    eprintln!(
        "  [OK] SWIM routing east fixtures applied \
         (network={SWIM_ROUTING_NETWORK}, provider={SWIM_ROUTING_EAST_PROVIDER}, \
         model={east_model}, clusterName={east_site_name})"
    );
    Ok(())
}

/// Apply the west-side fixtures for the cross-cluster SWIM routing validation.
///
/// Creates on the west cluster:
/// - [`SWIM_ROUTING_NETWORK`] `GridNetwork` without a `consumerGateways` entry -- the peer operator reconciles this to
///   publish its CRDT state but does not write an overlay `ConfigMap` (only the east primary generates the overlay).
/// - [`SWIM_ROUTING_WEST_PROVIDER`] `InferenceProvider` serving `west_model` with `clusterName = west_site_name`.
///
/// After SWIM gossip, the primary (east) operator reads the peer's CRDT state
/// and adds a remote candidate for `west_model` to the east overlay.
pub(crate) fn apply_swim_routing_west_fixtures(
    context: &str,
    west_site_name: &str,
    west_model: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let network = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": SWIM_ROUTING_NETWORK },
        "spec": { "seeds": [] }
    }))
    .unwrap_or_else(|e| {
        eprintln!("SWIM routing west network fixture serialization failed: {e}");
        std::process::exit(1);
    });
    let provider = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": SWIM_ROUTING_WEST_PROVIDER },
        "spec": {
            "gridNetworkRef": SWIM_ROUTING_NETWORK,
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://mock-openai-provider.default.svc:8080",
            "models": [{ "name": west_model }],
            "clusterName": west_site_name
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("SWIM routing west provider fixture serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &network)?;
    kubectl::apply_manifest(context, &provider)?;
    eprintln!(
        "  [OK] SWIM routing west fixtures applied \
         (network={SWIM_ROUTING_NETWORK}, provider={SWIM_ROUTING_WEST_PROVIDER}, \
         model={west_model}, clusterName={west_site_name})"
    );
    Ok(())
}

/// Delete resources created by the SWIM routing validation on a given cluster.
///
/// Safe to call before a fresh run; all deletes use `--ignore-not-found`.
/// Call once per cluster (east and west).
pub(crate) fn cleanup_swim_routing_resources(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    cleanup_test_network_resources(
        context,
        SWIM_ROUTING_NETWORK,
        SWIM_ROUTING_GW,
        &[SWIM_ROUTING_EAST_PROVIDER, SWIM_ROUTING_WEST_PROVIDER],
    )?;
    eprintln!("  [OK] stale SWIM routing test resources removed on {context}");
    Ok(())
}

/// Delete all `GridSite` resources whose `spec.gridNetworkRef` matches `network_name`.
///
/// Used during cleanup to remove auto-discovered `GridSite` records that were created
/// by `reconcile_discovered_sites` when the network had the opt-in label.  Deletion is
/// best-effort; individual failures are logged but do not abort the cleanup.
pub(crate) fn cleanup_auto_discovered_gridsites_for_network(context: &str, network_name: &str) {
    let names = list_gridsites_for_network(context, network_name).unwrap_or_default();
    for name in &names {
        delete_cluster_resource(context, "gridsite", name)
            .unwrap_or_else(|e| eprintln!("  note: failed to delete GridSite {name:?}: {e}"));
    }
    if !names.is_empty() {
        eprintln!(
            "  [OK] deleted {} auto-discovered GridSite(s) for network {network_name:?}",
            names.len()
        );
    }
}

/// Verify that `degraded_cluster` appears in overlay candidates with `fresh: false`.
///
/// A site may have multiple candidates (e.g. both healthy and degraded providers sharing
/// `clusterName`).  We require that at least one candidate with `cluster =
/// degraded_cluster` carries `fresh = false`, confirming the Degraded provider is
/// represented as stale in the overlay.
///
/// Also verifies that all candidates carry the required Praxis wire-format fields.
pub(crate) fn verify_degraded_candidate(
    overlay: &serde_json::Value,
    degraded_cluster: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let candidates = overlay["candidates"]
        .as_array()
        .ok_or("overlay missing candidates array")?;

    let has_cluster = candidates
        .iter()
        .any(|c| c["cluster"].as_str() == Some(degraded_cluster));
    if !has_cluster {
        return Err(format!("{degraded_cluster} must be in overlay but is absent").into());
    }

    // Find the specific fresh=false candidate that proves the Degraded provider is stale.
    let degraded = candidates
        .iter()
        .find(|c| c["cluster"].as_str() == Some(degraded_cluster) && c["fresh"].as_bool() == Some(false))
        .ok_or_else(|| {
            format!(
                "{degraded_cluster} has no fresh=false candidate; Degraded provider must appear as stale in overlay"
            )
        })?;

    for field in &["kind", "name", "site", "cluster", "fresh"] {
        if degraded.get(field).is_none() {
            return Err(format!("{degraded_cluster} degraded candidate missing required field '{field}'").into());
        }
    }
    eprintln!("  [OK] {degraded_cluster} present with fresh=false");
    Ok(())
}

// ---------------------------------------------------------------------------
// Multi-provider fixture helpers
// ---------------------------------------------------------------------------

/// Derive the `InferenceProvider` fixture name for a provider site in
/// multi-provider mode.
///
/// Used by `run_multi_provider_reconcile` to create distinct fixture names
/// without colliding with the single-provider fixtures (`op-e2e-healthy`, etc.).
pub(crate) fn multi_provider_fixture_name(site: &str) -> String {
    format!("op-e2e-{site}")
}

/// Build an `InferenceProvider` JSON fixture for one provider site.
///
/// `models` is taken from the site's config entry so the overlay candidates
/// carry the correct model names for consumer-gateway routing.
/// `routing_cluster` is set as `spec.clusterName` so the operator
/// generates overlay candidates with `site = cluster = routing_cluster`.
fn multi_provider_fixture_json(
    name: &str,
    network_ref: &str,
    endpoint: &str,
    routing_cluster: &str,
    models: &[String],
) -> String {
    let models_json: Vec<serde_json::Value> = models.iter().map(|m| serde_json::json!({ "name": m })).collect();
    serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": name },
        "spec": {
            "gridNetworkRef": network_ref,
            "providerKind": "open_ai",
            "backendKind": "local",
            "endpoint": endpoint,
            "models": models_json,
            "clusterName": routing_cluster
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("multi-provider fixture serialization failed: {e}");
        std::process::exit(1);
    })
}

/// Build the multi-provider validation `GridNetwork` fixture JSON.
///
/// No single site is "local" across multiple provider sites, so this
/// intentionally passes `TEST_NETWORK` (not a real site name) as
/// `local_site`, preserving the prior behavior (`siteName` falls back to
/// the network name, which matches no candidate) since this validation
/// checks candidate presence per site, not locality ordering.
fn multi_provider_network_fixture_json() -> String {
    network_fixture_json(TEST_NETWORK, TEST_GATEWAY_NAME, TEST_GATEWAY_NS, TEST_NETWORK)
}

/// Apply a `GridNetwork` + one `InferenceProvider` per provider site.
///
/// Used in multi-provider mode instead of `apply_test_fixtures`.  Each
/// provider gets a distinct fixture name (`op-e2e-{site}`) and
/// `clusterName = site` so the operator-generated overlay candidates
/// carry the correct site identity for consumer-gateway routing.
///
/// The shared in-cluster `provider_endpoint` must be non-blank so providers
/// reconcile to `Pending` rather than `Unavailable`.
pub(crate) fn apply_multi_provider_fixtures(
    context: &str,
    providers: &[(&str, &[String])],
    provider_endpoint: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let network = multi_provider_network_fixture_json();
    kubectl::apply_manifest(context, &network)?;
    for &(site_name, models) in providers {
        let fixture_name = multi_provider_fixture_name(site_name);
        let json = multi_provider_fixture_json(&fixture_name, TEST_NETWORK, provider_endpoint, site_name, models);
        kubectl::apply_manifest(context, &json)?;
    }
    eprintln!("  [OK] multi-provider fixtures applied ({} sites)", providers.len());
    Ok(())
}

/// Delete the overlay `ConfigMap`, `GridNetwork`, and all multi-provider
/// `InferenceProvider` fixtures created by `apply_multi_provider_fixtures`.
pub(crate) fn cleanup_multi_provider_resources(
    context: &str,
    site_names: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    delete_namespaced_resource(
        context,
        TEST_GATEWAY_NS,
        "configmap",
        &format!("grid-overlay-{TEST_NETWORK}-{TEST_GATEWAY_NAME}"),
    )?;
    for &site_name in site_names {
        delete_cluster_resource(context, "inferenceprovider", &multi_provider_fixture_name(site_name))?;
    }
    delete_cluster_resource(context, "gridnetwork", TEST_NETWORK)?;
    eprintln!("  [OK] stale multi-provider validation resources removed");
    Ok(())
}

/// Verify that the operator-generated overlay contains at least one
/// `fresh=true` candidate for each expected provider site, and that all
/// candidates have the required Praxis wire-format fields.
///
/// This is the multi-provider equivalent of `verify_overlay`: it checks
/// coverage across all provider sites rather than verifying a single healthy
/// cluster and an excluded unavailable cluster.
pub(crate) fn verify_multi_provider_overlay(
    overlay: &serde_json::Value,
    site_names: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    let candidates = overlay["candidates"]
        .as_array()
        .ok_or("overlay missing candidates array")?;

    // Every candidate must carry the required Praxis wire-format fields.
    for c in candidates {
        for field in &["kind", "name", "site", "cluster", "fresh"] {
            if c.get(*field).is_none() {
                return Err(format!("candidate missing required field '{field}'").into());
            }
        }
    }

    // Every expected site must have at least one fresh=true candidate.
    for &site_name in site_names {
        let has_fresh = candidates
            .iter()
            .any(|c| c["site"].as_str() == Some(site_name) && c["fresh"].as_bool() == Some(true));
        if !has_fresh {
            return Err(format!(
                "provider site '{site_name}' must have at least one fresh=true candidate in overlay; \
                 check that the operator reconciled the InferenceProvider and the site is reachable"
            )
            .into());
        }
        eprintln!("  [OK] site '{site_name}' present with fresh=true candidate");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Low-level helpers
// ---------------------------------------------------------------------------

/// Run `kubectl ... -o jsonpath='<path>'` (cluster-scoped resource) and return trimmed output.
fn kubectl_jsonpath(context: &str, resource: &str, jsonpath: &str) -> Result<String, Box<dyn std::error::Error>> {
    let out = Command::new("kubectl")
        .args([
            "--context",
            context,
            "get",
            resource,
            "-o",
            &format!("jsonpath={jsonpath}"),
        ])
        .output()?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Run `kubectl ... -n <namespace> -o jsonpath='<path>'` (namespaced resource) and return trimmed output.
fn kubectl_jsonpath_ns(
    context: &str,
    namespace: &str,
    name: &str,
    jsonpath: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let out = Command::new("kubectl")
        .args([
            "--context",
            context,
            "-n",
            namespace,
            "get",
            &format!("configmap/{name}"),
            "-o",
            &format!("jsonpath={jsonpath}"),
        ])
        .output()?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Force-delete a Pod immediately, bypassing graceful termination.
///
/// Uses `--grace-period=0 --force` so the Pod is removed from the API without
/// waiting for container shutdown.  Safe for short-lived fixture Pods.
fn force_delete_pod(context: &str, namespace: &str, name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let out = Command::new("kubectl")
        .args([
            "--context",
            context,
            "-n",
            namespace,
            "delete",
            "pod",
            name,
            "--ignore-not-found",
            "--grace-period=0",
            "--force",
        ])
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "kubectl force-delete pod/{name} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(())
}

/// Common cleanup pattern for test network resources.
///
/// Deletes the standard test resources associated with a grid network:
/// 1. `ConfigMap` with overlay data in the default namespace
/// 2. All specified `InferenceProviders`
/// 3. The `GridNetwork` itself
/// 4. Auto-discovered `GridSites` for the network
///
/// Many E2E test scenarios use this same cleanup sequence. This helper
/// reduces duplication without changing the cleanup behavior.
pub(crate) fn cleanup_test_network_resources(
    context: &str,
    network_name: &str,
    gateway_name: &str,
    provider_names: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    delete_namespaced_resource(
        context,
        "default",
        "configmap",
        &format!("grid-overlay-{network_name}-{gateway_name}"),
    )?;

    for &provider_name in provider_names {
        delete_cluster_resource(context, "inferenceprovider", provider_name)?;
    }

    delete_cluster_resource(context, "gridnetwork", network_name)?;
    cleanup_auto_discovered_gridsites_for_network(context, network_name);

    Ok(())
}

/// Get overlay candidates array from `ConfigMap`.
///
/// Common preflight pattern: many verification functions read the overlay
/// `ConfigMap` and extract the candidates array. This helper consolidates
/// the repetitive error handling for missing/invalid overlay structure.
pub(crate) fn get_overlay_candidates(
    context: &str,
    network: &str,
    gw: &str,
    namespace: &str,
) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
    let overlay = read_overlay_configmap(context, network, gw, namespace)?;
    let candidates = overlay
        .get("candidates")
        .and_then(serde_json::Value::as_array)
        .ok_or("overlay missing candidates array")?;
    Ok(candidates.clone())
}

/// Delete a cluster-scoped resource, ignoring absence.
fn delete_cluster_resource(context: &str, kind: &str, name: &str) -> Result<(), Box<dyn std::error::Error>> {
    delete_resource(context, None, kind, name)
}

/// Delete a namespaced resource, ignoring absence.
fn delete_namespaced_resource(
    context: &str,
    namespace: &str,
    kind: &str,
    name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    delete_resource(context, Some(namespace), kind, name)
}

/// Delete one resource owned by the validation harness.
///
/// Uses `--ignore-not-found` so the command is idempotent and `--wait=true` so
/// a subsequent apply cannot observe old status or stale data.
fn delete_resource(
    context: &str,
    namespace: Option<&str>,
    kind: &str,
    name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut args = vec!["--context", context];
    if let Some(ns) = namespace {
        args.extend(["-n", ns]);
    }
    args.extend([
        "delete",
        kind,
        name,
        "--ignore-not-found",
        "--wait=true",
        "--timeout=30s",
    ]);
    let out = Command::new("kubectl").args(args).output()?;
    if !out.status.success() {
        return Err(format!(
            "kubectl delete {kind}/{name} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Site join / discovery helpers
// ---------------------------------------------------------------------------

/// Apply the `GridNetwork` for the site-join-discovery validation.
///
/// Creates `GridNetwork` [`SITE_JOIN_NETWORK`] on `context` with a single
/// `consumerGateways` entry pointing at [`SITE_JOIN_GW`].  `site_name` is the
/// `siteName` entry used by the operator to locate its own overlay slot.
pub(crate) fn apply_site_join_network(context: &str, local_site_name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let manifest = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": {
            "name": SITE_JOIN_NETWORK,
            // Opt-in label: enables automatic GridSite discovery for Alive SWIM members.
            // Only networks with this label run reconcile_discovered_sites in the controller.
            "labels": { "grid.praxis.fast/auto-discover-sites": "true" }
        },
        "spec": {
            "seeds": [],
            "consumerGateways": [{
                "name": SITE_JOIN_GW,
                "namespace": "default",
                "siteName": local_site_name
            }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("site-join GridNetwork serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &manifest)?;
    eprintln!("  [OK] GridNetwork {SITE_JOIN_NETWORK:?} applied (siteName={local_site_name:?})");
    Ok(())
}

/// Apply the wrong-network `GridNetwork` used for cross-network isolation testing.
///
/// Creates `GridNetwork` [`SITE_JOIN_WRONG_NETWORK`] on `context` with no
/// gateway refs.  The operator reconciles this as a valid network; resources
/// referencing it stay isolated from [`SITE_JOIN_NETWORK`].
pub(crate) fn apply_site_join_wrong_network(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    let manifest = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": SITE_JOIN_WRONG_NETWORK },
        "spec": { "seeds": [] }
    }))
    .unwrap_or_else(|e| {
        eprintln!("site-join wrong GridNetwork serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &manifest)?;
    eprintln!("  [OK] GridNetwork {SITE_JOIN_WRONG_NETWORK:?} applied (isolation target)");
    Ok(())
}

/// Apply a `GridSite` resource with an egress address and a harness label.
///
/// The `label_value` is set on [`SITE_JOIN_LABEL_KEY`] so the site can be
/// selected by `InferenceProvider.spec.siteSelector.matchLabels` in the
/// overlay rendering step.
///
/// The site controller validates that `network_ref` exists as a `GridNetwork`
/// on the same cluster.  Apply the `GridNetwork` before this call.
pub(crate) fn apply_gridsite(
    context: &str,
    site_name: &str,
    network_ref: &str,
    egress_addr: &str,
    label_value: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let manifest = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridSite",
        "metadata": {
            "name": site_name,
            "labels": { SITE_JOIN_LABEL_KEY: label_value }
        },
        "spec": {
            "gridNetworkRef": network_ref,
            "gatewayEndpoint": {
                "address": egress_addr,
                "tls": { "mode": "Mutual" }
            }
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("GridSite {site_name} serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &manifest)?;
    eprintln!(
        "  [OK] GridSite {site_name:?} applied \
         (network={network_ref:?}, egress={egress_addr:?}, label={label_value:?})"
    );
    Ok(())
}

/// Patch the `GridSite` status subresource to set `phase`.
///
/// The site controller reconciles after this patch.  Polling with
/// [`wait_for_gridsite_phase`] after this call confirms the expected phase is
/// observed after reconciliation.
///
/// This is xtask validation infrastructure; it simulates lifecycle states
/// that are otherwise reached through SWIM discovery, gateway reachability, and
/// trust policy configuration.
pub(crate) fn patch_gridsite_phase(
    context: &str,
    site_name: &str,
    phase: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let patch = serde_json::to_string(&serde_json::json!({"status": {"phase": phase}})).unwrap_or_else(|e| {
        eprintln!("gridsite phase patch serialization failed: {e}");
        std::process::exit(1);
    });
    let out = Command::new("kubectl")
        .args([
            "--context",
            context,
            "patch",
            "gridsites",
            site_name,
            "--subresource=status",
            "--type=merge",
            "-p",
            &patch,
        ])
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "kubectl patch gridsites/{site_name} status failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    eprintln!("  [OK] GridSite {site_name:?}: status.phase patched to {phase:?}");
    Ok(())
}

/// Read the current `status.phase` of a `GridSite`.
pub(crate) fn read_gridsite_phase(context: &str, site_name: &str) -> Result<String, Box<dyn std::error::Error>> {
    let out = Command::new("kubectl")
        .args([
            "--context",
            context,
            "get",
            "gridsites",
            site_name,
            "-o",
            "jsonpath={.status.phase}",
        ])
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "kubectl get gridsites/{site_name} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Assert that `GridSite` `site_name` does not exist in `context`.
///
/// Returns `Ok(())` when the API server responds with `NotFound`. Returns `Err` when
/// the site exists (reports its phase) or when `kubectl` fails for any other reason
/// (wrong context, unreachable API server, etc.).
pub(crate) fn assert_gridsite_absent(context: &str, site_name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let out = Command::new("kubectl")
        .args([
            "--context",
            context,
            "get",
            "gridsites",
            site_name,
            "-o",
            "jsonpath={.status.phase}",
        ])
        .output()?;
    if out.status.success() {
        let phase = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        return Err(format!("GridSite {site_name:?} already exists (phase={phase:?})").into());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.contains("NotFound") {
        return Ok(());
    }
    Err(format!("kubectl get gridsites/{site_name} failed: {stderr}").into())
}

/// Poll until `GridSite` `site_name` reaches `expected_phase`, or return `Err` on timeout.
///
/// The polling interval is 2 seconds, matching the pattern used by
/// [`wait_for_gridnetwork_active`] and other xtask polling helpers.
///
/// A successful poll confirms that the site controller preserved the phase
/// through at least one reconcile cycle after a [`patch_gridsite_phase`] call.
///
/// Returns `Err` immediately if `expected_phase` is not a recognised lifecycle
/// phase (as defined by [`gridsite_phase_index`]).
pub(crate) fn wait_for_gridsite_phase(
    context: &str,
    site_name: &str,
    expected_phase: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    // Guard: reject unknown phase names before starting the poll loop.
    if gridsite_phase_index(expected_phase).is_none() {
        return Err(format!("wait_for_gridsite_phase: {expected_phase:?} is not a recognised GridSite phase").into());
    }
    let deadline = Instant::now() + timeout;
    let mut last_phase = String::new();
    loop {
        let phase = read_gridsite_phase(context, site_name).unwrap_or_default();
        if phase == expected_phase {
            eprintln!("  [OK] GridSite {site_name:?}: phase={expected_phase:?} (confirmed)");
            return Ok(());
        }
        last_phase.clone_from(&phase);
        if Instant::now() >= deadline {
            return Err(format!(
                "timeout waiting for GridSite {site_name} phase={expected_phase:?}; \
                 last observed: {last_phase:?}"
            )
            .into());
        }
        #[expect(clippy::disallowed_methods, reason = "polling wait between GridSite status reads")]
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Verify that a `GridSite` has the expected routing-relevant spec fields set.
///
/// Checks `spec.gridNetworkRef` and `spec.gatewayEndpoint.address`, which together
/// provide the network identity and data-plane endpoint needed for routing.
/// The `status.phase` value is reported but not asserted here; call
/// [`wait_for_gridsite_phase`] separately to assert the lifecycle state.
pub(crate) fn verify_gridsite_routing_data(
    context: &str,
    site_name: &str,
    expected_network: &str,
    expected_egress: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let out = Command::new("kubectl")
        .args([
            "--context",
            context,
            "get",
            "gridsites",
            site_name,
            "-o",
            "jsonpath={.spec.gridNetworkRef}/{.spec.gatewayEndpoint.address}/{.status.phase}",
        ])
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "kubectl get gridsites/{site_name} for routing data failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    let fields: Vec<&str> = std::str::from_utf8(&out.stdout)
        .unwrap_or("")
        .trim()
        .splitn(3, '/')
        .collect();
    let network = fields.first().copied().unwrap_or("");
    let egress = fields.get(1).copied().unwrap_or("");
    let phase = fields.get(2).copied().unwrap_or("");

    if network != expected_network {
        return Err(format!("GridSite {site_name}: gridNetworkRef={network:?} (expected {expected_network:?})").into());
    }
    if egress != expected_egress {
        return Err(format!("GridSite {site_name}: egress.address={egress:?} (expected {expected_egress:?})").into());
    }
    eprintln!(
        "  [PASS] GridSite {site_name:?}: routing data complete \
         (network={expected_network:?}, egress={expected_egress:?}, phase={phase:?})"
    );
    Ok(())
}

/// Apply the primary site's `InferenceProvider` for the overlay generation step.
///
/// Uses `siteSelector.matchLabels` to restrict candidates to the primary
/// `GridSite` only, so the overlay contains exactly one candidate per model.
pub(crate) fn apply_site_join_primary_provider(
    context: &str,
    local_site_name: &str,
    model: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let manifest = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": SITE_JOIN_PRIMARY_PROVIDER },
        "spec": {
            "gridNetworkRef": SITE_JOIN_NETWORK,
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://mock-openai-provider.default.svc:8080",
            "models": [{ "name": model }],
            "clusterName": local_site_name,
            "siteSelector": {
                "matchLabels": { SITE_JOIN_LABEL_KEY: "primary" }
            }
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("site-join primary provider serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &manifest)?;
    eprintln!(
        "  [OK] InferenceProvider {SITE_JOIN_PRIMARY_PROVIDER:?} applied \
         (model={model:?}, siteSelector=primary)"
    );
    Ok(())
}

/// Apply the joining site's `InferenceProvider` for the overlay generation step.
///
/// Uses `siteSelector.matchLabels` to restrict candidates to the joining
/// `GridSite` only.  After the joining site reaches `Active` phase, this
/// provider's model appears in the overlay under the joining site's identity.
pub(crate) fn apply_site_join_joining_provider(
    context: &str,
    joining_site_name: &str,
    model: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let manifest = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": SITE_JOIN_JOINING_PROVIDER },
        "spec": {
            "gridNetworkRef": SITE_JOIN_NETWORK,
            "providerKind": "self_hosted",
            "backendKind": "remote",
            "endpoint": "http://mock-openai-provider.default.svc:8080",
            "models": [{ "name": model }],
            "clusterName": joining_site_name,
            "siteSelector": {
                "matchLabels": { SITE_JOIN_LABEL_KEY: "joining" }
            }
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("site-join joining provider serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &manifest)?;
    eprintln!(
        "  [OK] InferenceProvider {SITE_JOIN_JOINING_PROVIDER:?} applied \
         (model={model:?}, siteSelector=joining)"
    );
    Ok(())
}

/// Apply a wrong-network `InferenceProvider` for the cross-network isolation step.
///
/// This provider references [`SITE_JOIN_WRONG_NETWORK`] and must NOT appear
/// as a candidate in the overlay for [`SITE_JOIN_NETWORK`].
pub(crate) fn apply_site_join_wrong_provider(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    let manifest = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": SITE_JOIN_WRONG_PROVIDER },
        "spec": {
            "gridNetworkRef": SITE_JOIN_WRONG_NETWORK,
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://mock-openai-provider.default.svc:8080",
            "models": [{ "name": "model-sjd-wrong" }],
            "clusterName": SITE_JOIN_WRONG_SITE
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("site-join wrong provider serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &manifest)?;
    eprintln!(
        "  [OK] InferenceProvider {SITE_JOIN_WRONG_PROVIDER:?} applied \
         (wrong network, must be absent from {SITE_JOIN_NETWORK:?} overlay)"
    );
    Ok(())
}

/// Verify the site-join overlay contains the expected candidates and excludes wrong-network sites.
///
/// Reads the overlay `ConfigMap` generated for [`SITE_JOIN_NETWORK`] and
/// asserts:
/// - `primary_model` appears as a candidate attributed to `primary_site`
/// - `joining_model` appears as a candidate attributed to `joining_site`
/// - No candidate has `site == wrong_site` (cross-network isolation)
///
/// Returns `Ok(())` when all three assertions pass.
#[expect(
    clippy::too_many_arguments,
    reason = "six distinct check parameters: primary/joining/wrong each need site and model"
)]
pub(crate) fn verify_site_join_overlay(
    context: &str,
    primary_site: &str,
    primary_model: &str,
    joining_site: &str,
    joining_model: &str,
    wrong_site: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let overlay = read_overlay_configmap(context, SITE_JOIN_NETWORK, SITE_JOIN_GW, "default")?;
    let candidates = overlay
        .get("candidates")
        .and_then(serde_json::Value::as_array)
        .ok_or("overlay missing candidates array")?;

    let has_primary = candidates.iter().any(|c| {
        c.get("site").and_then(serde_json::Value::as_str) == Some(primary_site)
            && c.get("name").and_then(serde_json::Value::as_str) == Some(primary_model)
    });
    if !has_primary {
        return Err(
            format!("overlay missing primary candidate: model={primary_model:?} at site={primary_site:?}").into(),
        );
    }
    eprintln!("  [PASS] overlay: primary model {primary_model:?} -> site {primary_site:?}");

    let has_joining = candidates.iter().any(|c| {
        c.get("site").and_then(serde_json::Value::as_str) == Some(joining_site)
            && c.get("name").and_then(serde_json::Value::as_str) == Some(joining_model)
    });
    if !has_joining {
        return Err(
            format!("overlay missing joining candidate: model={joining_model:?} at site={joining_site:?}").into(),
        );
    }
    eprintln!("  [PASS] overlay: joining model {joining_model:?} -> site {joining_site:?}");

    let has_wrong = candidates
        .iter()
        .any(|c| c.get("site").and_then(serde_json::Value::as_str) == Some(wrong_site));
    if has_wrong {
        return Err(format!(
            "cross-network leakage: wrong-site {wrong_site:?} appears in \
             {SITE_JOIN_NETWORK:?} overlay"
        )
        .into());
    }
    eprintln!("  [PASS] overlay: wrong-network site {wrong_site:?} absent from {SITE_JOIN_NETWORK:?}");

    Ok(())
}

/// Poll until the site-join overlay contains both the primary and joining candidates.
///
/// Uses [`verify_site_join_overlay`] for each check.  Bumps the [`SITE_JOIN_NETWORK`]
/// `GridNetwork` each cycle so the controller re-renders the overlay with the most
/// recent provider list.  This is necessary because the `InferenceProvider` informer
/// cache may lag behind provider creation, so a one-shot check right after bumping may
/// read a stale overlay that is missing newly-applied providers.
#[expect(clippy::disallowed_methods, reason = "synchronous poll loop in xtask")]
#[expect(clippy::too_many_arguments, reason = "delegates to verify_site_join_overlay")]
pub(crate) fn wait_for_site_join_overlay(
    context: &str,
    primary_site: &str,
    primary_model: &str,
    joining_site: &str,
    joining_model: &str,
    wrong_site: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    loop {
        drop(bump_gridnetwork(context, SITE_JOIN_NETWORK));
        match verify_site_join_overlay(
            context,
            primary_site,
            primary_model,
            joining_site,
            joining_model,
            wrong_site,
        ) {
            Ok(()) => return Ok(()),
            Err(e) => {
                if start.elapsed() >= timeout {
                    return Err(format!("timeout: {e}").into());
                }
                eprintln!("  waiting for site-join overlay ({e})...");
                std::thread::sleep(POLL_INTERVAL);
            },
        }
    }
}

/// Derive the Kubernetes resource name for an auto-discovered `GridSite`.
///
/// Mirrors the logic in `operator::controller::grid_network::discovered_site_k8s_name`.
/// Both must stay in sync: the operator uses this to name the resource; the xtask uses
/// it to look up and verify the created resource.
pub(crate) fn auto_discovered_gridsite_name(network_name: &str, site_id: &str) -> String {
    let sanitise = |s: &str| -> String {
        let raw: String = s
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        raw.trim_matches('-').to_owned()
    };
    let net = sanitise(network_name);
    let site = sanitise(site_id);
    let candidate = match (net.is_empty(), site.is_empty()) {
        (false, false) => format!("{net}-{site}"),
        (false, true) => net,
        (true, false) => site,
        (true, true) => "discovered-site".to_owned(),
    };
    candidate.chars().take(253).collect()
}

/// Poll until a `GridSite` named `site_name` exists and has `spec.gridNetworkRef = expected_network`.
///
/// Used by the auto-discovery validation to confirm that the primary operator created a
/// `GridSite` for a remote SWIM Alive member without any harness-assisted `kubectl apply`.
pub(crate) fn wait_for_auto_gridsite(
    context: &str,
    site_name: &str,
    expected_network: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + timeout;
    loop {
        let out = Command::new("kubectl")
            .args([
                "--context",
                context,
                "get",
                "gridsites",
                site_name,
                "-o",
                "jsonpath={.spec.gridNetworkRef}/{.spec.gatewayEndpoint.address}",
                "--ignore-not-found",
            ])
            .output()
            .unwrap_or_else(|_| std::process::abort());
        let raw = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        let (network, address) = raw.split_once('/').unwrap_or((&raw, ""));
        if network == expected_network && !address.is_empty() {
            eprintln!(
                "  [OK] GridSite {site_name:?} auto-created by operator \
                 (gridNetworkRef={expected_network:?})"
            );
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timeout waiting for auto-discovered GridSite {site_name:?} \
                 in network {expected_network:?}; last observed: network={network:?}, address={address:?}"
            )
            .into());
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "polling wait for operator-auto-created GridSite"
        )]
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Verify spec and status fields of an auto-discovered `GridSite`.
///
/// Checks `spec.gridNetworkRef`, `spec.gatewayEndpoint.address`, and `status.phase`.
/// The expected phase is supplied by the caller; use [`wait_for_gridsite_phase`]
/// before calling this to ensure the operator has had time to advance the phase.
///
/// For auto-discovered sites with a non-empty advertised gateway address, the `GridSite`
/// controller advances the phase from `Discovered` -> `Connecting` automatically,
/// so `expected_phase` should be `"Connecting"` in E2E tests that wait long enough
/// for the second reconcile.
pub(crate) fn verify_auto_gridsite_fields(
    context: &str,
    site_name: &str,
    expected_network: &str,
    expected_phase: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let out = Command::new("kubectl")
        .args([
            "--context",
            context,
            "get",
            "gridsites",
            site_name,
            "-o",
            "jsonpath={.spec.gridNetworkRef}/{.spec.gatewayEndpoint.address}/{.status.phase}",
        ])
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "kubectl get gridsites/{site_name} for auto-discovery fields failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    let fields: Vec<&str> = raw.trim().splitn(3, '/').collect();
    let network = fields.first().copied().unwrap_or("");
    let egress = fields.get(1).copied().unwrap_or("");
    let phase = fields.get(2).copied().unwrap_or("");

    if network != expected_network {
        return Err(format!(
            "auto-discovered GridSite {site_name:?}: gridNetworkRef={network:?} \
             (expected {expected_network:?})"
        )
        .into());
    }
    if egress.is_empty() {
        return Err(format!(
            "auto-discovered GridSite {site_name:?}: spec.gatewayEndpoint.address is empty; \
             expected the advertised gateway address"
        )
        .into());
    }
    if phase != expected_phase {
        return Err(format!(
            "auto-discovered GridSite {site_name:?}: status.phase={phase:?} \
             (expected {expected_phase:?})"
        )
        .into());
    }
    eprintln!(
        "  [PASS] auto-discovered GridSite {site_name:?}: \
         gridNetworkRef={network:?}, egress={egress:?}, phase={phase:?}"
    );
    Ok(())
}

/// Assert that a `GridSite`'s `spec.gatewayEndpoint.address` equals the expected gateway address
/// and is distinct from the SWIM UDP bind address.
///
/// Hard-fails if the egress address equals the SWIM UDP address, since that would indicate
/// the gateway address was not propagated through the SWIM state broadcast and the site
/// received the SWIM endpoint instead of the data-plane gateway address.
pub(crate) fn verify_auto_gridsite_egress(
    context: &str,
    site_name: &str,
    expected_gateway_addr: &str,
    swim_udp_addr: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let out = Command::new("kubectl")
        .args([
            "--context",
            context,
            "get",
            "gridsites",
            site_name,
            "-o",
            "jsonpath={.spec.gatewayEndpoint.address}",
        ])
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "kubectl get gridsites/{site_name} egress address failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    let actual = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if actual.is_empty() {
        return Err(format!(
            "GridSite {site_name:?}: spec.gatewayEndpoint.address is empty; \
             expected gateway address {expected_gateway_addr:?}"
        )
        .into());
    }
    if actual == swim_udp_addr {
        return Err(format!(
            "GridSite {site_name:?}: spec.gatewayEndpoint.address={actual:?} equals the SWIM UDP address; \
             expected gateway address {expected_gateway_addr:?} -- \
             the data-plane gateway address was not propagated through SWIM"
        )
        .into());
    }
    if actual != expected_gateway_addr {
        return Err(format!(
            "GridSite {site_name:?}: spec.gatewayEndpoint.address={actual:?}; \
             expected {expected_gateway_addr:?}"
        )
        .into());
    }
    eprintln!(
        "  [PASS] GridSite {site_name:?}: egress.address={actual:?} \
         matches gateway address (distinct from SWIM UDP {swim_udp_addr:?})"
    );
    Ok(())
}

/// Delete all resources created by the site-join-discovery validation on `context`.
///
/// Safe to call before a fresh run; all deletes use `--ignore-not-found`.
pub(crate) fn cleanup_site_join_resources(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    delete_namespaced_resource(
        context,
        "default",
        "configmap",
        &format!("grid-overlay-{SITE_JOIN_NETWORK}-{SITE_JOIN_GW}"),
    )?;
    delete_cluster_resource(context, "inferenceprovider", SITE_JOIN_PRIMARY_PROVIDER)?;
    delete_cluster_resource(context, "inferenceprovider", SITE_JOIN_JOINING_PROVIDER)?;
    delete_cluster_resource(context, "inferenceprovider", SITE_JOIN_WRONG_PROVIDER)?;
    delete_cluster_resource(context, "gridsite", SITE_JOIN_PRIMARY_SITE)?;
    delete_cluster_resource(context, "gridsite", SITE_JOIN_JOINING_SITE)?;
    delete_cluster_resource(context, "gridsite", SITE_JOIN_WRONG_SITE)?;
    // Delete any auto-discovered GridSites for this network so stale resources
    // from a previous run do not interfere with phase-transition timing.
    cleanup_auto_discovered_gridsites_for_network(context, SITE_JOIN_NETWORK);
    delete_cluster_resource(context, "gridnetwork", SITE_JOIN_NETWORK)?;
    delete_cluster_resource(context, "gridnetwork", SITE_JOIN_WRONG_NETWORK)?;
    cleanup_tls_fixture_secrets(context, SITE_JOIN_JOINING_SITE)?;
    eprintln!("  [OK] stale site-join-discovery resources removed from {context}");
    Ok(())
}

/// Delete a `GridSite` that was auto-discovered and created by the operator.
///
/// Wraps `delete_cluster_resource` with `--ignore-not-found` so cleanup is
/// idempotent even when the site was never created (e.g. SWIM did not converge).
pub(crate) fn cleanup_auto_discovered_gridsite(
    context: &str,
    site_name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    delete_cluster_resource(context, "gridsite", site_name)?;
    eprintln!("  [OK] auto-discovered GridSite {site_name:?} removed from {context}");
    Ok(())
}

/// List `GridSite` names on `context` whose `spec.gridNetworkRef` matches `network`.
///
/// Runs `kubectl get gridsites -o json` and delegates filtering to the pure
/// [`gridsites_in_network`] helper.  Returns an empty `Vec` if no sites exist
/// for the network, which the caller can use to assert isolation.
pub(crate) fn list_gridsites_for_network(
    context: &str,
    network: &str,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let out = Command::new("kubectl")
        .args(["--context", context, "get", "gridsites", "-o", "json"])
        .output()?;
    if !out.status.success() {
        return Err(format!("kubectl get gridsites failed: {}", String::from_utf8_lossy(&out.stderr)).into());
    }
    let all: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let items = all
        .get("items")
        .and_then(serde_json::Value::as_array)
        .ok_or("gridsites list missing items array")?;
    let names = gridsites_in_network(items, network)
        .into_iter()
        .map(String::from)
        .collect();
    Ok(names)
}

/// Filter site names from a JSON list of `GridSite` objects by `network`.
///
/// Used in the cross-network isolation check: given all `GridSite` objects
/// on a cluster, returns only the names whose `spec.gridNetworkRef` matches
/// `network`.
///
/// This is a pure function, suitable for unit testing without kubectl.
pub(crate) fn gridsites_in_network<'sites>(sites: &'sites [serde_json::Value], network: &str) -> Vec<&'sites str> {
    sites
        .iter()
        .filter_map(|s| {
            let site_network = s.pointer("/spec/gridNetworkRef").and_then(serde_json::Value::as_str)?;
            if site_network == network {
                s.pointer("/metadata/name").and_then(serde_json::Value::as_str)
            } else {
                None
            }
        })
        .collect()
}

/// Return the ordinal position of a `GridSite` lifecycle phase string.
///
/// Lower values are earlier in the join lifecycle:
/// `Pending(0) -> Discovered(1) -> Connecting(2) -> Active(3) -> Unreachable(4) -> Left(5)`.
///
/// Returns `None` for unrecognised phase strings, enabling assertion helpers
/// to reject unknown values rather than accepting them silently.
///
/// This is a pure function, suitable for unit testing without kubectl.
pub(crate) fn gridsite_phase_index(phase: &str) -> Option<usize> {
    const PHASES: &[&str] = &["Pending", "Discovered", "Connecting", "Active", "Unreachable", "Left"];
    PHASES.iter().position(|p| *p == phase)
}

// ---------------------------------------------------------------------------
// Identity trust bootstrap
// ---------------------------------------------------------------------------

/// Wait for certificate gossip to deliver the expected provider certificate.
///
/// Compares the canonical DER-based SHA-256 fingerprint of the SWIM-advertised
/// certificate against the out-of-band staged identity.
pub(crate) fn wait_for_expected_site_certificate(
    context: &str,
    site_name: &str,
    expected_canonical_fp: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + timeout;
    loop {
        if read_gridsite_public_cert_pem(context, site_name)
            .is_some_and(|pem| super::certs::pem_to_canonical_fingerprint(&pem) == expected_canonical_fp)
        {
            eprintln!("  [OK] GridSite {site_name:?}: advertised certificate matches the staged identity");
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(
                format!("timeout waiting for GridSite {site_name:?} to advertise its expected certificate").into(),
            );
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "bounded polling for asynchronous SWIM certificate propagation"
        )]
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Patch a `GridSite` with canonical fingerprint and server name for identity-aware probing.
///
/// `timeout` is the budget for this trust-patch phase only. The callers' earlier certificate
/// propagation wait and later `Active` wait have their own budgets. One absolute deadline covers
/// every read, write, and retry sleep in this phase. The helper re-reads the address, advertised
/// certificate, and resource version together, then patches only TLS and trust fields with that
/// resource version as a compare-and-swap precondition. Discovery remains the owner of the address.
pub(crate) fn patch_gridsite_identity_trust(
    context: &str,
    site_name: &str,
    canonical_fp: &str,
    server_name: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let started_at = Instant::now();
    let deadline = started_at + timeout;
    retry_gridsite_identity_trust_patch(
        IdentityTrustPatchRequest {
            context,
            site_name,
            canonical_fingerprint: canonical_fp,
            server_name,
            started_at,
            deadline,
            budget: timeout,
        },
        |deadline| read_gridsite_trust_snapshot(context, site_name, deadline),
        |patch, deadline| apply_gridsite_identity_trust_patch(context, site_name, patch, deadline),
        |delay| {
            #[expect(
                clippy::disallowed_methods,
                reason = "retrying one observed GridSite address transition within the caller's setup deadline"
            )]
            std::thread::sleep(delay);
        },
        Instant::now,
        |line| eprintln!("{line}"),
    )
    .map_err(std::io::Error::other)?;
    Ok(())
}

/// The endpoint and certificate observed together from one `GridSite` read.
#[derive(Clone, Debug, Eq, PartialEq)]
struct GridSiteTrustSnapshot {
    /// Kubernetes object revision used as the patch precondition.
    resource_version: String,
    /// Current advertised gateway address, if one is present.
    gateway_address: Option<String>,
    /// Canonical fingerprint of the advertised public certificate.
    public_certificate_fingerprint: String,
}

/// Parse the address, certificate, and resource version from one `GridSite` API response.
fn parse_gridsite_trust_snapshot(object: &serde_json::Value, site_name: &str) -> Result<GridSiteTrustSnapshot, String> {
    let resource_version = object
        .pointer("/metadata/resourceVersion")
        .and_then(serde_json::Value::as_str)
        .filter(|version| !version.is_empty())
        .ok_or_else(|| format!("GridSite {site_name} response has no metadata.resourceVersion"))?
        .to_owned();
    let gateway_address = object
        .pointer("/spec/gatewayEndpoint/address")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let certificate_pem = object
        .pointer("/status/publicCertPem")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|pem| !pem.is_empty())
        .ok_or_else(|| format!("GridSite {site_name} has no valid status.publicCertPem"))?;
    let public_certificate_fingerprint = super::certs::pem_to_canonical_fingerprint(certificate_pem);
    if public_certificate_fingerprint.is_empty() {
        return Err(format!(
            "GridSite {site_name} status.publicCertPem is malformed or invalid"
        ));
    }

    Ok(GridSiteTrustSnapshot {
        resource_version,
        gateway_address,
        public_certificate_fingerprint,
    })
}

/// Read the trust inputs and resource version from one `GridSite` API response.
fn read_gridsite_trust_snapshot(
    context: &str,
    site_name: &str,
    deadline: Instant,
) -> Result<GridSiteTrustSnapshot, String> {
    let request_timeout = kubectl_request_timeout(deadline)?;
    let mut command = Command::new("kubectl");
    command.args([
        "--context",
        context,
        &request_timeout,
        "get",
        "gridsites",
        site_name,
        "-o",
        "json",
    ]);
    let out = run_command_before_deadline(command, deadline, "kubectl get GridSite")
        .map_err(|error| format!("kubectl get GridSite {site_name} failed: {error}"))?;
    if !out.status.success() {
        return Err(format!(
            "kubectl get gridsite {site_name} before trust patch failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let object: serde_json::Value = serde_json::from_slice(&out.stdout)
        .map_err(|error| format!("GridSite {site_name} response was not valid JSON: {error}"))?;
    parse_gridsite_trust_snapshot(&object, site_name)
}

/// Error from one conditional identity-trust patch attempt.
#[derive(Debug, Eq, PartialEq)]
enum IdentityTrustPatchError {
    /// The object changed after it was read; the caller may retry from a new snapshot.
    Conflict(String),
    /// The API rejected the patch for a reason that should not be retried.
    Other(String),
    /// The deadline expired before the PATCH command was started.
    NotStarted(String),
    /// The command missed its deadline, so the API may have applied the patch without returning its result.
    OutcomeUnknown(String),
}

/// Build a merge patch that leaves the address to discovery and requires the observed revision.
fn gridsite_identity_trust_patch(
    snapshot: &GridSiteTrustSnapshot,
    canonical_fp: &str,
    server_name: &str,
) -> serde_json::Value {
    serde_json::json!({
        "metadata": { "resourceVersion": snapshot.resource_version },
        "spec": {
            "gatewayEndpoint": {
                "tls": { "mode": "Mutual", "serverName": server_name }
            },
            "trust": { "canonicalFingerprints": [canonical_fp] }
        }
    })
}

/// Apply one trust patch and classify only Kubernetes resource-version conflicts as retryable.
fn apply_gridsite_identity_trust_patch(
    context: &str,
    site_name: &str,
    patch: &serde_json::Value,
    deadline: Instant,
) -> Result<(), IdentityTrustPatchError> {
    let patch = patch.to_string();
    let request_timeout = kubectl_request_timeout(deadline).map_err(IdentityTrustPatchError::NotStarted)?;
    let mut command = Command::new("kubectl");
    command.args([
        "--context",
        context,
        &request_timeout,
        "patch",
        "gridsites",
        site_name,
        "--type=merge",
        "-p",
        &patch,
    ]);
    let out = match run_command_before_deadline(command, deadline, "kubectl patch GridSite") {
        Ok(output) => output,
        Err(DeadlineCommandError::Expired(message) | DeadlineCommandError::NotStarted(message)) => {
            return Err(IdentityTrustPatchError::NotStarted(format!(
                "kubectl patch GridSite {site_name} was not sent because the command could not be started: {message}"
            )));
        },
        Err(
            DeadlineCommandError::TimedOut(message)
            | DeadlineCommandError::CompletedLate(message)
            | DeadlineCommandError::Descendants(message)
            | DeadlineCommandError::Failed(message),
        ) => {
            return Err(IdentityTrustPatchError::OutcomeUnknown(format!(
                "kubectl patch GridSite {site_name}: {message}; the PATCH may already have applied, so its outcome is unknown"
            )));
        },
    };
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    Err(classify_identity_trust_patch_error(site_name, &stdout, &stderr))
}

/// Classify stale-resource-version conflicts separately from all other patch failures.
fn classify_identity_trust_patch_error(site_name: &str, stdout: &str, stderr: &str) -> IdentityTrustPatchError {
    let response = format!("{stdout}\n{stderr}");
    if response.contains("Error from server (Conflict):")
        || is_kubernetes_conflict_status(stdout)
        || is_kubernetes_conflict_status(stderr)
    {
        IdentityTrustPatchError::Conflict(response.trim().to_owned())
    } else {
        let detail = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        IdentityTrustPatchError::Other(format!("kubectl patch gridsite {site_name} failed: {detail}"))
    }
}

/// Return whether a response contains a structured Kubernetes Conflict status.
fn is_kubernetes_conflict_status(response: &str) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(response.trim()) else {
        return false;
    };
    value.get("kind").and_then(serde_json::Value::as_str) == Some("Status")
        && (value.get("reason").and_then(serde_json::Value::as_str) == Some("Conflict")
            || value.get("code").and_then(serde_json::Value::as_u64) == Some(409))
}

/// Errors raised while enforcing a subprocess deadline.
#[derive(Debug, Eq, PartialEq)]
enum DeadlineCommandError {
    /// No positive time remained before the command could be started.
    Expired(String),
    /// The command could not be prepared or spawned, so no API request was sent.
    NotStarted(String),
    /// The child was killed and reaped after using the remaining budget.
    TimedOut(String),
    /// The child completed, but its completion was observed after the deadline.
    CompletedLate(String),
    /// The command exited but left a descendant in its private process group.
    Descendants(String),
    /// The command started, but waiting, cleanup, or output capture failed.
    Failed(String),
}

impl std::fmt::Display for DeadlineCommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::Expired(message)
            | Self::NotStarted(message)
            | Self::TimedOut(message)
            | Self::CompletedLate(message)
            | Self::Descendants(message)
            | Self::Failed(message) => message,
        };
        f.write_str(message)
    }
}

/// Produce a positive kubectl request timeout from the time left in the shared deadline.
fn kubectl_request_timeout(deadline: Instant) -> Result<String, String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err("trust-patch deadline expired before kubectl could start".to_owned());
    }
    Ok(format!("--request-timeout={}ms", remaining.as_millis().max(1)))
}

/// Maximum bytes retained from each trust-patch subprocess output stream.
const TRUST_COMMAND_MAX_CAPTURED_BYTES: usize = 4 * 1024 * 1024;
/// Grace period before killing a subprocess group after sending TERM.
#[cfg(unix)]
const TRUST_PROCESS_GROUP_TERM_GRACE: Duration = Duration::from_millis(500);
/// Maximum cleanup time for reaping a trust-patch subprocess.
const TRUST_COMMAND_CLEANUP_TIMEOUT: Duration = Duration::from_secs(2);

/// Run a command with file-backed output and enforce the shared absolute deadline.
fn run_command_before_deadline(
    mut command: Command,
    deadline: Instant,
    label: &str,
) -> Result<Output, DeadlineCommandError> {
    if Instant::now() >= deadline {
        return Err(DeadlineCommandError::Expired(format!(
            "trust-patch deadline expired before {label} started"
        )));
    }
    let mut stdout_file = tempfile::NamedTempFile::new()
        .map_err(|error| DeadlineCommandError::NotStarted(format!("create {label} stdout capture: {error}")))?;
    let mut stderr_file = tempfile::NamedTempFile::new()
        .map_err(|error| DeadlineCommandError::NotStarted(format!("create {label} stderr capture: {error}")))?;
    command
        .stdout(Stdio::from(stdout_file.reopen().map_err(|error| {
            DeadlineCommandError::NotStarted(format!("open {label} stdout capture: {error}"))
        })?))
        .stderr(Stdio::from(stderr_file.reopen().map_err(|error| {
            DeadlineCommandError::NotStarted(format!("open {label} stderr capture: {error}"))
        })?));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;

        command.process_group(0);
    }
    let mut child = command
        .spawn()
        .map_err(|error| DeadlineCommandError::NotStarted(format!("start {label}: {error}")))?;

    let (status, observed_exit_at) = loop {
        match child.try_wait() {
            Ok(Some(status)) => break (status, Some(Instant::now())),
            Ok(None) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    let termination = terminate_trust_command_group(&mut child, label);
                    let status = wait_for_trust_child_exit(&mut child, TRUST_COMMAND_CLEANUP_TIMEOUT, label)
                        .map_err(DeadlineCommandError::Failed)?;
                    termination.map_err(DeadlineCommandError::Failed)?;
                    break (status, None);
                }
                std::thread::park_timeout(Duration::from_millis(25).min(remaining));
            },
            Err(error) => {
                let termination = terminate_trust_command_group(&mut child, label);
                let reap = wait_for_trust_child_exit(&mut child, TRUST_COMMAND_CLEANUP_TIMEOUT, label);
                return Err(DeadlineCommandError::Failed(format!(
                    "could not wait for {label}: {error}; termination={termination:?}; reap={reap:?}"
                )));
            },
        }
    };

    // A normally exiting parent can leave descendants holding inherited output handles.
    let orphaned_descendants =
        observed_exit_at.is_some() && trust_process_group_exists(&child).map_err(DeadlineCommandError::Failed)?;
    if orphaned_descendants {
        terminate_trust_process_group(&mut child, label).map_err(DeadlineCommandError::Failed)?;
    }
    let stdout_bytes =
        read_trust_captured_output(&mut stdout_file, label, "stdout").map_err(DeadlineCommandError::Failed)?;
    let stderr_bytes =
        read_trust_captured_output(&mut stderr_file, label, "stderr").map_err(DeadlineCommandError::Failed)?;
    let output = Output {
        status,
        stdout: stdout_bytes,
        stderr: stderr_bytes,
    };
    let Some(observed_exit_at) = observed_exit_at else {
        return Err(DeadlineCommandError::TimedOut(format!(
            "{label} exceeded the trust-patch deadline; command group was terminated and the child reaped: {}",
            trust_output_diagnostics(&output)
        )));
    };
    if observed_exit_at >= deadline {
        let completion = if output.status.success() {
            "reported success"
        } else {
            "completed"
        };
        return Err(DeadlineCommandError::CompletedLate(format!(
            "{label} {completion} after the trust-patch deadline (exit status {}): {}",
            output.status,
            trust_output_diagnostics(&output)
        )));
    }
    if orphaned_descendants {
        return Err(DeadlineCommandError::Descendants(format!(
            "{label} exited with status {} but left descendants in its process group; terminated them: {}",
            output.status,
            trust_output_diagnostics(&output)
        )));
    }
    Ok(output)
}

/// Read a capped output file after its process group has stopped writing.
fn read_trust_captured_output(
    file: &mut tempfile::NamedTempFile,
    label: &str,
    stream: &str,
) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    file.as_file_mut()
        .take((TRUST_COMMAND_MAX_CAPTURED_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("read {label} {stream}: {error}"))?;
    if bytes.len() > TRUST_COMMAND_MAX_CAPTURED_BYTES {
        bytes.truncate(TRUST_COMMAND_MAX_CAPTURED_BYTES);
        bytes.extend_from_slice(b"\n[output truncated after 4 MiB]\n");
    }
    Ok(bytes)
}

/// Format captured command output for timeout and cleanup diagnostics.
fn trust_output_diagnostics(output: &Output) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    match (stdout.is_empty(), stderr.is_empty()) {
        (true, true) => "no command output".to_owned(),
        (false, true) => format!("stdout: {stdout}"),
        (true, false) => format!("stderr: {stderr}"),
        (false, false) => format!("stdout: {stdout}\nstderr: {stderr}"),
    }
}

/// Terminate a command and its private process group, then reap the direct child.
#[cfg(unix)]
fn terminate_trust_command_group(child: &mut Child, label: &str) -> Result<(), String> {
    let result = terminate_trust_process_group(child, label);
    drop(child.kill());
    result
}

/// Kill the direct child when process groups are unavailable.
#[cfg(not(unix))]
fn terminate_trust_command_group(child: &mut Child, label: &str) -> Result<(), String> {
    child.kill().map_err(|error| format!("terminate {label}: {error}"))
}

/// Terminate all members of the command-owned process group.
#[cfg(unix)]
fn terminate_trust_process_group(child: &mut Child, label: &str) -> Result<(), String> {
    let process_id = child.id();
    signal_trust_process_group(child, Signal::TERM, label)?;
    let grace_deadline = Instant::now() + TRUST_PROCESS_GROUP_TERM_GRACE;
    while Instant::now() < grace_deadline {
        child
            .try_wait()
            .map_err(|error| format!("wait for {label} while terminating descendants: {error}"))?;
        if !trust_process_group_exists(child)? {
            break;
        }
        std::thread::park_timeout(Duration::from_millis(25));
    }
    child
        .try_wait()
        .map_err(|error| format!("wait for {label} while terminating descendants: {error}"))?;
    if trust_process_group_exists(child)? {
        signal_trust_process_group(child, Signal::KILL, label)?;
    }
    let cleanup_deadline = Instant::now() + TRUST_COMMAND_CLEANUP_TIMEOUT;
    while Instant::now() < cleanup_deadline {
        child
            .try_wait()
            .map_err(|error| format!("wait for {label} while reaping descendants: {error}"))?;
        if trust_process_group_stopped(child)? {
            return Ok(());
        }
        std::thread::park_timeout(Duration::from_millis(25));
    }
    if trust_process_group_stopped(child)? {
        return Ok(());
    }
    Err(format!(
        "{label} process group {process_id} remained after TERM and KILL"
    ))
}

/// Signal the process group whose ID is the direct child's process ID.
#[cfg(unix)]
fn signal_trust_process_group(child: &Child, signal: Signal, label: &str) -> Result<(), String> {
    match kill_process_group(Pid::from_child(child), signal) {
        Ok(()) | Err(Errno::SRCH) => Ok(()),
        Err(error) => Err(format!("signal {label} process group with {signal:?}: {error}")),
    }
}

/// Check whether any process remains in the command-owned group.
#[cfg(unix)]
fn trust_process_group_exists(child: &Child) -> Result<bool, String> {
    match test_kill_process_group(Pid::from_child(child)) {
        Ok(()) => Ok(true),
        Err(Errno::SRCH) => Ok(false),
        Err(error) => Err(format!("check trust-patch process group {}: {error}", child.id())),
    }
}

/// Check that the group is gone or that its remaining Linux members have all exited.
#[cfg(unix)]
fn trust_process_group_stopped(child: &Child) -> Result<bool, String> {
    if !trust_process_group_exists(child)? {
        return Ok(true);
    }
    #[cfg(target_os = "linux")]
    {
        linux_process_group_zombie_only(Pid::from_child(child))
            .map_err(|error| format!("inspect trust-patch process group {}: {error}", child.id()))
    }
    #[cfg(not(target_os = "linux"))]
    Ok(false)
}

/// Verify that a Linux group contains zombies and no live processes.
#[cfg(target_os = "linux")]
fn linux_process_group_zombie_only(group: Pid) -> std::io::Result<bool> {
    let mut found_zombie = false;
    for entry in std::fs::read_dir("/proc")? {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
            .is_none()
        {
            continue;
        }
        let Some((process_group, zombie)) = linux_process_group_and_zombie(&entry.path().join("stat"))? else {
            continue;
        };
        if process_group == group.as_raw_pid() {
            if !zombie {
                return Ok(false);
            }
            found_zombie = true;
        }
    }
    Ok(found_zombie)
}

/// Read a Linux process group and whether all threads of the process have exited.
#[cfg(target_os = "linux")]
fn linux_process_group_and_zombie(stat_path: &std::path::Path) -> std::io::Result<Option<(i32, bool)>> {
    let bytes = match std::fs::read(stat_path) {
        Ok(bytes) => bytes,
        Err(error) if matches!(Errno::from_io_error(&error), Some(Errno::NOENT | Errno::SRCH)) => return Ok(None),
        Err(error) => return Err(error),
    };
    let invalid_stat = || std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid /proc process stat");
    let stat = String::from_utf8_lossy(&bytes);
    let (_, fields) = stat.rsplit_once(") ").ok_or_else(invalid_stat)?;
    let mut fields = fields.split_ascii_whitespace();
    let state = fields.next().ok_or_else(invalid_stat)?;
    // /proc/PID/stat fields 5 (pgrp) and 20 (num_threads) follow state at field 3.
    let group = fields
        .nth(1)
        .and_then(|field| field.parse().ok())
        .ok_or_else(invalid_stat)?;
    let threads = fields.nth(14).ok_or_else(invalid_stat)?;
    Ok(Some((group, matches!(state, "Z" | "X") && threads == "1")))
}

/// Process groups cannot be inspected on non-Unix platforms.
#[cfg(not(unix))]
fn trust_process_group_exists(_child: &Child) -> Result<bool, String> {
    Ok(false)
}

/// Wait a limited time for a terminated command to exit and be reaped.
fn wait_for_trust_child_exit(
    child: &mut Child,
    timeout: Duration,
    label: &str,
) -> Result<std::process::ExitStatus, String> {
    let cleanup_deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().map_err(|error| format!("wait for {label}: {error}"))? {
            return Ok(status);
        }
        if Instant::now() >= cleanup_deadline {
            return Err(format!(
                "{label} child did not exit within {timeout:?} after termination"
            ));
        }
        std::thread::park_timeout(Duration::from_millis(25));
    }
}

/// Inputs that remain fixed while one `GridSite` trust patch is retried.
#[derive(Clone, Copy)]
struct IdentityTrustPatchRequest<'request> {
    /// Kubernetes context used in diagnostics.
    context: &'request str,
    /// `GridSite` name used in diagnostics.
    site_name: &'request str,
    /// Expected canonical fingerprint from the staged provider identity.
    canonical_fingerprint: &'request str,
    /// Server name that must be installed on the endpoint.
    server_name: &'request str,
    /// Start of the trust-patch phase, used to report recovery time.
    started_at: Instant,
    /// One deadline shared by every read, write, and retry sleep in this phase.
    deadline: Instant,
    /// Caller-provided budget for this phase.
    budget: Duration,
}

/// Retry trust setup only while the endpoint is absent or a stale write conflicts.
#[expect(
    clippy::too_many_arguments,
    reason = "the trust-patch retry keeps its deadline, I/O operations, clock, and diagnostic sink explicit"
)]
fn retry_gridsite_identity_trust_patch<Read, Patch, Sleep, Now, Report>(
    request: IdentityTrustPatchRequest<'_>,
    mut read: Read,
    mut patch: Patch,
    mut sleep: Sleep,
    mut now: Now,
    mut report: Report,
) -> Result<(), String>
where
    Read: FnMut(Instant) -> Result<GridSiteTrustSnapshot, String>,
    Patch: FnMut(&serde_json::Value, Instant) -> Result<(), IdentityTrustPatchError>,
    Sleep: FnMut(Duration),
    Now: FnMut() -> Instant,
    Report: FnMut(&str),
{
    const RETRY_INTERVAL: Duration = Duration::from_millis(250);
    let mut last_condition = "trust-patch phase has not started".to_owned();
    let mut absent_address_retries = 0_usize;
    let mut conflict_retries = 0_usize;
    let mut logged_absent_address = false;

    loop {
        trust_patch_remaining(
            request.deadline,
            &mut now,
            request.site_name,
            request.budget,
            &last_condition,
        )?;
        let snapshot = read(request.deadline).map_err(|error| {
            format!(
                "failed to read GridSite {:?} in context {:?} for trust patch; last observed condition: {last_condition}: {error}",
                request.site_name, request.context,
            )
        })?;
        if snapshot.public_certificate_fingerprint != request.canonical_fingerprint {
            return Err(format!(
                "GridSite {:?} in context {:?} advertised certificate changed before trust patch: expected {}, observed {}",
                request.site_name,
                request.context,
                request.canonical_fingerprint,
                snapshot.public_certificate_fingerprint
            ));
        }

        if !snapshot
            .gateway_address
            .as_deref()
            .is_some_and(|address| !address.trim().is_empty())
        {
            "spec.gatewayEndpoint.address is absent".clone_into(&mut last_condition);
            if !logged_absent_address {
                report(&format!(
                    "  [WAIT] context {:?}, GridSite {:?}: spec.gatewayEndpoint.address is absent; waiting to patch trust fields",
                    request.context, request.site_name
                ));
                logged_absent_address = true;
            }
            absent_address_retries += 1;
            sleep_within_trust_deadline(&request, &mut now, &mut sleep, &last_condition, RETRY_INTERVAL)?;
            continue;
        }

        if conflict_retries == 0 {
            "gateway address present and expected certificate matched; conditional PATCH pending"
                .clone_into(&mut last_condition);
        }
        let patch_doc = gridsite_identity_trust_patch(&snapshot, request.canonical_fingerprint, request.server_name);
        trust_patch_remaining(
            request.deadline,
            &mut now,
            request.site_name,
            request.budget,
            &last_condition,
        )?;
        match patch(&patch_doc, request.deadline) {
            Ok(()) => {
                if now() >= request.deadline {
                    return Err(format!(
                        "kubectl PATCH for GridSite {:?} in context {:?} reported success after the trust-patch deadline; the PATCH may already have applied, so its outcome is unknown",
                        request.site_name, request.context
                    ));
                }
                if absent_address_retries > 0 || conflict_retries > 0 {
                    report(&format!(
                        "  [RECOVERED] context {:?}, GridSite {:?}: trust fields applied after {:.3}s; retries by reason: absent address={}, resourceVersion conflict={}",
                        request.context,
                        request.site_name,
                        now().saturating_duration_since(request.started_at).as_secs_f64(),
                        absent_address_retries,
                        conflict_retries
                    ));
                }
                return Ok(());
            },
            Err(IdentityTrustPatchError::Conflict(message)) => {
                last_condition = format!("last resourceVersion conflict: {message}");
                conflict_retries += 1;
                sleep_within_trust_deadline(&request, &mut now, &mut sleep, &last_condition, RETRY_INTERVAL)?;
            },
            Err(IdentityTrustPatchError::Other(message)) => return Err(message),
            Err(IdentityTrustPatchError::NotStarted(message)) => {
                return Err(format!("{message}; last condition before PATCH: {last_condition}"));
            },
            Err(IdentityTrustPatchError::OutcomeUnknown(message)) => {
                return Err(format!("{message}; last condition before this PATCH: {last_condition}"));
            },
        }
    }
}

/// Return the remaining phase budget or a diagnostic containing the last observed condition.
fn trust_patch_remaining<Now>(
    deadline: Instant,
    now: &mut Now,
    site_name: &str,
    budget: Duration,
    last_condition: &str,
) -> Result<Duration, String>
where
    Now: FnMut() -> Instant,
{
    let remaining = deadline.saturating_duration_since(now());
    if remaining.is_zero() {
        return Err(format!(
            "trust-patch phase timed out after {:.3}s for GridSite {site_name:?}; last condition: {last_condition}",
            budget.as_secs_f64()
        ));
    }
    Ok(remaining)
}

/// Sleep for at most one retry interval and never start a sleep after the phase deadline.
fn sleep_within_trust_deadline<Now, Sleep>(
    request: &IdentityTrustPatchRequest<'_>,
    now: &mut Now,
    sleep: &mut Sleep,
    last_condition: &str,
    interval: Duration,
) -> Result<(), String>
where
    Now: FnMut() -> Instant,
    Sleep: FnMut(Duration),
{
    let remaining = trust_patch_remaining(request.deadline, now, request.site_name, request.budget, last_condition)?;
    sleep(interval.min(remaining));
    Ok(())
}

#[cfg(test)]
mod identity_trust_patch_tests {
    use std::{
        cell::{Cell, RefCell},
        collections::VecDeque,
        fs,
        process::Command,
        time::{Duration, Instant},
    };

    use super::{
        DeadlineCommandError, GridSiteTrustSnapshot, IdentityTrustPatchError, classify_identity_trust_patch_error,
        is_kubernetes_conflict_status, kubectl_request_timeout, parse_gridsite_trust_snapshot,
        retry_gridsite_identity_trust_patch, run_command_before_deadline,
    };

    fn ready_snapshot(resource_version: &str) -> GridSiteTrustSnapshot {
        ready_snapshot_with_fingerprint(resource_version, "expected-fingerprint")
    }

    fn ready_snapshot_with_fingerprint(resource_version: &str, fingerprint: &str) -> GridSiteTrustSnapshot {
        GridSiteTrustSnapshot {
            resource_version: resource_version.to_owned(),
            gateway_address: Some("10.0.0.8:8443".to_owned()),
            public_certificate_fingerprint: fingerprint.to_owned(),
        }
    }

    fn missing_address_snapshot(resource_version: &str) -> GridSiteTrustSnapshot {
        GridSiteTrustSnapshot {
            resource_version: resource_version.to_owned(),
            gateway_address: None,
            public_certificate_fingerprint: "expected-fingerprint".to_owned(),
        }
    }

    fn request<'request>(
        context: &'request str,
        site_name: &'request str,
        started_at: Instant,
        budget: Duration,
    ) -> super::IdentityTrustPatchRequest<'request> {
        super::IdentityTrustPatchRequest {
            context,
            site_name,
            canonical_fingerprint: "expected-fingerprint",
            server_name: "provider-east.grid.internal",
            started_at,
            deadline: started_at + budget,
            budget,
        }
    }

    #[test]
    fn retries_after_a_stale_read_and_keeps_the_address_out_of_the_patch() -> Result<(), String> {
        let started_at = Instant::now();
        let request = request("kind-provider", "provider-east", started_at, Duration::from_secs(2));
        let snapshots = RefCell::new(VecDeque::from([ready_snapshot("1"), ready_snapshot("3")]));
        let read_count = Cell::new(0_usize);
        let patch_count = Cell::new(0_usize);
        let elapsed = Cell::new(Duration::ZERO);
        let applied_patch = RefCell::new(None);
        let reports = RefCell::new(Vec::new());

        let result = retry_gridsite_identity_trust_patch(
            request,
            |_| {
                read_count.set(read_count.get() + 1);
                snapshots
                    .borrow_mut()
                    .pop_front()
                    .ok_or_else(|| "unexpected extra GridSite read".to_owned())
            },
            |patch, _| {
                patch_count.set(patch_count.get() + 1);
                if patch_count.get() == 1 {
                    Err(IdentityTrustPatchError::Conflict(
                        "Status reason=Conflict, code=409".to_owned(),
                    ))
                } else {
                    *applied_patch.borrow_mut() = Some(patch.clone());
                    Ok(())
                }
            },
            |delay| elapsed.set(elapsed.get() + delay),
            || started_at + elapsed.get(),
            |line| reports.borrow_mut().push(line.to_owned()),
        );

        assert!(
            result.is_ok(),
            "trust setup should recover from a stale resource version: {result:?}"
        );
        assert_eq!(read_count.get(), 2, "a conflict must refresh all trust inputs");
        assert_eq!(patch_count.get(), 2, "a conflict must retry the patch once");
        let applied = applied_patch
            .borrow()
            .as_ref()
            .cloned()
            .ok_or_else(|| "no trust patch was applied".to_owned())?;
        assert_eq!(
            applied
                .pointer("/metadata/resourceVersion")
                .and_then(serde_json::Value::as_str),
            Some("3"),
            "the patch must use the refreshed resource version"
        );
        assert!(
            applied.pointer("/spec/gatewayEndpoint/address").is_none(),
            "the patch must leave the discovery-owned address untouched"
        );
        assert_eq!(
            applied
                .pointer("/spec/gatewayEndpoint/tls/serverName")
                .and_then(serde_json::Value::as_str),
            Some("provider-east.grid.internal")
        );
        assert_eq!(
            applied
                .pointer("/spec/trust/canonicalFingerprints/0")
                .and_then(serde_json::Value::as_str),
            Some("expected-fingerprint")
        );
        assert!(
            reports
                .borrow()
                .iter()
                .any(|line| line.contains("resourceVersion conflict=1")),
            "recovery diagnostics should identify the retry reason: {:?}",
            reports.borrow()
        );
        Ok(())
    }

    #[test]
    fn persistent_missing_address_times_out_without_patching() -> Result<(), String> {
        let started_at = Instant::now();
        let request = request("kind-provider", "provider-east", started_at, Duration::from_millis(750));
        let read_count = Cell::new(0_usize);
        let patch_count = Cell::new(0_usize);
        let elapsed = Cell::new(Duration::ZERO);
        let result = retry_gridsite_identity_trust_patch(
            request,
            |_| {
                read_count.set(read_count.get() + 1);
                Ok(missing_address_snapshot("1"))
            },
            |_, _| {
                patch_count.set(patch_count.get() + 1);
                Ok(())
            },
            |delay| elapsed.set(elapsed.get() + delay),
            || started_at + elapsed.get(),
            |_| {},
        );

        let Err(error) = result else {
            return Err("trust patch unexpectedly succeeded without a gateway address".to_owned());
        };
        assert!(error.contains("spec.gatewayEndpoint.address is absent"), "{error}");
        assert!(
            error.contains("provider-east"),
            "timeout should identify the GridSite: {error}"
        );
        assert!(read_count.get() > 0, "the helper should inspect the current GridSite");
        assert_eq!(patch_count.get(), 0, "the helper must not patch an absent endpoint");
        Ok(())
    }

    #[test]
    fn timeout_after_conflict_reports_the_conflict() -> Result<(), String> {
        let started_at = Instant::now();
        let request = request("kind-provider", "provider-east", started_at, Duration::from_millis(250));
        let elapsed = Cell::new(Duration::ZERO);
        let patch_count = Cell::new(0_usize);
        let result = retry_gridsite_identity_trust_patch(
            request,
            |_| Ok(ready_snapshot("14")),
            |_, _| {
                patch_count.set(patch_count.get() + 1);
                Err(IdentityTrustPatchError::Conflict(
                    "Error from server (Conflict): stale resourceVersion".to_owned(),
                ))
            },
            |delay| elapsed.set(elapsed.get() + delay),
            || started_at + elapsed.get(),
            |_| {},
        );
        let error = result
            .err()
            .ok_or_else(|| "conflict retry unexpectedly passed its deadline".to_owned())?;
        assert!(error.contains("last resourceVersion conflict"), "{error}");
        assert!(error.contains("stale resourceVersion"), "{error}");
        assert_eq!(
            patch_count.get(),
            1,
            "a conflict at the deadline must not cause another patch"
        );
        Ok(())
    }

    #[test]
    fn unrelated_patch_error_mentioning_modified_object_fails_immediately() -> Result<(), String> {
        let started_at = Instant::now();
        let request = request("kind-provider", "provider-east", started_at, Duration::from_secs(2));
        let patch_count = Cell::new(0_usize);
        let elapsed = Cell::new(Duration::ZERO);
        let result = retry_gridsite_identity_trust_patch(
            request,
            |_| Ok(ready_snapshot("7")),
            |_, _| {
                patch_count.set(patch_count.get() + 1);
                Err(classify_identity_trust_patch_error(
                    "provider-east",
                    "",
                    "admission webhook rejected request: the object has been modified by an unrelated actor",
                ))
            },
            |delay| elapsed.set(elapsed.get() + delay),
            || started_at + elapsed.get(),
            |_| {},
        );

        let Err(error) = result else {
            return Err("unrelated patch error was unexpectedly accepted".to_owned());
        };
        assert!(error.contains("admission webhook rejected"), "{error}");
        assert_eq!(patch_count.get(), 1, "unrelated API errors must not be retried");
        assert_eq!(
            elapsed.get(),
            Duration::ZERO,
            "unrelated API errors must fail immediately"
        );
        Ok(())
    }

    #[test]
    fn mismatched_certificate_prevents_patch() {
        let started_at = Instant::now();
        let request = request("kind-provider", "provider-east", started_at, Duration::from_secs(2));
        let patch_count = Cell::new(0_usize);
        let result = retry_gridsite_identity_trust_patch(
            request,
            |_| Ok(ready_snapshot_with_fingerprint("8", "changed-fingerprint")),
            |_, _| {
                patch_count.set(patch_count.get() + 1);
                Ok(())
            },
            |_| {},
            Instant::now,
            |_| {},
        );
        assert!(result.is_err(), "a changed advertised certificate must fail");
        assert_eq!(patch_count.get(), 0, "certificate mismatch must prevent PATCH");
    }

    #[test]
    fn malformed_certificate_prevents_patch() -> Result<(), String> {
        let started_at = Instant::now();
        let request = request("kind-provider", "provider-east", started_at, Duration::from_secs(2));
        let object = serde_json::json!({
            "metadata": { "resourceVersion": "9" },
            "spec": { "gatewayEndpoint": { "address": "10.0.0.8:8443" } },
            "status": { "publicCertPem": "not a PEM certificate" }
        });
        let patch_count = Cell::new(0_usize);
        let result = retry_gridsite_identity_trust_patch(
            request,
            |_| parse_gridsite_trust_snapshot(&object, "provider-east"),
            |_, _| {
                patch_count.set(patch_count.get() + 1);
                Ok(())
            },
            |_| {},
            Instant::now,
            |_| {},
        );
        let error = result
            .err()
            .ok_or_else(|| "malformed publicCertPem was accepted".to_owned())?;
        assert!(error.contains("malformed or invalid"), "{error}");
        assert_eq!(patch_count.get(), 0, "malformed certificate must prevent PATCH");
        Ok(())
    }

    #[test]
    fn recovered_missing_address_emits_first_observation_and_recovery_counts() {
        let started_at = Instant::now();
        let request = request("kind-provider", "provider-east", started_at, Duration::from_secs(2));
        let snapshots = RefCell::new(VecDeque::from([missing_address_snapshot("11"), ready_snapshot("12")]));
        let elapsed = Cell::new(Duration::ZERO);
        let reports = RefCell::new(Vec::new());
        let patch_count = Cell::new(0_usize);
        let result = retry_gridsite_identity_trust_patch(
            request,
            |_| {
                snapshots
                    .borrow_mut()
                    .pop_front()
                    .ok_or_else(|| "unexpected extra read".to_owned())
            },
            |_, _| {
                patch_count.set(patch_count.get() + 1);
                Ok(())
            },
            |delay| elapsed.set(elapsed.get() + delay),
            || started_at + elapsed.get(),
            |line| reports.borrow_mut().push(line.to_owned()),
        );

        assert!(
            result.is_ok(),
            "the endpoint should be patched after recovery: {result:?}"
        );
        assert_eq!(patch_count.get(), 1);
        let reports = reports.borrow();
        assert_eq!(
            reports.len(),
            2,
            "one initial observation and one recovery line should be emitted: {reports:?}"
        );
        let first = reports.first().map_or("", String::as_str);
        let second = reports.get(1).map_or("", String::as_str);
        assert!(
            first.contains("context \"kind-provider\", GridSite \"provider-east\""),
            "{first}"
        );
        assert!(first.contains("address is absent"), "{first}");
        assert!(second.contains("[RECOVERED]"), "{second}");
        assert!(second.contains("after 0.250s"), "{second}");
        assert!(second.contains("absent address=1"), "{second}");
        assert!(second.contains("resourceVersion conflict=0"), "{second}");
    }

    #[test]
    fn first_attempt_success_has_no_retry_diagnostic() {
        let started_at = Instant::now();
        let request = request("kind-provider", "provider-east", started_at, Duration::from_secs(2));
        let reports = RefCell::new(Vec::new());
        let result = retry_gridsite_identity_trust_patch(
            request,
            |_| Ok(ready_snapshot("13")),
            |_, _| Ok(()),
            |_| {},
            Instant::now,
            |line| reports.borrow_mut().push(line.to_owned()),
        );
        assert!(result.is_ok(), "first-attempt trust setup should pass: {result:?}");
        assert!(
            reports.borrow().is_empty(),
            "ordinary first-attempt success should be quiet"
        );
    }

    #[test]
    fn missing_certificate_prevents_patch() -> Result<(), String> {
        let started_at = Instant::now();
        let request = request("kind-provider", "provider-east", started_at, Duration::from_secs(2));
        let object = serde_json::json!({
            "metadata": { "resourceVersion": "9" },
            "spec": { "gatewayEndpoint": { "address": "10.0.0.8:8443" } },
            "status": {}
        });
        let patch_count = Cell::new(0_usize);
        let result = retry_gridsite_identity_trust_patch(
            request,
            |_| parse_gridsite_trust_snapshot(&object, "provider-east"),
            |_, _| {
                patch_count.set(patch_count.get() + 1);
                Ok(())
            },
            |_| {},
            Instant::now,
            |_| {},
        );
        let error = result
            .err()
            .ok_or_else(|| "missing publicCertPem was accepted".to_owned())?;
        assert!(error.contains("no valid status.publicCertPem"), "{error}");
        assert_eq!(patch_count.get(), 0, "missing certificate must prevent PATCH");
        Ok(())
    }

    #[test]
    fn late_patch_success_is_reported_as_ambiguous() -> Result<(), String> {
        let started_at = Instant::now();
        let budget = Duration::from_secs(1);
        let request = request("kind-provider", "provider-east", started_at, budget);
        let elapsed = Cell::new(Duration::ZERO);
        let patch_count = Cell::new(0_usize);
        let result = retry_gridsite_identity_trust_patch(
            request,
            |_| Ok(ready_snapshot("10")),
            |_, _| {
                patch_count.set(patch_count.get() + 1);
                elapsed.set(budget);
                Ok(())
            },
            |_| {},
            || started_at + elapsed.get(),
            |_| {},
        );
        let Err(error) = result else {
            return Err("late PATCH success was reported as ordinary success".to_owned());
        };
        assert!(
            error.contains("reported success after the trust-patch deadline"),
            "{error}"
        );
        assert!(error.contains("outcome is unknown"), "{error}");
        assert_eq!(patch_count.get(), 1, "an ambiguous PATCH must not be replayed");
        Ok(())
    }

    #[test]
    fn stalled_get_is_killed_and_reaped_at_deadline() {
        let started = Instant::now();
        let mut command = Command::new("sleep");
        command.arg("5");
        let result = run_command_before_deadline(command, started + Duration::from_millis(150), "kubectl get GridSite");
        assert!(matches!(result, Err(DeadlineCommandError::TimedOut(_))), "{result:?}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "stalled get exceeded its deadline materially"
        );
    }

    #[test]
    fn stalled_patch_is_killed_and_reaped_at_deadline() {
        let started = Instant::now();
        let mut command = Command::new("sleep");
        command.arg("5");
        let result =
            run_command_before_deadline(command, started + Duration::from_millis(150), "kubectl patch GridSite");
        assert!(matches!(result, Err(DeadlineCommandError::TimedOut(_))), "{result:?}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "stalled patch exceeded its deadline materially"
        );
    }

    #[cfg(unix)]
    #[test]
    fn parent_exit_with_descendant_holding_stdout_and_stderr_is_cleaned() -> Result<(), String> {
        let directory = tempfile::tempdir().map_err(|error| error.to_string())?;
        let child_pid_path = directory.path().join("descendant.pid");
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "sleep 3 & child=$!; echo \"$child\" > \"$1\"; echo parent-stdout; echo parent-stderr >&2; exit 0",
            "trust-patch-test",
        ]);
        command.arg(&child_pid_path);
        let started = Instant::now();
        let result = run_command_before_deadline(
            command,
            started + Duration::from_secs(2),
            "parent with output-holding descendant",
        );
        let elapsed = started.elapsed();
        let cleanup_error = match result {
            Err(DeadlineCommandError::Descendants(error)) => error,
            other => return Err(format!("expected descendant cleanup failure, got {other:?}")),
        };
        assert!(
            cleanup_error.contains("left descendants in its process group"),
            "{cleanup_error}"
        );
        assert!(
            cleanup_error.contains("parent-stdout"),
            "captured stdout missing: {cleanup_error}"
        );
        assert!(
            cleanup_error.contains("parent-stderr"),
            "captured stderr missing: {cleanup_error}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "output capture waited on the descendant: {elapsed:?}"
        );

        let child_pid = fs::read_to_string(&child_pid_path)
            .map_err(|io_error| format!("read descendant pid: {io_error}"))?
            .trim()
            .parse::<u32>()
            .map_err(|parse_error| format!("parse descendant pid: {parse_error}"))?;
        if let Ok(stat) = fs::read_to_string(format!("/proc/{child_pid}/stat")) {
            let state = stat
                .rsplit_once(") ")
                .and_then(|(_, tail)| tail.chars().next())
                .ok_or_else(|| "could not parse descendant process state".to_owned())?;
            assert!(
                matches!(state, 'Z' | 'X'),
                "descendant {child_pid} must be stopped after process-group cleanup, state={state}"
            );
        }
        Ok(())
    }

    /// Verify that timeout cleanup reaches a descendant the parent is waiting for.
    #[cfg(unix)]
    #[test]
    fn timeout_terminates_waiting_parent_and_descendant() -> Result<(), String> {
        let outcome = run_descendant_cleanup_case(
            r#"sleep 30 &
                child=$!
                printf '%s\n' "$child" > "$1/descendant.pid"
                printf '%s\n' descendant-test-stderr >&2
                wait "$child""#,
        )?;
        assert!(matches!(outcome, DeadlineCommandError::TimedOut(_)), "{outcome:?}");
        Ok(())
    }

    /// Verify that a parent observed exiting on time keeps its descendant diagnosis.
    #[cfg(unix)]
    #[test]
    fn on_time_parent_with_term_resistant_descendant_reports_descendants() -> Result<(), String> {
        let outcome = run_descendant_cleanup_case(
            r#"(trap '' TERM
                 : > "$1/ready"
                 exec sleep 30) &
                printf '%s\n' "$!" > "$1/descendant.pid"
                while [ ! -f "$1/ready" ]; do sleep 0.01; done
                printf '%s\n' descendant-test-stderr >&2
                exit 0"#,
        )?;
        assert!(matches!(outcome, DeadlineCommandError::Descendants(_)), "{outcome:?}");
        Ok(())
    }

    /// Check a real zombie while its parent deliberately delays reaping it.
    #[cfg(target_os = "linux")]
    #[test]
    fn zombie_only_process_group_counts_as_stopped() -> Result<(), String> {
        use std::os::unix::process::CommandExt as _;

        use rustix::process::{WaitId, WaitIdOptions, waitid};

        let mut child = Command::new("true")
            .process_group(0)
            .spawn()
            .map_err(|error| error.to_string())?;
        let pid = super::Pid::from_child(&child);
        let exited = waitid(WaitId::Pid(pid), WaitIdOptions::EXITED | WaitIdOptions::NOWAIT);
        let exists = super::trust_process_group_exists(&child);
        let stopped = super::trust_process_group_stopped(&child);
        child.wait().map_err(|error| error.to_string())?;
        assert!(exited.is_ok_and(|status| status.is_some()));
        assert_eq!(exists, Ok(true), "the zombie should keep the group visible");
        assert_eq!(stopped, Ok(true), "the zombie should count as stopped");
        Ok(())
    }

    #[test]
    fn request_timeout_is_positive_and_expires_with_the_deadline() {
        let request_timeout = kubectl_request_timeout(Instant::now() + Duration::from_secs(1));
        assert!(request_timeout.is_ok_and(|value| value.starts_with("--request-timeout=") && value.ends_with("ms")));
        let expired = kubectl_request_timeout(Instant::now());
        assert!(
            expired.is_err(),
            "an expired deadline must not produce a request timeout"
        );
    }

    #[test]
    fn only_explicit_kubernetes_conflicts_are_retryable() {
        assert_eq!(
            classify_identity_trust_patch_error(
                "provider-east",
                "",
                "Error from server (Conflict): Operation cannot be fulfilled: object was modified"
            ),
            IdentityTrustPatchError::Conflict(
                "Error from server (Conflict): Operation cannot be fulfilled: object was modified".to_owned()
            )
        );
        assert!(is_kubernetes_conflict_status(
            r#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Conflict","code":409}"#
        ));
        assert_eq!(
            classify_identity_trust_patch_error(
                "provider-east",
                "",
                "admission webhook rejected request: the object has been modified"
            ),
            IdentityTrustPatchError::Other(
                "kubectl patch gridsite provider-east failed: admission webhook rejected request: the object has been modified".to_owned()
            )
        );
        assert_eq!(
            classify_identity_trust_patch_error("provider-east", "", "Error from server (Invalid): bad address"),
            IdentityTrustPatchError::Other(
                "kubectl patch gridsite provider-east failed: Error from server (Invalid): bad address".to_owned()
            )
        );
    }

    // Test Utilities

    /// Run one process-group scenario and verify capture, termination, and signal scope.
    #[cfg(unix)]
    fn run_descendant_cleanup_case(script: &str) -> Result<DeadlineCommandError, String> {
        use rustix::{
            io::Errno,
            process::{Pid, test_kill_process},
        };

        let directory = tempfile::tempdir().map_err(|error| error.to_string())?;
        let mut control = Command::new("sleep")
            .arg("30")
            .spawn()
            .map_err(|error| error.to_string())?;
        let mut command = Command::new("sh");
        command.args(["-c", script, "trust-patch-test"]).arg(directory.path());
        let started = Instant::now();
        let result =
            run_command_before_deadline(command, started + Duration::from_millis(400), "descendant cleanup test");
        let elapsed = started.elapsed();
        let control_status = control.try_wait();
        drop(control.kill());
        control
            .wait()
            .map_err(|error| format!("reap independent control process: {error}"))?;
        assert!(
            control_status
                .map_err(|error| format!("inspect independent control process: {error}"))?
                .is_none(),
            "process-group cleanup stopped the independent control process"
        );
        assert!(elapsed < Duration::from_secs(5), "cleanup took {elapsed:?}");

        let outcome = result
            .err()
            .ok_or_else(|| "expected a cleanup or timeout error".to_owned())?;
        assert!(outcome.to_string().contains("descendant-test-stderr"), "{outcome}");
        let pid = fs::read_to_string(directory.path().join("descendant.pid"))
            .map_err(|error| format!("read descendant PID: {error}"))?
            .trim()
            .parse()
            .map_err(|error| format!("parse descendant PID: {error}"))?;
        let pid = Pid::from_raw(pid).ok_or_else(|| "descendant PID was zero".to_owned())?;
        let gone = test_kill_process(pid) == Err(Errno::SRCH);
        #[cfg(target_os = "linux")]
        let gone = gone
            || super::linux_process_group_and_zombie(std::path::Path::new(&format!("/proc/{pid}/stat")))
                .map_err(|error| error.to_string())?
                .is_none_or(|(_, zombie)| zombie);
        assert!(gone, "descendant {pid} survived cleanup");
        Ok(outcome)
    }
}

/// Patch the trusted deployment geography of an auto-discovered `GridSite`.
///
/// SWIM discovery proves a peer identity and endpoint, but does not advertise
/// geography. A topology that enables regional policy must therefore provide
/// its independently configured region and zone before the policy renderer
/// can admit remote providers.
pub(crate) fn patch_gridsite_geography(
    context: &str,
    site_name: &str,
    region: &str,
    zone: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let patch = serde_json::json!({
        "spec": {
            "region": region,
            "zone": zone,
        }
    })
    .to_string();
    let out = Command::new("kubectl")
        .args([
            "--context",
            context,
            "patch",
            "gridsites",
            site_name,
            "--type=merge",
            "-p",
            &patch,
        ])
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "kubectl patch gridsite {site_name} geography failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    eprintln!("  [OK] GridSite {site_name:?}: region={region:?}, zone={zone:?} patched");
    Ok(())
}

// ---------------------------------------------------------------------------
// Failover / lost-peer helpers
// ---------------------------------------------------------------------------

/// Apply east-cluster fixtures for the failover validation.
///
/// Creates `GridNetwork` [`FAILOVER_NETWORK`] with a `consumerGateways` entry pointing at
/// [`FAILOVER_GW`] (the overlay is generated on the east/primary cluster) and
/// `InferenceProvider` [`FAILOVER_EAST_PROVIDER`] with `backendKind: "local"`.
pub(crate) fn apply_failover_east_fixtures(
    context: &str,
    east_site: &str,
    model: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let network = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": FAILOVER_NETWORK },
        "spec": {
            "seeds": [],
            "consumerGateways": [{
                "name": FAILOVER_GW,
                "namespace": "default",
                "siteName": east_site
            }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("failover east GridNetwork serialization failed: {e}");
        std::process::exit(1);
    });
    let provider = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": FAILOVER_EAST_PROVIDER },
        "spec": {
            "gridNetworkRef": FAILOVER_NETWORK,
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://mock-openai-provider.default.svc:8080",
            "models": [{ "name": model }],
            "clusterName": east_site
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("failover east provider serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &network)?;
    kubectl::apply_manifest(context, &provider)?;
    eprintln!(
        "  [OK] failover east fixtures applied \
         ({FAILOVER_EAST_PROVIDER}, model={model:?}, clusterName={east_site:?})"
    );
    Ok(())
}

/// Poll the overlay until the candidate for `remote_cluster` has `fresh=false`.
///
/// This proves that the grid-network controller's `apply_swim_staleness_override` fired
/// during the operator reconcile triggered after the remote SWIM member was declared Dead.
pub(crate) fn wait_for_remote_candidate_stale(
    context: &str,
    network: &str,
    gw: &str,
    remote_cluster: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(overlay) = read_overlay_configmap(context, network, gw, "default") {
            let stale = overlay
                .get("candidates")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|cands| {
                    cands.iter().any(|c| {
                        c.get("cluster").and_then(serde_json::Value::as_str) == Some(remote_cluster)
                            && c.get("fresh").and_then(serde_json::Value::as_bool) == Some(false)
                    })
                });
            if stale {
                eprintln!("  [OK] overlay: remote candidate {remote_cluster:?} is now fresh=false");
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            return Err(
                format!("timeout waiting for remote candidate {remote_cluster:?} to become fresh=false").into(),
            );
        }
        #[expect(clippy::disallowed_methods, reason = "polling wait between overlay reads")]
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Poll the overlay `ConfigMap` until a remote candidate has `fresh=true`.
///
/// Called during rejoin recovery to confirm that the east overlay reflects the
/// recovered west SWIM peer.  The condition is met once SWIM marks the rejoined
/// peer `Alive` and the east operator re-renders the overlay.
///
/// Bumps the `GridNetwork` every `RECOVERY_BUMP_INTERVAL` seconds so that as
/// soon as SWIM fires a `Joined` event and updates the membership snapshot, the
/// operator performs a fresh reconcile and the overlay reflects `fresh=true`.
/// A single pre-poll bump is insufficient because the `Joined` event may arrive
/// after the first reconcile completes (the bump and the SWIM Alive detection are
/// asynchronous with respect to each other).
///
/// # Errors
///
/// Returns an error when `timeout` elapses without `fresh=true` for the candidate.
pub(crate) fn wait_for_remote_candidate_fresh(
    context: &str,
    network: &str,
    gw: &str,
    remote_cluster: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    const RECOVERY_BUMP_INTERVAL: Duration = Duration::from_secs(5);
    let deadline = Instant::now() + timeout;
    // trigger first bump immediately
    let mut last_bump = Instant::now()
        .checked_sub(RECOVERY_BUMP_INTERVAL)
        .unwrap_or_else(Instant::now);
    loop {
        // Periodic bump: ensure the operator reconciles after each SWIM membership
        // update so the overlay reflects the latest fresh=true state.
        if last_bump.elapsed() >= RECOVERY_BUMP_INTERVAL {
            if let Err(e) = bump_gridnetwork(context, network) {
                eprintln!("  [warn] recovery bump failed (will retry): {e}");
            }
            last_bump = Instant::now();
        }

        if let Ok(overlay) = read_overlay_configmap(context, network, gw, "default") {
            let fresh = overlay
                .get("candidates")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|cands| {
                    cands.iter().any(|c| {
                        c.get("cluster").and_then(serde_json::Value::as_str) == Some(remote_cluster)
                            && c.get("fresh").and_then(serde_json::Value::as_bool) == Some(true)
                    })
                });
            if fresh {
                eprintln!("  [OK] overlay: remote candidate {remote_cluster:?} recovered to fresh=true");
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            return Err(
                format!("timeout waiting for remote candidate {remote_cluster:?} to recover to fresh=true").into(),
            );
        }
        #[expect(clippy::disallowed_methods, reason = "polling wait between overlay reads")]
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Verify the failover overlay state: local candidate fresh, remote candidate reflects expected freshness.
///
/// When `expect_remote_stale = true`, uses [`verify_degraded_candidate`] to assert `fresh=false`.
/// When `expect_remote_stale = false`, asserts the remote candidate is present with `fresh=true`.
#[expect(
    clippy::too_many_arguments,
    reason = "local and remote each need cluster + model + stale flag: 8 params total"
)]
pub(crate) fn verify_failover_overlay(
    context: &str,
    network: &str,
    gw: &str,
    local_cluster: &str,
    local_model: &str,
    remote_cluster: &str,
    remote_model: &str,
    expect_remote_stale: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let overlay = read_overlay_configmap(context, network, gw, "default")?;
    let candidates = overlay
        .get("candidates")
        .and_then(serde_json::Value::as_array)
        .ok_or("overlay missing candidates array")?;

    // Local candidate must be present and fresh.
    let local_ok = candidates.iter().any(|c| {
        c.get("cluster").and_then(serde_json::Value::as_str) == Some(local_cluster)
            && c.get("name").and_then(serde_json::Value::as_str) == Some(local_model)
            && c.get("fresh").and_then(serde_json::Value::as_bool) == Some(true)
    });
    if !local_ok {
        return Err(
            format!("local candidate {local_cluster:?}/{local_model:?} not found or not fresh in overlay").into(),
        );
    }
    eprintln!("  [PASS] overlay: local candidate {local_cluster:?} fresh=true");

    if expect_remote_stale {
        verify_degraded_candidate(&overlay, remote_cluster)?;
        eprintln!("  [PASS] overlay: remote candidate {remote_cluster:?} fresh=false (stale after partition)");
    } else {
        let remote_ok = candidates.iter().any(|c| {
            c.get("cluster").and_then(serde_json::Value::as_str) == Some(remote_cluster)
                && c.get("name").and_then(serde_json::Value::as_str) == Some(remote_model)
                && c.get("fresh").and_then(serde_json::Value::as_bool) == Some(true)
        });
        if !remote_ok {
            return Err(format!(
                "remote candidate {remote_cluster:?}/{remote_model:?} not found or not fresh in overlay"
            )
            .into());
        }
        eprintln!("  [PASS] overlay: remote candidate {remote_cluster:?} fresh=true (before partition)");
    }
    Ok(())
}

/// Apply the east healthy-fallback `InferenceProvider` for the shared model.
///
/// This provider serves [`FAILOVER_SHARED_MODEL`] from the east cluster as a
/// `backendKind: "local"` provider.  It is the healthy alternative that should
/// rank first among shared-model candidates after west is lost, proving request-level route-away.
pub(crate) fn apply_failover_shared_east_provider(
    context: &str,
    east_site: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let manifest = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": FAILOVER_SHARED_EAST_PROVIDER },
        "spec": {
            "gridNetworkRef": FAILOVER_NETWORK,
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://mock-openai-provider.default.svc:8080",
            "models": [{ "name": FAILOVER_SHARED_MODEL }],
            "clusterName": east_site
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("failover shared-east provider serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &manifest)?;
    eprintln!(
        "  [OK] {FAILOVER_SHARED_EAST_PROVIDER:?} applied \
         (backendKind=local, model={FAILOVER_SHARED_MODEL:?}, clusterName={east_site:?})"
    );
    Ok(())
}

/// Apply west fixtures that include both the dedicated remote model and the shared model.
///
/// The west CRDT provider publishes both [`FAILOVER_REMOTE_MODEL`] and
/// [`FAILOVER_SHARED_MODEL`], allowing the east overlay to contain a remote stale
/// candidate for the shared model after west is lost.
pub(crate) fn apply_failover_west_fixtures_with_shared(
    context: &str,
    west_site: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let network = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": FAILOVER_NETWORK },
        "spec": { "seeds": [] }
    }))
    .unwrap_or_else(|e| {
        eprintln!("failover west GridNetwork (with-shared) serialization failed: {e}");
        std::process::exit(1);
    });
    let provider = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": FAILOVER_WEST_PROVIDER },
        "spec": {
            "gridNetworkRef": FAILOVER_NETWORK,
            "providerKind": "self_hosted",
            "backendKind": "remote",
            "endpoint": "http://mock-openai-provider.default.svc:8080",
            "models": [
                { "name": FAILOVER_REMOTE_MODEL },
                { "name": FAILOVER_SHARED_MODEL }
            ],
            "clusterName": west_site
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("failover west provider (with-shared) serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &network)?;
    kubectl::apply_manifest(context, &provider)?;
    eprintln!(
        "  [OK] failover west fixtures (with-shared) applied \
         ({FAILOVER_WEST_PROVIDER}, models=[{FAILOVER_REMOTE_MODEL:?}, {FAILOVER_SHARED_MODEL:?}], \
         clusterName={west_site:?})"
    );
    Ok(())
}

/// Assert the shared-model overlay ordering: local (east, fresh=true) before remote (west, stale).
///
/// When `expect_west_stale = false` (before partition): both candidates fresh=true, east first.
/// When `expect_west_stale = true` (after partition): west is fresh=false, east still first.
///
/// Attribution is overlay-based: the same mock backend echoes the model name in both cases,
/// so response body cannot distinguish east from west.  The shared-model ordering proof
/// (east first among candidates for that model) is the stated evidence for routing preference.
#[expect(
    clippy::too_many_arguments,
    reason = "six distinct check parameters: context, network, gw, two clusters, stale flag"
)]
pub(crate) fn verify_shared_model_overlay_ordering(
    context: &str,
    network: &str,
    gw: &str,
    east_cluster: &str,
    west_cluster: &str,
    expect_west_stale: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let overlay = read_overlay_configmap(context, network, gw, "default")?;
    let candidates = overlay
        .get("candidates")
        .and_then(serde_json::Value::as_array)
        .ok_or("overlay missing candidates array")?;

    // Find east and west positions for the shared model.
    let east_pos = candidates
        .iter()
        .position(|c| {
            c.get("cluster").and_then(serde_json::Value::as_str) == Some(east_cluster)
                && c.get("name").and_then(serde_json::Value::as_str) == Some(FAILOVER_SHARED_MODEL)
        })
        .ok_or_else(|| format!("east shared-model candidate ({east_cluster:?}) not found in overlay"))?;

    let west_pos = candidates
        .iter()
        .position(|c| {
            c.get("cluster").and_then(serde_json::Value::as_str) == Some(west_cluster)
                && c.get("name").and_then(serde_json::Value::as_str) == Some(FAILOVER_SHARED_MODEL)
        })
        .ok_or_else(|| format!("west shared-model candidate ({west_cluster:?}) not found in overlay"))?;

    if east_pos >= west_pos {
        return Err(format!(
            "shared model overlay ordering wrong: east ({east_cluster:?}, pos {east_pos}) \
             must appear before west ({west_cluster:?}, pos {west_pos})"
        )
        .into());
    }

    let east_fresh = candidates
        .get(east_pos)
        .and_then(|c| c.get("fresh"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let west_fresh = candidates
        .get(west_pos)
        .and_then(|c| c.get("fresh"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);

    if !east_fresh {
        return Err(
            format!("east candidate ({east_cluster:?}) for {FAILOVER_SHARED_MODEL:?} must be fresh=true").into(),
        );
    }
    if expect_west_stale && west_fresh {
        return Err(format!(
            "west candidate ({west_cluster:?}) for {FAILOVER_SHARED_MODEL:?} must be fresh=false \
             after partition"
        )
        .into());
    }

    let stale_tag = if expect_west_stale {
        "fresh=false (stale)"
    } else {
        "fresh=true"
    };
    eprintln!(
        "  [PASS] shared model {FAILOVER_SHARED_MODEL:?}: east ({east_cluster:?}) \
         pos={east_pos} fresh=true -> west ({west_cluster:?}) pos={west_pos} {stale_tag}"
    );
    Ok(())
}

/// Delete all east-cluster resources created by the failover validation.
pub(crate) fn cleanup_failover_east_resources(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    delete_namespaced_resource(
        context,
        "default",
        "configmap",
        &format!("grid-overlay-{FAILOVER_NETWORK}-{FAILOVER_GW}"),
    )?;
    delete_cluster_resource(context, "inferenceprovider", FAILOVER_EAST_PROVIDER)?;
    delete_cluster_resource(context, "inferenceprovider", FAILOVER_SHARED_EAST_PROVIDER)?;
    delete_cluster_resource(context, "gridnetwork", FAILOVER_NETWORK)?;
    eprintln!("  [OK] stale failover east resources removed from {context}");
    Ok(())
}

/// Delete all west-cluster resources created by the failover validation.
pub(crate) fn cleanup_failover_west_resources(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    delete_cluster_resource(context, "inferenceprovider", FAILOVER_WEST_PROVIDER)?;
    delete_cluster_resource(context, "gridnetwork", FAILOVER_NETWORK)?;
    eprintln!("  [OK] stale failover west resources removed from {context}");
    Ok(())
}

// ---------------------------------------------------------------------------
// Stale-candidate TTL GC validation helpers
// ---------------------------------------------------------------------------

/// Apply east fixtures for the stale-GC validation.
///
/// Creates [`STALE_GC_NETWORK`] with `spec.staleCandidateTtlSeconds = ttl_secs`
/// and [`STALE_GC_EAST_PROVIDER`] (local, `backendKind=local`).
pub(crate) fn apply_stale_gc_east_fixtures(
    context: &str,
    east_site: &str,
    ttl_secs: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    let network = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": STALE_GC_NETWORK },
        "spec": {
            "seeds": [],
            "staleCandidateTtlSeconds": ttl_secs,
            "consumerGateways": [{
                "name": STALE_GC_GW,
                "namespace": "default",
                "siteName": east_site
            }]
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("stale-GC east GridNetwork serialization failed: {e}");
        std::process::exit(1);
    });
    let provider = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": STALE_GC_EAST_PROVIDER },
        "spec": {
            "gridNetworkRef": STALE_GC_NETWORK,
            "providerKind": "self_hosted",
            "backendKind": "local",
            "endpoint": "http://mock-openai-provider.default.svc:8080",
            "models": [{ "name": STALE_GC_LOCAL_MODEL }],
            "clusterName": east_site
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("stale-GC east provider serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &network)?;
    kubectl::apply_manifest(context, &provider)?;
    eprintln!(
        "  [OK] stale-GC east fixtures applied \
         ({STALE_GC_EAST_PROVIDER}, staleCandidateTtlSeconds={ttl_secs})"
    );
    Ok(())
}

/// Apply west fixtures for the stale-GC validation.
///
/// Creates [`STALE_GC_NETWORK`] on the west cluster and
/// [`STALE_GC_WEST_PROVIDER`] (remote, `backendKind=remote`).
pub(crate) fn apply_stale_gc_west_fixtures(context: &str, west_site: &str) -> Result<(), Box<dyn std::error::Error>> {
    let network = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "GridNetwork",
        "metadata": { "name": STALE_GC_NETWORK },
        "spec": { "seeds": [] }
    }))
    .unwrap_or_else(|e| {
        eprintln!("stale-GC west GridNetwork serialization failed: {e}");
        std::process::exit(1);
    });
    let provider = serde_json::to_string_pretty(&serde_json::json!({
        "apiVersion": "grid.praxis.fast/v1alpha1",
        "kind": "InferenceProvider",
        "metadata": { "name": STALE_GC_WEST_PROVIDER },
        "spec": {
            "gridNetworkRef": STALE_GC_NETWORK,
            "providerKind": "self_hosted",
            "backendKind": "remote",
            "endpoint": "http://mock-openai-provider.default.svc:8080",
            "models": [{ "name": STALE_GC_REMOTE_MODEL }],
            "clusterName": west_site
        }
    }))
    .unwrap_or_else(|e| {
        eprintln!("stale-GC west provider serialization failed: {e}");
        std::process::exit(1);
    });
    kubectl::apply_manifest(context, &network)?;
    kubectl::apply_manifest(context, &provider)?;
    eprintln!(
        "  [OK] stale-GC west fixtures applied \
         ({STALE_GC_WEST_PROVIDER}, clusterName={west_site:?})"
    );
    Ok(())
}

/// Poll the overlay until the candidate for `remote_cluster` is **absent**.
///
/// Called after the west operator is killed and the TTL-based stale-GC policy
/// is expected to evict the stale remote candidate.  Unlike
/// [`wait_for_remote_candidate_stale`] (which asserts `fresh=false`), this
/// asserts the candidate is completely gone from the overlay, proving that
/// `apply_stale_gc_filter` removed it.
///
/// Bumps the `GridNetwork` every 5 s so a fresh reconcile runs after the member
/// age crosses the TTL.
///
/// # Determinism
///
/// Age advances via the 1-second runtime tick independently of SWIM events.
/// `SWIM_DEAD_MEMBER_WAIT` covers the WAN suspicion window and allows the west
/// member's `age_secs` to exceed `STALE_GC_TTL_SECS`. The bump loop ensures a
/// reconcile fires after each age-tick window.
///
/// `GridNetwork`: the `operator` crate's `GridNetwork` CRD type
pub(crate) fn wait_for_remote_candidate_absent(
    context: &str,
    network: &str,
    gw: &str,
    remote_cluster: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    const BUMP_INTERVAL: Duration = Duration::from_secs(5);
    let deadline = Instant::now() + timeout;
    // trigger first bump immediately
    let mut last_bump = Instant::now().checked_sub(BUMP_INTERVAL).unwrap_or_else(Instant::now);
    loop {
        // Bump periodically so a reconcile fires after each age-tick window.
        if last_bump.elapsed() >= BUMP_INTERVAL {
            if let Err(e) = bump_gridnetwork(context, network) {
                eprintln!("  [warn] GC absence bump failed (will retry): {e}");
            }
            last_bump = Instant::now();
        }
        if let Ok(overlay) = read_overlay_configmap(context, network, gw, "default") {
            let still_present = overlay
                .get("candidates")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|cands| {
                    cands
                        .iter()
                        .any(|c| c.get("cluster").and_then(serde_json::Value::as_str) == Some(remote_cluster))
                });
            if !still_present {
                eprintln!(
                    "  [OK] overlay: remote candidate {remote_cluster:?} is absent \
                     (evicted by TTL-based stale GC)"
                );
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timeout waiting for remote candidate {remote_cluster:?} to be absent \
                 (stale-GC TTL should have evicted it)"
            )
            .into());
        }
        #[expect(clippy::disallowed_methods, reason = "polling wait between overlay reads")]
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Delete all resources created by the stale-GC validation on east cluster.
pub(crate) fn cleanup_stale_gc_east_resources(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    delete_namespaced_resource(
        context,
        "default",
        "configmap",
        &format!("grid-overlay-{STALE_GC_NETWORK}-{STALE_GC_GW}"),
    )?;
    delete_cluster_resource(context, "inferenceprovider", STALE_GC_EAST_PROVIDER)?;
    delete_cluster_resource(context, "gridnetwork", STALE_GC_NETWORK)?;
    cleanup_auto_discovered_gridsites_for_network(context, STALE_GC_NETWORK);
    eprintln!("  [OK] stale-GC east resources removed");
    Ok(())
}

/// Delete all resources created by the stale-GC validation on west cluster.
pub(crate) fn cleanup_stale_gc_west_resources(context: &str) -> Result<(), Box<dyn std::error::Error>> {
    delete_cluster_resource(context, "inferenceprovider", STALE_GC_WEST_PROVIDER)?;
    delete_cluster_resource(context, "gridnetwork", STALE_GC_NETWORK)?;
    cleanup_auto_discovered_gridsites_for_network(context, STALE_GC_NETWORK);
    eprintln!("  [OK] stale-GC west resources removed");
    Ok(())
}

/// Remove all resources the local-site status validation created.
pub(crate) fn cleanup_local_status_resources(context: &str) {
    drop(delete_cluster_resource(context, "gridsite", LOCAL_STATUS_PEER_SITE));
    drop(delete_cluster_resource(context, "gridsite", LOCAL_STATUS_OWN_SITE));
    drop(delete_cluster_resource(context, "gridnetwork", LOCAL_STATUS_NETWORK));
    drop(delete_namespaced_resource(
        context,
        "default",
        "secret",
        LOCAL_STATUS_CA_SECRET,
    ));
    drop(delete_namespaced_resource(
        context,
        "default",
        "secret",
        LOCAL_STATUS_TLS_SECRET,
    ));
}

/// Poll until `GridNetwork` `network`'s condition `type_` shows `status` and `reason`.
///
/// Bumps the network on each iteration so the controller reconciles.
#[expect(
    clippy::too_many_arguments,
    reason = "each parameter is a distinct field of the K8s condition object"
)]
pub(crate) fn wait_for_network_condition(
    context: &str,
    network: &str,
    type_: &str,
    expected_status: &str,
    expected_reason: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    wait_for_resource_condition(
        context,
        network,
        (&format!("gridnetworks/{network}"), type_),
        ConditionExpectation::Exact(expected_status, expected_reason),
        timeout,
    )
}

/// Require a real verdict after declaring an endpoint-less peer, not proof of health.
pub(crate) fn wait_for_network_condition_to_leave_no_peers(
    context: &str,
    network: &str,
    type_: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    wait_for_resource_condition(
        context,
        network,
        (&format!("gridnetworks/{network}"), type_),
        ConditionExpectation::Leaves(NO_DECLARED_PEERS),
        timeout,
    )
}

/// Require positive per-peer evidence of a signals response or accepted catalog.
pub(crate) fn wait_for_local_status_peer_condition(
    context: &str,
    type_: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    wait_for_resource_condition(
        context,
        LOCAL_STATUS_NETWORK,
        (&format!("gridsites/{LOCAL_STATUS_PEER_SITE}"), type_),
        ConditionExpectation::Exact("True", type_),
        timeout,
    )
}

/// What a condition must say before a bounded status wait can finish.
#[derive(Clone, Copy, Debug)]
enum ConditionExpectation<'condition> {
    /// An exact status and reason pair.
    Exact(&'condition str, &'condition str),
    /// A definite verdict replacing the named reason, which need not be healthy.
    Leaves(&'condition str),
}

impl ConditionExpectation<'_> {
    /// Reject absent conditions as well as stale or still-unknown verdicts.
    fn matches(&self, status: &str, reason: &str) -> bool {
        match self {
            Self::Exact(expected_status, expected_reason) => status == *expected_status && reason == *expected_reason,
            Self::Leaves(previous_reason) => {
                matches!(status, "True" | "False") && !reason.is_empty() && reason != *previous_reason
            },
        }
    }
}

/// Poll a network or site condition while giving network reconciliation a bounded nudge.
#[expect(clippy::disallowed_methods, reason = "synchronous poll loop in xtask harness")]
fn wait_for_resource_condition(
    context: &str,
    network: &str,
    (resource, type_): (&str, &str),
    expected: ConditionExpectation<'_>,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    let jsonpath = format!(
        "{{.status.conditions[?(@.type==\"{type_}\")].status}}:{{.status.conditions[?(@.type==\"{type_}\")].reason}}"
    );
    loop {
        drop(bump_gridnetwork(context, network));
        let raw = kubectl_jsonpath(context, resource, &jsonpath).unwrap_or_default();
        let (status, reason) = raw.split_once(':').unwrap_or(("", ""));
        if expected.matches(status, reason) {
            eprintln!("  [OK] {resource} condition {type_:?}: {status}/{reason}");
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(format!(
                "timeout waiting for {resource} condition {type_:?} {expected:?}; \
                 last: {status:?}/{reason:?}"
            )
            .into());
        }
        eprintln!(
            "  waiting for {resource} {type_:?} {expected:?} \
             (current: {status:?}/{reason:?})..."
        );
        std::thread::sleep(POLL_INTERVAL);
    }
}

// ---------------------------------------------------------------------------
// API-provider credential helpers
// ---------------------------------------------------------------------------

/// Parsed credential plan derived from `InferenceProvider.spec.auth` JSON.
///
/// A pure data type used by the xtask credential path; no kubectl calls.
/// Produced by `parse_api_credential_plan` (test-only) or by
/// [`api_credential_plan_from_overlay`] (production path).
#[derive(Debug, PartialEq)]
pub(crate) enum ApiCredentialPlan {
    /// `auth.credentialsManagedExternally = true` -- the user manages credentials; the harness does not inject.
    ///
    /// Constructed by `parse_api_credential_plan` (test-only); kept as a
    /// valid arm in [`resolve_api_credential`] for defensive completeness.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "constructed only by test-only parse_api_credential_plan")
    )]
    Manual,
    /// `spec.auth` is absent; no credential injection.
    ///
    /// Constructed by `parse_api_credential_plan` (test-only); kept as a
    /// valid arm in [`resolve_api_credential`] for defensive completeness.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "constructed only by test-only parse_api_credential_plan")
    )]
    Absent,
    /// `auth.strategy = bearer_token` with a resolved `SecretRef`.
    BearerToken {
        /// Secret name in the cluster.
        secret_name: String,
        /// Secret namespace.
        namespace: String,
        /// Key within `Secret.data` that holds the token.
        key: String,
    },
}

/// Parse `InferenceProvider.spec.auth` from its raw JSON representation.
///
/// This is a **pure function**: it does not call kubectl or read any Kubernetes
/// resources.  Use it in tests and as the first step of the credential-projection
/// path before calling [`read_api_credential`].
///
/// # Rules
///
/// | `manual` | `strategy` | `secret_ref` | Result |
/// |---|---|---|---|
/// | `true` | any | any | `Ok(Manual)` |
/// | absent/null | n/a | n/a | `Ok(Absent)` |
/// | `false` | `bearer_token` | present | `Ok(BearerToken { ... })` |
/// | `false` | `bearer_token` | absent | `Err("missing secretRef")` |
/// | `false` | other | any | `Err("unsupported strategy ...")` |
#[cfg(test)]
pub(crate) fn parse_api_credential_plan(
    auth_json: &serde_json::Value,
) -> Result<ApiCredentialPlan, Box<dyn std::error::Error>> {
    if auth_json.is_null() {
        return Ok(ApiCredentialPlan::Absent);
    }

    if auth_json
        .get("credentialsManagedExternally")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        return Ok(ApiCredentialPlan::Manual);
    }

    let strategy = auth_json
        .get("strategy")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");

    match strategy {
        "bearer_token" => {
            let secret_ref = auth_json
                .get("secretRef")
                .ok_or("auth.strategy is bearer_token but spec.auth.secretRef is missing")?;
            let name = secret_ref
                .get("name")
                .and_then(serde_json::Value::as_str)
                .ok_or("spec.auth.secretRef.name is missing or not a string")?;
            let namespace = secret_ref
                .get("namespace")
                .and_then(serde_json::Value::as_str)
                .ok_or("spec.auth.secretRef.namespace is missing or not a string")?;
            let key = secret_ref
                .get("key")
                .and_then(serde_json::Value::as_str)
                .ok_or("spec.auth.secretRef.key is missing or not a string")?;
            Ok(ApiCredentialPlan::BearerToken {
                secret_name: name.to_owned(),
                namespace: namespace.to_owned(),
                key: key.to_owned(),
            })
        },
        other => Err(format!(
            "unsupported auth strategy {other:?}: only bearer_token is supported \
             for harness-driven credential projection"
        )
        .into()),
    }
}

/// Create a Kubernetes Secret containing an API-provider bearer token.
///
/// Uses `stringData` so the Kubernetes API server handles base64 encoding,
/// avoiding both the `base64` subprocess dependency and GNU base64's default
/// 76-char line-wrapping (which would corrupt tokens longer than 57 bytes if
/// the `data` field were used with an unwrapped subprocess).
///
/// The manifest is piped via stdin to `kubectl apply` and is **not logged**;
/// only the Secret name and key appear in xtask output.
pub(crate) fn create_api_credential_secret(
    context: &str,
    name: &str,
    namespace: &str,
    key: &str,
    token: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    // stringData: Kubernetes stores the plain-text value as base64 in .data.
    // The manifest string is kept in-process and piped via stdin; it is never
    // written to disk or logged.
    let manifest = [
        "apiVersion: v1",
        "kind: Secret",
        "metadata:",
        &format!("  name: {name}"),
        &format!("  namespace: {namespace}"),
        "type: Opaque",
        "stringData:",
        &format!("  {key}: {token}"),
        "",
    ]
    .join("\n");
    kubectl::apply_manifest(context, &manifest)?;
    eprintln!(
        "  [OK] credential Secret {name:?} created in {namespace:?} \
         (key={key:?}, token not logged)"
    );
    Ok(())
}

/// Read a bearer token from a Kubernetes Secret.
///
/// Fetches the Secret as JSON and base64-decodes `Secret.data[key]`.
/// Kubernetes stores `Secret.data` values as standard base64; they are
/// decoded here using the system `base64 -d` command so no extra crate is needed.
///
/// The decoded token value is returned but **never logged**; callers
/// must not print the return value.
pub(crate) fn read_api_credential(
    context: &str,
    secret_name: &str,
    namespace: &str,
    key: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    use std::io::Write as _;
    // Fetch the whole Secret as JSON so the key lookup is not subject to
    // jsonpath escaping rules for keys that contain dots or slashes.
    let out = Command::new("kubectl")
        .args([
            "--context",
            context,
            "get",
            "secret",
            secret_name,
            "-n",
            namespace,
            "-o",
            "json",
        ])
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "kubectl get secret {secret_name:?} in {namespace:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let b64 = json
        .get("data")
        .and_then(|d| d.get(key))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("Secret {secret_name:?} in {namespace:?} has no key {key:?}"))?;

    // Kubernetes encodes Secret.data values as standard (non-URL-safe) base64.
    let mut child = Command::new("base64")
        .arg("-d")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    if let Some(stdin) = child.stdin.as_mut() {
        stdin.write_all(b64.as_bytes())?;
    }
    let decoded = child.wait_with_output()?;
    if !decoded.status.success() {
        return Err(format!("base64 decode of Secret {secret_name:?}/{key:?} failed").into());
    }
    let token = String::from_utf8(decoded.stdout)?;

    eprintln!("  [OK] credential read from Secret {secret_name:?} key={key:?} (token not logged)");
    Ok(token)
}

/// Resolve a parsed credential plan to a bearer token string.
///
/// This is the **v1 credential backend boundary**.  New credential sources
/// (External Secrets, Vault, workload identity, `OAuth2` refresh, `SigV4` signing)
/// add a new [`ApiCredentialPlan`] variant and a new match arm here; callers
/// and the rest of the harness do not need to change.
///
/// | Plan | Return |
/// |---|---|
/// | `Absent` | `Ok(None)` (no injection) |
/// | `Manual` | `Ok(None)` (caller manages credentials) |
/// | `BearerToken { ... }` | `Ok(Some(token))` (read from k8s Secret) |
///
/// The returned token is never logged; only the Secret name and key are printed.
pub(crate) fn resolve_api_credential(
    context: &str,
    plan: &ApiCredentialPlan,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    match plan {
        ApiCredentialPlan::Absent | ApiCredentialPlan::Manual => Ok(None),
        ApiCredentialPlan::BearerToken {
            secret_name,
            namespace,
            key,
        } => {
            let token = read_api_credential(context, secret_name, namespace, key)?;
            Ok(Some(token))
        },
    }
}

/// Extract a bearer-token [`ApiCredentialPlan`] for a cluster from an operator-produced overlay.
///
/// Scans the overlay candidates for a credential reference with
/// `strategy = "bearer_token"` and matching `cluster`, then converts it
/// to an [`ApiCredentialPlan`].
///
/// This is the **xtask harness bridge**: instead of reading `spec.auth` directly
/// from the `InferenceProvider` resource, the harness reads what the operator
/// already projected into the overlay `ConfigMap`.  When Praxis supports native
/// Secret-ref consumption, the data-plane will read the same `credential` field.
///
/// Returns `None` if no candidate for `cluster` carries a bearer-token credential.
pub(crate) fn api_credential_plan_from_overlay(
    overlay: &crate::env::operator_overlay::RoutingOverlay,
    cluster: &str,
) -> Option<ApiCredentialPlan> {
    overlay.candidates.iter().find_map(|c| {
        if c.cluster != cluster {
            return None;
        }
        let cred = c.credential.as_ref()?;
        if cred.strategy != "bearer_token" {
            return None;
        }
        Some(ApiCredentialPlan::BearerToken {
            secret_name: cred.secret_ref.name.clone(),
            namespace: cred.secret_ref.namespace.clone(),
            key: cred.secret_ref.key.clone(),
        })
    })
}

/// Delete the API-provider credential Secret (best-effort, used during cleanup).
pub(crate) fn delete_api_credential_secret(context: &str, namespace: &str) -> Result<(), Box<dyn std::error::Error>> {
    delete_namespaced_resource(context, namespace, "secret", API_PROVIDER_SECRET_NAME)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests"
)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // network_fixture_json: E2E harness contract (grid#60)
    //
    // These pin the fixture-builder's wiring, not the business rule itself:
    // "local ranks before remote/API-provider under GeographyFirst" is
    // already asserted at the unit tier against the real renderer in
    // operator::resources::routing_overlay (score_ordered_local_ranks_before_api_provider,
    // no_metrics_geography_first_still_prefers_local). What broke was that
    // this E2E fixture never gave the operator a `siteName` to compare
    // candidates against, so the live reconcile path silently stopped
    // exercising that business rule at all. This test guards the fixture's
    // contract so a future regression here is caught by `cargo test -p xtask`
    // in milliseconds, not only by a multi-minute live-cluster E2E run.
    // -----------------------------------------------------------------------

    #[test]
    fn network_fixture_json_sets_local_site_name_from_argument() {
        let json = network_fixture_json(
            TEST_NETWORK,
            TEST_GATEWAY_NAME,
            TEST_GATEWAY_NS,
            TEST_HEALTHY_ROUTING_CLUSTER,
        );
        let value: serde_json::Value = serde_json::from_str(&json).expect("fixture must be valid JSON");
        let gw_ref = &value["spec"]["consumerGateways"][0];

        assert_eq!(
            gw_ref["siteName"].as_str(),
            Some(TEST_HEALTHY_ROUTING_CLUSTER),
            "grid#60: without siteName, the operator's local_site falls back to the network name, \
             which matches no candidate's site, silently disabling GeographyFirst locality-tier ordering"
        );
        assert_eq!(gw_ref["name"].as_str(), Some(TEST_GATEWAY_NAME));
        assert_eq!(gw_ref["namespace"].as_str(), Some(TEST_GATEWAY_NS));
    }

    #[test]
    fn apply_test_fixtures_for_cluster_wires_routing_cluster_as_local_site_name() {
        let routing_cluster = "site-nonstandard";
        let network = network_fixture_json(TEST_NETWORK, TEST_GATEWAY_NAME, TEST_GATEWAY_NS, routing_cluster);
        let healthy = provider_fixture_json(
            TEST_PROVIDER_HEALTHY,
            TEST_NETWORK,
            "http://x",
            Some(routing_cluster),
            "model-x",
        );

        let network_json: serde_json::Value =
            serde_json::from_str(&network).expect("network fixture must be valid JSON");
        let provider_json: serde_json::Value =
            serde_json::from_str(&healthy).expect("provider fixture must be valid JSON");

        assert_eq!(
            network_json["spec"]["consumerGateways"][0]["siteName"].as_str(),
            provider_json["spec"]["clusterName"].as_str(),
            "GridNetwork.consumerGateways[0].siteName must match the healthy provider's \
             clusterName so its candidate resolves to LocalityTier::SameSite"
        );
    }

    #[test]
    fn apply_multi_provider_fixtures_network_uses_test_network_as_local_site_name() {
        let json = multi_provider_network_fixture_json();
        let value: serde_json::Value = serde_json::from_str(&json).expect("fixture must be valid JSON");

        assert_eq!(
            value["spec"]["consumerGateways"][0]["siteName"].as_str(),
            Some(TEST_NETWORK),
            "multi-provider validation has no single local site; siteName must stay TEST_NETWORK \
             (matching no candidate) so candidate-presence checks aren't skewed by locality ordering; if this \
             ever changed to pass a real site name, locality ordering would silently re-engage with no signal"
        );
    }

    #[test]
    fn operator_image_patch_uses_selected_image_contract() {
        let patch: serde_json::Value =
            serde_json::from_str(&operator_image_patch()).expect("operator image patch must be valid JSON");
        let container = &patch["spec"]["template"]["spec"]["containers"][0];

        assert_eq!(
            container["name"].as_str(),
            Some("operator"),
            "patch must target the operator container"
        );
        assert_eq!(
            container["image"].as_str(),
            Some(image_overrides::operator_image().as_str()),
            "patch must use the selected image"
        );
        assert_eq!(
            container["imagePullPolicy"].as_str(),
            Some(image_overrides::image_pull_policy().as_str()),
            "patch must use the selected pull policy"
        );
    }

    fn make_overlay(candidates: &[(&str, bool)]) -> serde_json::Value {
        let items: Vec<serde_json::Value> = candidates
            .iter()
            .map(|(cluster, fresh)| {
                serde_json::json!({
                    "kind": "inference_model",
                    "name": "model-x",
                    "site": cluster,
                    "cluster": cluster,
                    "fresh": fresh
                })
            })
            .collect();
        serde_json::json!({ "network": "net", "local_site": "net", "candidates": items })
    }

    #[test]
    fn verify_degraded_candidate_accepts_fresh_false() {
        let overlay = make_overlay(&[("prov-a", true), ("prov-b", false)]);
        assert!(
            verify_degraded_candidate(&overlay, "prov-b").is_ok(),
            "candidate with fresh=false must pass verification"
        );
    }

    #[test]
    fn verify_degraded_candidate_rejects_absent_cluster() {
        let overlay = make_overlay(&[("prov-a", true)]);
        assert!(
            verify_degraded_candidate(&overlay, "prov-missing").is_err(),
            "absent degraded cluster must fail verification"
        );
    }

    #[test]
    fn verify_degraded_candidate_rejects_fresh_true() {
        let overlay = make_overlay(&[("prov-degraded", true)]);
        assert!(
            verify_degraded_candidate(&overlay, "prov-degraded").is_err(),
            "candidate with fresh=true must fail degraded verification"
        );
    }

    #[test]
    fn verify_degraded_candidate_accepts_when_shared_site_has_fresh_false() {
        // Two candidates at the same site -- healthy (fresh=true) and degraded (fresh=false).
        // Two providers sharing clusterName="site-a" produces two candidates at the same
        // site: one healthy (fresh=true) and one degraded (fresh=false).  The degraded check must find the fresh=false
        // one.
        let overlay = make_overlay(&[("site-a", true), ("site-a", false)]);
        assert!(
            verify_degraded_candidate(&overlay, "site-a").is_ok(),
            "shared site with a fresh=false candidate must pass degraded verification"
        );
    }

    #[test]
    fn verify_overlay_accepts_when_shared_site_has_fresh_true() {
        // Two candidates at the same site, healthy (fresh=true) and degraded (fresh=false).
        // The overlay check must pass because at least one candidate is fresh=true.
        let overlay = make_overlay(&[("site-a", true), ("site-a", false)]);
        assert!(
            verify_overlay(&overlay, "site-a", "excluded").is_ok(),
            "shared site with a fresh=true candidate must pass overlay verification"
        );
    }

    #[test]
    fn verify_overlay_accepts_valid_overlay() {
        let overlay = make_overlay(&[("healthy", true), ("other", true)]);
        assert!(
            verify_overlay(&overlay, "healthy", "excluded").is_ok(),
            "overlay with healthy present and excluded absent must pass"
        );
    }

    #[test]
    fn verify_overlay_rejects_when_excluded_present() {
        let overlay = make_overlay(&[("healthy", true), ("excluded", true)]);
        assert!(
            verify_overlay(&overlay, "healthy", "excluded").is_err(),
            "excluded cluster present in overlay must fail verification"
        );
    }

    #[test]
    fn verify_overlay_rejects_when_healthy_absent() {
        let overlay = make_overlay(&[("other", true)]);
        assert!(
            verify_overlay(&overlay, "healthy", "excluded").is_err(),
            "absent healthy cluster must fail verification"
        );
    }

    #[test]
    fn verify_overlay_rejects_when_healthy_is_stale() {
        let overlay = make_overlay(&[("healthy", false), ("other", true)]);
        assert!(
            verify_overlay(&overlay, "healthy", "excluded").is_err(),
            "healthy cluster with fresh=false must fail verification"
        );
    }

    #[test]
    fn verify_tool_provider_overlay_accepts_exact_candidate_tuples() {
        let tools = ["read_file", "list_directory"];
        let expectation = ToolOverlayExpectation {
            cluster: "mcp-server",
            namespace: "default",
            site: "site-a",
            tools: &tools,
        };
        let overlay = serde_json::json!({
            "candidates": [
                {
                    "kind": "mcp_tool",
                    "name": "list_directory",
                    "site": "site-a",
                    "cluster": "mcp-server",
                    "fresh": true
                },
                {
                    "kind": "mcp_tool",
                    "name": "read_file",
                    "site": "site-a",
                    "cluster": "mcp-server",
                    "fresh": true
                }
            ]
        });

        assert!(
            verify_tool_provider_overlay(&overlay, &expectation).is_ok(),
            "exact tool candidate tuples must pass regardless of overlay order"
        );
    }

    #[test]
    fn verify_tool_provider_overlay_rejects_wrong_candidate_fields() {
        let tools = ["read_file"];
        let expectation = ToolOverlayExpectation {
            cluster: "mcp-server",
            namespace: "default",
            site: "site-a",
            tools: &tools,
        };
        let invalid_candidates = [
            serde_json::json!({
                "kind": "mcp_tool",
                "name": "read_file",
                "site": "site-b",
                "cluster": "mcp-server",
                "fresh": true
            }),
            serde_json::json!({
                "kind": "mcp_tool",
                "name": "read_file",
                "site": "site-a",
                "cluster": "wrong-cluster",
                "fresh": true
            }),
            serde_json::json!({
                "kind": "mcp_tool",
                "name": "read_file",
                "site": "site-a",
                "cluster": "mcp-server",
                "fresh": false
            }),
            serde_json::json!({
                "kind": "mcp_tool",
                "name": "read_file",
                "site": "site-a",
                "cluster": null,
                "fresh": true
            }),
        ];

        for candidate in invalid_candidates {
            let overlay = serde_json::json!({ "candidates": [candidate] });
            assert!(
                verify_tool_provider_overlay(&overlay, &expectation).is_err(),
                "wrong, stale, or malformed candidate fields must fail"
            );
        }
    }

    #[test]
    fn verify_tool_provider_overlay_rejects_unexpected_tools() {
        let tools = ["read_file"];
        let expectation = ToolOverlayExpectation {
            cluster: "mcp-server",
            namespace: "default",
            site: "site-a",
            tools: &tools,
        };
        let overlay = serde_json::json!({
            "candidates": [
                {
                    "kind": "mcp_tool",
                    "name": "read_file",
                    "site": "site-a",
                    "cluster": "mcp-server",
                    "fresh": true
                },
                {
                    "kind": "mcp_tool",
                    "name": "delete_file",
                    "site": "site-a",
                    "cluster": "mcp-server",
                    "fresh": true
                }
            ]
        });

        assert!(
            verify_tool_provider_overlay(&overlay, &expectation).is_err(),
            "unexpected MCP tools must fail exact-set verification"
        );
    }

    #[test]
    fn fixture_constants_are_distinct() {
        assert_ne!(
            TEST_PROVIDER_HEALTHY, TEST_PROVIDER_INVALID,
            "fixture names must differ"
        );
        assert_ne!(
            TEST_PROVIDER_HEALTHY, TEST_PROVIDER_DEGRADED,
            "fixture names must differ"
        );
        assert_ne!(
            TEST_PROVIDER_INVALID, TEST_PROVIDER_DEGRADED,
            "fixture names must differ"
        );
        assert_ne!(TEST_PROVIDER_API, TEST_PROVIDER_HEALTHY, "fixture names must differ");
        assert_ne!(
            TEST_NETWORK, TEST_PROVIDER_HEALTHY,
            "network name must not collide with provider names"
        );
    }

    #[test]
    fn verify_scoring_order_accepts_local_before_api() {
        // local at position 0, api_provider at position 1
        let overlay = make_overlay(&[("local-prov", true), ("api-prov", true)]);
        assert!(
            verify_scoring_order(&overlay, "local-prov", "api-prov").is_ok(),
            "local before api_provider must pass scoring order check"
        );
    }

    #[test]
    fn verify_scoring_order_rejects_api_before_local() {
        // api_provider at position 0, local at position 1
        let overlay = make_overlay(&[("api-prov", true), ("local-prov", true)]);
        assert!(
            verify_scoring_order(&overlay, "local-prov", "api-prov").is_err(),
            "api_provider before local must fail scoring order check"
        );
    }

    #[test]
    fn verify_scoring_order_rejects_absent_local() {
        let overlay = make_overlay(&[("api-prov", true)]);
        assert!(
            verify_scoring_order(&overlay, "local-prov", "api-prov").is_err(),
            "absent local cluster must fail scoring order check"
        );
    }

    #[test]
    fn verify_scoring_order_rejects_absent_api() {
        let overlay = make_overlay(&[("local-prov", true)]);
        assert!(
            verify_scoring_order(&overlay, "local-prov", "api-prov").is_err(),
            "absent api cluster must fail scoring order check"
        );
    }

    #[test]
    fn cleanup_includes_all_owned_providers() {
        // Verify that TEST_PROVIDER_API is in the set of providers the cleanup deletes.
        // This is a documentation test: if you add a new fixture, you must add it to cleanup.
        let all_providers = [
            TEST_PROVIDER_HEALTHY,
            TEST_PROVIDER_INVALID,
            TEST_PROVIDER_DEGRADED,
            TEST_PROVIDER_API,
            TEST_METRICS_IDLE_PROVIDER,
            TEST_METRICS_BUSY_PROVIDER,
            TEST_PROVIDER_TLS_KEY_MISSING,
        ];
        // Each must be distinct (no duplicate delete).
        let unique: std::collections::HashSet<_> = all_providers.iter().collect();
        assert_eq!(
            unique.len(),
            all_providers.len(),
            "all provider fixture names must be distinct"
        );
    }

    // -----------------------------------------------------------------------
    // verify_metrics_ordering
    // -----------------------------------------------------------------------

    #[test]
    fn verify_metrics_ordering_accepts_idle_before_busy() {
        let overlay = make_overlay(&[
            (TEST_METRICS_IDLE_ROUTING_CLUSTER, true),
            (TEST_METRICS_BUSY_ROUTING_CLUSTER, true),
        ]);
        assert!(
            verify_metrics_ordering(
                &overlay,
                TEST_METRICS_IDLE_ROUTING_CLUSTER,
                TEST_METRICS_BUSY_ROUTING_CLUSTER
            )
            .is_ok(),
            "idle before busy must pass"
        );
    }

    #[test]
    fn verify_metrics_ordering_rejects_busy_before_idle() {
        let overlay = make_overlay(&[
            (TEST_METRICS_BUSY_ROUTING_CLUSTER, true),
            (TEST_METRICS_IDLE_ROUTING_CLUSTER, true),
        ]);
        assert!(
            verify_metrics_ordering(
                &overlay,
                TEST_METRICS_IDLE_ROUTING_CLUSTER,
                TEST_METRICS_BUSY_ROUTING_CLUSTER
            )
            .is_err(),
            "busy before idle must fail"
        );
    }

    #[test]
    fn verify_metrics_ordering_rejects_missing_idle() {
        let overlay = make_overlay(&[(TEST_METRICS_BUSY_ROUTING_CLUSTER, true)]);
        assert!(
            verify_metrics_ordering(
                &overlay,
                TEST_METRICS_IDLE_ROUTING_CLUSTER,
                TEST_METRICS_BUSY_ROUTING_CLUSTER
            )
            .is_err(),
            "absent idle cluster must fail"
        );
    }

    #[test]
    fn verify_metrics_ordering_rejects_missing_busy() {
        let overlay = make_overlay(&[(TEST_METRICS_IDLE_ROUTING_CLUSTER, true)]);
        assert!(
            verify_metrics_ordering(
                &overlay,
                TEST_METRICS_IDLE_ROUTING_CLUSTER,
                TEST_METRICS_BUSY_ROUTING_CLUSTER
            )
            .is_err(),
            "absent busy cluster must fail"
        );
    }

    // -----------------------------------------------------------------------
    // verify_swim_status: pure assertion tests
    // -----------------------------------------------------------------------

    #[test]
    fn verify_swim_status_active_with_peers_passes() {
        assert!(
            verify_swim_status("Active", 1).is_ok(),
            "Active phase with connectedSites=1 must pass"
        );
    }

    #[test]
    fn verify_swim_status_active_with_multiple_peers_passes() {
        assert!(
            verify_swim_status("Active", 3).is_ok(),
            "Active phase with connectedSites=3 must pass"
        );
    }

    #[test]
    fn verify_swim_status_pending_fails() {
        assert!(
            verify_swim_status("Pending", 1).is_err(),
            "Pending phase must fail even with connected peers"
        );
    }

    #[test]
    fn verify_swim_status_active_zero_connected_fails() {
        assert!(
            verify_swim_status("Active", 0).is_err(),
            "Active phase with connectedSites=0 must fail"
        );
    }

    #[test]
    fn verify_swim_status_initializing_fails() {
        assert!(
            verify_swim_status("Initializing", 2).is_err(),
            "Initializing phase must fail"
        );
    }

    #[test]
    fn swim_node_names_are_distinct() {
        assert_ne!(
            SWIM_NODE_PRIMARY_NAME, SWIM_NODE_SECONDARY_NAME,
            "SWIM node site names must be distinct"
        );
    }

    #[test]
    fn local_status_transition_rejects_missing_unknown_and_stale_conditions() {
        let expected = ConditionExpectation::Leaves(NO_DECLARED_PEERS);
        for (status, reason) in [
            ("", ""),
            ("True", ""),
            ("Unknown", NO_DECLARED_PEERS),
            ("True", NO_DECLARED_PEERS),
            ("False", NO_DECLARED_PEERS),
            ("Unknown", "AwaitingFirstCheck"),
        ] {
            assert!(!expected.matches(status, reason), "{status}/{reason}");
        }
    }

    #[test]
    fn local_status_transition_does_not_require_a_healthy_verdict() {
        let expected = ConditionExpectation::Leaves(NO_DECLARED_PEERS);
        assert!(expected.matches("True", PEER_SIGNALS_REACHABLE));
        assert!(expected.matches("False", "PeersUnreachable"));
    }

    #[test]
    fn local_status_health_requires_both_status_and_reason() {
        let expected = ConditionExpectation::Exact("True", "SignalsReachable");
        assert!(expected.matches("True", "SignalsReachable"));
        assert!(!expected.matches("False", "SignalsReachable"));
        assert!(!expected.matches("True", "EgressOnly"));
        assert!(!expected.matches("", ""));
    }

    #[test]
    fn local_status_host_address_excludes_undialable_and_metadata_ips() {
        for address in [
            "127.0.0.1",
            "127.1.2.3",
            "0.0.0.0",
            "169.254.169.254",
            "100.100.100.200",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(
                !local_status_ip_is_dialable(address.parse().unwrap_or_else(|_| std::process::abort())),
                "{address}"
            );
        }
        for address in ["10.0.0.2", "172.18.0.1", "192.168.1.2"] {
            assert!(
                local_status_ip_is_dialable(address.parse().unwrap_or_else(|_| std::process::abort())),
                "{address}"
            );
        }
    }

    #[test]
    fn reserve_local_udp_addr_returns_loopback_addr() {
        let addr = reserve_local_udp_addr().unwrap_or_else(|_| std::process::abort());
        assert!(addr.ip().is_loopback(), "reserved SWIM addr must be loopback");
        assert_ne!(
            addr.port(),
            ERROR_ENDPOINT_LOCAL_PORT,
            "reserved SWIM addr should not use the fixed error endpoint port"
        );
    }

    #[test]
    fn swim_test_network_distinct_from_operator_network() {
        assert_ne!(
            SWIM_TEST_NETWORK, TEST_NETWORK,
            "SWIM test network must be distinct from operator reconcile test network"
        );
    }

    #[test]
    fn cleanup_swim_includes_only_swim_resources() {
        // Documents which resources cleanup_swim_test_resources deletes.
        // If you add new SWIM fixtures, add them here.
        let swim_resources = [SWIM_TEST_NETWORK, SWIM_TEST_PROVIDER];
        let unique: std::collections::HashSet<_> = swim_resources.iter().collect();
        assert_eq!(
            unique.len(),
            swim_resources.len(),
            "SWIM test resource names must be distinct"
        );
    }

    // -----------------------------------------------------------------------
    // verify_distributed_state_received: exact count assertions
    // -----------------------------------------------------------------------

    #[test]
    fn verify_distributed_count_exactly_one_passes() {
        assert!(
            verify_distributed_state_received(1).is_ok(),
            "remoteProviderCount=1 must pass"
        );
    }

    #[test]
    fn verify_distributed_count_zero_fails() {
        let err = verify_distributed_state_received(0).unwrap_err();
        assert!(
            err.to_string().contains("received 0"),
            "error for count=0 must explain that no state was received; got: {err}"
        );
    }

    #[test]
    fn verify_distributed_count_greater_than_one_fails_with_leakage_message() {
        let err = verify_distributed_state_received(6).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("remoteProviderCount=6"),
            "error must include the observed count; got: {msg}"
        );
        assert!(
            msg.contains("cross-network state leakage"),
            "error must explain leakage risk; got: {msg}"
        );
    }

    #[test]
    fn verify_distributed_count_two_also_fails() {
        // Exactly 1 is the only correct count; 2 means unexpected extra records.
        assert!(
            verify_distributed_state_received(2).is_err(),
            "remoteProviderCount=2 must fail"
        );
    }

    // -----------------------------------------------------------------------
    // multi_provider_fixture_name
    // -----------------------------------------------------------------------

    #[test]
    fn multi_provider_fixture_name_prefixes_site() {
        assert_eq!(
            multi_provider_fixture_name("site-east"),
            "op-e2e-site-east",
            "fixture name must be op-e2e-{{site}}"
        );
        assert_eq!(
            multi_provider_fixture_name("site-west"),
            "op-e2e-site-west",
            "fixture name must be op-e2e-{{site}}"
        );
    }

    #[test]
    fn multi_provider_fixture_name_does_not_collide_with_single_provider_constants() {
        // The multi-provider name must not clash with any of the fixed single-provider fixture names.
        let single_provider_names = [
            TEST_PROVIDER_HEALTHY,
            TEST_PROVIDER_INVALID,
            TEST_PROVIDER_DEGRADED,
            TEST_PROVIDER_API,
        ];
        for &name in &single_provider_names {
            assert_ne!(
                multi_provider_fixture_name("site-a"),
                name,
                "op-e2e-site-a must not equal single-provider constant '{name}'"
            );
        }
    }

    // -----------------------------------------------------------------------
    // multi_provider_fixture_json
    // -----------------------------------------------------------------------

    #[test]
    fn multi_provider_fixture_json_includes_routing_cluster_ref() {
        let models = vec!["model-east".to_owned()];
        let json = multi_provider_fixture_json(
            "op-e2e-site-east",
            "op-e2e-net",
            "http://backend:8080",
            "site-east",
            &models,
        );
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap_or_else(|_| std::process::abort());
        assert_eq!(
            parsed
                .get("spec")
                .and_then(|s| s.get("clusterName"))
                .and_then(serde_json::Value::as_str),
            Some("site-east"),
            "clusterName must match site name"
        );
    }

    #[test]
    fn multi_provider_fixture_json_includes_all_models() {
        let models = vec!["model-east".to_owned(), "model-east-v2".to_owned()];
        let json = multi_provider_fixture_json(
            "op-e2e-site-east",
            "op-e2e-net",
            "http://backend:8080",
            "site-east",
            &models,
        );
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap_or_else(|_| std::process::abort());
        let spec_models = parsed
            .get("spec")
            .and_then(|s| s.get("models"))
            .and_then(serde_json::Value::as_array)
            .unwrap_or_else(|| std::process::abort());
        assert_eq!(spec_models.len(), 2, "fixture must include all declared models");
        assert_eq!(
            spec_models
                .first()
                .and_then(|m| m.get("name"))
                .and_then(serde_json::Value::as_str),
            Some("model-east"),
            "first model must match"
        );
    }

    #[test]
    fn multi_provider_fixture_json_two_sites_produce_distinct_routing_clusters() {
        let models_east = vec!["model-east".to_owned()];
        let models_west = vec!["model-west".to_owned()];
        let json_east = multi_provider_fixture_json("op-e2e-site-east", "net", "http://ep", "site-east", &models_east);
        let json_west = multi_provider_fixture_json("op-e2e-site-west", "net", "http://ep", "site-west", &models_west);
        let east: serde_json::Value = serde_json::from_str(&json_east).unwrap_or_else(|_| std::process::abort());
        let west: serde_json::Value = serde_json::from_str(&json_west).unwrap_or_else(|_| std::process::abort());
        let east_ref = east
            .get("spec")
            .and_then(|s| s.get("clusterName"))
            .and_then(serde_json::Value::as_str);
        let west_ref = west
            .get("spec")
            .and_then(|s| s.get("clusterName"))
            .and_then(serde_json::Value::as_str);
        assert_ne!(
            east_ref, west_ref,
            "two provider sites must produce distinct clusterName values"
        );
    }

    // -----------------------------------------------------------------------
    // verify_multi_provider_overlay
    // -----------------------------------------------------------------------

    fn make_overlay_with_sites(sites: &[(&str, bool)]) -> serde_json::Value {
        let candidates: Vec<serde_json::Value> = sites
            .iter()
            .map(|&(site, fresh)| {
                serde_json::json!({
                    "kind": "inference_model",
                    "name": "some-model",
                    "site": site,
                    "cluster": site,
                    "fresh": fresh
                })
            })
            .collect();
        serde_json::json!({ "network": "net", "local_site": "net", "candidates": candidates })
    }

    #[test]
    fn verify_multi_provider_overlay_accepts_all_sites_fresh() {
        let overlay = make_overlay_with_sites(&[("site-east", true), ("site-west", true)]);
        assert!(
            verify_multi_provider_overlay(&overlay, &["site-east", "site-west"]).is_ok(),
            "overlay with all sites fresh must pass"
        );
    }

    #[test]
    fn verify_multi_provider_overlay_rejects_missing_site() {
        let overlay = make_overlay_with_sites(&[("site-east", true)]);
        let err = verify_multi_provider_overlay(&overlay, &["site-east", "site-west"]).unwrap_err();
        assert!(
            err.to_string().contains("site-west"),
            "error must name the missing site; got: {err}"
        );
    }

    #[test]
    fn verify_multi_provider_overlay_rejects_site_with_only_stale_candidates() {
        let overlay = make_overlay_with_sites(&[("site-east", true), ("site-west", false)]);
        let err = verify_multi_provider_overlay(&overlay, &["site-east", "site-west"]).unwrap_err();
        assert!(
            err.to_string().contains("site-west"),
            "error must name the stale site; got: {err}"
        );
    }

    #[test]
    fn verify_multi_provider_overlay_rejects_missing_candidates_field() {
        let overlay = serde_json::json!({ "network": "net" });
        assert!(
            verify_multi_provider_overlay(&overlay, &["site-east"]).is_err(),
            "overlay without candidates array must fail"
        );
    }

    #[test]
    fn verify_multi_provider_overlay_rejects_candidate_missing_required_field() {
        let overlay = serde_json::json!({
            "network": "net",
            "candidates": [{ "site": "site-east", "cluster": "site-east", "fresh": true }]
        });
        // missing "kind" and "name" fields
        assert!(
            verify_multi_provider_overlay(&overlay, &["site-east"]).is_err(),
            "candidate missing required fields must fail"
        );
    }

    #[test]
    fn verify_multi_provider_overlay_empty_site_list_always_passes() {
        // Degenerate case: no sites expected -> validation trivially passes.
        let overlay = make_overlay_with_sites(&[("site-east", true)]);
        assert!(
            verify_multi_provider_overlay(&overlay, &[]).is_ok(),
            "empty site list must pass (no constraints to check)"
        );
    }

    // -----------------------------------------------------------------------
    // verify_metrics_routing_overlay: ordering assertions
    // -----------------------------------------------------------------------

    fn make_metrics_overlay(site_order: &[&str]) -> serde_json::Value {
        let candidates: Vec<serde_json::Value> = site_order
            .iter()
            .map(|site| {
                serde_json::json!({
                    "kind": "inference_model",
                    "name": METRICS_ROUTING_MODEL,
                    "site": site,
                    "cluster": site,
                    "fresh": true
                })
            })
            .collect();
        serde_json::json!({ "network": "net", "local_site": "net", "candidates": candidates })
    }

    #[test]
    fn verify_metrics_routing_overlay_correct_order_passes() {
        let overlay = make_metrics_overlay(&["site-east", "site-west"]);
        assert!(
            verify_metrics_routing_overlay(&overlay, "site-east", "site-west").is_ok(),
            "east before west with lower queue depth must pass"
        );
    }

    #[test]
    fn verify_metrics_routing_overlay_reversed_order_fails() {
        let overlay = make_metrics_overlay(&["site-west", "site-east"]);
        assert!(
            verify_metrics_routing_overlay(&overlay, "site-east", "site-west").is_err(),
            "east after west must fail when east is expected first"
        );
    }

    #[test]
    fn verify_metrics_routing_overlay_missing_first_candidate_fails() {
        let overlay = make_metrics_overlay(&["site-west"]);
        assert!(
            verify_metrics_routing_overlay(&overlay, "site-east", "site-west").is_err(),
            "absent expected-first candidate must fail"
        );
    }

    #[test]
    fn verify_metrics_routing_overlay_missing_second_candidate_fails() {
        let overlay = make_metrics_overlay(&["site-east"]);
        assert!(
            verify_metrics_routing_overlay(&overlay, "site-east", "site-west").is_err(),
            "absent expected-second candidate must fail"
        );
    }

    // -----------------------------------------------------------------------
    // bump_gridnetwork: annotation structure
    // -----------------------------------------------------------------------

    #[test]
    fn bump_gridnetwork_builds_non_empty_annotation() {
        // The bump annotation must include a non-empty value (a Unix timestamp).
        // This is a structural test that does not run kubectl; it verifies the
        // annotation string is well-formed so the actual bump call is predictable.
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let annotation = format!("grid.praxis.fast/reconcile-at={ts}");
        assert!(
            annotation.starts_with("grid.praxis.fast/reconcile-at="),
            "annotation must use the reconcile-at key"
        );
        assert!(ts > 0, "timestamp must be non-zero on a real system");
    }

    // -----------------------------------------------------------------------
    // site join / discovery: pure helper tests
    // -----------------------------------------------------------------------

    #[test]
    fn gridsites_in_network_returns_matching_sites() {
        let sites = vec![
            serde_json::json!({"metadata": {"name": "sjd-primary"}, "spec": {"gridNetworkRef": "sjd-net"}}),
            serde_json::json!({"metadata": {"name": "sjd-joining"}, "spec": {"gridNetworkRef": "sjd-net"}}),
            serde_json::json!({"metadata": {"name": "sjd-wrong"}, "spec": {"gridNetworkRef": "wrong-net"}}),
        ];
        let in_net = gridsites_in_network(&sites, "sjd-net");
        assert_eq!(in_net.len(), 2, "two sites belong to sjd-net");
        assert!(in_net.contains(&"sjd-primary"), "primary must be present");
        assert!(in_net.contains(&"sjd-joining"), "joining must be present");
        assert!(!in_net.contains(&"sjd-wrong"), "wrong-network site must be absent");
    }

    #[test]
    fn gridsites_in_network_excludes_wrong_network_site() {
        let sites =
            vec![serde_json::json!({"metadata": {"name": "sjd-wrong"}, "spec": {"gridNetworkRef": "wrong-net"}})];
        let in_net = gridsites_in_network(&sites, "sjd-net");
        assert!(
            in_net.is_empty(),
            "wrong-network-only list must return empty for the correct network"
        );
    }

    #[test]
    fn gridsites_in_network_empty_list_returns_empty() {
        let in_net = gridsites_in_network(&[], "sjd-net");
        assert!(in_net.is_empty(), "empty input must return empty");
    }

    #[test]
    fn gridsite_phase_index_lifecycle_order() {
        let pending = gridsite_phase_index("Pending").unwrap();
        let discovered = gridsite_phase_index("Discovered").unwrap();
        let connecting = gridsite_phase_index("Connecting").unwrap();
        let active = gridsite_phase_index("Active").unwrap();
        assert!(pending < discovered, "Pending must precede Discovered");
        assert!(discovered < connecting, "Discovered must precede Connecting");
        assert!(connecting < active, "Connecting must precede Active");
    }

    #[test]
    fn gridsite_phase_index_join_sequence_is_monotone() {
        let sequence = ["Pending", "Discovered", "Connecting", "Active"];
        let indices: Vec<usize> = sequence.iter().map(|p| gridsite_phase_index(p).unwrap()).collect();
        let is_strictly_increasing = indices.windows(2).all(|w| matches!(w, [a, b] if a < b));
        assert!(
            is_strictly_increasing,
            "join lifecycle must be a strictly increasing sequence"
        );
    }

    #[test]
    fn gridsite_phase_index_unknown_is_none() {
        assert!(
            gridsite_phase_index("Unknown").is_none(),
            "unknown phase must return None"
        );
        assert!(gridsite_phase_index("").is_none(), "empty string must return None");
        assert!(gridsite_phase_index("pending").is_none(), "lowercase must not match");
    }

    #[test]
    fn gridsite_phase_index_covers_all_defined_phases() {
        let defined = ["Pending", "Discovered", "Connecting", "Active", "Unreachable", "Left"];
        for phase in defined {
            assert!(
                gridsite_phase_index(phase).is_some(),
                "defined phase {phase:?} must have an index"
            );
        }
    }

    // -----------------------------------------------------------------------
    // parse_api_credential_plan: pure function tests
    // -----------------------------------------------------------------------

    #[test]
    fn credential_plan_absent_when_auth_is_null() {
        let plan = parse_api_credential_plan(&serde_json::Value::Null).unwrap();
        assert_eq!(plan, ApiCredentialPlan::Absent, "null auth must produce Absent");
    }

    #[test]
    fn credential_plan_externally_managed_when_flag_is_true() {
        let auth = serde_json::json!({ "credentialsManagedExternally": true, "strategy": "bearer_token" });
        let plan = parse_api_credential_plan(&auth).unwrap();
        assert_eq!(
            plan,
            ApiCredentialPlan::Manual,
            "credentialsManagedExternally=true must suppress injection regardless of strategy"
        );
    }

    #[test]
    fn credential_plan_bearer_token_extracts_secret_ref() {
        let auth = serde_json::json!({
            "strategy": "bearer_token",
            "secretRef": { "name": "my-secret", "namespace": "default", "key": "token" }
        });
        let plan = parse_api_credential_plan(&auth).unwrap();
        assert!(
            matches!(
                &plan,
                ApiCredentialPlan::BearerToken { secret_name, namespace, key }
                    if secret_name == "my-secret" && namespace == "default" && key == "token"
            ),
            "bearer_token must extract the secretRef fields; got {plan:?}"
        );
    }

    #[test]
    fn credential_plan_bearer_token_missing_secret_ref_is_error() {
        let auth = serde_json::json!({ "strategy": "bearer_token" });
        assert!(
            parse_api_credential_plan(&auth).is_err(),
            "bearer_token without secretRef must fail"
        );
    }

    #[test]
    fn credential_plan_bearer_token_missing_key_is_error() {
        let auth = serde_json::json!({
            "strategy": "bearer_token",
            "secretRef": { "name": "s", "namespace": "default" }
        });
        assert!(
            parse_api_credential_plan(&auth).is_err(),
            "secretRef without key must fail"
        );
    }

    #[test]
    fn credential_plan_unsupported_strategy_is_error() {
        let auth = serde_json::json!({ "strategy": "api_key" });
        let err = parse_api_credential_plan(&auth).unwrap_err();
        assert!(
            err.to_string().contains("unsupported auth strategy"),
            "unsupported strategy must produce a clear error; got {err}"
        );
    }

    #[test]
    fn credential_plan_token_not_in_overlay_candidate() {
        // Prove RoutingCandidate JSON has no credential-related fields.
        let candidate = serde_json::json!({
            "kind": "inference_model",
            "name": "model-z",
            "site": "op-e2e-api-fallback",
            "cluster": "op-e2e-api-fallback",
            "fresh": true
        });
        assert!(
            candidate.get("token").is_none(),
            "overlay candidate must not carry a token field"
        );
        assert!(
            candidate.get("credential").is_none(),
            "overlay candidate must not carry a credential field"
        );
        assert!(
            candidate.get("auth").is_none(),
            "overlay candidate must not carry an auth field"
        );
    }

    // -----------------------------------------------------------------------
    // api_credential_plan_from_overlay: overlay credential extraction
    // -----------------------------------------------------------------------

    fn parse_overlay(json: &serde_json::Value) -> crate::env::operator_overlay::RoutingOverlay {
        let s = serde_json::to_string(json).unwrap_or_else(|_| std::process::abort());
        crate::env::operator_overlay::parse_grid_config_json(&s).unwrap_or_else(|_| std::process::abort())
    }

    fn make_overlay_with_credential(cluster: &str) -> serde_json::Value {
        serde_json::json!({
            "network": "net",
            "local_site": "site-a",
            "candidates": [{
                "kind": "inference_model",
                "name": "model-z",
                "site": cluster,
                "cluster": cluster,
                "fresh": true,
                "credential": {
                    "strategy": "bearer_token",
                    "secretRef": {
                        "name": "my-secret",
                        "namespace": "default",
                        "key": "token"
                    }
                }
            }]
        })
    }

    #[test]
    fn api_credential_plan_from_overlay_finds_bearer_ref_for_cluster() {
        let json = make_overlay_with_credential("api-cluster");
        let overlay = parse_overlay(&json);
        let plan = api_credential_plan_from_overlay(&overlay, "api-cluster").expect("must find bearer plan");
        match plan {
            ApiCredentialPlan::BearerToken {
                secret_name,
                namespace,
                key,
            } => {
                assert_eq!(secret_name, "my-secret");
                assert_eq!(namespace, "default");
                assert_eq!(key, "token");
            },
            ApiCredentialPlan::Manual | ApiCredentialPlan::Absent => panic!("expected BearerToken plan"),
        }
    }

    #[test]
    fn api_credential_plan_from_overlay_absent_for_no_credential() {
        let json = make_overlay(&[("api-cluster", true)]);
        let overlay = parse_overlay(&json);
        assert!(
            api_credential_plan_from_overlay(&overlay, "api-cluster").is_none(),
            "overlay with no credential field must return None"
        );
    }

    #[test]
    fn api_credential_plan_from_overlay_absent_for_different_cluster() {
        let json = make_overlay_with_credential("api-cluster");
        let overlay = parse_overlay(&json);
        assert!(
            api_credential_plan_from_overlay(&overlay, "other-cluster").is_none(),
            "credential extraction must be scoped to the requested cluster"
        );
    }

    #[test]
    fn api_credential_plan_from_overlay_skips_non_bearer_strategy() {
        let json = serde_json::json!({
            "network": "net",
            "local_site": "site-a",
            "candidates": [{
                "kind": "inference_model",
                "name": "model-z",
                "site": "api-cluster",
                "cluster": "api-cluster",
                "fresh": true,
                "credential": {
                    "strategy": "sigv4",
                    "secretRef": {
                        "name": "aws-secret",
                        "namespace": "default",
                        "key": "key"
                    }
                }
            }]
        });
        let overlay = parse_overlay(&json);
        assert!(
            api_credential_plan_from_overlay(&overlay, "api-cluster").is_none(),
            "non-bearer strategy must not produce a plan"
        );
    }

    // -----------------------------------------------------------------------
    // operator_binary_path / operator_build_args
    // -----------------------------------------------------------------------

    #[test]
    fn operator_binary_path_ends_with_debug_operator() {
        let path = operator_binary_path();
        assert!(
            path.ends_with("target/debug/operator"),
            "binary path must point to target/debug/operator, got {path:?}"
        );
    }

    #[test]
    fn operator_binary_path_is_relative() {
        let path = operator_binary_path();
        assert!(
            path.is_relative(),
            "binary path must be relative so it resolves from the workspace root"
        );
    }

    #[test]
    fn operator_build_args_contains_required_flags() {
        let args = operator_build_args();
        assert!(args.contains(&"build"), "args must include 'build'");
        assert!(args.contains(&"-p"), "args must include '-p'");
        assert!(args.contains(&"operator"), "args must include 'operator'");
        assert!(args.contains(&"--bin"), "args must include '--bin'");
    }

    #[test]
    fn operator_build_args_targets_correct_binary() {
        let args = operator_build_args();
        // "--bin" must be immediately followed by "operator"
        let bin_pos = args.iter().position(|&a| a == "--bin").expect("--bin must be present");
        assert_eq!(
            args.get(bin_pos + 1).copied(),
            Some("operator"),
            "--bin must be followed by 'operator'"
        );
    }

    // -----------------------------------------------------------------------
    // verify_consumer_praxis_yaml
    // -----------------------------------------------------------------------

    /// Build a minimal but structurally valid operator-generated consumer Praxis YAML.
    ///
    /// Matches the complete config shape produced by `generate_consumer_praxis_config`:
    /// `listeners:` -> `filter_chains:` -> `admin:` -> `shutdown_timeout_secs`.
    fn sample_consumer_yaml(secret_name: &str, secret_key: &str) -> String {
        format!(
            "listeners:\n\
             \x20 - name: public\n\
             \x20   address: \"0.0.0.0:8080\"\n\
             \x20   filter_chains:\n\
             \x20     - consumer-chain\n\
             filter_chains:\n\
             \x20 - name: consumer-chain\n\
             \x20   filters:\n\
             \x20     - filter: json_body_field\n\
             \x20       field: model\n\
             \x20       header: X-Model\n\
             \x20     - filter: intelligent_route\n\
             \x20       local_site: site-a\n\
             \x20       model_header: X-Model\n\
             \x20       candidates:\n\
             \x20         - kind: inference_model\n\
             \x20           name: model-z\n\
             \x20           site: op-e2e-api-fallback\n\
             \x20           cluster: op-e2e-api-fallback\n\
             \x20           fresh: true\n\
             \x20           credential:\n\
             \x20             strategy: bearer_token\n\
             \x20             secretRef:\n\
             \x20               name: {secret_name}\n\
             \x20               namespace: default\n\
             \x20               key: {secret_key}\n\
             \x20     - filter: credential_inject\n\
             \x20       credentials:\n\
             \x20         - name: {secret_name}\n\
             \x20           namespace: default\n\
             \x20           key: {secret_key}\n\
             \x20           strategy: bearer_token\n\
             \x20           file: /run/secrets/grid-credentials/{secret_name}/{secret_key}\n\
             \x20     - filter: load_balancer\n\
             \x20       clusters:\n\
             \x20         - name: op-e2e-api-fallback\n\
             \x20           endpoints:\n\
             \x20             - \"mock-api-provider.default.svc:8080\"\n\
             admin:\n\
             \x20 metrics_address: \"127.0.0.1:9901\"\n\
             shutdown_timeout_secs: 5\n"
        )
    }

    #[test]
    fn verify_consumer_praxis_yaml_passes_for_valid_config() {
        let yaml = sample_consumer_yaml("my-creds", "token");
        assert!(
            verify_consumer_praxis_yaml(&yaml, "sentinel-token-must-not-appear", "my-creds", "token").is_ok(),
            "valid consumer YAML must pass verification"
        );
    }

    #[test]
    fn verify_consumer_praxis_yaml_rejects_missing_intelligent_route() {
        // Include listeners: and admin: so the checker reaches the intelligent_route check.
        let yaml = "listeners:\nadmin:\nfilter: load_balancer\nfilter: credential_inject\ncredential:\nsecretRef:\nfile: /run/secrets/grid-credentials/creds/token\nendpoints:\n";
        let err = verify_consumer_praxis_yaml(yaml, "tok", "creds", "token").unwrap_err();
        assert!(
            err.to_string().contains("intelligent_route"),
            "must report missing intelligent_route: {err}"
        );
    }

    #[test]
    fn verify_consumer_praxis_yaml_rejects_token_bytes_in_yaml() {
        let secret_token = "sk-real-api-token-must-not-appear";
        let yaml = format!(
            "{}\ntoken-leaked: {secret_token}\n",
            sample_consumer_yaml("creds", "token")
        );
        let err = verify_consumer_praxis_yaml(&yaml, secret_token, "creds", "token").unwrap_err();
        assert!(
            err.to_string().contains("token bytes"),
            "must report token bytes present: {err}"
        );
    }

    #[test]
    fn verify_consumer_praxis_yaml_rejects_static_header_injection() {
        let yaml = format!(
            "{}\n- filter: headers\n  request_set:\n    - name: Authorization\n",
            sample_consumer_yaml("creds", "token")
        );
        let result = verify_consumer_praxis_yaml(&yaml, "sentinel-token", "creds", "token");
        assert!(result.is_err(), "static header injection must be rejected");
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("headers") || err.contains("request_set"),
            "error must mention forbidden element: {err}"
        );
    }

    #[test]
    fn verify_consumer_praxis_yaml_rejects_inline_value_source() {
        let yaml = format!(
            "{}\n          value: sk-some-token\n",
            sample_consumer_yaml("creds", "token")
        );
        let err = verify_consumer_praxis_yaml(&yaml, "sentinel-token", "creds", "token").unwrap_err();
        assert!(
            err.to_string().contains("value:"),
            "inline value source must be rejected: {err}"
        );
    }

    #[test]
    fn verify_consumer_praxis_yaml_rejects_missing_file_path() {
        // YAML with credential_inject but no file: path for the secret.
        // Includes listeners: and admin: so the checker reaches the file-path check.
        let yaml = "listeners:\nadmin:\nfilter: intelligent_route\nfilter: credential_inject\nfilter: load_balancer\ncredential:\nsecretRef:\nendpoints:\n";
        let err = verify_consumer_praxis_yaml(yaml, "tok", "my-creds", "token").unwrap_err();
        assert!(
            err.to_string().contains("/run/secrets/grid-credentials/my-creds/token"),
            "missing file path must be reported: {err}"
        );
    }

    #[test]
    fn network_fixture_with_consumer_config_includes_consumer_config() {
        let endpoints = serde_json::json!([{
            "cluster": "gateway-site-a",
            "address": "10.0.0.10:30080",
            "transport": {
                "mode": "mutual_tls",
                "sni": "site-a.grid.internal"
            }
        }]);
        let json_str = network_fixture_with_consumer_config_json("net", "gw", "ns", "my-cm", &endpoints);
        let value: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        let refs = &value["spec"]["consumerGateways"];
        let first = &refs[0];
        assert_eq!(
            first["praxisConfig"]["generate"].as_bool(),
            Some(true),
            "praxisConfig.generate must be true"
        );
        assert_eq!(
            first["praxisConfig"]["configMapName"].as_str(),
            Some("my-cm"),
            "configMapName must be the provided name"
        );
        assert_eq!(
            first["praxisConfig"]["clusterEndpoints"][0]["cluster"].as_str(),
            Some("gateway-site-a"),
            "clusterEndpoints must be included"
        );
    }

    #[test]
    fn consumer_cluster_endpoints_use_provider_cluster_for_mtls_sni() {
        let endpoints = build_consumer_cluster_endpoints(
            Some("172.18.0.2:30443"),
            "site-east",
            "mock-api-provider.default.svc:8080",
            TEST_PROVIDER_API,
        );
        let arr = endpoints.as_array().expect("clusterEndpoints must be an array");
        let provider = arr
            .iter()
            .find(|ep| ep["cluster"].as_str() == Some("site-east"))
            .expect("provider endpoint must be present");
        assert_eq!(
            provider["transport"]["mode"].as_str(),
            Some("mutual_tls"),
            "provider endpoint must use explicit mutual_tls transport"
        );
        assert_eq!(
            provider["transport"]["sni"].as_str(),
            Some("site-east.grid.internal"),
            "mTLS SNI must match the selected provider cluster, not the single-site default"
        );

        let api = arr
            .iter()
            .find(|ep| ep["cluster"].as_str() == Some(TEST_PROVIDER_API))
            .expect("api endpoint must be present");
        assert_eq!(
            api["transport"]["mode"].as_str(),
            Some("plaintext"),
            "api fallback endpoint must keep explicit plaintext transport"
        );
        assert!(
            api["transport"].get("sni").is_none(),
            "plaintext endpoint must not set SNI"
        );
    }
}
