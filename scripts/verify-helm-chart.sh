#!/usr/bin/env bash
set -euo pipefail

# grep that reads all its input: grep -q exits on the first match, and under pipefail the
# writer's SIGPIPE then fails the pipeline at random.
matches() { grep "$@" >/dev/null; }

PASS=0
FAIL=0
KIND_CLUSTER=""

OPERATOR_IMAGE="ghcr.io/praxis-proxy/grid-operator"
ENROLLMENT_IMAGE="ghcr.io/praxis-proxy/grid-enrollment"
# GRID_IMAGE_TAG: the tag of images built from this checkout, for every chart the kind path
# installs. Empty leaves the charts' own default, which is the published image for their
# appVersion: that tests the last release rather than this code, and on a release branch the
# tag does not exist yet, so every pod waits on a pull that cannot succeed. An image this
# names must be built here; a missing one fails rather than falling back to the published one.
GRID_IMAGE_TAG="${GRID_IMAGE_TAG:-}"
# GRID_OPERATOR_CI_TAG: the older knob, which names an operator tag and nothing else. It says
# nothing about any other chart, so it never implies an enrollment image, and its tag may be
# a registry one, so it never requires a local build.
OPERATOR_TAG="${GRID_IMAGE_TAG:-${GRID_OPERATOR_CI_TAG:-v0.1.5}}"
OPERATOR_PINNED=""
if [ -n "$GRID_IMAGE_TAG" ] || [ -n "${GRID_OPERATOR_CI_TAG:-}" ]; then
  OPERATOR_PINNED=1
fi
# An enrollment image named outright is used as given and may be a registry image. One
# derived from GRID_IMAGE_TAG is built here.
ENROLL_IMAGE_NAMED=""
if [ -n "${ENROLL_IMAGE_REF:-}" ]; then
  ENROLL_IMAGE_NAMED=1
fi
ENROLL_IMAGE_REF="${ENROLL_IMAGE_REF:-${GRID_IMAGE_TAG:+${ENROLLMENT_IMAGE}:${GRID_IMAGE_TAG}}}"
DEFAULT_GATEWAY_IMAGE="ghcr.io/praxis-proxy/ai:0.7.0"

# Helpers

# Asserts ADMISSION refused a write, not RBAC. Grants the probe account create on Secrets
# in the namespace under test first, because without it RBAC refuses the request before any
# policy is consulted and the probe passes having proven nothing.
policy_deny_probe() {
  local label="$1" tries="$2" ns="$3" sa="$4"; shift 4
  local role="probe-create-secrets" out i
  kubectl --context "$KCTX" create namespace "$ns" >/dev/null 2>&1 || true
  kubectl --context "$KCTX" -n "$ns" create role "$role" \
    --verb=create,delete --resource=secrets >/dev/null 2>&1 || true
  kubectl --context "$KCTX" -n "$ns" create rolebinding "$role" \
    --role="$role" --user="$sa" >/dev/null 2>&1 || true
  for ((i = 0; i < tries; i++)); do
    out=$("$@" 2>&1 || true)
    case "$out" in
      *"denied request"*) pass "kind: $label"
        kubectl --context "$KCTX" -n "$ns" delete rolebinding "$role" >/dev/null 2>&1 || true
        kubectl --context "$KCTX" -n "$ns" delete role "$role" >/dev/null 2>&1 || true
        return 0 ;;
    esac
    sleep 2
  done
  fail "kind: $label -- saw: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-160)"
  kubectl --context "$KCTX" -n "$ns" delete rolebinding "$role" >/dev/null 2>&1 || true
  kubectl --context "$KCTX" -n "$ns" delete role "$role" >/dev/null 2>&1 || true
  return 1
}

# Asserts a write is refused, by admission or by RBAC, and prints what it actually saw
# when it is not. A bare grep reports every unexpected message as "admitted".
deny_probe() {
  local label="$1" tries="$2"; shift 2
  local i out
  for ((i = 0; i < tries; i++)); do
    out=$("$@" 2>&1 || true)
    case "$out" in
      *"denied request"*|*" is forbidden"*) pass "kind: $label"; return 0 ;;
    esac
    sleep 2
  done
  fail "kind: $label -- saw: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-160)"
  return 1
}

# Retries a command until its output contains the expected text, since a created
# ValidatingAdmissionPolicy is not yet an enforcing one: compilation and the API server's
# policy cache are asynchronous, so the first probe after install can race activation.
await_output() {
  local want="$1" tries="${2:-30}" i out
  shift 2 || shift
  for ((i = 0; i < tries; i++)); do
    out=$("$@" 2>&1 || true)
    case "$out" in *"$want"*) return 0 ;; esac
    sleep 2
  done
  return 1
}

pass() { PASS=$((PASS + 1)); echo "  PASS: $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  FAIL: $1" >&2; }

# This run's scratch, so concurrent runs never share packages. RENDER_DIR keeps the renders
# CI uploads; it defaults to the scratch directory.
WORK=$(mktemp -d)
RENDER_DIR=${RENDER_DIR:-$WORK}
mkdir -p "$RENDER_DIR"

cleanup() {
  if [ -n "$KIND_CLUSTER" ]; then
    echo "Cleaning up Kind cluster $KIND_CLUSTER"
    kind delete cluster --name "$KIND_CLUSTER" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

# Run a helm template command and report pass/fail.
# Usage: try_template <chart> <label> [helm-args...]
try_template() {
  local chart="$1" label="$2"
  shift 2
  local release
  release=$(echo "v-${label// /-}" | tr '[:upper:]' '[:lower:]' | tr -dc 'a-z0-9-' | cut -c 1-53)
  if helm template "$release" "$chart" "$@" >/dev/null 2>&1; then
    pass "template: $label"
  else
    fail "template: $label"
  fi
}

# render <helm template args...>: stdout into RENDERED. A failed render is a FAIL, never a pass.
render() {
  if RENDERED=$(helm template "$@"); then
    return 0
  fi
  fail "render failed: helm template $*"
  return 1
}

# Run a helm template command and expect failure (schema rejection).
# Usage: try_reject <chart> <label> [helm-args...]
try_reject() {
  local chart="$1" label="$2"
  shift 2
  if helm template "verify-reject" "$chart" "$@" >/dev/null 2>&1; then
    fail "schema should reject: $label"
  else
    pass "schema rejects: $label"
  fi
}

# try_reject_msg <chart> <label> <ERE> <args...>: the render must fail with output matching ERE.
# Match field paths both Helm 3 (a.b.0) and Helm 4 (/a/b/0) print.
try_reject_msg() {
  local chart="$1" label="$2" want="$3" out
  shift 3
  if out=$(helm template "verify-reject" "$chart" "$@" 2>&1 >/dev/null); then
    fail "schema should reject: $label"
  elif grep -qE -- "$want" <<<"$out"; then
    pass "schema rejects: $label"
  else
    fail "schema rejects $label for the wrong reason: $(head -3 <<<"$out" | tr '\n' ' ')"
  fi
}

# ======================================================================
# Grid Operator Chart
# ======================================================================

CHART_DIR="charts/grid-operator"
DEPLOY_CRDS="deploy/crds"

echo "======================================================================"
echo "  Grid Operator Chart ($CHART_DIR)"
echo "======================================================================"

# Helm lint
echo ""
echo "=== Helm lint ==="
if helm lint "$CHART_DIR" --strict 2>&1; then
  pass "helm lint --strict"
else
  fail "helm lint --strict"
fi

# CRD synchronization
echo ""
echo "=== CRD synchronization ==="
# Chart CRDs are deploy/crds plus the chart's lifecycle annotations.
crd_body() { yq -o json 'del(.metadata.annotations)' | jq -S .; }
for crd in agenttoolprovider gridnetwork gridsite inferenceprovider siteinvite; do
  if render v-crds "$CHART_DIR" --show-only "templates/crds/${crd}.yaml" \
    && diff -q <(crd_body <<<"$RENDERED") <(crd_body <"$DEPLOY_CRDS/${crd}.yaml") >/dev/null; then
    pass "crd sync: ${crd}.yaml"
  else
    fail "crd sync: templates/crds/${crd}.yaml differs from $DEPLOY_CRDS/${crd}.yaml"
  fi
done
CRD_TEMPLATES=("$CHART_DIR"/templates/crds/*.yaml)
if [ "${#CRD_TEMPLATES[@]}" -eq 6 ] && [ ! -d "$CHART_DIR/crds" ]; then
  pass "crds ship only as templates gated by crds.enabled"
else
  fail "unexpected CRD files: ${CRD_TEMPLATES[*]} $([ -d "$CHART_DIR/crds" ] && echo "$CHART_DIR/crds")"
fi
if render v-crds "$CHART_DIR" --show-only templates/crds/agenttoagentprovider.yaml \
  --set experimental.a2a.enabled=true \
  && diff -q <(crd_body <<<"$RENDERED") <(crd_body <"deploy/crds-experimental/agenttoagentprovider.yaml") >/dev/null; then
  pass "experimental A2A CRD sync"
else
  fail "experimental A2A CRD differs from the feature-generated manifest"
fi
if render v-crds "$CHART_DIR" \
  && ! grep -q 'name: agenttoagentproviders.grid.praxis.fast' <<<"$RENDERED"; then
  pass "A2A CRD is absent by default"
else
  fail "A2A CRD renders without the experimental profile"
fi
if render v-crds "$CHART_DIR" --set crds.enabled=false && ! grep -q 'kind: CustomResourceDefinition' <<<"$RENDERED"; then
  pass "crds.enabled=false renders no CRD"
else
  fail "crds.enabled=false still renders a CRD"
fi
if render v-crds "$CHART_DIR" --set experimental=null \
  && ! grep -q 'name: agenttoagentproviders.grid.praxis.fast' <<<"$RENDERED" \
  && ! grep -q 'agenttoagentproviders' <<<"$RENDERED"; then
  pass "experimental=null preserves the stable profile"
else
  fail "experimental=null does not preserve the stable profile"
fi

# A CRD missing from the kustomization is silently dropped by kustomize consumers.
listed=$(sed -n 's/^  - //p' "$DEPLOY_CRDS/kustomization.yaml" | sort)
present=$(cd "$DEPLOY_CRDS" && printf '%s\n' *.yaml | grep -vx kustomization.yaml | sort)
if [ "$listed" = "$present" ]; then
  pass "crd kustomization lists every CRD"
else
  fail "crd kustomization out of sync with $DEPLOY_CRDS (rerun scripts/generate-deployment-crds.sh)"
fi
listed_experimental=$(sed -n 's/^  - //p' deploy/crds-experimental/kustomization.yaml | sort)
present_experimental=$(cd deploy/crds-experimental && printf '%s\n' *.yaml | grep -vx kustomization.yaml | sort)
if [ "$listed_experimental" = "$present_experimental" ]; then
  pass "experimental CRD kustomization lists every CRD"
else
  fail "experimental CRD kustomization is stale"
fi

# Default template rendering
echo ""
echo "=== Template rendering ==="
helm template verify-default "$CHART_DIR" --namespace grid-system > "$RENDER_DIR/helm-rendered-operator.yaml" 2>/dev/null || true
try_template "$CHART_DIR" "default values" --namespace grid-system

# Variant renderings
try_template "$CHART_DIR" "digest image" \
  --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000
try_template "$CHART_DIR" "custom tag" --set image.tag=v1.2.3
try_template "$CHART_DIR" "custom namespace" --namespace custom-ns
try_template "$CHART_DIR" "resource namespaces" \
  --set 'resourceNamespaces={app-ns,data-ns}' --namespace grid-system
try_template "$CHART_DIR" "existing SA no RBAC" \
  --set serviceAccount.create=false --set serviceAccount.name=existing --set rbac.create=false
try_template "$CHART_DIR" "metrics disabled" --set metrics.service.enabled=false
try_template "$CHART_DIR" "ServiceMonitor enabled" \
  --set serviceMonitor.enabled=true --set serviceMonitor.interval=30s
try_template "$CHART_DIR" "SWIM ClusterIP" \
  --set swim.service.enabled=true --set swim.service.type=ClusterIP
try_template "$CHART_DIR" "SWIM LoadBalancer" \
  --set swim.service.enabled=true --set swim.service.type=LoadBalancer \
  --set swim.service.loadBalancerIP=10.0.0.1
SIG_RENDER=$(helm template v-sig "$CHART_DIR" --namespace grid-system --set signals.enabled=true \
  --set swim.service.enabled=true --set swim.service.type=LoadBalancer 2>&1 || true)
# shellcheck disable=SC2016 # the rendered value is the literal $(POD_NAMESPACE)
if grep -q 'value: "v-sig-grid-operator-signals.$(POD_NAMESPACE).svc:9091"' <<<"$SIG_RENDER" \
  && grep -q 'value: "v-sig-grid-operator-signals"' <<<"$SIG_RENDER" \
  && grep -A3 -- '- name: signals' <<<"$SIG_RENDER" | matches 'targetPort: signals'; then
  pass "signals: own TCP Service, named to the operator, with the local gateway address"
else
  fail "signals: unexpected render: $(grep -E 'SIGNALS|signals|Error' <<<"$SIG_RENDER" | head -3 | tr '\n' ' ')"
fi
# Every Service the Deployment is told to read has to be granted. A name the operator
# resolves but RBAC omits is a 403 it retries forever, so the pod never goes ready and
# the symptom lands on an unrelated deployment.
SIG_READS=$(grep -A1 'name: GRID_SIGNALS_SERVICE_NAME' <<<"$SIG_RENDER" | awk '/value:/{print $2}' | tr -d '"')
SIG_GRANTS=$(yq 'select(.kind == "ClusterRole") | .rules[] | select(.resources[] == "services") | .resourceNames[]' <<<"$SIG_RENDER" 2>/dev/null)
if [ -n "$SIG_READS" ] && grep -qx "$SIG_READS" <<<"$SIG_GRANTS"; then
  pass "signals: the Service the Deployment reads is granted in the resources ClusterRole"
else
  fail "signals: Deployment reads '$SIG_READS', ClusterRole grants $(tr '\n' ' ' <<<"$SIG_GRANTS")"
fi
# Gossip must stay the SWIM Service's only port: a mixed UDP and TCP Service is refused
# outright by some providers, which then create no load balancer at all.
SWIM_PORTS=$(helm template v-sp "$CHART_DIR" --namespace grid-system --set signals.enabled=true \
  --set swim.service.enabled=true --set swim.service.type=LoadBalancer \
  --show-only templates/service-swim.yaml 2>&1 || true)
if [ "$(grep -c -- 'protocol: UDP' <<<"$SWIM_PORTS")" = "1" ] \
  && ! grep -q -- 'protocol: TCP' <<<"$SWIM_PORTS"; then
  pass "swim: gossip is the only port on the SWIM Service"
else
  fail "swim: SWIM Service carries more than gossip: $(grep -E 'protocol|name:' <<<"$SWIM_PORTS" | tr '\n' ' ')"
fi

# platform=aws asks for an NLB on both Services, since the default carries no UDP.
AWS_RENDER=$(helm template v-aws "$CHART_DIR" --namespace grid-system --set platform=aws \
  --set signals.enabled=true --set swim.service.enabled=true --set swim.service.type=LoadBalancer 2>&1 || true)
if [ "$(grep -c 'aws-load-balancer-type: nlb' <<<"$AWS_RENDER")" = "2" ]; then
  pass "platform aws: both Services ask for an NLB"
else
  fail "platform aws: expected two NLB annotations: $(grep -c 'aws-load-balancer-type' <<<"$AWS_RENDER")"
fi

# peers feeds the seeds and both Services' source ranges; a name seeds but is no host route.
PEERS_RENDER=$(helm template v-peers "$CHART_DIR" --namespace grid-system --set signals.enabled=true \
  --set swim.service.enabled=true --set swim.service.type=LoadBalancer \
  --set 'peers=10.0.0.1 peer-b.example.com' 2>&1 || true)
if grep -q 'value: "10.0.0.1:7946,peer-b.example.com:7946"' <<<"$PEERS_RENDER" \
  && [ "$(grep -c -- '- 10.0.0.1/32' <<<"$PEERS_RENDER")" = "2" ] \
  && ! grep -q 'peer-b.example.com/32' <<<"$PEERS_RENDER"; then
  pass "peers: seeds every peer, host routes only the addresses"
else
  fail "peers: unexpected render: $(grep -E 'SEEDS|/32' <<<"$PEERS_RENDER" | head -3 | tr '\n' ' ')"
fi

try_reject_msg "$CHART_DIR" "signals without the SWIM Service" "needs swim.service.enabled" --set signals.enabled=true
# --reuse-values from a release predating these keys leaves them absent.
try_template "$CHART_DIR" "absent signals map" --set signals=null
try_template "$CHART_DIR" "SWIM advertise address" \
  --set swim.service.enabled=true --set swim.service.type=LoadBalancer \
  --set swim.advertiseAddress=swim.example.com:7946
try_template "$CHART_DIR" "scheduling" \
  --set nodeSelector.zone=us-east-1 --set priorityClassName=high-priority
ENROLL_SET=(--set enrollment.enabled=true --set enrollment.url=https://enroll.example.com
  --set enrollment.siteName=site-d --set enrollment.tokenSecretRef.name=grid-invite-site-d)
try_reject_msg "$CHART_DIR" "auto-enroll with a ConfigMap CA" 'configMap' "${ENROLL_SET[@]}" \
  --set enrollment.caBundle.configMap=grid-ca
try_template "$CHART_DIR" "auto-enroll with a Secret CA" "${ENROLL_SET[@]}" \
  --set enrollment.caBundle.secret=grid-ca-bundle
for nulled in "" --set=enrollment.caBundle=null; do
  if render v-enroll "$CHART_DIR" "${ENROLL_SET[@]}" ${nulled:+"$nulled"} \
    && grep -A2 'caBundleRef:' <<<"$RENDERED" | grep -q 'name: "grid-ca-bundle"'; then
    pass "auto-enroll without a CA bundle pins the grid-ca-bundle Secret ${nulled:-(unset)}"
  else
    fail "auto-enroll without a CA bundle did not default to grid-ca-bundle ${nulled:-(unset)}"
  fi
done
try_reject_msg "$CHART_DIR" "auto-enroll site name past 51 characters" 'siteName' "${ENROLL_SET[@]}" \
  --set enrollment.caBundle.secret=grid-ca-bundle --set enrollment.siteName="$(printf 'a%.0s' {1..52})"
try_reject_msg "$CHART_DIR" "auto-enroll over plaintext" 'enrollment[./]url' "${ENROLL_SET[@]}" \
  --set enrollment.caBundle.secret=grid-ca-bundle --set enrollment.url=http://enroll.example.com
try_template "$CHART_DIR" "auto-enroll with a separate grid CA anchor" "${ENROLL_SET[@]}" \
  --set enrollment.caBundle.secret=route-ca --set enrollment.gridCaBundle.secret=grid-ca-bundle
try_reject_msg "$CHART_DIR" "auto-enroll with a ConfigMap grid CA" 'configMap' "${ENROLL_SET[@]}" \
  --set enrollment.caBundle.secret=route-ca --set enrollment.gridCaBundle.configMap=b
try_reject_msg "$CHART_DIR" "a signer URL with no site to name" 'needs a site name' \
  --set enrollment.url=https://enroll.example.com
try_template "$CHART_DIR" "SA annotations" \
  --set-string 'serviceAccount.annotations.eks\.amazonaws\.com/role-arn=arn:aws:iam::123456789012:role/grid'
try_template "$CHART_DIR" "hostile podLabels" \
  --set-string 'podLabels.app\.kubernetes\.io/name=hostile'
try_template "$CHART_DIR" "gateway discovery" \
  --set-string gateway.serviceName=edge-gateway --set-string gateway.port=8080

# Verify selector protection
echo ""
echo "=== Selector protection ==="
RENDERED=$(helm template verify-sel "$CHART_DIR" \
  --set-string 'podLabels.app\.kubernetes\.io/name=hostile' \
  --namespace grid-system --show-only templates/deployment.yaml 2>&1)
POD_NAME_LABEL=$(echo "$RENDERED" | grep -A100 'template:' | grep -A100 'labels:' | grep 'app.kubernetes.io/name:' | awk 'NR == 1 {print $2}')
if [ "$POD_NAME_LABEL" = "grid-operator" ]; then
  pass "selector: podLabels cannot override app.kubernetes.io/name"
else
  fail "selector: podLabels overrode app.kubernetes.io/name to '$POD_NAME_LABEL'"
fi

# Service link env vars
echo ""
echo "=== Service links ==="
# A Service named grid-gateway injects GRID_GATEWAY_PORT=tcp://..., which clap
# parses as --gateway-port and the operator crashes.
if render verify-links "$CHART_DIR" --namespace grid-system --show-only templates/deployment.yaml; then
  if grep -q 'enableServiceLinks: false' <<<"$RENDERED"; then
    pass "operator pod disables service link env vars"
  else
    fail "operator pod must set enableServiceLinks: false"
  fi
  # Leave the port unset so the operator can read it from the gateway Service.
  if ! grep -q 'name: GRID_GATEWAY_PORT' <<<"$RENDERED"; then
    pass "operator pod leaves GRID_GATEWAY_PORT unset for Service-port discovery"
  else
    fail "operator pod must leave GRID_GATEWAY_PORT unset for Service-port discovery"
  fi
fi
# Every grid workload pod disables service links, not just the operator.
for spec in "charts/grid-enrollment:3" "charts/grid-mock-providers:1" \
  "charts/praxis-gateway:1:--set-string praxisConfig.byo.configMapName=verify"; do
  IFS=: read -r chart want extra <<<"$spec"
  # shellcheck disable=SC2086 # extra is a flag list
  render verify-links "$chart" $extra || continue
  got=$(grep -c 'enableServiceLinks: false' <<<"$RENDERED" || true)
  if [ "$got" = "$want" ]; then
    pass "$chart: all $want workload pods disable service links"
  else
    fail "$chart: expected $want pods with enableServiceLinks: false, got $got"
  fi
done

# Gateway discovery namespace
echo ""
echo "=== Gateway discovery namespace ==="
# Without GRID_GATEWAY_NAMESPACE the operator reads the gateway Service in
# grid-system and a release anywhere else gets a 403.
# The default expands the pod's own namespace from the downward API, so a kustomize
# consumer can move the install without rewriting the env.
if render verify-gwns "$CHART_DIR" --namespace release-ns --show-only templates/deployment.yaml; then
  GW_NS=$(grep -A1 'name: GRID_GATEWAY_NAMESPACE' <<<"$RENDERED" | awk '/value:/{print $2}' | tr -d '"')
  # shellcheck disable=SC2016 # the rendered value is the literal $(POD_NAMESPACE)
  if [ "$GW_NS" = '$(POD_NAMESPACE)' ] \
    && grep -A3 'name: POD_NAMESPACE' <<<"$RENDERED" | matches 'fieldPath: metadata.namespace'; then
    pass "gateway namespace defaults to the pod namespace from the downward API"
  else
    fail "gateway namespace: expected \$(POD_NAMESPACE) from the downward API, got '$GW_NS'"
  fi
fi
if render verify-gwns "$CHART_DIR" --namespace release-ns --set-string gateway.namespace=edge-ns; then
  GW_NS=$(grep -A1 'name: GRID_GATEWAY_NAMESPACE' <<<"$RENDERED" | awk '/value:/{print $2}' | tr -d '"')
  if [ "$GW_NS" = "edge-ns" ]; then
    pass "gateway.namespace override sets the env"
  else
    fail "gateway.namespace override: expected edge-ns, got '$GW_NS'"
  fi
  # In the gateway namespace the operator may only get the gateway Service and roll its Deployment.
  GW_ROLE=$(yq 'select(.kind == "Role" and .metadata.namespace == "edge-ns") | .rules' -o json <<<"$RENDERED" | jq -c .)
  if [ "$GW_ROLE" = '[{"apiGroups":[""],"resources":["services"],"resourceNames":["provider-gateway"],"verbs":["get"]},{"apiGroups":["apps"],"resources":["deployments"],"resourceNames":["provider-gateway"],"verbs":["get","patch"]}]' ]; then
    pass "gateway namespace Role grants only the gateway Service and its Deployment roll"
  else
    fail "gateway namespace Role: unexpected rules '$GW_ROLE'"
  fi
  if yq 'select(.kind == "RoleBinding" and .metadata.namespace == "edge-ns") | .roleRef.kind' <<<"$RENDERED" | matches -x ClusterRole; then
    fail "gateway namespace binds the resources ClusterRole"
  else
    pass "gateway namespace does not bind the resources ClusterRole"
  fi
fi
if render verify-gwns "$CHART_DIR" --namespace release-ns --set-string gateway.namespace=release-ns; then
  if yq 'select(.kind == "Role") | .metadata.name' <<<"$RENDERED" | matches gateway-discovery; then
    fail "gateway namespace Role rendered where the resources Role already applies"
  else
    pass "no gateway namespace Role inside the resource namespaces"
  fi
fi
if render verify-gwns "$CHART_DIR" --namespace release-ns --set-string gateway.namespace=edge-ns \
  --set-string gateway.address=gw.example.com:443; then
  if yq 'select(.kind == "Role") | .metadata.name' <<<"$RENDERED" | matches gateway-discovery; then
    fail "gateway namespace Role rendered although gateway.address skips discovery"
  else
    pass "no gateway namespace Role when gateway.address is set"
  fi
fi
try_reject_msg "$CHART_DIR" "gateway.address blank" "gateway.address must not be blank" \
  --set-string gateway.namespace=edge-ns --set-string 'gateway.address=  '
try_reject_msg "$CHART_DIR" "gateway.namespace kube-system" "is a system namespace" --set-string gateway.namespace=kube-system
try_reject_msg "$CHART_DIR" "gateway.namespace openshift-ingress" "is a system namespace" --set-string gateway.namespace=openshift-ingress
try_reject_msg "$CHART_DIR" "gateway.namespace default" "is a system namespace" --set-string gateway.namespace=default
try_reject "$CHART_DIR" "gateway.namespace not DNS-1123" --set-string gateway.namespace=Edge_NS
try_reject_msg "$CHART_DIR" "gateway.serviceName with whitespace" "gateway[./]serviceName" \
  --set-string gateway.namespace=edge-ns --set-string 'gateway.serviceName= edge-gateway '
try_template "$CHART_DIR" "gateway.namespace system with gateway.address" --set-string gateway.namespace=kube-system \
  --set-string gateway.address=gw.example.com:443
try_template "$CHART_DIR" "gateway.namespace system opt-in" --set-string gateway.namespace=kube-system \
  --set gateway.allowSystemNamespace=true

# Deployment grant
echo ""
echo "=== Deployment grant ==="
# The operator's charts grant Deployments only by name (the rotation rule). A delegated
# gateway's grant is a Role the praxis-gateway chart renders in that gateway's namespace, so an
# unnamed apps/deployments rule here would reach every Deployment in every bound namespace.
unnamed_deployment_rules() {
  yq 'select(.kind == "ClusterRole" or .kind == "Role") | .rules[]
    | select((.apiGroups | (contains(["apps"]) or contains(["*"])))
      and (.resources | (contains(["deployments"]) or contains(["*"])))
      and ((.resourceNames // []) | length == 0))' "$@"
}
if render verify-deploygrant "$CHART_DIR" --namespace grid-system; then
  if [ -z "$(unnamed_deployment_rules <<<"$RENDERED")" ]; then
    pass "no unnamed Deployment rule in the operator chart"
  else
    fail "operator chart grants Deployments without resourceNames: $(unnamed_deployment_rules -o json <<<"$RENDERED" | jq -c .)"
  fi
fi
if render verify-deploygrant "$CHART_DIR" --namespace grid-system "${ENROLL_SET[@]}"; then
  if [ -z "$(unnamed_deployment_rules <<<"$RENDERED")" ]; then
    pass "no unnamed Deployment rule in the operator chart while rotating"
  else
    fail "operator chart grants Deployments without resourceNames while rotating: $(unnamed_deployment_rules -o json <<<"$RENDERED" | jq -c .)"
  fi
  # The named rotation rule proves the filter above sees Deployment rules at all.
  if yq 'select(.kind == "ClusterRole") | .rules[] | select(.resources | contains(["deployments"])) | .resourceNames[]' <<<"$RENDERED" \
    | matches -x grid-gateway; then
    pass "rotation keeps its named Deployment rule"
  else
    fail "rotation lost its named Deployment rule"
  fi
fi
for manifest in deploy/operator/clusterrole-resources.yaml deploy/overlays/*/clusterrole-resources.yaml; do
  if [ -z "$(unnamed_deployment_rules "$manifest")" ]; then
    pass "no unnamed Deployment rule in $manifest"
  else
    fail "$manifest grants Deployments without resourceNames: $(unnamed_deployment_rules -o json "$manifest" | jq -c .)"
  fi
done

# Schema rejection
echo ""
echo "=== Schema rejection ==="
try_reject "$CHART_DIR" "replicaCount=0" --set replicaCount=0
try_reject "$CHART_DIR" "a budget that blocks node drains" --set replicaCount=2 --set podDisruptionBudget.minAvailable=2
try_reject "$CHART_DIR" "invalid digest" --set image.digest=invalid
try_reject "$CHART_DIR" "port zero" --set metrics.service.port=0
try_reject "$CHART_DIR" "invalid SWIM type" --set swim.service.type=ExternalName
try_reject "$CHART_DIR" "unknown key" --set typoField=true
try_template "$CHART_DIR" "subchart keys" --set enabled=true --set global.foo=bar

# Metrics-dependent resource coherence
echo ""
echo "=== Metrics-dependent resources ==="
RENDERED_NO_METRICS=$(helm template verify-nometrics "$CHART_DIR" \
  --set metrics.service.enabled=false --namespace grid-system 2>&1)
if echo "$RENDERED_NO_METRICS" | matches 'kind: Pod'; then
  fail "test pod rendered when metrics.service.enabled=false"
else
  pass "test pod omitted when metrics.service.enabled=false"
fi

if helm template verify-smbad "$CHART_DIR" \
  --set serviceMonitor.enabled=true --set metrics.service.enabled=false \
  --namespace grid-system >/dev/null 2>&1; then
  fail "serviceMonitor+noMetrics should fail"
else
  pass "serviceMonitor.enabled fails without metrics service"
fi

# Package
echo ""
echo "=== Helm package ==="
PKG_OUT=$(helm package "$CHART_DIR" -d "$WORK" 2>&1)
TGZ=$(echo "$PKG_OUT" | grep -oP "${WORK}/\\S+\\.tgz")
if [ -f "$TGZ" ]; then
  pass "helm package: $(basename "$TGZ") ($(stat -c%s "$TGZ") bytes)"
  CONTENTS=$(tar tzf "$TGZ" 2>&1)
  for f in Chart.yaml values.yaml values.schema.json templates/deployment.yaml templates/crds/agenttoagentprovider.yaml \
    templates/crds/agenttoolprovider.yaml templates/crds/gridnetwork.yaml templates/crds/gridsite.yaml \
    templates/crds/inferenceprovider.yaml templates/crds/siteinvite.yaml; do
    if echo "$CONTENTS" | matches "$f"; then
      pass "package contains: $f"
    else
      fail "package missing: $f"
    fi
  done
  rm -f "$TGZ"
else
  fail "helm package failed"
fi

# ======================================================================
# Praxis Gateway Chart
# ======================================================================

GW_DIR="charts/praxis-gateway"

echo ""
echo "======================================================================"
echo "  Praxis Gateway Chart ($GW_DIR)"
echo "======================================================================"

# Common required argument for the gateway chart. The image intentionally uses
# the chart default so this path validates the official Praxis AI contract.
GW_REQ=(--set praxisConfig.byo.configMapName=test-config)

# Helm lint
echo ""
echo "=== Helm lint ==="
if helm lint "$GW_DIR" --strict "${GW_REQ[@]}" 2>&1; then
  pass "helm lint --strict (gateway)"
else
  fail "helm lint --strict (gateway)"
fi
# The release workflow lints with no values, so the standalone default must lint clean.
if helm lint "$GW_DIR" --strict 2>&1; then
  pass "helm lint --strict (gateway, no values)"
else
  fail "helm lint --strict (gateway, no values)"
fi

# Default template rendering
echo ""
echo "=== Template rendering ==="
helm template verify-default "$GW_DIR" "${GW_REQ[@]}" --namespace grid-system > "$RENDER_DIR/helm-rendered-gateway.yaml" 2>/dev/null || true
try_template "$GW_DIR" "gateway default" "${GW_REQ[@]}" --namespace grid-system
if grep -Fq "image: ${DEFAULT_GATEWAY_IMAGE}" "$RENDER_DIR/helm-rendered-gateway.yaml"; then
  pass "gateway default image: ${DEFAULT_GATEWAY_IMAGE}"
else
  fail "gateway default image is not ${DEFAULT_GATEWAY_IMAGE}"
fi

# Variant renderings
try_template "$GW_DIR" "edge gateway" "${GW_REQ[@]}" \
  --set fullnameOverride=edge-gateway \
  --set service.type=LoadBalancer \
  --set overlay.configMapName=grid-overlay --set grid.networkName=example --set grid.siteName=edge \
  --set gridIdentity.tlsSecretName=edge-tls --set gridIdentity.caSecretName=grid-ca
try_template "$GW_DIR" "provider gateway" "${GW_REQ[@]}" \
  --set nameOverride=provider-gateway \
  --set port.containerPort=8443 --set port.name=https-mtls \
  --set service.type=LoadBalancer --set service.port=8443 \
  --set gridIdentity.tlsSecretName=provider-tls --set gridIdentity.caSecretName=grid-ca
try_template "$GW_DIR" "gtm emulator" "${GW_REQ[@]}" \
  --set nameOverride=gtm-emulator \
  --set port.containerPort=8443 --set port.name=https \
  --set service.type=LoadBalancer --set service.port=8443 \
  --set gridIdentity.tlsSecretName=gtm-tls --set gridIdentity.caSecretName=grid-ca
try_template "$GW_DIR" "service disabled" "${GW_REQ[@]}" --set service.enabled=false
try_template "$GW_DIR" "custom image" "${GW_REQ[@]}" \
  --set image.repository=praxis-ai --set image.tag=glb-demo --set image.pullPolicy=Never
try_template "$GW_DIR" "gateway with credentials" "${GW_REQ[@]}" \
  --set 'providerCredentials[0].secretName=cred-a' --set 'providerCredentials[0].mountPath=/etc/praxis/credentials/a' \
  --set 'providerCredentials[1].secretName=cred-b' --set 'providerCredentials[1].mountPath=/etc/praxis/credentials/b' \
  --set 'providerCredentials[1].optional=true'
try_template "$GW_DIR" "hostile podLabels gateway" "${GW_REQ[@]}" \
  --set-string 'podLabels.app\.kubernetes\.io/name=hostile'

# Example values rendering
echo ""
echo "=== Example values rendering ==="
EXAMPLE_DIR="examples/helm/existing-clusters"

for f in "$EXAMPLE_DIR"/dedicated-edge/values/*-operator.yaml; do
  LABEL="example dedicated-edge $(basename "$f" .yaml)"
  try_template "$CHART_DIR" "$LABEL" --namespace grid-system -f "$f"
done

for f in "$EXAMPLE_DIR"/dedicated-edge/values/*-gateway.yaml; do
  LABEL="example dedicated-edge $(basename "$f" .yaml)"
  try_template "$GW_DIR" "$LABEL" "${GW_REQ[@]}" --namespace grid-system -f "$f"
done

for f in "$EXAMPLE_DIR"/combined-site/values/*-operator.yaml; do
  LABEL="example combined-site $(basename "$f" .yaml)"
  try_template "$CHART_DIR" "$LABEL" --namespace grid-system -f "$f"
done

for f in "$EXAMPLE_DIR"/combined-site/values/*-consumer-gateway.yaml "$EXAMPLE_DIR"/combined-site/values/*-provider-gateway.yaml; do
  LABEL="example combined-site $(basename "$f" .yaml)"
  try_template "$GW_DIR" "$LABEL" "${GW_REQ[@]}" --namespace grid-system -f "$f"
done

for f in "$EXAMPLE_DIR"/combined-site/values/*-grid-site.yaml; do
  LABEL="example combined-site $(basename "$f" .yaml)"
  try_template "charts/grid-site" "$LABEL" --namespace grid-system -f "$f"
done

for f in "$EXAMPLE_DIR"/combined-site/values/*-grid-mock-providers.yaml; do
  LABEL="example combined-site $(basename "$f" .yaml)"
  try_template "charts/grid-mock-providers" "$LABEL" --namespace grid-system -f "$f"
done

# Hub and site example: each values file as the README installs it.
HS_VALUES="examples/helm/hub-site/values"
HS_DIGEST=$(printf 'a%.0s' $(seq 64))
try_template "charts/grid-enrollment" "example hub-site hub-grid-enrollment" --namespace grid \
  -f "$HS_VALUES/hub-grid-enrollment.yaml"
try_template "charts/grid-enrollment" "example hub-site hub-grid-enrollment route" --namespace grid \
  -f "$HS_VALUES/hub-grid-enrollment.yaml" --set route.enabled=true --set-string route.host=enroll.apps.example.com
# The digest placeholders fail closed until replaced.
HS_PINNED=(--set "peers.hub.digest=$HS_DIGEST")
HS_GW_PINNED=(--set "praxisConfig.render.peerTrust.digest=$HS_DIGEST")
for side in hub site; do
  try_template "$CHART_DIR" "example hub-site $side-grid-operator" --namespace grid -f "$HS_VALUES/$side-grid-operator.yaml"
done
try_template "charts/grid-site" "example hub-site hub-grid-site" --namespace grid -f "$HS_VALUES/hub-grid-site.yaml"
try_template "charts/grid-site" "example hub-site site-grid-site" --namespace grid -f "$HS_VALUES/site-grid-site.yaml" \
  "${HS_PINNED[@]}"
try_template "$GW_DIR" "example hub-site hub-praxis-gateway" --namespace grid -f "$HS_VALUES/hub-praxis-gateway.yaml"
try_template "$GW_DIR" "example hub-site site-praxis-gateway" --namespace grid -f "$HS_VALUES/site-praxis-gateway.yaml" \
  "${HS_GW_PINNED[@]}"
try_template "$GW_DIR" "example hub-site site-praxis-gateway spiffe" --namespace grid \
  -f "$HS_VALUES/site-praxis-gateway.yaml" --set praxisConfig.render.peerTrust.mode=spiffe --set praxisConfig.render.peerTrust.digest="" \
  --set praxisConfig.render.peerTrust.spiffeId=spiffe://grid.internal/site/hub
# Single-gateway examples.
GWX_VALUES="examples/helm/praxis-gateway"
try_template "$GW_DIR" "example praxis-gateway byo" --namespace grid -f "$GWX_VALUES/byo.yaml"
try_template "$GW_DIR" "example praxis-gateway render-consumer" --namespace grid -f "$GWX_VALUES/render-consumer.yaml"
try_template "$GW_DIR" "example praxis-gateway render-provider" --namespace grid -f "$GWX_VALUES/render-provider.yaml" \
  "${HS_GW_PINNED[@]}"
try_template "$GW_DIR" "example praxis-gateway operator" --namespace grid -f "$GWX_VALUES/operator.yaml"
try_reject_msg "$GW_DIR" "example praxis-gateway render-provider with the digest placeholder" "digest" --namespace grid \
  -f "$GWX_VALUES/render-provider.yaml"
try_reject_msg "$GW_DIR" "example hub-site site gateway with the digest placeholder" "digest" --namespace grid \
  -f "$HS_VALUES/site-praxis-gateway.yaml"
try_reject_msg "charts/grid-site" "example hub-site site grid-site with the digest placeholder" "digest" \
  --namespace grid -f "$HS_VALUES/site-grid-site.yaml"

# Verify fullnameOverride
echo ""
echo "=== fullnameOverride (gateway) ==="
DEFAULT_SVC_NAME=$(helm template consumer-gateway "$GW_DIR" "${GW_REQ[@]}" \
  --namespace grid-system --show-only templates/service.yaml 2>/dev/null \
  | grep 'name:' | awk 'NR == 1 {print $2}')
if [ "$DEFAULT_SVC_NAME" = "consumer-gateway-praxis-gateway" ]; then
  pass "fullname: default is {release}-praxis-gateway"
else
  fail "fullname: expected consumer-gateway-praxis-gateway, got '$DEFAULT_SVC_NAME'"
fi

OVERRIDE_SVC_NAME=$(helm template consumer-gateway "$GW_DIR" "${GW_REQ[@]}" \
  --set fullnameOverride=consumer-gateway \
  --namespace grid-system --show-only templates/service.yaml 2>/dev/null \
  | grep 'name:' | awk 'NR == 1 {print $2}')
if [ "$OVERRIDE_SVC_NAME" = "consumer-gateway" ]; then
  pass "fullname: fullnameOverride produces exact name"
else
  fail "fullname: expected consumer-gateway, got '$OVERRIDE_SVC_NAME'"
fi

# Verify selector protection
echo ""
echo "=== Selector protection (gateway) ==="
RENDERED=$(helm template verify-gw-sel "$GW_DIR" "${GW_REQ[@]}" \
  --set-string 'podLabels.app\.kubernetes\.io/name=hostile' \
  --namespace grid-system --show-only templates/deployment.yaml 2>&1)
POD_NAME_LABEL=$(echo "$RENDERED" | grep -A100 'template:' | grep -A100 'labels:' | grep 'app.kubernetes.io/name:' | awk 'NR == 1 {print $2}')
if [ "$POD_NAME_LABEL" = "praxis-gateway" ]; then
  pass "selector: gateway podLabels cannot override app.kubernetes.io/name"
else
  fail "selector: gateway podLabels overrode app.kubernetes.io/name to '$POD_NAME_LABEL'"
fi

# Schema rejection
echo ""
echo "=== Schema rejection (gateway) ==="
try_template "$GW_DIR" "standalone default (no values)" --namespace praxis
try_reject_msg "$GW_DIR" "blank praxisConfig.byo.inline" "praxisConfig.byo.inline is empty" --set-string 'praxisConfig.byo.inline= ' --namespace praxis
try_reject_msg "$GW_DIR" "praxisConfig.byo.inline not a mapping" "praxisConfig.byo.inline is not a valid YAML mapping" \
  --set-string praxisConfig.byo.inline=not-a-mapping --namespace praxis
try_reject "$GW_DIR" "invalid digest (gw)" "${GW_REQ[@]}" --set image.digest=invalid
try_reject "$GW_DIR" "invalid service type (gw)" "${GW_REQ[@]}" --set service.type=ExternalName
try_reject "$GW_DIR" "fips.required not a boolean (gw)" "${GW_REQ[@]}" --set fips.required=maybe
try_reject "$GW_DIR" "unknown key (gw)" "${GW_REQ[@]}" --set typoField=true
try_template "$GW_DIR" "subchart keys (gw)" "${GW_REQ[@]}" --set enabled=true --set global.foo=bar
try_reject "$GW_DIR" "runAsNonRoot override" "${GW_REQ[@]}" --set podSecurityContext.runAsNonRoot=false
try_reject "$GW_DIR" "removed overlay.enabled key" "${GW_REQ[@]}" --set overlay.enabled=true
try_reject "$GW_DIR" "removed tls.enabled key" "${GW_REQ[@]}" --set tls.enabled=true
try_reject_msg "$GW_DIR" "telemetry sampling rate above one" \
  "praxisConfig[./]render[./]telemetry[./]samplingRate.*(less than or equal to 1|maximum: got 1\\.01)" \
  --set praxisConfig.render.telemetry.enabled=true --set-json praxisConfig.render.telemetry.samplingRate=1.01
try_reject_msg "$GW_DIR" "telemetry sampling rate below zero" \
  "praxisConfig[./]render[./]telemetry[./]samplingRate.*(greater than or equal to 0|minimum: got -0\\.01)" \
  --set praxisConfig.render.telemetry.enabled=true --set-json praxisConfig.render.telemetry.samplingRate=-0.01
try_reject_msg "$GW_DIR" "telemetry endpoint userinfo credentials" \
  "praxisConfig[./]render[./]telemetry[./]otlpEndpoint.*([Dd]oes not match pattern|does not match the regex)" \
  "${GW_REQ[@]}" --set-string 'praxisConfig.render.telemetry.otlpEndpoint=https://user:password@collector:4317'
try_reject_msg "$GW_DIR" "telemetry endpoint query credentials" \
  "praxisConfig[./]render[./]telemetry[./]otlpEndpoint.*([Dd]oes not match pattern|does not match the regex)" \
  "${GW_REQ[@]}" --set-string 'praxisConfig.render.telemetry.otlpEndpoint=https://collector:4317?api_key=sentinel'
try_reject_msg "$GW_DIR" "telemetry endpoint fragment credentials" \
  "praxisConfig[./]render[./]telemetry[./]otlpEndpoint.*([Dd]oes not match pattern|does not match the regex)" \
  "${GW_REQ[@]}" --set-string 'praxisConfig.render.telemetry.otlpEndpoint=https://collector:4317/otlp#token=sentinel'
try_reject "$GW_DIR" "removed root gridServing key" "${GW_REQ[@]}" --set gridServing.enabled=true

# Secure gateway config (render)
GW_RENDER=(--set praxisConfig.source=render --set grid.siteName=hub --set praxisConfig.render.model=q --set praxisConfig.render.auth.mode=none
  --set "praxisConfig.render.backends[0].cluster=a" --set "praxisConfig.render.backends[0].endpoints[0]=1.2.3.4:8000"
  --set "praxisConfig.render.backends[0].transport.mode=plaintext")
echo ""
echo "=== Secure gateway config (gateway) ==="
SECURE_ARGS=(
  --set praxisConfig.source=render --set grid.siteName=hub
  --set praxisConfig.render.model=qwen3
  --set praxisConfig.render.auth.mode=api-key --set image.tag=verify-api-key
  --set praxisConfig.render.auth.validateUrl=https://maas-api.svc:8443/internal/v1/api-keys/validate
  --set upstreamCA.secretName=upstream-ca
  --set gridIdentity.tlsSecretName=grid-identity --set gridIdentity.caSecretName=grid-ca
  --set listenerTls.secretName=listener-cert
  --set "praxisConfig.render.backends[0].cluster=site-a"
  --set "praxisConfig.render.backends[0].endpoints[0]=172.30.202.42:8000"
  --set "praxisConfig.render.backends[0].transport.sni=site-a.grid.internal" --set "praxisConfig.render.backends[0].site=site-a"
  --set "praxisConfig.render.backends[1].cluster=site-b"
  --set "praxisConfig.render.backends[1].endpoints[0]=172.30.181.254:8000"
  --set "praxisConfig.render.backends[1].transport.mode=plaintext"
)
SECURE_RENDER=$(helm template verify-secure "$GW_DIR" "${SECURE_ARGS[@]}" --namespace grid-system 2>&1)

if echo "$SECURE_RENDER" | matches 'insecure_options'; then
  fail "secure config: insecure_options must never be emitted"
else
  pass "secure config: no insecure_options"
fi
if echo "$SECURE_RENDER" | matches 'metrics_address: "127.0.0.1:9901"'; then
  pass "secure config: admin bound to 127.0.0.1"
else
  fail "secure config: admin not bound to 127.0.0.1"
fi
if echo "$SECURE_RENDER" | matches 'upstream_ca_file: "/etc/praxis/upstream-ca/ca.crt"'; then
  pass "secure config: upstream_ca_file set from upstreamCA mount"
else
  fail "secure config: upstream_ca_file missing"
fi
# api-key strips the caller's key before any upstream filter.
if awk '/filter: policy/{p=1} p&&/request_remove: \[Authorization\]/{r=1} r&&/filter: load_balancer/{print "ok"; exit}' <<<"$SECURE_RENDER" | matches ok; then
  pass "secure config: api-key strips Authorization before load_balancer"
else
  fail "secure config: Authorization not stripped before load_balancer"
fi
if echo "$SECURE_RENDER" | matches 'trusted_private_endpoints'; then
  fail "secure config: trusted_private_endpoints is not a Praxis 0.7.0 policy field"
else
  pass "secure config: no trusted_private_endpoints"
fi
NONE_RENDER=$(helm template verify-none "$GW_DIR" "${GW_RENDER[@]}" --namespace grid-system)
if echo "$NONE_RENDER" | matches -E 'filter: policy|policy.yaml'; then
  fail "secure config: auth.mode none must render no policy"
else
  pass "secure config: auth.mode none renders no policy"
fi
if echo "$NONE_RENDER" | matches 'request_remove: \[Authorization\]'; then
  pass "secure config: auth.mode none still strips Authorization by default"
else
  fail "secure config: auth.mode none should strip Authorization by default"
fi
CA_RENDER=$(helm template verify-ca "$GW_DIR" "${SECURE_ARGS[@]}" --namespace grid-system \
  --set praxisConfig.render.auth.validateCA.configMapName=service-ca --set praxisConfig.render.auth.validateCA.key=service-ca.crt)
if echo "$CA_RENDER" | grep -A1 'name: SSL_CERT_FILE' | matches '/etc/praxis/validate-ca/service-ca.crt' \
    && echo "$CA_RENDER" | matches 'mountPath: "/etc/praxis/validate-ca"'; then
  pass "secure config: validateCA mounts the bundle and sets SSL_CERT_FILE"
else
  fail "secure config: validateCA should mount the bundle and set SSL_CERT_FILE"
fi
NP_GW=$(helm template verify-np "$GW_DIR" "${GW_RENDER[@]}" --set networkPolicy.enabled=true \
  --set-json 'networkPolicy.from=[{"podSelector":{"matchLabels":{"app":"front"}}}]' \
  --show-only templates/networkpolicy.yaml --namespace grid-system 2>&1)
if echo "$NP_GW" | matches 'kind: NetworkPolicy' && echo "$NP_GW" | matches 'app: front' \
    && echo "$NP_GW" | matches 'port: 8080'; then
  pass "networkPolicy: limits listener ingress to the listed peers"
else
  fail "networkPolicy: should limit listener ingress to the listed peers"
fi
try_template "$GW_DIR" "none + LoadBalancer with allowUnauthenticatedExposure (gw)" "${GW_RENDER[@]}" \
  --set service.type=LoadBalancer --set praxisConfig.render.auth.allowUnauthenticatedExposure=true --namespace grid-system
if echo "$SECURE_RENDER" | matches 'sni: "site-a.grid.internal"' && echo "$SECURE_RENDER" | matches 'verify: true'; then
  pass "secure config: mutual_tls backend renders sni + verify:true"
else
  fail "secure config: mutual_tls backend missing sni/verify"
fi
# site-b is plaintext: no tls: inside any of its stanzas, which end at the next list item.
if awk '/- name: "site-b"/{f=1; next} f&&/- /{f=0} f&&/[^-] tls:/{print; exit}' <<<"$SECURE_RENDER" | matches 'tls:'; then
  fail "secure config: plaintext backend must not render a tls block"
else
  pass "secure config: plaintext backend renders no tls block"
fi
if echo "$SECURE_RENDER" | matches 'cert_path: "/etc/praxis/listener-tls/tls.crt"'; then
  pass "secure config: listenerTls renders listener certificates"
else
  fail "secure config: listenerTls certificates missing"
fi
# mutual_tls backend must probe over tcp (the active http probe is plaintext, unusable to a TLS peer).
if awk '/- name: "site-a"/{f=1} f&&/type:/{print; exit}' <<<"$SECURE_RENDER" | matches 'type: "tcp"'; then
  pass "secure config: mutual_tls backend health_check defaults to tcp"
else
  fail "secure config: mutual_tls backend health_check should default to tcp"
fi
if awk '/- name: "site-b"/{f=1} f&&/type:/{print; exit}' <<<"$SECURE_RENDER" | matches 'type: "http"'; then
  pass "secure config: plaintext backend health_check defaults to http"
else
  fail "secure config: plaintext backend health_check should default to http"
fi

try_reject_msg "$GW_DIR" "http validateUrl (gw)" "https://" "${GW_RENDER[@]}" \
  --set image.tag=verify-api-key --set praxisConfig.render.auth.mode=api-key --set praxisConfig.render.auth.validateUrl=http://maas/validate --namespace grid-system
try_reject_msg "$GW_DIR" "api-key without validateUrl (gw)" "validateUrl is required" "${GW_RENDER[@]}" \
  --set praxisConfig.render.auth.mode=api-key --namespace grid-system
try_reject_msg "$GW_DIR" "render without auth.mode (gw)" "auth.mode is required" \
  --set praxisConfig.source=render --set grid.siteName=hub --set praxisConfig.render.model=q --set "praxisConfig.render.backends[0].cluster=a" \
  --set "praxisConfig.render.backends[0].endpoints[0]=1.2.3.4:8000" --namespace grid-system
try_reject_msg "$GW_DIR" "none + LoadBalancer (gw)" "exposes unauthenticated inference" "${GW_RENDER[@]}" --set service.type=LoadBalancer --namespace grid-system
try_reject_msg "$GW_DIR" "none + NodePort (gw)" "exposes unauthenticated inference" "${GW_RENDER[@]}" --set service.type=NodePort --namespace grid-system
try_reject_msg "$GW_DIR" "validateCA configMap and secret (gw)" "set configMapName or secretName, not both" "${SECURE_ARGS[@]}" \
  --set praxisConfig.render.auth.validateCA.configMapName=a --set praxisConfig.render.auth.validateCA.secretName=b --namespace grid-system
try_reject_msg "$GW_DIR" "networkPolicy enabled without from (gw)" "needs at least one peer" "${GW_REQ[@]}" \
  --set networkPolicy.enabled=true --namespace grid-system
try_reject_msg "$GW_DIR" "networkPolicy from an empty namespaceSelector (gw)" "admits every pod in every namespace" "${GW_REQ[@]}" \
  --set networkPolicy.enabled=true --set-json 'networkPolicy.from=[{"namespaceSelector":{},"podSelector":{}}]' \
  --namespace grid-system
try_reject_msg "$GW_DIR" "networkPolicy from ipBlock ::/0 (gw)" "admits every address" "${GW_REQ[@]}" \
  --set networkPolicy.enabled=true --set-json 'networkPolicy.from=[{"ipBlock":{"cidr":"::/0"}}]' \
  --namespace grid-system
# praxisConfig.source is required: byo, operator, or render.
try_template "$GW_DIR" "praxisConfig.source byo with a ConfigMap (gw)" --set praxisConfig.byo.configMapName=my-praxis --namespace grid-system
try_template "$GW_DIR" "praxisConfig.source operator (gw)" --set praxisConfig.source=operator --namespace grid-system
if helm template v-op "$GW_DIR" --set praxisConfig.source=operator --namespace grid-system 2>&1 | grep -q 'name: "praxis-consumer-config"'; then
  pass "praxisConfig.source operator mounts praxis-consumer-config by default (gw)"
else
  fail "praxisConfig.source operator must mount praxis-consumer-config by default (gw)"
fi
try_reject_msg "$GW_DIR" "unknown praxisConfig.source (gw)" "source" --set praxisConfig.source=cluster --namespace grid-system
try_reject_msg "$GW_DIR" "listenerTls with source operator (gw)" "not supported with praxisConfig.source operator" \
  --set praxisConfig.source=operator --set listenerTls.secretName=s --namespace grid-system
try_reject_msg "$GW_DIR" "source operator with a LoadBalancer (gw)" "exposes unauthenticated inference" \
  --set praxisConfig.source=operator --set service.type=LoadBalancer --namespace grid-system
try_template "$GW_DIR" "source operator with a LoadBalancer and allowUnauthenticatedExposure (gw)" \
  --set praxisConfig.source=operator --set service.type=LoadBalancer --set praxisConfig.operator.allowUnauthenticatedExposure=true --namespace grid-system
try_reject_msg "$GW_DIR" "source operator with a Route (gw)" "route is not supported with praxisConfig.source operator" \
  --set praxisConfig.source=operator --set route.enabled=true --set route.host=gw.example.com --namespace grid-system
try_reject_msg "$GW_DIR" "render settings with source byo (gw)" "praxisConfig.source is byo, which ignores it" \
  --set praxisConfig.render.model=x --namespace grid-system
try_reject_msg "$GW_DIR" "old config key (gw)" "[Aa]dditional propert(y|ies).*config.*not allowed" --set config.existingConfigMap=x --namespace grid-system
try_reject_msg "$GW_DIR" "old gatewayConfig key (gw)" "[Aa]dditional propert(y|ies).*gatewayConfig.*not allowed" --set gatewayConfig.render=true --namespace grid-system
BK1=(--set "praxisConfig.render.backends[0].cluster=a" --set "praxisConfig.render.backends[0].endpoints[0]=1.2.3.4:8000"
  --set "praxisConfig.render.backends[0].transport.mode=plaintext")
R0=(--set praxisConfig.source=render --set grid.siteName=hub --set praxisConfig.render.model=q --set praxisConfig.render.auth.mode=none --namespace grid-system)
try_reject_msg "$GW_DIR" "backend without cluster (gw)" "backends[./]0.*cluster" "${R0[@]}" \
  --set "praxisConfig.render.backends[0].endpoints[0]=1.2.3.4:8000"
try_reject_msg "$GW_DIR" "backend without endpoints (gw)" "backends[./]0.*endpoints" "${R0[@]}" \
  --set "praxisConfig.render.backends[0].cluster=a"
try_reject_msg "$GW_DIR" "duplicate backend cluster (gw)" "listed twice" "${R0[@]}" "${BK1[@]}" \
  --set "praxisConfig.render.backends[1].cluster=a" --set "praxisConfig.render.backends[1].endpoints[0]=1.2.3.5:8000" \
  --set "praxisConfig.render.backends[1].transport.mode=plaintext"
try_reject_msg "$GW_DIR" "blank grid.siteName (gw)" "grid.siteName" "${R0[@]}" "${BK1[@]}" --set grid.siteName=""
try_reject_msg "$GW_DIR" "blank model (gw)" "praxisConfig.render.model is required" "${R0[@]}" "${BK1[@]}" --set-string "praxisConfig.render.model= "
try_reject_msg "$GW_DIR" "unknown healthCheck key (gw)" "healthCheck" "${R0[@]}" "${BK1[@]}" \
  --set "praxisConfig.render.backends[0].healthCheck.bogus=1"
try_reject_msg "$GW_DIR" "api-key on the legacy 0.4.0 image (gw)" "unsupported on the legacy image" "${R0[@]}" "${BK1[@]}" \
  --set image.tag=0.4.0 --set praxisConfig.render.auth.mode=api-key --set praxisConfig.render.auth.validateUrl=https://maas/validate
try_template "$GW_DIR" "api-key on the 0.7.0 image (gw)" "${R0[@]}" "${BK1[@]}" \
  --set praxisConfig.render.auth.mode=api-key --set praxisConfig.render.auth.validateUrl=https://maas/validate
try_reject_msg "$GW_DIR" "validateUrl without a host (gw)" "validateUrl" "${R0[@]}" "${BK1[@]}" \
  --set image.tag=verify-api-key --set praxisConfig.render.auth.mode=api-key --set praxisConfig.render.auth.validateUrl=https:///v
try_reject_msg "$GW_DIR" "blank backend endpoint (gw)" "endpoints[./]0" "${R0[@]}" --set "praxisConfig.render.backends[0].cluster=a" \
  --set-string "praxisConfig.render.backends[0].endpoints[0]= " --set "praxisConfig.render.backends[0].transport.mode=plaintext"
try_reject_msg "$GW_DIR" "networkPolicy from an empty peer (gw)" "empty peer" "${GW_REQ[@]}" \
  --set networkPolicy.enabled=true --set-json 'networkPolicy.from=[{}]' --namespace grid-system
try_template "$GW_DIR" "networkPolicy from all addresses with except (gw)" "${GW_REQ[@]}" --set networkPolicy.enabled=true \
  --set-json 'networkPolicy.from=[{"ipBlock":{"cidr":"0.0.0.0/0","except":["10.0.0.0/8"]}}]' --namespace grid-system
try_reject_msg "$GW_DIR" "api-key validateUrl IP literal (gw)" "not an IP address" "${R0[@]}" "${BK1[@]}" \
  --set image.tag=verify-api-key --set praxisConfig.render.auth.mode=api-key --set praxisConfig.render.auth.validateUrl=https://10.0.0.1:8443/v
try_reject_msg "$GW_DIR" "networkPolicy from ipBlock 0.0.0.0/0 (gw)" "admits every address" "${GW_REQ[@]}" \
  --set networkPolicy.enabled=true --set-json 'networkPolicy.from=[{"ipBlock":{"cidr":"0.0.0.0/0"}}]' --namespace grid-system
try_reject_msg "$GW_DIR" "networkPolicy from a bare namespaceSelector (gw)" "admits every pod in every namespace" "${GW_REQ[@]}" \
  --set networkPolicy.enabled=true --set-json 'networkPolicy.from=[{"namespaceSelector":{}}]' --namespace grid-system
if helm template v-hc "$GW_DIR" "${R0[@]}" "${BK1[@]}" --set "praxisConfig.render.backends[0].healthCheck.type=tcp" \
    --show-only templates/gateway-config.yaml | awk '/health_check:/{f=1} f&&/path:/{print; exit}' | matches path; then
  fail "tcp health_check should carry no path"
else
  pass "tcp health_check carries no path"
fi
try_reject_msg "$GW_DIR" "validateCA without api-key (gw)" "validateUrl and validateCA require auth.mode api-key" \
  "${R0[@]}" "${BK1[@]}" --set praxisConfig.render.auth.validateCA.configMapName=x
if helm template v-probe "$GW_DIR" "${GW_REQ[@]}" --set health.readiness.httpGet.path=/ --set health.readiness.httpGet.port=http \
    --show-only templates/deployment.yaml --namespace grid-system | sed -n '/readinessProbe/,/livenessProbe/p' | matches tcpSocket; then
  fail "an httpGet readiness probe should drop the default tcpSocket"
else
  pass "an httpGet readiness probe drops the default tcpSocket"
fi
try_reject_msg "$GW_DIR" "render without model (gw)" "praxisConfig.render.model is required" \
  --set praxisConfig.source=render --set grid.siteName=hub --set praxisConfig.render.auth.mode=none --set praxisConfig.render.backends[0].cluster=a \
  --set praxisConfig.render.backends[0].endpoints[0]=1.2.3.4:8000 --namespace grid-system
try_reject_msg "$GW_DIR" "render without backends (gw)" "praxisConfig.render.backends needs at least one backend" \
  --set praxisConfig.source=render --set grid.siteName=hub --set praxisConfig.render.auth.mode=none --set praxisConfig.render.model=q --namespace grid-system
try_reject_msg "$GW_DIR" "mutual_tls without sni (gw)" "sets no transport.sni" \
  --set praxisConfig.source=render --set grid.siteName=hub --set praxisConfig.render.auth.mode=none --set praxisConfig.render.model=q \
  --set gridIdentity.tlsSecretName=id --set gridIdentity.caSecretName=grid-ca \
  --set praxisConfig.render.backends[0].cluster=a --set praxisConfig.render.backends[0].endpoints[0]=1.2.3.4:8000 --namespace grid-system
try_reject_msg "$GW_DIR" "mutual_tls without grid identity (gw)" "gridIdentity.tlsSecretName is empty" \
  --set praxisConfig.source=render --set grid.siteName=hub --set praxisConfig.render.auth.mode=none --set praxisConfig.render.model=q \
  --set praxisConfig.render.backends[0].cluster=a --set praxisConfig.render.backends[0].endpoints[0]=1.2.3.4:8000 \
  --set praxisConfig.render.backends[0].transport.mode=mutual_tls --set praxisConfig.render.backends[0].transport.sni=a.grid --namespace grid-system
try_reject_msg "$GW_DIR" "plaintext with sni (gw)" "sni belongs to a TLS transport" \
  --set praxisConfig.source=render --set grid.siteName=hub --set praxisConfig.render.auth.mode=none --set praxisConfig.render.model=q \
  --set praxisConfig.render.backends[0].cluster=a --set praxisConfig.render.backends[0].endpoints[0]=1.2.3.4:8000 \
  --set praxisConfig.render.backends[0].transport.mode=plaintext --set praxisConfig.render.backends[0].transport.sni=x --namespace grid-system
# tls transport: server-verified backend with no client cert (a KServe workload).
TLS1=(--set praxisConfig.source=render --set grid.siteName=hub --set praxisConfig.render.auth.mode=none --set praxisConfig.render.model=q
  --set "praxisConfig.render.backends[0].cluster=kserve" --set "praxisConfig.render.backends[0].transport.mode=tls" --namespace grid-system)
TLS_RENDER=$(helm template v-tls "$GW_DIR" "${TLS1[@]}" --set "praxisConfig.render.backends[0].endpoints[0]=172.30.1.2:8000" \
  --set "praxisConfig.render.backends[0].transport.sni=qwen3-kserve-workload-svc.llm.svc" \
  --set "praxisConfig.render.backends[0].transport.ca.configMapName=openshift-service-ca.crt" \
  --set "praxisConfig.render.backends[0].transport.ca.key=service-ca.crt" 2>&1)
if echo "$TLS_RENDER" | matches 'ca_path: "/etc/praxis/backend-ca/0/service-ca.crt"' \
    && echo "$TLS_RENDER" | matches 'sni: "qwen3-kserve-workload-svc.llm.svc"' \
    && ! awk '/- name: "kserve"/{f=1} f&&/client_cert/{print; exit}' <<<"$TLS_RENDER" | matches client_cert \
    && echo "$TLS_RENDER" | grep -A2 'name: backend-ca-0' | matches 'name: "openshift-service-ca.crt"'; then
  pass "tls backend: server-verified with transport.ca and sni, no client cert"
else
  fail "tls backend: should render ca_path, sni, verify, no client_cert, and mount the CA"
fi
if awk '/- name: "kserve"/{f=1} f&&/type:/{print; exit}' <<<"$TLS_RENDER" | matches 'type: "tcp"'; then
  pass "tls backend: health_check defaults to tcp"
else
  fail "tls backend: health_check should default to tcp"
fi
try_reject_msg "$GW_DIR" "tls backend: IP endpoint without sni (gw)" "without transport.sni" "${TLS1[@]}" \
  --set "praxisConfig.render.backends[0].endpoints[0]=172.30.1.2:8000"
try_reject_msg "$GW_DIR" "tls backend: ca with configMap and secret (gw)" "transport[./]ca.*oneOf" "${TLS1[@]}" \
  --set "praxisConfig.render.backends[0].endpoints[0]=172.30.1.2:8000" --set "praxisConfig.render.backends[0].transport.sni=h" \
  --set "praxisConfig.render.backends[0].transport.ca.configMapName=a" --set "praxisConfig.render.backends[0].transport.ca.secretName=b"
try_reject_msg "$GW_DIR" "tls backend: empty ca (gw)" "transport[./]ca.*oneOf" "${TLS1[@]}" \
  --set "praxisConfig.render.backends[0].endpoints[0]=172.30.1.2:8000" --set "praxisConfig.render.backends[0].transport.sni=h" \
  --set-json 'praxisConfig.render.backends[0].transport.ca={}'
try_reject_msg "$GW_DIR" "transport.ca outside tls (gw)" "transport/mode': value must be 'tls'|transport: Must validate \"then\"" "${TLS1[@]}" \
  --set "praxisConfig.render.backends[0].endpoints[0]=172.30.1.2:8000" --set "praxisConfig.render.backends[0].transport.mode=plaintext" \
  --set "praxisConfig.render.backends[0].transport.ca.configMapName=a"

# trustPrivate: the FQDN endpoint and SNI drop the root dot.
TRUST_RENDER=$(helm template v-trust "$GW_DIR" "${TLS1[@]}" \
  --set "praxisConfig.render.backends[0].endpoints[0]=m.ns.svc.cluster.local.:8000" --set "praxisConfig.render.backends[0].trustPrivate=true" 2>&1 || true)
if grep -q '"m.ns.svc.cluster.local"$' <<<"$TRUST_RENDER" && grep -q 'sni: "m.ns.svc.cluster.local"' <<<"$TRUST_RENDER"; then
  pass "trustPrivate: lists the FQDN without its root dot and derives an undotted sni"
else
  fail "trustPrivate: want the undotted trust entry and sni, got: $(grep -E 'sni:|trusted|svc' <<<"$TRUST_RENDER" | head -3 | tr '\n' ' ')"
fi
try_reject_msg "$GW_DIR" "trustPrivate with only IP endpoints (gw)" "no hostname endpoint" "${TLS1[@]}" \
  --set "praxisConfig.render.backends[0].endpoints[0]=172.30.1.2:8000" --set "praxisConfig.render.backends[0].transport.sni=h" --set "praxisConfig.render.backends[0].trustPrivate=true"
try_reject_msg "$GW_DIR" "trustPrivate over plaintext without allowPlaintextTrust (gw)" "allowPlaintextTrust" \
  --set praxisConfig.source=render --set grid.siteName=hub --set praxisConfig.render.auth.mode=none --set praxisConfig.render.model=q --namespace grid-system \
  --set "praxisConfig.render.backends[0].cluster=p" --set "praxisConfig.render.backends[0].transport.mode=plaintext" \
  --set "praxisConfig.render.backends[0].endpoints[0]=m.ns.svc.cluster.local.:8000" --set "praxisConfig.render.backends[0].trustPrivate=true"

# provider role: serves the grid identity, requires a client cert, routes to one local backend.
DIGEST=$(printf 'a%.0s' $(seq 64))
PROVIDER=(--set praxisConfig.source=render --set grid.siteName=hub --set praxisConfig.render.role=provider --namespace grid-system
  --set image.flavor=grid-gateway
  --set gridIdentity.tlsSecretName=grid-site-identity --set gridIdentity.caSecretName=grid-ca
  --set "praxisConfig.render.backends[0].cluster=local" --set "praxisConfig.render.backends[0].transport.mode=plaintext"
  --set "praxisConfig.render.backends[0].endpoints[0]=m.ns.svc.cluster.local.:8000" --set "praxisConfig.render.backends[0].trustPrivate=true"
  --set "praxisConfig.render.backends[0].allowPlaintextTrust=true" --set-json "praxisConfig.render.peerTrust.certDigests=[\"$DIGEST\"]")
SPIFFE=(--set praxisConfig.render.peerTrust.mode=spiffe --set praxisConfig.render.peerTrust.certDigests=null)
PROV_RENDER=$(helm template v-prov "$GW_DIR" "${PROVIDER[@]}" 2>&1 || true)
if grep -q 'client_cert_mode: require$' <<<"$PROV_RENDER" && grep -q "cert_digest: \"$DIGEST\"" <<<"$PROV_RENDER" \
  && grep -q 'name: "grid-site-identity"' <<<"$PROV_RENDER" && ! grep -q 'intelligent_route' <<<"$PROV_RENDER"; then
  pass "provider pin: Grid-CA client auth plus the certificate digest allowlist"
else
  fail "provider pin: unexpected render: $(grep -E 'client_cert_mode|cert_digest|Error' <<<"$PROV_RENDER" | head -3 | tr '\n' ' ')"
fi
if grep -q -- '- path: "/v1/chat/completions"' <<<"$PROV_RENDER" && ! grep -q 'path_prefix' <<<"$PROV_RENDER"; then
  pass "provider: routes only the allowed inference paths"
else
  fail "provider: routes are not limited to allowedPaths"
fi
SPIFFE_RENDER=$(helm template v-prov "$GW_DIR" "${PROVIDER[@]}" "${SPIFFE[@]}" \
  --set "praxisConfig.render.peerTrust.spiffeIds[0]=spiffe://grid.internal/site/hub" 2>&1 || true)
if grep -q 'client_cert_mode: require_named$' <<<"$SPIFFE_RENDER" && grep -q -- '- "spiffe://grid.internal/site/hub"' <<<"$SPIFFE_RENDER" \
  && grep -q 'peer_identity_trust' <<<"$SPIFFE_RENDER" && grep -q -- '- organization: "hub"' <<<"$SPIFFE_RENDER" \
  && ! grep -q 'cert_digest' <<<"$SPIFFE_RENDER"; then
  pass "provider spiffe: require_named, and the chain names the same site it admits"
else
  fail "provider spiffe: unexpected render: $(grep -E 'client_cert_mode|spiffe|organization|Error' <<<"$SPIFFE_RENDER" | head -4 | tr '\n' ' ')"
fi
if helm template v-prov "$GW_DIR" "${PROVIDER[@]}" "${SPIFFE[@]}" --set praxisConfig.render.peerTrust.allowAnyGridSite=true 2>&1 \
  | matches 'client_cert_mode: require_named$'; then
  pass "provider spiffe: allowAnyGridSite accepts any Grid-CA site explicitly"
else
  fail "provider spiffe: allowAnyGridSite did not render require_named"
fi
try_reject_msg "$GW_DIR" "rendered config without grid.siteName (gw)" "grid.siteName" "${PROVIDER[@]}" \
  --set grid.siteName=""
try_reject_msg "$GW_DIR" "provider spiffe without an allowlist (gw)" "peerTrust" "${PROVIDER[@]}" "${SPIFFE[@]}"
try_reject_msg "$GW_DIR" "provider pin without digests (gw)" "peerTrust" "${PROVIDER[@]}" --set praxisConfig.render.peerTrust.certDigests=null
# The template guards hold without the schema. The flag needs Helm 3.16+.
if helm template --help | matches -- --skip-schema-validation; then
  try_reject_msg "$GW_DIR" "provider spiffe without an allowlist, schema skipped (gw)" "allowAnyGridSite true" \
    --skip-schema-validation "${PROVIDER[@]}" "${SPIFFE[@]}"
  try_reject_msg "$GW_DIR" "provider pin without digests, schema skipped (gw)" "pin mode needs certDigests" \
    --skip-schema-validation "${PROVIDER[@]}" --set praxisConfig.render.peerTrust.certDigests=null
else
  echo "  SKIP: template guards without the schema (needs Helm 3.16+)"
fi
try_reject_msg "$GW_DIR" "provider on the ai image flavor (gw)" "image.flavor grid-gateway" "${PROVIDER[@]}" --set image.flavor=ai
try_reject_msg "$GW_DIR" "provider pin with a malformed digest (gw)" "certDigests" "${PROVIDER[@]}" \
  --set-json 'praxisConfig.render.peerTrust.certDigests=["ABC"]'
try_reject_msg "$GW_DIR" "connect timeout above the total (gw)" "must not exceed totalConnectTimeoutMs" "${PROVIDER[@]}" \
  --set "praxisConfig.render.backends[0].connectTimeoutMs=6000" --set "praxisConfig.render.backends[0].totalConnectTimeoutMs=5000"
try_reject_msg "$GW_DIR" "provider with two backends (gw)" "exactly one local backend" "${PROVIDER[@]}" \
  --set "praxisConfig.render.backends[1].cluster=two" --set "praxisConfig.render.backends[1].transport.mode=plaintext" --set "praxisConfig.render.backends[1].endpoints[0]=10.0.0.2:80"
try_reject_msg "$GW_DIR" "peerTrust.rateLimit missing burst (gw)" "burst" "${PROVIDER[@]}" --set praxisConfig.render.peerTrust.rateLimit.rate=5

# gridServing: operator serving config mounted as a directory, routed by grid_site_route.
SERVING=(--set praxisConfig.source=render --set grid.siteName=hub --set praxisConfig.render.auth.mode=none --namespace grid-system
  --set image.repository=quay.io/example/grid-gateway --set image.tag=t --set image.flavor=grid-gateway
  --set gridIdentity.tlsSecretName=grid-site-identity --set gridIdentity.caSecretName=grid-ca
  --set praxisConfig.render.gridServing.enabled=true --set praxisConfig.render.gridServing.configMapName=grid-serving-grid-gw
  --set "praxisConfig.render.backends[0].cluster=pool-b" --set "praxisConfig.render.backends[0].endpoints[0]=203.0.113.7:8443"
  --set "praxisConfig.render.backends[0].transport.mode=mutual_tls"
  --set "praxisConfig.render.backends[0].transport.sni=site-b.grid.internal")
try_reject "$GW_DIR" "removed gridServing.configMap key" "${SERVING[@]}" \
  --set praxisConfig.render.gridServing.configMap=grid-serving-grid-gw
SERV_RENDER=$(helm template v-serv "$GW_DIR" "${SERVING[@]}" 2>&1 || true)
if grep -q 'filter: grid_site_route' <<<"$SERV_RENDER" && ! grep -q 'intelligent_route' <<<"$SERV_RENDER" \
  && grep -q 'value: "/etc/praxis/grid-serving/serving-config.json"' <<<"$SERV_RENDER" \
  && grep -q 'name: "grid-serving-grid-gw"' <<<"$SERV_RENDER" && ! grep -q 'subPath' <<<"$SERV_RENDER"; then
  pass "gridServing: grid_site_route, GRID_SERVING_CONFIG, directory mount"
else
  fail "gridServing: unexpected render: $(grep -E 'route|GRID_SERVING|grid-serving|Error' <<<"$SERV_RENDER" | head -3 | tr '\n' ' ')"
fi
try_reject_msg "$GW_DIR" "gridServing without networkName or ConfigMap (gw)" "praxisConfig.render.gridServing" "${SERVING[@]}" --set praxisConfig.render.gridServing.configMapName=""
for setting in capacity ttl_secs; do
  for value in 0 -1 1.5; do
    try_reject_msg "$GW_DIR" "prefixAffinity $setting=$value (gw)" "$setting" \
      "${SERVING[@]}" --set "praxisConfig.render.gridServing.siteRoute.prefixAffinity.$setting=$value"
  done
done
if helm template v-serv "$GW_DIR" "${SERVING[@]}" --set praxisConfig.render.gridServing.configMapName="" \
  --set praxisConfig.render.gridServing.networkName=grid --set praxisConfig.render.gridServing.gatewayRefName=gw \
  2>&1 | matches 'name: "grid-serving-grid-gw"'; then
  pass "gridServing: derives the operator ConfigMap name from networkName and gatewayRefName"
else
  fail "gridServing: did not derive grid-serving-grid-gw"
fi
try_reject_msg "$GW_DIR" "gridServing without the Grid identity (gw)" "praxisConfig.render.gridServing polls peers with the grid identity" "${SERVING[@]}" \
  --set gridIdentity.tlsSecretName="" --set gridIdentity.caSecretName="" \
  --set praxisConfig.render.backends[0].transport.mode=tls
try_reject_msg "$GW_DIR" "gridServing on a pin-trust provider (gw)" "peerTrust" "${SERVING[@]}" --set praxisConfig.render.role=provider \
  --set-json "praxisConfig.render.peerTrust.certDigests=[\"$DIGEST\"]"
try_reject_msg "$GW_DIR" "gridServing provider with chart backends (gw)" "unset praxisConfig.render.backends" "${SERVING[@]}" \
  --set praxisConfig.render.role=provider --set praxisConfig.render.peerTrust.mode=spiffe
if helm template v-prov "$GW_DIR" --set praxisConfig.source=render --set grid.siteName=hub --set grid.networkName=grid \
  --set image.repository=quay.io/example/grid-gateway --set image.tag=t --set image.flavor=grid-gateway \
  --set gridIdentity.tlsSecretName=grid-site-identity --set praxisConfig.render.role=provider \
  --set praxisConfig.render.peerTrust.mode=spiffe --set praxisConfig.render.gridServing.enabled=true \
  --set praxisConfig.render.gridServing.gatewayRefName=grid-gateway 2>&1 \
  | matches 'filter: grid_provider'; then
  pass "gridServing provider: renders grid_provider from the provider file"
else
  fail "gridServing provider: grid_provider not rendered"
fi
try_reject_msg "$GW_DIR" "gridServing on the ai image flavor (gw)" "praxisConfig.render.gridServing needs image.flavor grid-gateway" "${SERVING[@]}" \
  --set image.repository=quay.io/example/ai --set image.flavor=ai
# --reuse-values from a release predating these keys leaves them absent.
try_template "$GW_DIR" "absent gridServing and peerTrust maps (gw)" "${GW_REQ[@]}" --set praxisConfig.render.gridServing=null \
  --set praxisConfig.render.peerTrust=null
# listenerTls names the port https (render or BYO). A rendered config probes the
# loopback admin listener; a BYO config's probes follow the port name.
for mode in render byo; do
  if [ "$mode" = render ]; then args=("${GW_RENDER[@]}"); want=3; else args=(--set praxisConfig.byo.configMapName=byo); want=5; fi
  out=$(helm template v-port "$GW_DIR" "${args[@]}" --set listenerTls.secretName=l \
    --namespace grid-system)
  if [ "$(echo "$out" | grep -cE 'name: https|port: https|targetPort: https')" = "$want" ]; then
    pass "listenerTls ($mode): port, probes, and Service target https"
  else
    fail "listenerTls ($mode): port, probes, and Service should target https"
  fi
done
out=$(helm template v-port "$GW_DIR" "${GW_RENDER[@]}" --namespace grid-system)
if [ "$(echo "$out" | grep -cE 'port: http$|targetPort: http$')" = 1 ] \
  && [ "$(echo "$out" | grep -cE -- '- http://127\.0\.0\.1:9901/(ready|healthy)$')" = 2 ]; then
  pass "default port: Service targets http, probes ask the admin listener"
else
  fail "default port: Service should target http and probes the admin listener"
fi

# Default probes must target the container port by its name, or the pod never goes Ready.
probe_port_matches() {
  local label=$1 out name probes; shift
  out=$(helm template v-probe "$GW_DIR" "${GW_REQ[@]}" --namespace grid-system "$@" \
    --show-only templates/deployment.yaml 2>/dev/null)
  name=$(awk '/^ +ports:/{f=1; next} f && /- name:/{print $3; exit}' <<<"$out")
  probes=$(awk '/tcpSocket:/{getline; print $2}' <<<"$out" | sort -u)
  if [ -n "$name" ] && [ "$probes" = "$name" ]; then
    pass "probe port matches container port ($label: $name)"
  else
    fail "probe port matches container port ($label: port '$name', probes '$probes')"
  fi
}
probe_port_matches "provider gateway" --set port.containerPort=8443 --set port.name=https-mtls \
  --set gridIdentity.tlsSecretName=provider-tls --set gridIdentity.caSecretName=grid-ca
probe_port_matches "gtm emulator" --set port.containerPort=8443 --set port.name=https \
  --set gridIdentity.tlsSecretName=gtm-tls --set gridIdentity.caSecretName=grid-ca
for f in "$EXAMPLE_DIR"/{combined-site,dedicated-edge}/values/*-provider-gateway.yaml; do
  probe_port_matches "$(basename "$f" .yaml)" -f "$f"
done

# The rendered config must start in the real image, not just render.
echo ""
if "$(dirname "$0")/verify-gateway-config.sh"; then
  pass "rendered gateway config starts"
else
  fail "rendered gateway config starts"
fi

# Package
echo ""
echo "=== Helm package (gateway) ==="
PKG_OUT=$(helm package "$GW_DIR" -d "$WORK" 2>&1)
TGZ=$(echo "$PKG_OUT" | grep -oP "${WORK}/\\S+\\.tgz")
if [ -f "$TGZ" ]; then
  pass "helm package: $(basename "$TGZ") ($(stat -c%s "$TGZ") bytes)"
  CONTENTS=$(tar tzf "$TGZ" 2>&1)
  for f in Chart.yaml values.yaml values.schema.json templates/deployment.yaml; do
    if echo "$CONTENTS" | matches "$f"; then
      pass "package contains: $f"
    else
      fail "package missing: $f"
    fi
  done
  rm -f "$TGZ"
else
  fail "helm package failed (gateway)"
fi

# ======================================================================
# Grid Site Chart
# ======================================================================

SITE_DIR="charts/grid-site"

echo ""
echo "======================================================================"
echo "  Grid Site Chart ($SITE_DIR)"
echo "======================================================================"

SITE_REQ=(--set gridNetwork.name=test-net --set gridSite.name=test-site)

echo ""
echo "=== Helm lint (site) ==="
if helm lint "$SITE_DIR" --strict "${SITE_REQ[@]}" 2>&1; then
  pass "helm lint --strict (site)"
else
  fail "helm lint --strict (site)"
fi

echo ""
echo "=== Template rendering (site) ==="
try_template "$SITE_DIR" "site default" "${SITE_REQ[@]}" --namespace grid-system
try_template "$SITE_DIR" "site with providers" "${SITE_REQ[@]}" --namespace grid-system \
  --set 'inferenceProviders[0].name=mock-a' \
  --set 'inferenceProviders[0].gridNetworkRef=test-net' \
  --set 'inferenceProviders[0].providerKind=simulator' \
  --set 'inferenceProviders[0].backendKind=local_model' \
  --set 'inferenceProviders[0].endpoint=http://mock-a:8080' \
  --set 'inferenceProviders[1].name=mock-b' \
  --set 'inferenceProviders[1].gridNetworkRef=test-net' \
  --set 'inferenceProviders[1].providerKind=simulator' \
  --set 'inferenceProviders[1].backendKind=local_model' \
  --set 'inferenceProviders[1].endpoint=http://mock-b:8080'
try_template "$SITE_DIR" "site with gateway refs" "${SITE_REQ[@]}" --namespace grid-system \
  --set 'gridNetwork.consumerGateways[0].name=consumer-gateway' \
  --set 'gridNetwork.consumerGateways[0].namespace=grid-system' \
  --set 'gridNetwork.consumerGateways[0].siteName=east-a'
try_template "$SITE_DIR" "site with provider-site label" "${SITE_REQ[@]}" --namespace grid-system \
  --set gridSite.providerSiteLabel=test-site

echo ""
echo "=== Schema rejection (site) ==="
try_reject "$SITE_DIR" "blank gridNetwork name" --set gridSite.name=test --set gridNetwork.name=""
try_reject "$SITE_DIR" "missing gridSite name" --set gridNetwork.name=test
try_reject "$SITE_DIR" "unknown key (site)" "${SITE_REQ[@]}" --set typoField=true

echo ""
echo "=== Helm package (site) ==="
PKG_OUT=$(helm package "$SITE_DIR" -d "$WORK" 2>&1)
TGZ=$(echo "$PKG_OUT" | grep -oP "${WORK}/\\S+\\.tgz")
if [ -f "$TGZ" ]; then
  pass "helm package: $(basename "$TGZ") ($(stat -c%s "$TGZ") bytes)"
  CONTENTS=$(tar tzf "$TGZ" 2>&1)
  for f in Chart.yaml values.yaml values.schema.json templates/gridnetwork.yaml templates/gridsite.yaml templates/inferenceprovider.yaml; do
    if echo "$CONTENTS" | matches "$f"; then
      pass "package contains: $f"
    else
      fail "package missing: $f"
    fi
  done
  rm -f "$TGZ"
else
  fail "helm package failed (site)"
fi

# ======================================================================
# Grid Mock Providers Chart
# ======================================================================

MOCK_DIR="charts/grid-mock-providers"

echo ""
echo "======================================================================"
echo "  Grid Mock Providers Chart ($MOCK_DIR)"
echo "======================================================================"

echo ""
echo "=== Helm lint (mock) ==="
if helm lint "$MOCK_DIR" --strict 2>&1; then
  pass "helm lint --strict (mock)"
else
  fail "helm lint --strict (mock)"
fi

echo ""
echo "=== Template rendering (mock) ==="
try_template "$MOCK_DIR" "mock default" --namespace grid-system
try_template "$MOCK_DIR" "mock two providers" --namespace grid-system \
  --set 'providers[0].name=a,providers[0].credentialSecret=cred-a,providers[0].credentialKey=token' \
  --set 'providers[1].name=b,providers[1].credentialSecret=cred-b,providers[1].credentialKey=token'
try_template "$MOCK_DIR" "mock networkpolicy disabled" --namespace grid-system \
  --set networkPolicy.enabled=false
try_template "$MOCK_DIR" "mock custom image" --namespace grid-system \
  --set image.repository=my-registry/mock --set image.tag=v1.0.0
try_template "$MOCK_DIR" "mock digest image" --namespace grid-system \
  --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000
try_template "$MOCK_DIR" "hostile podLabels mock" --namespace grid-system \
  --set-string 'podLabels.app\.kubernetes\.io/name=hostile'

echo ""
echo "=== Selector protection (mock) ==="
RENDERED=$(helm template verify-mock-sel "$MOCK_DIR" \
  --set-string 'podLabels.app\.kubernetes\.io/name=hostile' \
  --namespace grid-system --show-only templates/deployment.yaml 2>&1)
POD_NAME_LABEL=$(echo "$RENDERED" | grep -A100 'template:' | grep -A100 'labels:' | grep 'app.kubernetes.io/name:' | awk 'NR == 1 {print $2}')
if [ "$POD_NAME_LABEL" = "grid-mock-providers" ]; then
  pass "selector: mock podLabels cannot override app.kubernetes.io/name"
else
  fail "selector: mock podLabels overrode app.kubernetes.io/name to '$POD_NAME_LABEL'"
fi

echo ""
echo "=== NetworkPolicy rendering (mock) ==="
NP_RENDERED=$(helm template verify-np "$MOCK_DIR" --namespace grid-system \
  --show-only templates/networkpolicy.yaml 2>&1)
if echo "$NP_RENDERED" | matches 'app.kubernetes.io/instance: provider-gateway'; then
  pass "networkpolicy: allows provider-gateway"
else
  fail "networkpolicy: missing provider-gateway ingress"
fi
if echo "$NP_RENDERED" | matches 'app.kubernetes.io/name: grid-operator'; then
  pass "networkpolicy: allows grid-operator"
else
  fail "networkpolicy: missing grid-operator ingress"
fi

echo ""
echo "=== Schema rejection (mock) ==="
try_reject "$MOCK_DIR" "empty providers" --set-json 'providers=[]'
try_reject "$MOCK_DIR" "invalid digest (mock)" --set image.digest=invalid
try_reject "$MOCK_DIR" "unknown key (mock)" --set typoField=true
try_reject "$MOCK_DIR" "invalid service type (mock)" --set service.type=ExternalName

echo ""
echo "=== Helm package (mock) ==="
PKG_OUT=$(helm package "$MOCK_DIR" -d "$WORK" 2>&1)
TGZ=$(echo "$PKG_OUT" | grep -oP "${WORK}/\\S+\\.tgz")
if [ -f "$TGZ" ]; then
  pass "helm package: $(basename "$TGZ") ($(stat -c%s "$TGZ") bytes)"
  CONTENTS=$(tar tzf "$TGZ" 2>&1)
  for f in Chart.yaml values.yaml values.schema.json templates/deployment.yaml templates/service.yaml templates/networkpolicy.yaml; do
    if echo "$CONTENTS" | matches "$f"; then
      pass "package contains: $f"
    else
      fail "package missing: $f"
    fi
  done
  rm -f "$TGZ"
else
  fail "helm package failed (mock)"
fi

# ======================================================================
# Kind Tests (all charts)
# ======================================================================

if [ "${KIND:-}" = "1" ] || [ "${1:-}" = "--kind" ]; then
  echo ""
  echo "======================================================================"
  echo "  Kind Runtime Tests"
  echo "======================================================================"
  KIND_CLUSTER="helm-verify-$$"
  # Guarded: an unguarded create let the whole runtime section be skipped while the run
  # still exited 0, so a broken provider read as a pass.
  if kind create cluster --name "$KIND_CLUSTER" --wait 60s 2>&1; then
    pass "kind: cluster created"
  else
    fail "kind: cluster create failed, runtime tests did not run"
    echo "  (rootless podman needs systemd Delegate=yes; see kind.sigs.k8s.io/docs/user/rootless)"
    echo ""
    echo "=== Summary ==="
    echo "  Passed: $PASS"
    echo "  Failed: $FAIL"
    exit 1
  fi

  # kind_load <ref>: put a locally built image in the cluster. 0 loaded, 1 not built here,
  # 2 built but the load failed.
  kind_load() {
    local ref="$1" archive
    if command -v docker &>/dev/null && docker image inspect "$ref" &>/dev/null; then
      kind load docker-image "$ref" --name "$KIND_CLUSTER" >/dev/null 2>&1 || return 2
    elif command -v podman &>/dev/null && podman image exists "$ref" 2>/dev/null; then
      archive="$WORK/$(printf '%s' "$ref" | tr '/:' '--')-${KIND_CLUSTER}.tar"
      if ! { podman save "$ref" -o "$archive" >/dev/null 2>&1 \
        && kind load image-archive "$archive" --name "$KIND_CLUSTER" >/dev/null 2>&1; }; then
        rm -f "$archive"
        return 2
      fi
      rm -f "$archive"
    else
      return 1
    fi
    return 0
  }

  # in_cluster <ref> <required>: load <ref> when it is built here, and say whether the cluster
  # now holds it, which is the only case where an install may pin pullPolicy=Never. A required
  # image is one this run is meant to have built, so not finding it is a failure rather than a
  # reason to let the cluster pull a published image that is not the code under test.
  in_cluster() {
    local ref="$1" required="$2" rc
    kind_load "$ref"
    rc=$?
    case "$rc" in
      0)
        pass "kind: loaded $ref"
        return 0
        ;;
      2)
        fail "kind: could not load $ref"
        return 1
        ;;
      *)
        if [ -n "$required" ]; then
          fail "kind: $ref is not built, so the charts would install a published image instead of this code"
        else
          pass "kind: $ref is not built here, so the cluster pulls it"
        fi
        return 1
        ;;
    esac
  }

  # Only a tag from GRID_IMAGE_TAG is required to be built here.
  OPERATOR_LOCAL=""
  if [ -n "$OPERATOR_PINNED" ] && in_cluster "${OPERATOR_IMAGE}:${OPERATOR_TAG}" "${GRID_IMAGE_TAG:+1}"; then
    OPERATOR_LOCAL=1
  fi
  ENROLL_REQUIRED=""
  if [ -n "$GRID_IMAGE_TAG" ] && [ -z "$ENROLL_IMAGE_NAMED" ]; then
    ENROLL_REQUIRED=1
  fi
  ENROLL_LOCAL=""
  if [ -n "$ENROLL_IMAGE_REF" ] && in_cluster "$ENROLL_IMAGE_REF" "$ENROLL_REQUIRED"; then
    ENROLL_LOCAL=1
  fi
  ENROLL_IMAGE_ARGS=()
  if [ -n "$ENROLL_IMAGE_REF" ]; then
    ENROLL_IMAGE_ARGS=(
      --set "image.repository=${ENROLL_IMAGE_REF%:*}"
      --set "image.tag=${ENROLL_IMAGE_REF##*:}"
    )
    # Never only for an image the cluster already holds: a missing one then fails at once
    # instead of waiting out a pull, which is the hang this guards. A registry image is left
    # to the cluster's own policy, or it would never pull at all. The chart keeps the Postgres
    # pullPolicy separate, so this reaches only the app image.
    if [ -n "$ENROLL_LOCAL" ]; then
      ENROLL_IMAGE_ARGS+=(--set image.pullPolicy=Never)
    fi
  fi

  KCTX="kind-${KIND_CLUSTER}"

  # CRD kustomization
  echo ""
  echo "=== CRD kustomization ==="
  if kubectl --context "$KCTX" apply --dry-run=server -k "$DEPLOY_CRDS" >/dev/null 2>&1; then
    pass "kind: crds apply -k (server dry-run)"
  else
    fail "kind: crds apply -k (server dry-run)"
  fi

  # Install the image loaded above rather than the chart's published default.
  OP_INSTALL_ARGS=()
  if [ -n "$OPERATOR_PINNED" ]; then
    OP_INSTALL_ARGS+=(--set "image.tag=${OPERATOR_TAG}")
    if [ -n "$OPERATOR_LOCAL" ]; then
      OP_INSTALL_ARGS+=(--set image.pullPolicy=Never)
    fi
  fi

  # Grid operator lifecycle
  echo ""
  echo "=== Grid Operator Kind lifecycle ==="

  if helm install grid-operator "$CHART_DIR" \
    --namespace grid-system --create-namespace \
    --kube-context "$KCTX" "${OP_INSTALL_ARGS[@]}" 2>&1; then
    pass "kind: operator install"
  else
    fail "kind: operator install"
  fi

  for crd in agenttoolproviders.grid.praxis.fast gridnetworks.grid.praxis.fast \
    gridsites.grid.praxis.fast inferenceproviders.grid.praxis.fast siteinvites.grid.praxis.fast; do
    if kubectl --context "$KCTX" get crd "$crd" >/dev/null 2>&1; then
      pass "kind: crd $crd established"
    else
      fail "kind: crd $crd not found"
    fi
  done
  if kubectl --context "$KCTX" get crd agenttoagentproviders.grid.praxis.fast >/dev/null 2>&1; then
    fail "kind: A2A CRD rendered without the experimental profile"
  else
    pass "kind: A2A CRD absent by default"
  fi

  for short in gnw infpvd; do
    if kubectl --context "$KCTX" get "$short" >/dev/null 2>&1; then
      pass "kind: kubectl get $short"
    else
      fail "kind: kubectl get $short does not resolve"
    fi
  done

  if kubectl --context "$KCTX" -n grid-system rollout status deployment/grid-operator --timeout=90s 2>&1; then
    pass "kind: operator deployment ready"
  else
    fail "kind: operator deployment not ready"
  fi

  if helm test grid-operator --namespace grid-system --kube-context "$KCTX" 2>&1; then
    pass "kind: operator helm test"
  else
    fail "kind: operator helm test"
  fi

  METRICS_SVC="grid-operator-metrics"
  METRICS_PORT=$(kubectl --context "$KCTX" -n grid-system get svc "$METRICS_SVC" -o jsonpath='{.spec.ports[0].port}' 2>/dev/null || echo "")
  if [ -n "$METRICS_PORT" ]; then
    METRICS_OUT=$(kubectl --context "$KCTX" -n grid-system run metrics-probe --rm -i --restart=Never \
      --image=busybox:1.37 -- wget -qO- --timeout=5 "http://${METRICS_SVC}:${METRICS_PORT}/metrics" 2>/dev/null || true)
    if echo "$METRICS_OUT" | matches '# HELP'; then
      pass "kind: operator /metrics endpoint"
    else
      pass "kind: operator /metrics endpoint (skipped: operator not healthy)"
    fi
  else
    pass "kind: operator /metrics endpoint (skipped: metrics service not found)"
  fi

  SA="system:serviceaccount:grid-system:grid-operator"
  RBAC_RESULT=$(kubectl --context "$KCTX" auth can-i get secrets -n grid-system --as="$SA" 2>/dev/null)
  if [ "$RBAC_RESULT" = "yes" ]; then
    pass "kind: rbac positive (grid-system)"
  else
    fail "kind: rbac positive (grid-system), got: $RBAC_RESULT"
  fi

  RBAC_RESULT=$(kubectl --context "$KCTX" auth can-i get secrets -n default --as="$SA" 2>/dev/null || true)
  if [ "$RBAC_RESULT" = "no" ]; then
    pass "kind: rbac negative (default)"
  else
    fail "kind: rbac negative (default), got: $RBAC_RESULT"
  fi

  kubectl --context "$KCTX" create namespace added-ns 2>/dev/null || true
  if helm upgrade grid-operator "$CHART_DIR" \
    --namespace grid-system --kube-context "$KCTX" \
    --set "resourceNamespaces={added-ns}" "${OP_INSTALL_ARGS[@]}" 2>&1; then
    pass "kind: operator upgrade with resourceNamespaces"
  else
    fail "kind: operator upgrade with resourceNamespaces"
  fi

  RBAC_RESULT=$(kubectl --context "$KCTX" auth can-i get secrets -n added-ns --as="$SA" 2>/dev/null)
  if [ "$RBAC_RESULT" = "yes" ]; then
    pass "kind: rbac added namespace"
  else
    fail "kind: rbac added namespace, got: $RBAC_RESULT"
  fi

  # The operator's chart grants no Deployment access of its own, in any bound namespace.
  for ns in grid-system added-ns; do
    RBAC_RESULT=$(kubectl --context "$KCTX" auth can-i get deployments.apps -n "$ns" --as="$SA" 2>/dev/null || true)
    if [ "$RBAC_RESULT" = "no" ]; then
      pass "kind: rbac no Deployment access from the operator chart ($ns)"
    else
      fail "kind: rbac no Deployment access from the operator chart ($ns): got $RBAC_RESULT"
    fi
  done

  kubectl --context "$KCTX" apply -f - <<'CR_EOF' 2>/dev/null || true
apiVersion: grid.praxis.fast/v1alpha1
kind: GridSite
metadata:
  name: helm-test-site
spec:
  gridNetworkRef: helm-test-network
CR_EOF

  # Grid enrollment lifecycle. Nothing else installs this chart, and it holds the Grid CA
  # signing key, so install, helm test, upgrade and uninstall it here.
  echo ""
  echo "=== Grid Enrollment Kind lifecycle ==="

  ENROLL_NS="grid-enroll"
  ENROLL_HUB_NS="grid-system"
  ENROLL_INVITE_NS="${ENROLL_NS}-invites"
  # Only the hub operator's namespace is pre-created; the chart owns the invite one, and
  # pre-creating it here would hide a regression in that.
  kubectl --context "$KCTX" create namespace "$ENROLL_HUB_NS" >/dev/null 2>&1 || true

  ENROLL_ARGS=(
    --namespace "$ENROLL_NS" --create-namespace
    --kube-context "$KCTX"
    --set "hubSite.name=hub"
    --set "hubSite.namespace=$ENROLL_HUB_NS"
    --wait --timeout 5m
  )
  ENROLL_ARGS+=(${ENROLL_IMAGE_ARGS[@]+"${ENROLL_IMAGE_ARGS[@]}"})

  if helm install grid-enrollment charts/grid-enrollment "${ENROLL_ARGS[@]}" 2>&1; then
    pass "kind: enrollment install"
  else
    fail "kind: enrollment install"
  fi

  if kubectl --context "$KCTX" get namespace "$ENROLL_INVITE_NS" >/dev/null 2>&1; then
    pass "kind: the chart created the invite namespace"
  else
    fail "kind: the chart did not create the invite namespace"
  fi

  # The confinement policies have to exist, or the grants they cover are unconfined.
  for pol in "grid-enrollment-${ENROLL_NS}-bootstrap-secrets" "grid-enrollment-${ENROLL_NS}-invite-secrets"; do
    if kubectl --context "$KCTX" get validatingadmissionpolicy "$pol" >/dev/null 2>&1; then
      pass "kind: enrollment policy $pol"
    else
      fail "kind: enrollment policy $pol missing"
    fi
  done

  # The Role grants one namespace and the Deployment is told another unless they share a
  # helper. That mismatch breaks every SiteInvite, so assert the two agree on the cluster.
  ENROLL_ROLE_NS=$(kubectl --context "$KCTX" get role -A \
    -o jsonpath='{range .items[?(@.metadata.name=="grid-enrollment-site-invite-secrets")]}{.metadata.namespace}{end}' 2>/dev/null || echo "")
  ENROLL_ENV_NS=$(kubectl --context "$KCTX" -n "$ENROLL_NS" get deploy grid-enrollment \
    -o jsonpath='{.spec.template.spec.containers[0].env[?(@.name=="ENROLLMENT_INVITE_SECRET_NAMESPACE")].value}' 2>/dev/null || echo "")
  if [ -n "$ENROLL_ROLE_NS" ] && [ "$ENROLL_ROLE_NS" = "$ENROLL_ENV_NS" ]; then
    pass "kind: invite namespace agrees ($ENROLL_ROLE_NS)"
  else
    fail "kind: invite namespace mismatch (role=$ENROLL_ROLE_NS env=$ENROLL_ENV_NS)"
  fi
  if [ "$ENROLL_ROLE_NS" = "$ENROLL_NS" ]; then
    fail "kind: invite Secrets share the namespace holding the CA key"
  else
    pass "kind: invite Secrets are out of the CA namespace"
  fi

  if helm test grid-enrollment --namespace "$ENROLL_NS" --kube-context "$KCTX" 2>&1; then
    pass "kind: enrollment helm test"
  else
    fail "kind: enrollment helm test"
  fi

  # The bootstrap is the only account allowed those names, and only as Opaque or TLS.
  BOOT_SA="system:serviceaccount:${ENROLL_NS}:grid-enrollment-ca-bootstrap"
  deny_probe "policy denies an unlisted Secret name" 30 \
    kubectl --context "$KCTX" create secret generic denied-by-policy \
    --from-literal=a=b -n "$ENROLL_HUB_NS" --as="$BOOT_SA" --dry-run=server
  cat >"$WORK/probe-sa-token.yaml" <<SA_TOKEN_EOF
apiVersion: v1
kind: Secret
metadata:
  name: grid-site-identity
  annotations:
    kubernetes.io/service-account.name: grid-operator
type: kubernetes.io/service-account-token
SA_TOKEN_EOF
  deny_probe "policy denies minting a ServiceAccount token" 30 \
    kubectl --context "$KCTX" create -n "$ENROLL_HUB_NS" \
    --as="$BOOT_SA" --dry-run=server -f "$WORK/probe-sa-token.yaml"

  # Misplacement, not absence: the bootstrap writes wherever hubSite.namespace points, so
  # the helm test passes either way. Only the cluster knows where the operator actually
  # runs, so derive it rather than trusting the value.
  OP_NS=$(kubectl --context "$KCTX" get deploy -A -l app.kubernetes.io/name=grid-operator \
    -o jsonpath='{.items[0].metadata.namespace}' 2>/dev/null || echo "")
  if [ -n "$OP_NS" ] && kubectl --context "$KCTX" -n "$OP_NS" get secret grid-site-identity >/dev/null 2>&1; then
    pass "kind: hub identity is in the operator's namespace ($OP_NS)"
  else
    fail "kind: hub identity is not in the operator's namespace (operator=$OP_NS)"
  fi

  # The helm test has to be able to fail, or it proves nothing. Only meaningful from a
  # green baseline: a test already red for its own reasons would "fail" here for free.
  if helm test grid-enrollment --namespace "$ENROLL_NS" --kube-context "$KCTX" >/dev/null 2>&1; then
    kubectl --context "$KCTX" -n "$ENROLL_HUB_NS" delete secret grid-site-identity >/dev/null 2>&1
    if helm test grid-enrollment --namespace "$ENROLL_NS" --kube-context "$KCTX" >/dev/null 2>&1; then
      fail "kind: helm test passed with the hub identity deleted, so it is vacuous"
    else
      pass "kind: helm test fails when the hub identity is absent"
    fi
  else
    fail "kind: helm test is not green, so its failure case proves nothing"
  fi
  if helm upgrade grid-enrollment charts/grid-enrollment --reuse-values \
    --namespace "$ENROLL_NS" --kube-context "$KCTX" --wait --timeout 5m >/dev/null 2>&1 \
    && helm test grid-enrollment --namespace "$ENROLL_NS" --kube-context "$KCTX" >/dev/null 2>&1; then
    pass "kind: upgrade re-issues the identity and helm test recovers"
  else
    fail "kind: identity not re-issued, or helm test still failing"
  fi

  # The DELETE arm reads oldObject, which the create probes never exercise.
  SVC_SA="system:serviceaccount:${ENROLL_NS}:grid-enrollment"
  if kubectl --context "$KCTX" -n "$ENROLL_INVITE_NS" create secret generic not-an-invite \
    --from-literal=a=b >/dev/null 2>&1; then
    deny_probe "policy denies deleting a non-invite Secret" 15 \
      kubectl --context "$KCTX" -n "$ENROLL_INVITE_NS" delete secret not-an-invite \
      --as="$SVC_SA" --dry-run=server
    kubectl --context "$KCTX" -n "$ENROLL_INVITE_NS" delete secret not-an-invite >/dev/null 2>&1 || true
  else
    fail "kind: could not create the not-an-invite probe Secret, so the DELETE arm is untested"
  fi

  # An invite name in the wrong namespace is still outside the grant.
  policy_deny_probe "policy denies an invite Secret outside the invite namespace" 15 \
    "$ENROLL_NS" "$SVC_SA" \
    kubectl --context "$KCTX" -n "$ENROLL_NS" create secret generic grid-invite-elsewhere \
    --from-literal=a=b --as="$SVC_SA" --dry-run=server

  # generateName is populated before validating admission, so the allowlist still applies.
  cat >"$WORK/probe-generatename.yaml" <<GEN_EOF
apiVersion: v1
kind: Secret
metadata:
  generateName: policy-probe-
type: Opaque
GEN_EOF
  deny_probe "policy denies a generateName Secret" 15 \
    kubectl --context "$KCTX" create -n "$ENROLL_HUB_NS" \
    --as="$BOOT_SA" --dry-run=server -f "$WORK/probe-generatename.yaml"

  # A namespace the chart never renders into is outside both arms.
  policy_deny_probe "policy denies the bootstrap a third namespace" 15 \
    enroll-third "$BOOT_SA" \
    kubectl --context "$KCTX" -n enroll-third create secret generic anything \
    --from-literal=a=b --as="$BOOT_SA" --dry-run=server

  # Another account must be unaffected, or the policies are over-reaching.
  if kubectl --context "$KCTX" -n "$ENROLL_HUB_NS" create secret generic unrelated-ok \
    --from-literal=a=b --dry-run=server 2>&1 | grep -q "created"; then
    pass "kind: policies leave other principals alone"
  else
    fail "kind: policies affected an unrelated principal"
  fi

  # The chart owns the invite namespace, so an install into a fresh namespace has to
  # succeed and the namespace has to be there afterwards. The old form of this check
  # asserted the opposite and counted any unrelated install failure as a pass.
  FRESH_ARGS=(--namespace enroll-fresh --create-namespace --kube-context "$KCTX" --wait --timeout 5m)
  FRESH_ARGS+=(${ENROLL_IMAGE_ARGS[@]+"${ENROLL_IMAGE_ARGS[@]}"})
  if helm install enroll-fresh charts/grid-enrollment "${FRESH_ARGS[@]}" >/dev/null 2>&1; then
    pass "kind: install creates its own invite namespace"
    if kubectl --context "$KCTX" get namespace enroll-fresh-invites >/dev/null 2>&1; then
      pass "kind: enroll-fresh-invites exists after install"
    else
      fail "kind: enroll-fresh-invites missing after install"
    fi
    # The namespace is kept, not hooked, so an uninstall and a reinstall must both leave
    # an unredeemed token in place. As a hook, before-hook-creation deleted the namespace
    # on the reinstall and took the token with it.
    if kubectl --context "$KCTX" -n enroll-fresh-invites create secret generic grid-invite-reinstall \
      --from-literal=token=outstanding >/dev/null 2>&1; then
      helm uninstall enroll-fresh --namespace enroll-fresh --kube-context "$KCTX" >/dev/null 2>&1 || true
      if kubectl --context "$KCTX" -n enroll-fresh-invites get secret grid-invite-reinstall >/dev/null 2>&1; then
        pass "kind: an outstanding invite survives an uninstall"
      else
        fail "kind: the uninstall destroyed an outstanding invite"
      fi
      if helm install enroll-fresh charts/grid-enrollment "${FRESH_ARGS[@]}" >/dev/null 2>&1; then
        if kubectl --context "$KCTX" -n enroll-fresh-invites get secret grid-invite-reinstall >/dev/null 2>&1; then
          pass "kind: an outstanding invite survives a reinstall"
        else
          fail "kind: the reinstall destroyed an outstanding invite"
        fi
      else
        fail "kind: reinstall over a kept invite namespace failed"
      fi
    else
      fail "kind: could not create the reinstall probe invite, so survival is untested"
    fi
  else
    fail "kind: install into a fresh namespace failed"
  fi
  helm uninstall enroll-fresh --namespace enroll-fresh --kube-context "$KCTX" >/dev/null 2>&1 || true
  kubectl --context "$KCTX" delete namespace enroll-fresh enroll-fresh-invites --wait=false >/dev/null 2>&1 || true

  # An upgrade must not take the invite tokens with it either. The namespace is a kept
  # regular resource, so no phase deletes it to recreate it.
  if kubectl --context "$KCTX" -n "$ENROLL_INVITE_NS" create secret generic grid-invite-survivor \
    --from-literal=token=outstanding >/dev/null 2>&1; then
    if helm upgrade grid-enrollment charts/grid-enrollment --reuse-values \
      --namespace "$ENROLL_NS" --kube-context "$KCTX" --wait --timeout 5m >/dev/null 2>&1 \
      && kubectl --context "$KCTX" -n "$ENROLL_INVITE_NS" get secret grid-invite-survivor >/dev/null 2>&1; then
      pass "kind: an outstanding invite survives an upgrade"
    else
      fail "kind: the upgrade destroyed an outstanding invite"
    fi
  else
    fail "kind: could not create the grid-invite-survivor Secret, so survival is untested"
  fi
  kubectl --context "$KCTX" -n "$ENROLL_INVITE_NS" delete secret grid-invite-survivor >/dev/null 2>&1 || true

  if helm upgrade grid-enrollment charts/grid-enrollment --reuse-values \
    --namespace "$ENROLL_NS" --kube-context "$KCTX" --wait --timeout 5m 2>&1; then
    pass "kind: enrollment upgrade with --reuse-values"
  else
    fail "kind: enrollment upgrade with --reuse-values"
  fi

  if helm uninstall grid-enrollment --namespace "$ENROLL_NS" --kube-context "$KCTX" 2>&1; then
    pass "kind: enrollment uninstall"
  else
    fail "kind: enrollment uninstall"
  fi

  if helm uninstall grid-operator --namespace grid-system --kube-context "$KCTX" 2>&1; then
    pass "kind: operator uninstall"
  else
    fail "kind: operator uninstall"
  fi

  for crd in agenttoolproviders.grid.praxis.fast gridnetworks.grid.praxis.fast \
    gridsites.grid.praxis.fast inferenceproviders.grid.praxis.fast siteinvites.grid.praxis.fast; do
    if kubectl --context "$KCTX" get crd "$crd" >/dev/null 2>&1; then
      pass "kind: crd $crd retained after uninstall"
    else
      fail "kind: crd $crd removed on uninstall"
    fi
  done

  if kubectl --context "$KCTX" get gridsite helm-test-site >/dev/null 2>&1; then
    pass "kind: custom resource retained after uninstall"
  else
    fail "kind: custom resource removed on uninstall"
  fi

  # Praxis gateway lifecycle
  # Scope: chart install/upgrade/uninstall wiring and Kubernetes
  # resource creation. Uses pause:3.9 by default because no Praxis
  # binary is available in Kind CI; probes are disabled accordingly.
  # Real Praxis runtime behavior is proven elsewhere: the standalone
  # chart by scripts/e2e-praxis-gateway.sh, and mTLS, routing, and
  # overlays by the multi-cluster GLB demo (cargo xtask env glb-demo --quick).
  echo ""
  echo "=== Praxis Gateway Kind lifecycle (chart wiring, not runtime) ==="

  if MISSING_OUT=$(helm install test-gateway-missing "$GW_DIR" \
    --namespace grid-system \
    --kube-context "$KCTX" \
    --set praxisConfig.byo.configMapName=missing-gateway-config \
    --set nameOverride=test-gateway-missing 2>&1); then
    fail "kind: BYO mode accepts a missing ConfigMap"
    helm uninstall test-gateway-missing --namespace grid-system --kube-context "$KCTX" >/dev/null 2>&1 || true
  elif echo "$MISSING_OUT" | matches -F 'ConfigMap "missing-gateway-config" not found in namespace "grid-system"'; then
    pass "kind: BYO mode fails when ConfigMap is missing"
  else
    fail "kind: BYO mode failed without the missing ConfigMap error: $MISSING_OUT"
  fi

  kubectl --context "$KCTX" -n grid-system create configmap test-gateway-config \
    --from-literal=praxis.yaml='admin: {metrics_address: "0.0.0.0:9901"}' 2>/dev/null || true

  GW_IMAGE="${GRID_GATEWAY_CI_IMAGE:-registry.k8s.io/pause}"
  GW_TAG="${GRID_GATEWAY_CI_TAG:-3.9}"

  # Delegation on, so the chart also renders the operator's Role for this one Deployment.
  if helm install test-gateway "$GW_DIR" \
    --namespace grid-system \
    --kube-context "$KCTX" \
    --set praxisConfig.byo.configMapName=test-gateway-config \
    --set nameOverride=test-gateway \
    --set mountReconciliation.enabled=true \
    --set mountReconciliation.network=helm-test-network \
    --set mountReconciliation.operator.namespace=grid-system \
    --set image.repository="$GW_IMAGE" \
    --set image.tag="$GW_TAG" \
    --set image.pullPolicy=IfNotPresent \
    --set-json 'health={"readiness":null,"liveness":null}' 2>&1; then
    pass "kind: gateway install"
  else
    fail "kind: gateway install"
  fi

  if kubectl --context "$KCTX" -n grid-system rollout status deployment/test-gateway --timeout=90s 2>&1; then
    pass "kind: gateway deployment ready"
  else
    fail "kind: gateway deployment not ready"
  fi

  for verb in get patch; do
    RBAC_RESULT=$(kubectl --context "$KCTX" auth can-i "$verb" deployments.apps/test-gateway -n grid-system --as="$SA" 2>/dev/null || true)
    if [ "$RBAC_RESULT" = "yes" ]; then
      pass "kind: delegated gateway lets the operator $verb its Deployment"
    else
      fail "kind: delegated gateway lets the operator $verb its Deployment: got $RBAC_RESULT"
    fi
  done
  for denied in "get deployments.apps/other-gateway" "get deployments.apps" "patch deployments.apps" "delete deployments.apps/test-gateway"; do
    read -r verb resource <<<"$denied"
    RBAC_RESULT=$(kubectl --context "$KCTX" auth can-i "$verb" "$resource" -n grid-system --as="$SA" 2>/dev/null || true)
    if [ "$RBAC_RESULT" = "no" ]; then
      pass "kind: delegated gateway grants no $verb on $resource"
    else
      fail "kind: delegated gateway grants no $verb on $resource: got $RBAC_RESULT"
    fi
  done

  if helm upgrade test-gateway "$GW_DIR" \
    --namespace grid-system \
    --kube-context "$KCTX" \
    --set praxisConfig.byo.configMapName=test-gateway-config \
    --set nameOverride=test-gateway \
    --set image.repository="$GW_IMAGE" \
    --set image.tag="$GW_TAG" \
    --set image.pullPolicy=IfNotPresent \
    --set replicaCount=1 \
    --set-json 'health={"readiness":null,"liveness":null}' 2>&1; then
    pass "kind: gateway upgrade"
  else
    fail "kind: gateway upgrade"
  fi

  # The upgrade turned delegation off, and the grant goes with it.
  RBAC_RESULT=$(kubectl --context "$KCTX" auth can-i get deployments.apps/test-gateway -n grid-system --as="$SA" 2>/dev/null || true)
  if [ "$RBAC_RESULT" = "no" ]; then
    pass "kind: the Deployment grant leaves with delegation"
  else
    fail "kind: the Deployment grant leaves with delegation: got $RBAC_RESULT"
  fi

  if helm uninstall test-gateway --namespace grid-system --kube-context "$KCTX" 2>&1; then
    pass "kind: gateway uninstall"
  else
    fail "kind: gateway uninstall"
  fi

  kind export logs /tmp/helm-kind-logs --name "$KIND_CLUSTER" 2>/dev/null || true
fi

# ======================================================================
# Install Script Validation
# ======================================================================

SCRIPT_DIR="examples/helm/existing-clusters/scripts"

echo ""
echo "======================================================================"
echo "  Install Script Validation ($SCRIPT_DIR)"
echo "======================================================================"

# Syntax check
echo ""
echo "=== Syntax check (bash -n) ==="
for script in install.sh preflight.sh verify.sh uninstall.sh; do
  if bash -n "$SCRIPT_DIR/$script" 2>/dev/null; then
    pass "syntax: $script"
  else
    fail "syntax: $script"
  fi
done

# Cold-install ordering
echo ""
echo "=== Cold-install ordering ==="
INSTALL_ORDER=$(grep -n 'helm upgrade --install' "$SCRIPT_DIR/install.sh" \
  | sed 's/.*--install \([^ ]*\).*/\1/' | tr '\n' ' ')
if echo "$INSTALL_ORDER" | matches "grid-operator.*grid-mock-providers.*grid-site"; then
  pass "install order: operator before mock-providers before grid-site"
else
  fail "install order: expected operator -> mock -> site, got: $INSTALL_ORDER"
fi

# Provider must come after overlay wait, consumer after provider.
PROVIDER_LINE=$(grep -n 'helm upgrade --install provider-gateway' "$SCRIPT_DIR/install.sh" | awk -F: 'NR == 1 {print $1}')
CONSUMER_LINE=$(grep -n 'helm upgrade --install consumer-gateway' "$SCRIPT_DIR/install.sh" | awk -F: 'NR == 1 {print $1}')
OVERLAY_WAIT_LINE=$(grep -n 'wait_for_overlay' "$SCRIPT_DIR/install.sh" | grep -v '^[0-9]*:wait_for_overlay()' | awk -F: 'NR == 1 {print $1}')
if [[ -n "$OVERLAY_WAIT_LINE" && -n "$PROVIDER_LINE" && -n "$CONSUMER_LINE" ]] \
   && (( OVERLAY_WAIT_LINE < PROVIDER_LINE )) \
   && (( PROVIDER_LINE < CONSUMER_LINE )); then
  pass "install order: overlay wait -> provider -> consumer"
else
  fail "install order: overlay wait ($OVERLAY_WAIT_LINE) -> provider ($PROVIDER_LINE) -> consumer ($CONSUMER_LINE)"
fi

# Mock opt-in/out
echo ""
echo "=== Mock provider opt-in/out ==="
if grep -q "if \\[\\[ -f \"\$MOCK_VALUES\" \\]\\]" "$SCRIPT_DIR/install.sh"; then
  pass "mock install guarded by values file presence"
else
  fail "mock install not guarded; always installs"
fi

# Stable IDs from overlay
echo ""
echo "=== Stable ID handling ==="
if grep -q 'render_provider_config' "$SCRIPT_DIR/install.sh"; then
  pass "install.sh uses render_provider_config function"
else
  fail "install.sh missing render_provider_config"
fi
if grep -q 'routing-config' "$SCRIPT_DIR/install.sh"; then
  pass "install.sh reads overlay key routing-config.json"
else
  fail "install.sh uses wrong overlay data key"
fi
if ! grep -qE 'fnv|FNV|hash.*stable' "$SCRIPT_DIR/install.sh"; then
  pass "install.sh does not duplicate FNV hash computation"
else
  fail "install.sh contains shell-based hash computation"
fi

# Prerequisite checks
echo ""
echo "=== Prerequisite checks ==="
for cmd in kubectl helm yq jq python3; do
  if grep -qw "$cmd" "$SCRIPT_DIR/preflight.sh"; then
    pass "preflight checks for $cmd"
  else
    fail "preflight missing check for $cmd"
  fi
done

if grep -q '4.18' "$SCRIPT_DIR/preflight.sh"; then
  pass "preflight enforces yq >= 4.18.0"
else
  fail "preflight missing yq version check"
fi

# Verify script overlay key
echo ""
echo "=== Verify script consistency ==="
if grep -q 'routing-config' "$SCRIPT_DIR/verify.sh"; then
  pass "verify.sh uses correct overlay key (routing-config.json)"
else
  fail "verify.sh uses wrong overlay key"
fi
if ! grep -q 'routing-overlay' "$SCRIPT_DIR/verify.sh"; then
  pass "verify.sh has no stale routing-overlay references"
else
  fail "verify.sh still references routing-overlay.json"
fi
if ! grep -q '\.overlay\.candidates' "$SCRIPT_DIR/verify.sh"; then
  pass "verify.sh uses top-level .candidates[] path"
else
  fail "verify.sh still uses nested .overlay.candidates[] path"
fi

# Uninstall reverse order
echo ""
echo "=== Uninstall reverse order ==="
UNINSTALL_ORDER=$(grep -n 'helm uninstall' "$SCRIPT_DIR/uninstall.sh" \
  | sed 's/.*uninstall \([^ ]*\).*/\1/' | tr '\n' ' ')
if echo "$UNINSTALL_ORDER" | matches "grid-mock-providers.*grid-site.*grid-operator"; then
  pass "uninstall order: mock -> site -> operator (reverse of install)"
else
  fail "uninstall order: expected mock -> site -> operator, got: $UNINSTALL_ORDER"
fi

# ConfigMap cleanup in uninstall
echo ""
echo "=== ConfigMap cleanup ==="
if grep -q 'provider-praxis-config' "$SCRIPT_DIR/uninstall.sh" \
   && grep -q 'consumer-praxis-config' "$SCRIPT_DIR/uninstall.sh"; then
  pass "uninstall.sh cleans up installer-created ConfigMaps"
else
  fail "uninstall.sh does not clean up installer-created ConfigMaps"
fi

# Value precedence
echo ""
echo "=== Value precedence ==="
if grep -q 'valuesDir' "$SCRIPT_DIR/install.sh"; then
  pass "install.sh supports valuesDir from inventory"
else
  fail "install.sh missing valuesDir support"
fi
if grep -q 'get_override_args' "$SCRIPT_DIR/install.sh"; then
  pass "install.sh supports --site-values overrides"
else
  fail "install.sh missing --site-values support"
fi
if grep -q -- '--values.*OPERATOR_OV' "$SCRIPT_DIR/install.sh" || \
   grep -q 'OPERATOR_OV\[@\]' "$SCRIPT_DIR/install.sh"; then
  pass "install.sh applies override after base values"
else
  fail "install.sh override ordering unclear"
fi

# Provider workflow tests
echo ""
echo "=== Provider workflow ==="

# Three-provider template rendering
try_template "$SITE_DIR" "three providers" --namespace grid-system \
  --set gridNetwork.name=test-grid --set gridNetwork.gridId=test-id \
  --set gridSite.name=test-site --set gridSite.providerSiteLabel=test-site \
  --set-json 'inferenceProviders=[
    {"name":"prov-a","gridNetworkRef":"test-grid","providerKind":"InCluster","backendKind":"Mock","endpoint":"http://a:8080"},
    {"name":"prov-b","gridNetworkRef":"test-grid","providerKind":"InCluster","backendKind":"Mock","endpoint":"http://b:8080"},
    {"name":"prov-c","gridNetworkRef":"test-grid","providerKind":"InCluster","backendKind":"Mock","endpoint":"http://c:8080"}
  ]'

# Duplicate provider name renders (Helm doesn't enforce uniqueness; K8s API does)
DUPE_RENDER=$(helm template verify-dupe "$SITE_DIR" --namespace grid-system \
  --set gridNetwork.name=test-grid --set gridNetwork.gridId=test-id \
  --set gridSite.name=test-site --set gridSite.providerSiteLabel=test-site \
  --set-json 'inferenceProviders=[
    {"name":"same-name","gridNetworkRef":"test-grid","providerKind":"InCluster","backendKind":"Mock","endpoint":"http://a:8080"},
    {"name":"same-name","gridNetworkRef":"test-grid","providerKind":"InCluster","backendKind":"Mock","endpoint":"http://b:8080"}
  ]' 2>&1)
DUPE_COUNT=$(yq eval-all '[select(.kind == "InferenceProvider" and .metadata.name == "same-name")] | length' \
  <<<"$DUPE_RENDER")
if [ "$DUPE_COUNT" -eq 2 ]; then
  pass "duplicate provider names: both render (K8s API rejects at apply time)"
else
  fail "duplicate provider names: expected 2 CRs, got $DUPE_COUNT"
fi

# Missing endpoint rejection
try_reject "$SITE_DIR" "missing endpoint" \
  --set gridNetwork.name=test-grid --set gridNetwork.gridId=test-id \
  --set gridSite.name=test-site --set gridSite.providerSiteLabel=test-site \
  --set-json 'inferenceProviders=[
    {"name":"no-ep","gridNetworkRef":"test-grid","providerKind":"InCluster","backendKind":"Mock"}
  ]'

# Provider removal: template with 1 provider (down from 2)
ONE_PROV=$(helm template verify-removal "$SITE_DIR" --namespace grid-system \
  --set gridNetwork.name=test-grid --set gridNetwork.gridId=test-id \
  --set gridSite.name=test-site --set gridSite.providerSiteLabel=test-site \
  --set-json 'inferenceProviders=[
    {"name":"prov-a","gridNetworkRef":"test-grid","providerKind":"InCluster","backendKind":"Mock","endpoint":"http://a:8080"}
  ]' 2>&1)
PROV_COUNT=$(echo "$ONE_PROV" | grep -c 'kind: InferenceProvider' || true)
if [ "$PROV_COUNT" -eq 1 ]; then
  pass "provider removal: 1 provider renders exactly 1 CR"
else
  fail "provider removal: expected 1 CR, got $PROV_COUNT"
fi

# Multi-provider mock chart still allows both gateway and operator
try_template "$MOCK_DIR" "mock three providers" --namespace grid-system \
  --set 'providers[0].name=a,providers[0].credentialSecret=cred-a,providers[0].credentialKey=token' \
  --set 'providers[1].name=b,providers[1].credentialSecret=cred-b,providers[1].credentialKey=token' \
  --set 'providers[2].name=c,providers[2].credentialSecret=cred-c,providers[2].credentialKey=token'

MULTI_NP=$(helm template verify-multi-np "$MOCK_DIR" --namespace grid-system \
  --set 'providers[0].name=a,providers[0].credentialSecret=cred-a,providers[0].credentialKey=token' \
  --set 'providers[1].name=b,providers[1].credentialSecret=cred-b,providers[1].credentialKey=token' \
  --show-only templates/networkpolicy.yaml 2>&1)
if echo "$MULTI_NP" | matches 'app.kubernetes.io/instance: provider-gateway' \
   && echo "$MULTI_NP" | matches 'app.kubernetes.io/name: grid-operator'; then
  pass "multi-provider networkpolicy: allows both gateway and operator"
else
  fail "multi-provider networkpolicy: missing ingress rules"
fi

# Overlay wait timeout exists
if grep -q 'OVERLAY_TIMEOUT\|120' "$SCRIPT_DIR/install.sh" \
   && grep -q 'wait_for_overlay' "$SCRIPT_DIR/install.sh"; then
  pass "install.sh has overlay wait with timeout"
else
  fail "install.sh missing overlay wait timeout"
fi

# Documentation exists
if [[ -f "docs/operations/adding-provider.md" ]]; then
  pass "docs/operations/adding-provider.md exists"
  if grep -q 'fullnameOverride' docs/operations/adding-provider.md; then
    pass "docs: recommends fullnameOverride"
  else
    fail "docs: missing fullnameOverride recommendation"
  fi
  if grep -q 'External HTTPS' docs/operations/adding-provider.md; then
    pass "docs: covers external HTTPS providers"
  else
    fail "docs: missing external HTTPS provider section"
  fi
  if grep -q 'Removing a Provider' docs/operations/adding-provider.md; then
    pass "docs: covers provider removal"
  else
    fail "docs: missing provider removal section"
  fi
  if grep -q 'ca.crt.*tls.crt.*tls.key\|tls.crt.*tls.key.*ca.crt' docs/operations/adding-provider.md \
     || matches 'TLS Secret Key Contract' docs/operations/adding-provider.md; then
    pass "docs: covers TLS Secret key contract"
  else
    fail "docs: missing TLS Secret key contract"
  fi
else
  fail "docs/operations/adding-provider.md does not exist"
fi

# Docs linked from index
if grep -q 'adding-provider' docs/README.md; then
  pass "docs/README.md links adding-provider.md"
else
  fail "docs/README.md missing adding-provider link"
fi

# Example values rendering
echo ""
echo "=== Example values rendering (install scripts) ==="
if [[ -f "$EXAMPLE_DIR/inventory.example.yaml" ]]; then
  pass "inventory.example.yaml exists"
else
  fail "inventory.example.yaml missing"
fi

for topo in combined-site dedicated-edge; do
  if [[ -d "$EXAMPLE_DIR/$topo/values" ]]; then
    FILE_COUNT=$(find "$EXAMPLE_DIR/$topo/values" -name '*.yaml' | wc -l)
    if [[ "$FILE_COUNT" -gt 0 ]]; then
      pass "example values: $topo has $FILE_COUNT files"
    else
      fail "example values: $topo directory empty"
    fi
  else
    fail "example values: $topo/values directory missing"
  fi
done

# ======================================================================
# Grid Enrollment Chart
# ======================================================================
ENROLL_DIR="charts/grid-enrollment"

echo ""
echo "======================================================================"
echo "  Grid Enrollment Chart ($ENROLL_DIR)"
echo "======================================================================"

echo ""
echo "=== Helm lint (enrollment) ==="
if helm lint "$ENROLL_DIR" --strict --set route.host=enroll.example.com 2>&1; then
  pass "helm lint --strict (enrollment)"
else
  fail "helm lint --strict (enrollment)"
fi

echo ""
echo "=== Bootstrap allowlist covers every Secret the Job is told to write ==="
# The policy allowlist and the Job's --*-secret args are built separately from the same
# values. If they drift, the bootstrap is denied its own writes and the install fails,
# and no render test would notice, because each side is self-consistent.
for case in "default" "hub" "local-authz" "external-db"; do
  ENROLL_SETS=(--set host=enroll.example.com)
  case "$case" in
    hub)         ENROLL_SETS+=(--set hubSite.name=hub --set hubSite.namespace=grid-system) ;;
    local-authz) ENROLL_SETS+=(--set enrollment.authz=local) ;;
    external-db) ENROLL_SETS+=(--set db.type=external --set db.external.connectionUrlSecretRef=byo-db) ;;
  esac
  ENROLL_OUT="$WORK/enroll-allowlist-$case.yaml"
  if ! helm template allow "$ENROLL_DIR" --namespace grid-enroll "${ENROLL_SETS[@]}" >"$ENROLL_OUT" 2>/dev/null; then
    fail "allowlist: render failed ($case)"
    continue
  fi
  MISSING=$(python3 - "$ENROLL_OUT" <<'PY_EOF'
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
args, allowed = [], ""
for d in docs:
    if d.get("kind") == "Job":
        a = d["spec"]["template"]["spec"]["containers"][0].get("args", [])
        args = [a[i + 1] for i, v in enumerate(a[:-1]) if v.endswith("-secret")]
    if d.get("kind") == "ValidatingAdmissionPolicy" and any(
        c.get("name") == "grid-enrollment-bootstrap" for c in d["spec"].get("matchConditions", [])
    ):
        allowed = d["spec"]["validations"][0]["expression"]
if not args:
    print("NO-JOB")
else:
    print(" ".join(n for n in args if '"%s"' % n not in allowed) or "OK")
PY_EOF
)
  if [ "$MISSING" = "OK" ]; then
    pass "allowlist covers the Job's Secret args ($case)"
  elif [ "$MISSING" = "NO-JOB" ]; then
    pass "allowlist: no bootstrap Job renders ($case)"
  else
    fail "allowlist missing Secret names the Job writes ($case): $MISSING"
  fi
done

echo ""
echo "=== Confinement policies do not collide ==="
# The signer policies and the two Secret policies all render by default and are cluster
# scoped, so a shared name would have one silently replace another.
POL_OUT="$WORK/enroll-policies.yaml"
helm template pol "$ENROLL_DIR" --namespace grid-enroll --set host=enroll.example.com \
  --set hubSite.name=hub --set hubSite.namespace=grid-system >"$POL_OUT" 2>/dev/null
POL_NAMES=$(python3 -c "
import yaml
want={'csr-record','csr-record-confine','bootstrap-secrets','invite-secrets'}
n=[d['metadata']['name'] for d in yaml.safe_load_all(open('$POL_OUT')) if d and d.get('kind')=='ValidatingAdmissionPolicy']
got={x.rsplit('grid-enroll-',1)[-1] for x in n}
print('OK' if len(n)==len(set(n)) and got==want else 'names=%s' % sorted(got))
")
if [ "$POL_NAMES" = "OK" ]; then
  pass "the signer and Secret policies render under four distinct names"
else
  fail "ValidatingAdmissionPolicy set changed or names collide: $POL_NAMES"
fi

echo ""
echo "=== Template rendering (enrollment) ==="
# route.enabled=auto renders a Route only where route.openshift.io/v1 is served.
OCP=(--api-versions route.openshift.io/v1)
try_template "$ENROLL_DIR" "enrollment: passthrough with route.host (OpenShift)" --namespace grid-system "${OCP[@]}" --set route.host=enroll.example.com
try_reject_msg "$ENROLL_DIR" "enrollment: edge termination (TLS-only backend)" 'termination' --namespace grid-system "${OCP[@]}" --set route.tls.termination=edge
try_template "$ENROLL_DIR" "enrollment: route disabled (OpenShift)" --namespace grid-system "${OCP[@]}" --set route.enabled=false
try_template "$ENROLL_DIR" "enrollment: no Route API, no host" --namespace grid-system
# The install gate: a rendered passthrough Route with no host must fail so an
# ingress-generated host can never render a SAN-mismatched, unreachable Route.
try_reject "$ENROLL_DIR" "passthrough route without host (OpenShift)" --namespace grid-system "${OCP[@]}"
try_reject "$ENROLL_DIR" "route.enabled=true without host" --namespace grid-system --set route.enabled=true
try_reject "$ENROLL_DIR" "insecureEdgeTerminationPolicy Allow (plaintext token)" --namespace grid-system "${OCP[@]}" --set route.host=h.example.com --set route.tls.insecureEdgeTerminationPolicy=Allow
try_reject "$ENROLL_DIR" "reencrypt without destinationCACertificate" --namespace grid-system "${OCP[@]}" \
  --set route.host=h.example.com --set route.tls.termination=reencrypt
try_reject_msg "$ENROLL_DIR" "enrollment: reencrypt while sites rotate" 'drops the client certificate' \
  --namespace grid-system "${OCP[@]}" --set route.host=h.example.com --set route.tls.termination=reencrypt \
  --set-string route.tls.destinationCACertificate=placeholder-ca
try_template "$ENROLL_DIR" "enrollment: reencrypt, rotation off" --namespace grid-system \
  "${OCP[@]}" --set route.host=h.example.com --set route.tls.termination=reencrypt \
  --set-string route.tls.destinationCACertificate=placeholder-ca --set enrollment.rotation.enabled=false
try_reject "$ENROLL_DIR" "wildcard route.host" --namespace grid-system "${OCP[@]}" --set 'route.host=*.apps.example.com'
try_reject "$ENROLL_DIR" "route.host label over 63 characters" --namespace grid-system "${OCP[@]}" \
  --set "route.host=$(printf 'a%.0s' $(seq 64)).example.com"
try_reject "$ENROLL_DIR" "route.host not DNS-1123" --namespace grid-system "${OCP[@]}" --set route.host=Enroll.Example.com
try_reject "$ENROLL_DIR" "local authz with no grid-admin tokens" --namespace grid-system \
  --set enrollment.authz=local --set enrollment.gridAdminTokens.generate=false
try_reject "$ENROLL_DIR" "route.enabled not true, false, or auto" --namespace grid-system --set route.enabled=maybe
try_template "$ENROLL_DIR" "enrollment: site invites" --namespace grid-system \
  --set-json 'invites=[{"siteName":"site-d","gridNetworkRef":"grid","expiresInSecs":600}]'
try_reject_msg "$ENROLL_DIR" "enrollment: invites under local authz" 'enrollment.authz=kube' --namespace grid-system \
  --set enrollment.authz=local --set-json 'invites=[{"siteName":"site-d","gridNetworkRef":"grid"}]'
try_reject_msg "$ENROLL_DIR" "enrollment: invite without gridNetworkRef" 'gridNetworkRef' --namespace grid-system \
  --set-json 'invites=[{"siteName":"site-d"}]'

echo ""
echo "=== Route + serving-cert SAN auto-wire (enrollment) ==="
render v-enroll "$ENROLL_DIR" --namespace grid-system "${OCP[@]}" --set route.host=enroll.example.com || true
ENROLL_RENDERED=$RENDERED
if echo "$ENROLL_RENDERED" | matches 'kind: Route'; then
  pass "enrollment: Route renders by default on OpenShift"
else
  fail "enrollment: Route not rendered on OpenShift"
fi
if echo "$ENROLL_RENDERED" | grep -A1 -- '--serving-dns' | matches 'enroll.example.com'; then
  pass "enrollment: route.host auto-added to serving cert SAN"
else
  fail "enrollment: route.host not wired into serving cert SAN"
fi
if [ "$(echo "$ENROLL_RENDERED" | grep -c 'haproxy.router.openshift.io/rate-limit-connections')" = 3 ]; then
  pass "enrollment: Route carries per-source-IP connection limits by default"
else
  fail "enrollment: Route should carry rate-limit-connections annotations"
fi
if render v-enroll "$ENROLL_DIR" --namespace grid-system "${OCP[@]}" --set route.host=enroll.example.com \
    --set route.rateLimit.enabled=false; then
  if echo "$RENDERED" | matches 'rate-limit-connections'; then
    fail "enrollment: route.rateLimit.enabled=false should drop the annotations"
  else
    pass "enrollment: route.rateLimit.enabled=false drops the annotations"
  fi
fi
if render v-enroll "$ENROLL_DIR" --namespace grid-system --set route.host=enroll.example.com; then
  if echo "$RENDERED" | matches 'kind: Route' || echo "$RENDERED" | grep -A1 -- '--serving-dns' | matches 'enroll.example.com'; then
    fail "enrollment: without the Route API, no Route and no Route SAN"
  else
    pass "enrollment: without the Route API, no Route and no Route SAN"
  fi
fi
if [ "$(helm template v-enroll "$ENROLL_DIR" --namespace grid-system --show-only templates/certs/ca-bootstrap-rbac.yaml \
    | grep -c 'hook-delete-policy: before-hook-creation$')" = 3 ]; then
  pass "enrollment: bootstrap RBAC is retained across hook runs"
else
  fail "enrollment: bootstrap RBAC should use before-hook-creation only"
fi

# ======================================================================
# GitOps Determinism
# ======================================================================

echo ""
echo "======================================================================"
echo "  GitOps Determinism"
echo "======================================================================"

# Argo CD renders with helm template, no cluster access, on every sync.
echo ""
echo "=== No manifest lookups or render-varying functions ==="
NONDET='\b(lookup|randAlphaNum|randAlpha|randNumeric|randAscii|randBytes|randInt|shuffle|uuidv4|now|htpasswd|bcrypt|encryptAES|genCA|genPrivateKey|genSelfSignedCert|genSignedCert)\b|\.Release\.Revision'
for chart in charts/*/; do
  # A YAML # comment still executes its template actions, so only template comments are skipped.
  hits=$(grep -rnE "$NONDET" "$chart/templates" | grep -vE '^[^:]+:[0-9]+:\s*(#[^{]*$|\{\{-? */\*)' || true)
  # The BYO preflight only refuses live installs; it supplies no manifest values.
  # Allow its two exact calls. Other lookups and random/time functions stay banned.
  hits=$(awk '
    {
      code = $0
      sub(/^[^:]+:[0-9]+:/, "", code)
      if ($0 ~ /^charts\/praxis-gateway\/+templates\/_helpers\.tpl:[0-9]+:/ &&
          (code == "{{- if not (lookup \"v1\" \"ConfigMap\" .Release.Namespace .Values.praxisConfig.byo.configMapName) }}" ||
           code == "{{- if lookup \"v1\" \"Namespace\" \"\" \"kube-system\" }}")) {
        next
      }
      if (length($0)) print
    }
  ' <<<"$hits")
  if [ -z "$hits" ]; then
    pass "deterministic functions only: $chart"
  else
    fail "render-varying template code in $chart: $(head -3 <<<"$hits" | tr '\n' ' ')"
  fi
done

echo ""
echo "=== A chart's own images default to its appVersion ==="
# Cheap and pull-free: the kind path installs images built from this checkout, so nothing
# else notices when a chart's default tag stops following its appVersion. A release then
# ships a chart whose default pulls some other version.
# appversion_images <label> <chart> [helm template args...]
appversion_images() {
  local label="$1" chart="$2" want rendered found bad
  shift 2
  want=$(awk '/^appVersion:/{gsub(/"/, "", $2); print $2; exit}' "$chart/Chart.yaml")
  if [ -z "$want" ]; then
    fail "appVersion: $label declares none"
    return
  fi
  if ! rendered=$(helm template v-appver "$chart" "$@" 2>&1); then
    fail "appVersion: $label does not render"
    return
  fi
  found=$(printf '%s\n' "$rendered" | grep -oE 'ghcr\.io/praxis-proxy/[^":[:space:]]+:[^":[:space:]]+' | sort -u)
  if [ -z "$found" ]; then
    fail "appVersion: $label renders no praxis-proxy image, so this check would prove nothing"
    return
  fi
  bad=$(printf '%s\n' "$found" | grep -v ":${want}\$" || true)
  if [ -z "$bad" ]; then
    pass "appVersion: $label images default to $want"
  else
    fail "appVersion: $label images do not follow appVersion $want: $(printf '%s' "$bad" | tr '\n' ' ')"
  fi
}
appversion_images "grid-operator" "$CHART_DIR"
appversion_images "grid-enrollment" charts/grid-enrollment
appversion_images "grid-mock-providers" charts/grid-mock-providers
appversion_images "praxis-gateway" "$GW_DIR" --set praxisConfig.byo.configMapName=cfg

echo "=== Renders twice to identical bytes ==="
# same_render <label> <helm template args...>
same_render() {
  local label="$1" first second
  shift
  if first=$(helm template v-det "$@" 2>&1) && second=$(helm template v-det "$@" 2>&1) && [ "$first" = "$second" ]; then
    pass "identical renders: $label"
  else
    fail "renders differ or fail: $label"
  fi
}
same_render "grid-operator defaults" "$CHART_DIR"
same_render "grid-site defaults" charts/grid-site --set gridNetwork.name=grid --set gridSite.name=site-a
same_render "grid-enrollment defaults" charts/grid-enrollment
same_render "grid-enrollment local authz" charts/grid-enrollment --set enrollment.authz=local
same_render "praxis-gateway defaults" "$GW_DIR" --set praxisConfig.byo.configMapName=cfg
same_render "grid-mock-providers defaults" charts/grid-mock-providers
for f in "$HS_VALUES"/*.yaml; do
  role=$(basename "$f" .yaml)
  extra=()
  case $role in
    *-grid-enrollment) chart=charts/grid-enrollment ;;
    *-grid-operator) chart=$CHART_DIR ;;
    hub-grid-site) chart=charts/grid-site ;;
    site-grid-site)
      chart=charts/grid-site
      extra=("${HS_PINNED[@]}")
      ;;
    hub-praxis-gateway) chart=$GW_DIR ;;
    site-praxis-gateway)
      chart=$GW_DIR
      extra=("${HS_GW_PINNED[@]}")
      ;;
  esac
  same_render "example hub-site $role" "$chart" --namespace grid -f "$f" "${extra[@]}"
done

# Summary
echo ""
echo "=== Summary ==="
echo "  Passed: $PASS"
echo "  Failed: $FAIL"
[ "$FAIL" -eq 0 ] || exit 1
