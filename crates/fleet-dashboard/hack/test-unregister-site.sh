#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exercise the unregister command with a simulated Kubernetes API.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export OC_LOG="$tmp/calls" PATH="$tmp:$PATH" PATCH_LOG="$tmp/patch"
touch "$tmp/hub" "$tmp/spoke" "$tmp/bad-context"
cat >"$tmp/oc" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$OC_LOG"
case " $* " in
  *" config view "*)
    if [[ $2 == */bad-context ]]; then echo "invalid current context" >&2; exit 1; fi
    echo https://spoke.example
    ;;
  *" delete clusterrolebinding "*|*" delete namespace "*) ;;
  *" get configmap "*)
    if [[ $MODE == error ]]; then echo 'ServiceUnavailable' >&2; exit 1; fi
    [[ " $* " == *" --ignore-not-found "* ]] || exit 1
    if [[ $MODE == no-key ]]; then echo '{"metadata":{"resourceVersion":"1"},"data":{"other":"keep"}}'; fi
    if [[ $MODE == present ]]; then
      printf '%s\n' '{"data":{"clusters.yaml":"endpoints:\n  - name: east\n  - name: west\n","other":"keep"}}'
    fi
    ;;
  *" patch configmap "*) cat "${!#}" >"$PATCH_LOG" ;;
  *" delete secret site-east --ignore-not-found "*) ;;
  *) exit 1 ;;
esac
STUB
chmod +x "$tmp/oc"
run() { "$here/unregister-site.sh" east --hub-kubeconfig "$tmp/hub" "$@"; }
export MODE=error
if run >"$tmp/out" 2>&1 || grep -q ' delete ' "$OC_LOG"; then
  echo "registry read failure must stop unregister before deletion" >&2; cat "$OC_LOG" >&2; exit 1
fi
grep -q 'ServiceUnavailable' "$tmp/out"
export MODE=absent
: >"$OC_LOG"
if run --spoke-kubeconfig "$tmp/missing" >"$tmp/out" 2>&1 || [[ -s "$OC_LOG" ]]; then
  echo "invalid spoke input must stop unregister before hub access" >&2; exit 1
fi
if run --spoke-kubeconfig "$tmp/bad-context" >"$tmp/out" 2>&1 || grep -qF -- "--kubeconfig $tmp/hub " "$OC_LOG"; then
  echo "an unusable spoke context must stop unregister before hub changes" >&2; cat "$OC_LOG" >&2; exit 1
fi
grep -q 'invalid current context' "$tmp/out"
: >"$OC_LOG"
run
run
[[ $(grep -c ' delete secret site-east --ignore-not-found' "$OC_LOG") == 2 ]]

# A registry ConfigMap with unrelated data also has no site entry to remove.
export MODE=no-key
: >"$OC_LOG"
run
[[ $(grep -c ' delete secret site-east --ignore-not-found' "$OC_LOG") == 1 ]]
if grep -q " patch " "$OC_LOG"; then exit 1; fi

export MODE=present
: >"$OC_LOG"
run
[[ $(yq -r '.data["clusters.yaml"] | from_yaml | .endpoints[].name' "$PATCH_LOG") == west ]]
[[ $(yq -r '.data | keys | .[]' "$PATCH_LOG") == clusters.yaml ]]
grep -q ' delete secret site-east --ignore-not-found' "$OC_LOG"

: >"$OC_LOG"
run --spoke-kubeconfig "$tmp/spoke"
grep -qF -- "--kubeconfig $tmp/spoke delete clusterrolebinding " "$OC_LOG"
grep -qF -- "--kubeconfig $tmp/spoke delete namespace " "$OC_LOG"
