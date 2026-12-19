#!/usr/bin/env bash
set -euo pipefail

# Scans built FIPS images with openshift/check-payload, the scanner Red Hat
# release pipelines gate on.
#
#   fips-scan.sh [--must-fail <image>] <image>...
#
# --must-fail is the negative control: an image that bundles its own crypto.
# The scan has to report it, or a pass on the other images proves nothing.
#
# CONTAINER_ENGINE selects docker or podman. CHECK_PAYLOAD names a prebuilt
# scanner; without it the pinned commit is built with the local Go toolchain.

CHECK_PAYLOAD_REPO="https://github.com/openshift/check-payload.git"
# 0.4.3
CHECK_PAYLOAD_COMMIT="627fa8313853b7bf1a0ad1dc5af2f10a13b48b55"
BUNDLED_CRYPTO="rust binary uses bundled crypto"

# grep that reads all its input: grep -q exits on the first match, and under
# pipefail the writer's SIGPIPE then fails the pipeline at random.
matches() { grep "$@" >/dev/null; }

usage() {
  echo "usage: $0 [--must-fail <image>] <image>..." >&2
  exit 2
}

must_fail=""
while [ $# -gt 0 ]; do
  case "$1" in
    --must-fail)
      [ $# -ge 2 ] || usage
      must_fail="$2"
      shift 2
      ;;
    -*) usage ;;
    *) break ;;
  esac
done
[ $# -gt 0 ] || usage

engine="${CONTAINER_ENGINE:-}"
if [ -z "$engine" ]; then
  engine="$(command -v docker || command -v podman || true)"
fi
[ -n "$engine" ] || { echo "no container engine found" >&2; exit 1; }

work="$(mktemp -d)"
trap 'chmod -R u+w "$work" 2>/dev/null || true; rm -rf "$work"' EXIT

scanner="${CHECK_PAYLOAD:-}"
if [ -z "$scanner" ]; then
  git init --quiet "$work/src"
  git -C "$work/src" fetch --quiet --depth 1 "$CHECK_PAYLOAD_REPO" "$CHECK_PAYLOAD_COMMIT"
  git -C "$work/src" checkout --quiet FETCH_HEAD
  (cd "$work/src" && go build -o "$work/check-payload" .)
  scanner="$work/check-payload"
fi

# Writes the scan output to $2 and returns the scanner's exit status.
scan() {
  local image="$1" out="$2" root container status=0
  root="$(mktemp -d "$work/rootfs.XXXXXX")"
  container="$("$engine" create "$image")"
  "$engine" export "$container" | tar -x --no-same-owner -C "$root"
  "$engine" rm "$container" >/dev/null
  "$scanner" scan local --path "$root" --fail-on-warnings >"$out" 2>&1 || status=$?
  return "$status"
}

failed=0

if [ -n "$must_fail" ]; then
  echo "--- negative control: $must_fail"
  out="$work/control.log"
  if scan "$must_fail" "$out"; then
    cat "$out"
    echo "negative control passed the scan: the scanner cannot see bundled crypto" >&2
    exit 1
  fi
  if ! matches -F "$BUNDLED_CRYPTO" "$out"; then
    cat "$out"
    echo "negative control failed for a reason other than bundled crypto" >&2
    exit 1
  fi
  echo "reported bundled crypto, as expected"
fi

for image in "$@"; do
  echo "--- scan: $image"
  out="$work/scan.log"
  if scan "$image" "$out"; then
    echo "pass"
  else
    cat "$out"
    echo "FAIL: $image" >&2
    failed=1
  fi
done

exit "$failed"
