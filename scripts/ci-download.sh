#!/usr/bin/env bash
# Download a pinned CI asset. The caller verifies its checksum before use.
set -euo pipefail

url=$1
destination=$2
temp=$(mktemp "${destination}.part.XXXXXX")
trap 'rm -f -- "$temp"' EXIT

for attempt in 1 2 3; do
  if status=$(curl --disable --fail --silent --show-error --location \
    --connect-timeout 10 --max-time 60 --output "$temp" --write-out '%{http_code}' "$url"); then
    mv -f -- "$temp" "$destination"
    exit 0
  else
    result=$?
  fi
  printf 'Download attempt %s/3 for %s failed (HTTP %s, curl exit %s)\n' \
    "$attempt" "$url" "$status" "$result" >&2
  if (( attempt == 3 )); then
    exit "$result"
  fi
  case "$result:$status" in
    22:408|22:429|22:5[0-9][0-9]|22:618|5:*|6:*|7:*|18:*|28:*|52:*|55:*|56:*)
      sleep "$attempt"
      ;;
    *) exit "$result" ;;
  esac
done
