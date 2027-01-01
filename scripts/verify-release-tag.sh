#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Compare an advertised tag with the commit that passed release validation.
set -euo pipefail

ref="refs/tags/${1:?release tag required}"
expected=${2:?validated commit required}
direct=
peeled=
while read -r oid name; do
  case "$name" in
    "$ref") direct=$oid ;;
    "$ref^{}") peeled=$oid ;;
  esac
done
if [[ -z "$direct" || "${peeled:-$direct}" != "$expected" ]]; then
  echo "::error::$ref no longer resolves to $expected" >&2
  exit 1
fi
