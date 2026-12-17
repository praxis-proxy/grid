#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exercise validation against local Git objects, without publishing a release.
set -euo pipefail

workflow=.github/workflows/release.yaml
check=scripts/verify-release-tag.sh
tag=v1.2.3
ref="refs/tags/$tag"
validated=$(git rev-parse HEAD)
other=$(git rev-parse HEAD^)
[[ "$validated" != "$other" ]]
[[ $(grep -Fc "ref: \${{ needs.validate.outputs.source_sha }}" "$workflow") == 4 ]]
grep -Fq "ref: refs/tags/\${{" "$workflow"
grep -Fq "git rev-parse --verify \"refs/tags/\${TAG}^{commit}\"" "$workflow"
[[ $(grep -Fc 'scripts/verify-release-tag.sh' "$workflow") == 2 ]]
[[ $(grep -Fc -- "- *verify-release-tag" "$workflow") == 8 ]]

printf '%s\t%s\n' "$validated" "$ref" | bash "$check" "$tag" "$validated"
printf '%s\t%s\n' "$other" "$ref" "$validated" "$ref^{}" | bash "$check" "$tag" "$validated"
reject() {
  if printf '%s\t%s\n' "$@" | bash "$check" "$tag" "$validated" 2>/dev/null; then
    echo "accepted invalid release tag" >&2
    exit 1
  fi
}
reject "$other" "$ref"
reject "$validated" "$ref" "$other" "$ref^{}"
reject "$validated" "refs/heads/$tag"
reject "$validated" "$ref-rc"
echo 'Verified pinned checkouts, lightweight and annotated tags, moved tags and same-name branches'
