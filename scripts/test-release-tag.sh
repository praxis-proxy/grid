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
grep -Fq "WORKFLOW_SHA: \${{ github.workflow_sha }}" "$workflow"
grep -Fq "git show \"\${WORKFLOW_SHA}:scripts/verify-release-tag.sh\"" "$workflow"
[[ $(grep -Fc -- "- *load-release-tag-verifier" "$workflow") == 2 ]]
[[ $(grep -Fc "bash \"\$RUNNER_TEMP/verify-release-tag.sh\"" "$workflow") == 2 ]]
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
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git init -q --initial-branch=main "$tmp/remote"
git -C "$tmp/remote" -c user.name=Fixture -c user.email=fixture@example.com \
  -c commit.gpgsign=false commit -q --allow-empty -m 'Old release'
old=$(git -C "$tmp/remote" rev-parse HEAD)
git -C "$tmp/remote" branch "$tag"
git -C "$tmp/remote" tag "$tag"
mkdir "$tmp/remote/scripts"
cp "$check" "$tmp/remote/scripts/"
git -C "$tmp/remote" add scripts/verify-release-tag.sh
git -C "$tmp/remote" -c user.name=Fixture -c user.email=fixture@example.com \
  -c commit.gpgsign=false commit -qm 'Add release verifier'
workflow_sha=$(git -C "$tmp/remote" rev-parse HEAD)

git clone -q --depth=1 --branch "$tag" "file://$tmp/remote" "$tmp/source"
(
  cd "$tmp/source"
  test "$old" = "$(git rev-parse --verify "${ref}^{commit}")"
  test ! -e "$check"
  git fetch -q --no-tags --depth=1 origin "$workflow_sha"
  git show "${workflow_sha}:$check" > "$tmp/verify-release-tag.sh"
  test "$old" = "$(git rev-parse HEAD)"
  advertise_tag() {
    git ls-remote --exit-code --tags origin "$ref" "$ref^{}"
  }
  advertise_tag | bash "$tmp/verify-release-tag.sh" "$tag" "$old"
  git -C "$tmp/remote" -c user.name=Fixture -c user.email=fixture@example.com \
    -c tag.gpgsign=false tag -fa "$tag" "$old" -m 'Old release'
  advertise_tag | bash "$tmp/verify-release-tag.sh" "$tag" "$old"
  git -C "$tmp/remote" tag -f "$tag" "$workflow_sha"
  if advertise_tag | bash "$tmp/verify-release-tag.sh" "$tag" "$old" 2>/dev/null; then
    echo "accepted moved tag" >&2
    exit 1
  fi
  git -C "$tmp/remote" tag -d "$tag"
  if advertise_tag | bash "$tmp/verify-release-tag.sh" "$tag" "$old" 2>/dev/null; then
    echo "accepted same-name branch without a tag" >&2
    exit 1
  fi
)
echo 'Verified pinned checkouts, lightweight and annotated tags, moved tags and same-name branches'
