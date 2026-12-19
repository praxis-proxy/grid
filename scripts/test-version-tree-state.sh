#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exercise the real build script with warm Cargo outputs and isolated Git refs.
set -euo pipefail

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export CARGO_TARGET_DIR="$tmp/target"
unset GRID_GIT_TREE_STATE GRID_GIT_COMMIT GRID_GIT_VERSION
# Hooks and rebase commands can export the caller's repository and index.
local_vars=$(git rev-parse --local-env-vars)
while IFS= read -r name; do
  unset "$name"
done <<<"$local_vars"

mkdir -p "$tmp/project/src"
cp crates/version/build.rs "$tmp/project"
cd "$tmp/project"
git init -q -b fixture
[[ $(git rev-parse --absolute-git-dir) == "$(pwd -P)/.git" ]]
printf '[package]\nname="version-check"\nversion="1.0.0"\nedition="2024"\n' >Cargo.toml
cat >src/main.rs <<'RS'
fn main() {
    println!("{}", env!("GRID_GIT_TREE_STATE"));
}
RS
cargo generate-lockfile --offline
git add build.rs src/main.rs Cargo.toml Cargo.lock
tree=$(git write-tree)
export GIT_AUTHOR_NAME=Fixture GIT_AUTHOR_EMAIL=fixture@example.invalid
export GIT_COMMITTER_NAME=$GIT_AUTHOR_NAME GIT_COMMITTER_EMAIL=$GIT_AUTHOR_EMAIL
git update-ref refs/heads/fixture "$(git commit-tree "$tree" -m fixture)"

check_state() {
  local state
  state=$(cargo run --quiet --offline --locked)
  [[ "$state" == "$1" ]] || { echo "expected $1, got $state" >&2; exit 1; }
}

for kind in loose packed; do
  if [[ "$kind" == packed ]]; then
    git pack-refs --all
    git switch --detach -q
  fi
  check_state clean
  touch new-file
  check_state dirty
  rm new-file
  check_state clean
  printf '\n' >> Cargo.toml
  check_state dirty
  git restore Cargo.toml
  check_state clean
  GRID_GIT_TREE_STATE=dirty check_state dirty
  check_state clean
  echo "$kind incremental tree state passed"
done
