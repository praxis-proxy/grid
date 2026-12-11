# -------------------------------------------------------------------
# Configuration
# -------------------------------------------------------------------

CONTAINER_ENGINE ?= $(shell command -v podman 2>/dev/null || command -v docker 2>/dev/null)
GO               ?= $(shell command -v go 2>/dev/null)
V                ?=
NIGHTLY_RUSTFMT   ?= nightly-2026-03-28
KIND_CLUSTER_NAME ?= praxis-grid
PROJECT_IMAGE    ?= grid-operator:dev

ifneq ($(V),)
  _NOCAPTURE := -- --nocapture
endif

.PHONY: all build release check clean \
	test test-unit lint gateway-lint gateway-fips-check lint-extra fmt doc audit \
	generate-api-types codegen-check generate-crds crds-check generate-crds-experimental crds-check-experimental generate-deploy deploy-check \
	generate-go-types go-types-check \
		coverage coverage-check \
	mutants semver publish-dry-run \
	require-container-engine \
	images container operator-image operator-fips-image gateway-image gateway-fips-image fips-scan \
	mock-providers-image overlay-sync-image overlay-sync-fips-image fleet-dashboard-image fleet-dashboard-web glb-demo-images \
	kind-up kind-down \
	dev-env dev-push \
	setup-hooks \
	helm-lint helm-test praxis-gateway-e2e gateway-metrics-e2e \
	help

# -------------------------------------------------------------------
# All
# -------------------------------------------------------------------

all: build fmt lint doc test audit $(if $(GO),go-types-check,)

# -------------------------------------------------------------------
# Build
# -------------------------------------------------------------------

build:
	cargo build --workspace

release:
	cargo build --workspace --release

check:
	cargo check --workspace

clean:
	cargo clean

# -------------------------------------------------------------------
# Test
# -------------------------------------------------------------------

test: test-unit

test-unit:
	cargo test --locked --workspace $(_NOCAPTURE)

# -------------------------------------------------------------------
# Quality
# -------------------------------------------------------------------

lint: gateway-lint
	cargo clippy --locked --workspace --all-targets -- -D warnings
	cargo +$(NIGHTLY_RUSTFMT) fmt --all -- --check
	python3 scripts/check-unused-dependencies.py

gateway-lint:
	cargo clippy --manifest-path crates/gateway/Cargo.toml --workspace --all-targets -- -D warnings
	cargo +$(NIGHTLY_RUSTFMT) fmt --manifest-path crates/gateway/Cargo.toml --all -- --check
	python3 scripts/check-unused-dependencies.py crates/gateway
	python3 scripts/test-gateway-dependencies.py
	@set -eu; \
	  tree="$$(cargo tree --manifest-path crates/gateway/Cargo.toml -p gateway -e normal --target all --prefix none --format '{p}')"; \
	  printf '%s\n' "$$tree" | grep -q '^openssl-sys ' || { echo "positive control failed: openssl-sys is not in the tree" >&2; exit 1; }; \
	  if printf '%s\n' "$$tree" | grep -q '^ring '; then echo "ring is in the gateway's normal dependency tree" >&2; exit 1; fi

# Compile and assess Policy profiles; runtime validation needs a FIPS provider.
gateway-fips-check:
	@set -eu; for features in fips fips,policy-jwt-fips policy-jwt-fips; do \
	  cargo check --locked --manifest-path crates/gateway/Cargo.toml --workspace --all-targets --no-default-features --features "$$features"; \
	  cargo test --locked --manifest-path crates/gateway/Cargo.toml --no-default-features --features "$$features" --test policy_build_contract; \
	  tree="$$(cargo tree --locked --manifest-path crates/gateway/Cargo.toml -p gateway --no-default-features --features "$$features" -e normal,build --target all --prefix none --format '{p}')"; \
	  printf '%s\n' "$$tree" | grep -q '^openssl-sys ' || { echo "positive control failed: openssl-sys is not in the tree" >&2; exit 1; }; \
	  if printf '%s\n' "$$tree" | grep -E '^(ring|aws-lc-rs|aws-lc-sys|sha2|hmac|openssl-src) '; then echo "non-FIPS crypto is in the gateway's dependency tree" >&2; exit 1; fi; \
	done

fmt:
	cargo +$(NIGHTLY_RUSTFMT) fmt --all
	cargo +$(NIGHTLY_RUSTFMT) fmt --manifest-path crates/gateway/Cargo.toml --all

doc:
	RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items

# -------------------------------------------------------------------
# Codegen
# -------------------------------------------------------------------

# Regenerate the enrollment wire types from api/enrollment-v1alpha1.yaml.
generate-api-types:
	cargo run --quiet -p xtask -- generate-api-types

# Fail if the checked-in wire types no longer match the spec.
codegen-check:
	cargo run --quiet -p xtask -- check-api-types

# Regenerate the CRD manifests in deploy/crds and charts/grid-operator/templates/crds
# from the Rust types in crates/operator/src/crd.
generate-crds:
	./scripts/generate-deployment-crds.sh

# Fail if the checked-in CRD manifests no longer match the Rust types.
crds-check:
	./scripts/generate-deployment-crds.sh --check

# Generate Go API types and deep-copy methods from the deployed CRD schemas.
# Run this after every `make generate-crds` to keep the Go types in sync.
generate-go-types:
	cd go && $(GO) run ./cmd/gen-types --crds ../deploy/crds --out ./api/v1alpha1
	cd go && $(GO) build ./... && $(GO) vet ./...
	cd go && $(GO) build -o /dev/null ./_example

# Fail if the committed generated Go types are out of date with the CRD schemas.
# Regenerates the types, checks git diff --exit-code on the generated files,
# then runs the serialization and structural-drift tests.
# Run this after every `make generate-crds`.
go-types-check:
	cd go && $(GO) run ./cmd/gen-types --crds ../deploy/crds --out ./api/v1alpha1
	git diff --exit-code go/api/v1alpha1/zz_generated_types.go go/api/v1alpha1/zz_generated_deepcopy.go
	cd go && $(GO) test ./...
	cd go && $(GO) build -o /dev/null ./_example

# Generate or verify the opt-in A2A CRD using the experimental operator feature.
generate-crds-experimental:
	./scripts/generate-deployment-crds.sh --experimental

crds-check-experimental:
	./scripts/generate-deployment-crds.sh --experimental --check

# Regenerate the operator install manifests in deploy/operator (platform base) and
# deploy/overlays/kind from charts/grid-operator and the values.yaml in each directory.
generate-deploy:
	./scripts/generate-deployment-operator.sh

# Check generated install manifests and cloud overlay behavior.
deploy-check:
	./scripts/generate-deployment-operator.sh --check
	./scripts/verify-deployment-overlays.sh

audit:
	cargo audit
	cargo deny check

lint-extra:
	typos
	taplo fmt --check
	shellcheck .hooks/pre-commit
	actionlint

mutants:
	cargo mutants --workspace

semver:
	cargo semver-checks

publish-dry-run:
	cargo package --workspace --allow-dirty

coverage:
	cargo llvm-cov --workspace --html --output-dir target/coverage \
		--exclude xtask \
		--ignore-filename-regex '(target/|tests/)'

# Root coverage gate is 80% lines; exclusions match the coverage target.
# Gateway is a separate workspace and is not included in this report.
coverage-check:
	cargo llvm-cov --workspace --json \
		--exclude xtask \
		--ignore-filename-regex '(target/|tests/)' \
		--fail-under-lines 80 \
		--output-path coverage.json

# -------------------------------------------------------------------
# Container
# -------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Build provenance passed into every image. .dockerignore excludes .git, so the
# build cannot resolve these itself and an image built without them says so.
# ---------------------------------------------------------------------------
# Both are git-derived and reach a shell recipe below, and a tag is whatever
# someone named it, so drop anything outside the characters a tag or a describe
# string legitimately uses rather than trusting the value.
# The filter is the last command in each pipeline and succeeds on empty input,
# so test the captured value rather than the pipeline's exit status.
SAFE = tr -cd 'A-Za-z0-9._/+-'
GRID_GIT_COMMIT ?= $(shell c=$$(git rev-parse HEAD 2>/dev/null | $(SAFE)); echo "$${c:-unknown}")
GRID_GIT_VERSION ?= $(shell v=$$(git describe --tags --always 2>/dev/null | $(SAFE)); echo "$${v:-$(shell grep -m1 '^version' Cargo.toml | cut -d'"' -f2)}")
# Empty output is clean only when git status SUCCEEDED; a failed status also
# prints nothing, and reading that as clean labels an unknown tree clean.
GRID_GIT_TREE_STATE ?= $(shell s=$$(git status --porcelain 2>/dev/null) && { test -z "$$s" && echo clean || echo dirty; } || echo unknown)
GRID_BUILD_DATE ?= $(shell date -u +%Y%m%d)
BUILD_ARGS = --build-arg 'GRID_GIT_COMMIT=$(GRID_GIT_COMMIT)' \
	--build-arg 'GRID_GIT_VERSION=$(GRID_GIT_VERSION)' \
	--build-arg 'GRID_GIT_TREE_STATE=$(GRID_GIT_TREE_STATE)' \
	--build-arg 'GRID_BUILD_DATE=$(GRID_BUILD_DATE)'
FIPS_UBI9_MINIMAL_DIGEST ?= sha256:8f9823218c47955ba8bb32eb9840a3c0ee5c95a026f301cc96d041afa9fec411
FIPS_BUILD_ARGS = --build-arg 'UBI9_MINIMAL_DIGEST=$(FIPS_UBI9_MINIMAL_DIGEST)'

require-container-engine:
ifndef CONTAINER_ENGINE
	$(error No container engine found. Install podman or docker)
endif

# Generic development targets build the control-plane operator image.
container: | require-container-engine
	$(CONTAINER_ENGINE) build $(BUILD_ARGS) -t $(PROJECT_IMAGE) -f deploy/operator/Containerfile .

images: container

operator-image: | require-container-engine
	$(CONTAINER_ENGINE) build $(BUILD_ARGS) -f deploy/operator/Containerfile -t grid-operator:latest .

operator-fips-image: | require-container-engine
	$(CONTAINER_ENGINE) build $(BUILD_ARGS) $(FIPS_BUILD_ARGS) -f deploy/operator/Containerfile.fips -t grid-operator:latest-fips .

gateway-image: | require-container-engine
	$(CONTAINER_ENGINE) build $(BUILD_ARGS) -f deploy/gateway/Containerfile -t grid-gateway:latest .

gateway-fips-image: | require-container-engine
	$(CONTAINER_ENGINE) build $(BUILD_ARGS) $(FIPS_BUILD_ARGS) -f deploy/gateway/Containerfile.fips -t grid-gateway:latest-fips .

mock-providers-image: | require-container-engine
	$(CONTAINER_ENGINE) build $(BUILD_ARGS) -f crates/mock-providers/Containerfile -t grid-mock-providers:latest .

overlay-sync-image: | require-container-engine
	$(CONTAINER_ENGINE) build $(BUILD_ARGS) -f crates/overlay-sync/Containerfile -t grid-overlay-sync:latest .

overlay-sync-fips-image: | require-container-engine
	$(CONTAINER_ENGINE) build $(BUILD_ARGS) $(FIPS_BUILD_ARGS) -f crates/overlay-sync/Containerfile.fips -t grid-overlay-sync:latest-fips .

# check-payload scan of the FIPS images. The default gateway image bundles
# AWS-LC and is the negative control.
FIPS_SCAN_IMAGES ?= grid-operator:latest-fips grid-gateway:latest-fips grid-overlay-sync:latest-fips
FIPS_SCAN_CONTROL ?= grid-gateway:latest
fips-scan: | require-container-engine
	CONTAINER_ENGINE=$(CONTAINER_ENGINE) ./scripts/fips-scan.sh --must-fail $(FIPS_SCAN_CONTROL) $(FIPS_SCAN_IMAGES)

fleet-dashboard-image: | require-container-engine
	$(CONTAINER_ENGINE) build $(BUILD_ARGS) -f crates/fleet-dashboard/Containerfile -t grid-fleet-dashboard:latest .

# Builds the dashboard UI and stages it where crates/fleet-dashboard/build.rs embeds it.
fleet-dashboard-web:
	npm --prefix crates/fleet-dashboard/web ci --no-audit --no-fund
	npm --prefix crates/fleet-dashboard/web run build
	rm -rf crates/fleet-dashboard/webui/dist && mkdir -p crates/fleet-dashboard/webui && cp -r crates/fleet-dashboard/web/dist crates/fleet-dashboard/webui/dist

# GLB demo images: deterministic :glb-demo tags, no :latest dependency.
glb-demo-images: | require-container-engine
	$(CONTAINER_ENGINE) build $(BUILD_ARGS) -f deploy/operator/Containerfile -t grid-operator:glb-demo .
	$(CONTAINER_ENGINE) build $(BUILD_ARGS) -f crates/mock-providers/Containerfile -t grid-mock-providers:glb-demo .

# -------------------------------------------------------------------
# Helm
# -------------------------------------------------------------------

helm-lint:
	./scripts/verify-helm-chart.sh

helm-test:
	KIND=1 ./scripts/verify-helm-chart.sh

praxis-gateway-e2e:
	./scripts/e2e-praxis-gateway.sh

gateway-metrics-e2e:
	E2E_STACK=gateway-metrics ./scripts/e2e-praxis-gateway.sh

# -------------------------------------------------------------------
# KIND
# -------------------------------------------------------------------

kind-up: images
	KIND_CLUSTER_NAME=$(KIND_CLUSTER_NAME) \
	bash hack/setup-kind.sh

kind-down:
	KIND_CLUSTER_NAME=$(KIND_CLUSTER_NAME) \
	bash hack/teardown-kind.sh

# -------------------------------------------------------------------
# Iterative Development
# -------------------------------------------------------------------

dev-env: images
	KIND_CLUSTER_NAME=$(KIND_CLUSTER_NAME) \
	bash hack/setup-kind.sh

dev-push: container
	kind load docker-image $(PROJECT_IMAGE) --name $(KIND_CLUSTER_NAME)

# -------------------------------------------------------------------
# Dev Setup
# -------------------------------------------------------------------

setup-hooks:
	git config core.hooksPath .hooks
	@echo "Git hooks installed"

# -------------------------------------------------------------------
# Help
# -------------------------------------------------------------------

help:
	@echo "Variables:"
	@echo "  V=1                show test output (--nocapture)"
	@echo "  CONTAINER_ENGINE   container runtime (auto-detected)"
	@echo "  KIND_CLUSTER_NAME  KIND cluster name"
	@echo "  PROJECT_IMAGE      container image tag"
	@echo "  FIPS_UBI9_MINIMAL_DIGEST  UBI 9 minimal base digest for FIPS images"
	@echo ""
	@echo "Top-level:"
	@echo "  all              build + fmt + lint + doc + test + audit (+ go-types-check when go is in PATH)"
	@echo ""
	@echo "Build:"
	@echo "  build            cargo build --workspace"
	@echo "  release          cargo build --workspace --release"
	@echo "  check            cargo check --workspace"
	@echo "  clean            cargo clean"
	@echo ""
	@echo "Test:"
	@echo "  test             run workspace tests (ignored tests excluded)"
	@echo ""
	@echo "Quality:"
	@echo "  lint             root checks + gateway-lint"
	@echo "  gateway-lint     Gateway Clippy + rustfmt + machete + no-ring check"
	@echo "  gateway-fips-check  Gateway Policy FIPS build + capability + dependency checks"
	@echo "  lint-extra       typos + taplo + shellcheck + actionlint"
	@echo "  fmt              format root + Gateway with nightly rustfmt"
	@echo "  doc              build docs with warnings denied"
	@echo "  audit            cargo audit + cargo deny"
	@echo "  coverage         HTML coverage report"
	@echo "  coverage-check   fail if line coverage < 80%%"
	@echo "  mutants          mutation testing (cargo mutants)"
	@echo "  semver           semver compatibility check"
	@echo "  publish-dry-run  cargo package verification"
	@echo ""
	@echo "Helm:"
	@echo "  helm-lint        lint, template, schema, CRD sync, package"
	@echo "  helm-test        helm-lint + Kind install/upgrade/test/uninstall"
	@echo "  praxis-gateway-e2e  Forge Kind run of the standalone gateway chart"
	@echo "  gateway-metrics-e2e Forge Kind run of gateway metrics auth only"
	@echo ""
	@echo "Container:"
	@echo "  container            build operator image as PROJECT_IMAGE"
	@echo "  images               alias for container"
	@echo "  operator-image       build operator container image"
	@echo "  operator-fips-image  build operator FIPS container image on UBI 9"
	@echo "  gateway-image        build gateway container image"
	@echo "  gateway-fips-image   build gateway FIPS container image on UBI 9"
	@echo "  fips-scan            check-payload scan of the built FIPS images"
	@echo "  mock-providers-image build mock-providers container image"
	@echo "  overlay-sync-image   build overlay-sync sidecar image"
	@echo "  overlay-sync-fips-image build overlay-sync FIPS sidecar image on UBI 9"
	@echo "  fleet-dashboard-image build fleet dashboard image (opt-in hub web UI)"
	@echo "  fleet-dashboard-web   build the dashboard UI and stage it for cargo build"
	@echo "  glb-demo-images      build all Grid images tagged :glb-demo"
	@echo ""
	@echo "KIND:"
	@echo "  kind-up          build image + create/reuse Kind base (Gateway API, MetalLB)"
	@echo "  kind-down        delete cluster"
	@echo ""
	@echo "Dev Setup:"
	@echo "  setup-hooks      use .hooks in this repository and its worktrees"
	@echo ""
	@echo "Development:"
	@echo "  dev-env          build image + create/reuse Kind development base"
	@echo "  dev-push         build + load image into Kind (no rollout)"
