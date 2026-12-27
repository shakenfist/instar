# Instar Project Makefile
#
# Usage: make <target> [PROTOTYPE=<name>]
#
# Examples:
#   make instar                            # Build the main instar project
#   make build-prototype PROTOTYPE=info   # Build a specific prototype
#   make clean-all
#   make lint
#

.PHONY: help list-prototypes build-prototype build-all clean-prototype clean-all \
        clean-devcontainers lint lint-fix build-lint-container \
        install-hooks run-prototype guest-protocol \
        instar instar-devcontainer build-devcontainer clean-instar run-instar check-binary-sizes \
        metadata audit deb rpm package \
        test-venv test test-rust test-rust-one test-integration test-ci test-malicious test-report clean-tests \
        fuzz-build fuzz-run fuzz-coverage snapshot-harnesses \
        test-container test-container-core test-container-convert-qcow2 test-container-convert-vhd \
        test-container-matrix-queue test-container-matrix-nightly \
        clean-cargo-cache set-version propose-release tag-release check-version

# Default target
help:
	@echo "Instar Project Makefile"
	@echo ""
	@echo "Usage: make <target> [PROTOTYPE=<name>]"
	@echo ""
	@echo "Targets:"
	@echo "  help                 Show this help message"
	@echo "  list-prototypes      List all available prototypes"
	@echo ""
	@echo "Main Project (src/):"
	@echo "  instar                Build the main instar project"
	@echo "  instar-devcontainer   Build the dev/test devcontainer image"
	@echo "  build-devcontainer    Build the release build image (bullseye, glibc floor)"
	@echo "  clean-instar          Clean the main instar build"
	@echo "  run-instar            Show how to run instar"
	@echo "  check-binary-sizes   Verify binaries fit within memory regions"
	@echo "  metadata             Validate workspace Cargo.toml manifests parse"
	@echo "  audit                Run cargo audit against the workspace"
	@echo "  deb                  Build a Debian (.deb) package (requires 'make instar' first)"
	@echo "  rpm                  Build an RPM (.rpm) package (requires 'make instar' first)"
	@echo "  package              Build both .deb and .rpm packages"
	@echo ""
	@echo "Prototypes:"
	@echo "  build-prototype              Build a prototype (requires PROTOTYPE=<name>)"
	@echo "  build-all                    Build all prototypes"
	@echo "  clean-prototype              Clean a prototype's build (requires PROTOTYPE=<name>)"
	@echo "  run-prototype                Run a prototype (requires PROTOTYPE=<name>)"
	@echo ""
	@echo "Shared:"
	@echo "  guest-protocol       Build the shared guest-protocol crate"
	@echo "  build-lint-container Build the rust-lint Docker container"
	@echo ""
	@echo "Cleaning:"
	@echo "  clean-all            Clean all build directories (main + prototypes)"
	@echo "  clean-devcontainers  Remove all devcontainer images"
	@echo "  clean-lint-container Remove the rust-lint Docker image"
	@echo "  clean-cargo-cache    Remove cached cargo registry directory"
	@echo "  distclean            Remove everything (all targets + all containers)"
	@echo ""
	@echo "Linting:"
	@echo "  lint                 Run rustfmt and clippy checks"
	@echo "  lint-fix             Run rustfmt and clippy with auto-fix"
	@echo "  install-hooks        Install pre-commit hooks"
	@echo ""
	@echo "Release:"
	@echo "  propose-release VERSION=x.y.z  Bump versions and open the release pull request"
	@echo "  tag-release VERSION=x.y.z      Tag the merged release commit, starting the release"
	@echo "  set-version VERSION=x.y.z      Set every crate's version and the install examples (propose-release runs this)"
	@echo "  check-version TAG=vx.y.z       Verify the Cargo.toml version matches a release tag"
	@echo ""
	@echo "Testing:"
	@echo "  test-venv            Create Python venv for tests"
	@echo "  test                 Run all tests (Rust unit + Python integration)"
	@echo "  test-rust            Run Rust unit tests only"
	@echo "  test-rust-one        Run one crate's unit tests (RUST_TEST_CRATE, RUST_TEST_FILTER)"
	@echo "  test-integration     Run Python integration tests only (on host)"
	@echo "  test-container       Run all tests inside container"
	@echo "  test-container-core  Run core tests (info, check, security) inside container"
	@echo "  test-container-convert-qcow2  Run QCOW2/VMDK/RAW convert tests inside container"
	@echo "  test-container-convert-vhd    Run VHD/VHDX convert tests inside container"
	@echo "  test-container-matrix-queue   Run the merge-queue matrix selection inside container"
	@echo "  test-container-matrix-nightly Run the nightly matrix selection inside container"
	@echo "  test-ci              Run CI-suitable tests (safe + caution)"
	@echo "  test-malicious       Run all tests including malicious images"
	@echo "  snapshot-harnesses   Run the seven snapshot shell harnesses (needs /dev/kvm)"
	@echo "  test-report          Show test differences without failing"
	@echo "  clean-tests          Clean test artifacts"
	@echo ""
	@echo "Examples:"
	@echo "  make instar"
	@echo "  make build-prototype PROTOTYPE=virtio-block5"
	@echo "  make run-prototype PROTOTYPE=virtio-block5"
	@echo "  make clean-prototype PROTOTYPE=helloworld"
	@echo "  make lint"

# List of all prototypes
PROTOTYPES := \
	helloworld \
	helloworld2 \
	virtio-block \
	virtio-block2 \
	virtio-block3 \
	virtio-block4 \
	virtio-block5 \
	virtio-block6 \
	pluggable \
	pluggable2 \
	info

# Docker image names
LINT_IMAGE := instar-rust-lint
# The release build image (instar-release: debian:bullseye, glibc 2.31,
# toolchain only) produces the `instar` binary and the .deb/.rpm
# packages. The dev/test image keeps the established `instar-build`
# name (full Debian with qemu-utils, libyal parsers, fuzz/audit tools)
# and runs everything else, so the many CI `docker run instar-build`
# test/fuzz invocations stay correct without change. See
# the container sections of docs/development/building.md.
INSTAR_BUILD_IMAGE := instar-release
INSTAR_DEV_IMAGE := instar-build

# How many stestr workers the test targets run, host-side and
# containerised alike. Every worker forks an instar and a qemu-img of
# its own, both CPU- and IO-heavy on multi-GB images, so stestr's
# default of one worker per core puts about three times nproc of those
# on the machine at once: a 16-core host reached a load average of 69
# and an IO pressure of 68%, which made it unusable for everything else
# sharing the disk. The containerised targets had 4 hardcoded for this
# reason since they were written, and the host-side ones, where there
# is no cgroup to contain them, had nothing. The default here is that
# same 4, so CI is unchanged. Override on the command line for a
# machine with room: `make test-integration STESTR_CONCURRENCY=8`. The
# override reaches the containerised targets too, because make
# substitutes the number into their `bash -c` string, so nothing has to
# be passed through the container's environment.
STESTR_CONCURRENCY ?= 4

# Resource caps for the containerised Rust test runs. On 2026-12-06 a
# unit test in the `instar` crate ran away to 25.9 GB of anonymous
# memory and took the whole host with it. It was already containerised:
# the kill was `constraint=CONSTRAINT_NONE` against a docker cgroup,
# which is the signature of a container with no `--memory`. With no
# cgroup limit to hit, the kernel goes looking for memory across the
# whole machine and picks its own victim.
#
# `--memory-swap` must equal `--memory` or the container swaps instead
# of being killed, which turns a fast failure into an unusable machine.
#
# The default is three quarters of the machine's RAM rather than a
# fixed figure: it has to bound a runaway without being lower than what
# a legitimate `cargo test --release --workspace` already needs on this
# host, and that build happens inside the same container. Three
# quarters would have killed the runaway above while leaving the kernel
# a quarter of the machine to keep everything else alive. Override for
# a tighter bound: `make test-rust CONTAINER_MEMORY=8g`. If
# /proc/meminfo cannot be read the cap falls back to 8g rather than to
# no cap at all.
#
# Only the two Rust test targets carry these. The containerised Python
# suites run qemu-img and instar over multi-GB images, where what is
# legitimate has not been measured, and a cap below that would fail a
# run that should pass.
CONTAINER_MEMORY ?= $(or $(shell awk '/^MemTotal:/ { printf "%dm", int($$2 * 3 / 4 / 1024) }' /proc/meminfo 2>/dev/null),8g)
CONTAINER_PIDS ?= 4096
CONTAINER_LIMITS := --memory=$(CONTAINER_MEMORY) --memory-swap=$(CONTAINER_MEMORY) --pids-limit=$(CONTAINER_PIDS)

# Paths
SRC_DIR := src
PROTO_DIR := prototypes
SCRIPTS_DIR := scripts
DEVCONTAINER_DIR := .devcontainer
CARGO_CACHE_DIR := .cargo-cache

# =============================================================================
# Main Instar Project Targets
# =============================================================================

# Build the main instar project (runs inside the release build image so
# the host binary picks up the low glibc floor)
instar: build-devcontainer
	@echo "Building instar..."
	@mkdir -p "$(CURDIR)/$(CARGO_CACHE_DIR)/registry" "$(CURDIR)/$(CARGO_CACHE_DIR)/git"
	docker run --rm \
		-u "$(shell id -u):$(shell id -g)" \
		-e HOME=/build \
		-e CARGO_HOME=/build/.cargo \
		-v "$(CURDIR):/workspace" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/registry:/build/.cargo/registry" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/git:/build/.cargo/git" \
		-w "/workspace/$(SRC_DIR)" \
		"$(INSTAR_BUILD_IMAGE)" \
		bash build.sh

# Build the release build image (debian:bullseye, toolchain only).
# Used by `instar`, `deb`, `rpm`.
build-devcontainer:
	@if ! docker image inspect "$(INSTAR_BUILD_IMAGE)" >/dev/null 2>&1; then \
		echo "Building instar release build image..."; \
		docker build -t "$(INSTAR_BUILD_IMAGE)" "$(SRC_DIR)/$(DEVCONTAINER_DIR)/build"; \
	fi

# Build the instar dev/test devcontainer (full Debian with test, fuzz,
# and audit tooling). Used by everything except release artifact builds.
instar-devcontainer:
	@if ! docker image inspect "$(INSTAR_DEV_IMAGE)" >/dev/null 2>&1; then \
		echo "Building instar devcontainer image..."; \
		docker build -t "$(INSTAR_DEV_IMAGE)" "$(SRC_DIR)/$(DEVCONTAINER_DIR)"; \
	fi

# Validate workspace Cargo.toml manifests parse cleanly. Fast manifest-only
# check (no compilation) suitable for quick local validation after editing
# Cargo.toml files.
metadata: instar-devcontainer
	@echo "Validating workspace manifests..."
	@mkdir -p "$(CURDIR)/$(CARGO_CACHE_DIR)/registry" "$(CURDIR)/$(CARGO_CACHE_DIR)/git"
	docker run --rm \
		-u "$(shell id -u):$(shell id -g)" \
		-e HOME=/build \
		-e CARGO_HOME=/build/.cargo \
		-v "$(CURDIR):/workspace" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/registry:/build/.cargo/registry" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/git:/build/.cargo/git" \
		-w "/workspace/$(SRC_DIR)" \
		"$(INSTAR_DEV_IMAGE)" \
		cargo metadata --format-version 1 --no-deps >/dev/null
	@echo "Workspace manifests OK."

# Run cargo audit against the workspace dependency tree. Reports
# any open RUSTSEC advisories, exits non-zero on any vulnerability.
# Used as part of the pre-release audit checklist.
#
# Two kinds of finding are not release blockers, and both have cost a
# release gate an afternoon before. A *yanked crate* warning is read
# from whatever Cargo.lock the working tree happens to hold, and
# lockfiles are gitignored here: release.yml resolves dependencies
# fresh, and a fresh resolution cannot select a yanked version, so the
# fix is to update the local lock rather than to hold the release. An
# advisory against a function instar never calls is deferred with the
# unreachability recorded -- RUSTSEC-2026-0190, an unsound
# anyhow::Error::downcast_mut, was deferred that way for v0.3.0, and
# instar still calls no downcast_mut. Say which of the two a finding
# is before deciding, because the advisory text cannot tell you.
audit: instar-devcontainer
	@echo "Running cargo audit..."
	@mkdir -p "$(CURDIR)/$(CARGO_CACHE_DIR)/registry" "$(CURDIR)/$(CARGO_CACHE_DIR)/git"
	docker run --rm \
		-u "$(shell id -u):$(shell id -g)" \
		-e HOME=/build \
		-e CARGO_HOME=/build/.cargo \
		-v "$(CURDIR):/workspace" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/registry:/build/.cargo/registry" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/git:/build/.cargo/git" \
		-w "/workspace/$(SRC_DIR)" \
		"$(INSTAR_DEV_IMAGE)" \
		cargo audit

# Build a Debian package from the artifacts produced by `make instar`.
# Runs cargo-deb inside the devcontainer with --no-build so no
# compilation happens here -- run `make instar` first. Output:
# src/target/debian/instar_*.deb
deb: build-devcontainer
	@if [ ! -f "$(SRC_DIR)/target/release/instar" ] || \
	    [ ! -f "$(SRC_DIR)/target/release/instar-fetch" ] || \
	    [ ! -f "$(SRC_DIR)/target/release/core.bin" ]; then \
	    echo "Error: build artifacts missing. Run 'make instar' first."; \
	    exit 1; \
	fi
	@echo "Building .deb package..."
	@python3 -I tools/package-readme.py
	@mkdir -p "$(CURDIR)/$(CARGO_CACHE_DIR)/registry" "$(CURDIR)/$(CARGO_CACHE_DIR)/git"
	docker run --rm \
		-u "$(shell id -u):$(shell id -g)" \
		-e HOME=/build \
		-e CARGO_HOME=/build/.cargo \
		-v "$(CURDIR):/workspace" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/registry:/build/.cargo/registry" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/git:/build/.cargo/git" \
		-w "/workspace/$(SRC_DIR)" \
		"$(INSTAR_BUILD_IMAGE)" \
		cargo deb --no-build -p instar
	@echo ""
	@ls -la "$(SRC_DIR)/target/debian/"*.deb

# Build an RPM package from the artifacts produced by `make instar`.
# Runs cargo-generate-rpm inside the devcontainer; like cargo-deb it
# does not compile, only package. Output:
# src/target/generate-rpm/instar-*.rpm
rpm: build-devcontainer
	@if [ ! -f "$(SRC_DIR)/target/release/instar" ] || \
	    [ ! -f "$(SRC_DIR)/target/release/instar-fetch" ] || \
	    [ ! -f "$(SRC_DIR)/target/release/core.bin" ]; then \
	    echo "Error: build artifacts missing. Run 'make instar' first."; \
	    exit 1; \
	fi
	@echo "Building .rpm package..."
	@python3 -I tools/package-readme.py
	@mkdir -p "$(CURDIR)/$(CARGO_CACHE_DIR)/registry" "$(CURDIR)/$(CARGO_CACHE_DIR)/git"
	docker run --rm \
		-u "$(shell id -u):$(shell id -g)" \
		-e HOME=/build \
		-e CARGO_HOME=/build/.cargo \
		-v "$(CURDIR):/workspace" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/registry:/build/.cargo/registry" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/git:/build/.cargo/git" \
		-w "/workspace/$(SRC_DIR)" \
		"$(INSTAR_BUILD_IMAGE)" \
		cargo generate-rpm -p vmm
	@echo ""
	@ls -la "$(SRC_DIR)/target/generate-rpm/"*.rpm

# Build both Linux package formats.
package: deb rpm

# Clean the main instar build
clean-instar:
	@echo "Cleaning instar build..."
	@if docker image inspect "$(INSTAR_DEV_IMAGE)" >/dev/null 2>&1; then \
		echo "Using container to clean (handles root-owned files)..."; \
		docker run --rm \
			-v "$(CURDIR):/workspace" \
			-w "/workspace/$(SRC_DIR)" \
			"$(INSTAR_DEV_IMAGE)" \
			sh -c "rm -rf target *.bin"; \
	else \
		rm -rf "$(SRC_DIR)/target" 2>/dev/null || true; \
		find "$(SRC_DIR)" -maxdepth 1 -name "*.bin" -delete 2>/dev/null || true; \
	fi
	@echo "Clean complete."

# Show how to run instar
run-instar:
	@echo "Running instar"
	@echo ""
	@if [ ! -f "$(SRC_DIR)/target/release/instar" ]; then \
		echo "Error: instar not built. Run 'make instar' first."; \
		exit 1; \
	fi
	@echo "Note: Running requires KVM access (sudo or kvm group membership)"
	@echo ""
	@echo "Usage:"
	@echo "  sudo $(SRC_DIR)/target/release/instar info <IMAGE>"
	@echo "  sudo $(SRC_DIR)/target/release/instar copy <INPUT> <OUTPUT>"
	@echo ""
	@echo "For help:"
	@echo "  $(SRC_DIR)/target/release/instar --help"

# Check that guest binaries fit within their memory regions
# This prevents memory overlap bugs that cause VM crashes
check-binary-sizes:
	@./scripts/check-binary-sizes.sh

# =============================================================================
# Prototype Targets
# =============================================================================

# List all available prototypes
list-prototypes:
	@echo "Available prototypes:"
	@for p in $(PROTOTYPES); do \
		if [ -d "$(PROTO_DIR)/$$p" ]; then \
			echo "  $$p"; \
		fi; \
	done

# Validate PROTOTYPE variable is set
.PHONY: check-prototype
check-prototype:
ifndef PROTOTYPE
	$(error PROTOTYPE is not set. Use: make <target> PROTOTYPE=<name>)
endif
ifeq ($(filter $(PROTOTYPE),$(PROTOTYPES)),)
	$(error Invalid PROTOTYPE '$(PROTOTYPE)'. Run 'make list-prototypes' to see available options)
endif

# Build a specific prototype (uses shared devcontainer)
build-prototype: check-prototype instar-devcontainer
	@echo "Building prototype: $(PROTOTYPE)"
	@if [ ! -f "$(PROTO_DIR)/$(PROTOTYPE)/build.sh" ]; then \
		echo "Error: build.sh not found for $(PROTOTYPE)"; \
		exit 1; \
	fi
	@mkdir -p "$(CURDIR)/$(CARGO_CACHE_DIR)/registry" "$(CURDIR)/$(CARGO_CACHE_DIR)/git"
	docker run --rm \
		-u "$(shell id -u):$(shell id -g)" \
		-e HOME=/build \
		-e CARGO_HOME=/build/.cargo \
		-v "$(CURDIR):/workspace" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/registry:/build/.cargo/registry" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/git:/build/.cargo/git" \
		-w "/workspace/$(PROTO_DIR)/$(PROTOTYPE)" \
		"$(INSTAR_DEV_IMAGE)" \
		bash build.sh

# Build all prototypes (uses shared devcontainer)
build-all:
	@echo "Building all prototypes..."
	@for p in $(PROTOTYPES); do \
		if [ -d "$(PROTO_DIR)/$$p" ] && [ -f "$(PROTO_DIR)/$$p/build.sh" ]; then \
			echo ""; \
			echo "=== Building $$p ==="; \
			$(MAKE) build-prototype PROTOTYPE=$$p || exit 1; \
		fi; \
	done
	@echo ""
	@echo "All prototypes built successfully."

# Build the shared guest-protocol crate
guest-protocol: instar-devcontainer
	@echo "Building guest-protocol crate..."
	@mkdir -p "$(CURDIR)/$(CARGO_CACHE_DIR)/registry" "$(CURDIR)/$(CARGO_CACHE_DIR)/git"
	docker run --rm \
		-u "$(shell id -u):$(shell id -g)" \
		-e HOME=/build \
		-e CARGO_HOME=/build/.cargo \
		-v "$(CURDIR):/workspace" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/registry:/build/.cargo/registry" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/git:/build/.cargo/git" \
		-w "/workspace/crates/guest-protocol" \
		"$(INSTAR_DEV_IMAGE)" \
		cargo build --release

# Build the rust-lint container
build-lint-container:
	@echo "Building rust-lint container..."
	docker build -t $(LINT_IMAGE) $(DEVCONTAINER_DIR)/rust-lint

# Clean target directory for a specific prototype
# Uses shared devcontainer to handle root-owned files from builds
clean-prototype: check-prototype
	@echo "Cleaning target directory for: $(PROTOTYPE)"
	@if docker image inspect "$(INSTAR_DEV_IMAGE)" >/dev/null 2>&1; then \
		echo "Using container to clean (handles root-owned files)..."; \
		docker run --rm \
			-v "$(CURDIR):/workspace" \
			-w "/workspace/$(PROTO_DIR)/$(PROTOTYPE)" \
			"$(INSTAR_DEV_IMAGE)" \
			sh -c "rm -rf target *.bin"; \
		echo "Cleaned $(PROTO_DIR)/$(PROTOTYPE)"; \
	else \
		if [ -d "$(PROTO_DIR)/$(PROTOTYPE)/target" ]; then \
			rm -rf "$(PROTO_DIR)/$(PROTOTYPE)/target"; \
			echo "Removed $(PROTO_DIR)/$(PROTOTYPE)/target"; \
		else \
			echo "No target directory found for $(PROTOTYPE)"; \
		fi; \
		find "$(PROTO_DIR)/$(PROTOTYPE)" -maxdepth 1 -name "*.bin" -delete 2>/dev/null || true; \
	fi

# Clean all build directories (main instar + prototypes)
# Uses shared devcontainer to handle root-owned files
clean-all: clean-instar
	@echo "Cleaning all prototype target directories..."
	@if docker image inspect "$(INSTAR_DEV_IMAGE)" >/dev/null 2>&1; then \
		for p in $(PROTOTYPES); do \
			if [ -d "$(PROTO_DIR)/$$p" ]; then \
				echo "Cleaning $$p (via container)..."; \
				docker run --rm \
					-v "$(CURDIR):/workspace" \
					-w "/workspace/$(PROTO_DIR)/$$p" \
					"$(INSTAR_DEV_IMAGE)" \
					sh -c "rm -rf target *.bin" 2>/dev/null || true; \
			fi; \
		done; \
	else \
		for p in $(PROTOTYPES); do \
			if [ -d "$(PROTO_DIR)/$$p/target" ]; then \
				rm -rf "$(PROTO_DIR)/$$p/target" 2>/dev/null || \
					echo "Warning: Could not remove $(PROTO_DIR)/$$p/target (try: sudo rm -rf)"; \
			fi; \
			find "$(PROTO_DIR)/$$p" -maxdepth 1 -name "*.bin" -delete 2>/dev/null || true; \
		done; \
	fi
	@echo "Clean complete."

# Remove devcontainer images (both the dev/test image and the release
# build image)
clean-devcontainers:
	@echo "Removing devcontainer images..."
	@for img in "$(INSTAR_DEV_IMAGE)" "$(INSTAR_BUILD_IMAGE)"; do \
		if docker image inspect "$$img" >/dev/null 2>&1; then \
			docker rmi "$$img" || true; \
			echo "Removed $$img"; \
		else \
			echo "$$img not found"; \
		fi; \
	done

# Remove the rust-lint Docker image
clean-lint-container:
	@echo "Removing rust-lint container..."
	@if docker image inspect $(LINT_IMAGE) >/dev/null 2>&1; then \
		docker rmi $(LINT_IMAGE) || true; \
		echo "Removed $(LINT_IMAGE)"; \
	else \
		echo "$(LINT_IMAGE) not found"; \
	fi

# Remove cached cargo registry directory
clean-cargo-cache:
	@echo "Removing cargo cache directory..."
	rm -rf "$(CURDIR)/$(CARGO_CACHE_DIR)"
	@echo "Removed $(CARGO_CACHE_DIR)"

# Remove everything
distclean: clean-all clean-devcontainers clean-lint-container clean-cargo-cache
	@echo "Distclean complete."

# Run rustfmt and clippy checks
lint: build-lint-container
	@echo "Running lint checks..."
	$(SCRIPTS_DIR)/check-rust.sh check

# Run rustfmt and clippy with auto-fix
lint-fix: build-lint-container
	@echo "Running lint fixes..."
	$(SCRIPTS_DIR)/check-rust.sh fix

# Install pre-commit hooks
install-hooks:
	@echo "Installing pre-commit hooks..."
	@if command -v pre-commit >/dev/null 2>&1; then \
		pre-commit install; \
		echo "Pre-commit hooks installed."; \
	else \
		echo "Error: pre-commit not found. Install with: pip install pre-commit"; \
		exit 1; \
	fi

# Run a prototype (requires KVM access)
run-prototype: check-prototype
	@echo "Running prototype: $(PROTOTYPE)"
	@if [ ! -f "$(PROTO_DIR)/$(PROTOTYPE)/target/release/vmm" ]; then \
		echo "Error: VMM not built. Run 'make build-prototype PROTOTYPE=$(PROTOTYPE)' first."; \
		exit 1; \
	fi
	@if [ ! -f "$(PROTO_DIR)/$(PROTOTYPE)/guest.bin" ]; then \
		echo "Error: guest.bin not found. Run 'make build-prototype PROTOTYPE=$(PROTOTYPE)' first."; \
		exit 1; \
	fi
	@echo "Note: Running requires KVM access (sudo or kvm group membership)"
	@echo "Command: sudo $(PROTO_DIR)/$(PROTOTYPE)/target/release/vmm $(PROTO_DIR)/$(PROTOTYPE)/guest.bin"
	@echo ""
	@echo "For virtio-block prototypes, additional arguments may be needed."
	@echo "See $(PROTO_DIR)/$(PROTOTYPE)/README.md for usage details."

# =============================================================================
# Integration Test Targets
# =============================================================================

TESTS_DIR := tests
PYTHON := python3
VENV_DIR := $(TESTS_DIR)/.venv

# Testdata location - can be overridden with INSTAR_TESTDATA_PATH env var
TESTDATA_PATH ?= $(CURDIR)/../instar-testdata

# Create virtual environment for tests
#
# --system-site-packages because one of the suite's dependencies is not
# installable from PyPI: libvhdi's pyvhdi binding ships only as the
# distribution package python3-libvhdi, into dist-packages, and an
# isolated venv cannot see it. The differencing suite uses it as the
# external oracle for composed content; see tests/base.py.
# A venv that predates the --system-site-packages flag above is
# isolated, so pyvhdi is invisible in it and the oracle classes skip
# instead of running -- a green suite that measured nothing, which is
# the failure mode the oracle exists to remove. Recreate such a venv
# rather than warning about it: a warning scrolls past, and the whole
# venv is rebuilt from requirements.txt on the next line anyway. The
# container targets always build a fresh venv, so CI never takes this
# branch.
test-venv:
	@echo "Creating Python virtual environment for tests..."
	@if [ -d "$(VENV_DIR)" ] && ! grep -q \
		    '^include-system-site-packages = true' "$(VENV_DIR)/pyvenv.cfg" 2>/dev/null; then \
		echo "  $(VENV_DIR) was built without --system-site-packages; recreating it"; \
		echo "  so the libvhdi oracle (python3-libvhdi) is visible to the suite."; \
		rm -rf "$(VENV_DIR)"; \
	fi
	@if [ ! -d "$(VENV_DIR)" ]; then \
		$(PYTHON) -m venv --system-site-packages $(VENV_DIR); \
	fi
	@$(VENV_DIR)/bin/pip install -q -r $(TESTS_DIR)/requirements.txt
	@echo "Virtual environment ready at $(VENV_DIR)"

# Run all tests (Rust unit tests + Python integration tests)
test: test-rust test-integration

# Run Rust unit tests (all workspace crates except no_main guest binaries)
#
# INSTAR_REQUIRE_LANDLOCK is passed through without a value, so it is set
# inside the container only when the caller set it. A kernel without
# Landlock makes the fetcher's filesystem-policy test assert the refusal
# the fetcher owes that kernel instead of the policy biting, which is a
# weaker assertion than the one worth having; setting the variable turns
# that substitution into a failure.
#
# INSTAR_REQUIRE_SECCOMP is the same arrangement for the fetcher's syscall
# policy: on a kernel that cannot kill a process for a violation, the tests
# assert that a fetcher asked for the policy refuses to run, and setting
# the variable makes that a failure too.
#
# INSTAR_REQUIRE_UNPRIVILEGED is the same for the process-limit denial in
# the confine-probe tests, which the kernel does not enforce against root or
# CAP_SYS_RESOURCE and which otherwise skips there.
test-rust: instar-devcontainer
	@echo "Running Rust unit tests..."
	docker run --rm \
		$(CONTAINER_LIMITS) \
		-u "$(shell id -u):$(shell id -g)" \
		-e HOME=/build \
		-e CARGO_HOME=/build/.cargo \
		-e INSTAR_REQUIRE_LANDLOCK \
		-e INSTAR_REQUIRE_SECCOMP \
		-e INSTAR_REQUIRE_UNPRIVILEGED \
		-v "$(CURDIR):/workspace" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/registry:/build/.cargo/registry" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/git:/build/.cargo/git" \
		-w "/workspace/src" \
		"$(INSTAR_DEV_IMAGE)" \
		bash -c 'cargo test --release --workspace \
			--exclude core \
			--exclude info \
			--exclude copy \
			--exclude check-op \
			--exclude compare \
			--exclude convert \
			--exclude measure-op \
			--exclude create-op \
			--exclude rebase-op \
			--exclude resize-op \
			--exclude commit-op \
			--exclude map-op \
			--exclude snapshot-op \
			--exclude amend-op \
			--exclude bitmap-op \
			--exclude bench-op && \
		cargo test --release -p luks --features "decrypt,encrypt" && \
		cargo test --release -p qcow2 --features create && \
		cargo test --release -p qcow2 --features "create,vdi-input,parallels-input,qcow1-input,dmg-input,vhd-input,vhdx-input,vmdk-decompress" && \
		cargo test --release -p shared --features test-support && \
		cargo test --release -p create'

# Run one Rust crate's unit tests, optionally filtered to one module.
#
# For the mutation harness, which needs a single module's tests per
# case: tools/mutate/output-integrity.sh has a mutant that only a Rust
# test can reach (a reopen that waits for a FIFO reader is not something
# the integration suite can arrive at, since a FIFO refuses a structured
# writer's first non-sequential write long before any post-pass), and a
# whole `make test-rust` per case would make the harness unusable. CI
# still runs `test-rust`; this is not a substitute for it.
#
# RUST_TEST_FILTER is a cargo test name filter, so it can name a module
# or a single test. Empty runs the crate's whole suite.
#
# RUST_TEST_FEATURES names a crate's features, and is empty by
# default: the `instar` crate's own unit tests need none, and the
# feature sets `test-rust` passes belong to the crates it names
# explicitly (luks, qcow2, shared, create). A caller pointing
# RUST_TEST_CRATE at one of those and naming no features gets that
# crate's default features, which is a different configuration from the
# one CI tests -- so this target is for reaching a module quickly, not
# for standing in for `test-rust`. The variable exists because a
# feature-gated test is otherwise reachable only through the whole
# workspace run, where the first crate to fail stops cargo before the
# crate under test is reached, and the mutation harness then reads
# someone else's failure as the kill.
RUST_TEST_CRATE ?= instar
RUST_TEST_FILTER ?=
RUST_TEST_FEATURES ?=
# The three INSTAR_REQUIRE_* variables are passed through for the reason
# test-rust passes them: without them a confinement test on a kernel that
# cannot enforce the mechanism asserts the weaker substitute and passes,
# and a targeted run is exactly where somebody checks one of those tests.
test-rust-one: instar-devcontainer
	@echo "Running $(RUST_TEST_CRATE) unit tests $(if $(RUST_TEST_FEATURES),with features '$(RUST_TEST_FEATURES)' ,)$(if $(RUST_TEST_FILTER),matching '$(RUST_TEST_FILTER)',)..."
	@mkdir -p "$(CURDIR)/$(CARGO_CACHE_DIR)/registry" "$(CURDIR)/$(CARGO_CACHE_DIR)/git"
	docker run --rm --init \
		$(CONTAINER_LIMITS) \
		-u "$(shell id -u):$(shell id -g)" \
		-e HOME=/build \
		-e CARGO_HOME=/build/.cargo \
		-e INSTAR_REQUIRE_LANDLOCK \
		-e INSTAR_REQUIRE_SECCOMP \
		-e INSTAR_REQUIRE_UNPRIVILEGED \
		-v "$(CURDIR):/workspace" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/registry:/build/.cargo/registry" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/git:/build/.cargo/git" \
		-w "/workspace/src" \
		"$(INSTAR_DEV_IMAGE)" \
		cargo test --release -p "$(RUST_TEST_CRATE)" $(if $(RUST_TEST_FEATURES),--features "$(RUST_TEST_FEATURES)",) -- $(if $(RUST_TEST_FILTER),"$(RUST_TEST_FILTER)",)

# Build all coverage-guided fuzz targets via cargo-fuzz inside the
# devcontainer (matches the .github/workflows/coverage-fuzz.yml build
# step). The container ships a pinned rust nightly + cargo-fuzz; the
# host doesn't need either.
#
# Pass FUZZ_TARGET=name to build just one target; default builds all.
FUZZ_TARGET ?=
fuzz-build: instar-devcontainer
	@echo "Building fuzz targets..."
	docker run --rm \
		-u "$(shell id -u):$(shell id -g)" \
		-e HOME=/build \
		-e CARGO_HOME=/build/.cargo \
		-v "$(CURDIR):/workspace" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/registry:/build/.cargo/registry" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/git:/build/.cargo/git" \
		-w "/workspace/src/fuzz" \
		"$(INSTAR_DEV_IMAGE)" \
		bash -c "cargo fuzz build $(FUZZ_TARGET)"

# Run a single fuzz target for a bounded wall-clock budget (seconds).
# Usage: make fuzz-run FUZZ_TARGET=fuzz_resize_planners FUZZ_DURATION=60
#
# FUZZ_RUN_FLAGS carries the libFuzzer flags the coverage-fuzz
# workflow passes, so a local run explores the same input space CI
# does. Without them a local run uses libFuzzer's own 4 KiB input
# cap against CI's 4 MiB, which is a different experiment: a target
# whose structured header is wider than its ordinary input, or
# whose pool is carved at large offsets, behaves differently at the
# two lengths.
FUZZ_DURATION ?= 60
FUZZ_RUN_FLAGS ?= -max_len=4194304 -rss_limit_mb=4096
fuzz-run: instar-devcontainer
	@if [ -z "$(FUZZ_TARGET)" ]; then \
		echo "Error: FUZZ_TARGET=<name> is required"; \
		exit 1; \
	fi
	@echo "Running $(FUZZ_TARGET) for $(FUZZ_DURATION)s..."
	docker run --rm \
		-u "$(shell id -u):$(shell id -g)" \
		-e HOME=/build \
		-e CARGO_HOME=/build/.cargo \
		-v "$(CURDIR):/workspace" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/registry:/build/.cargo/registry" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/git:/build/.cargo/git" \
		-w "/workspace/src/fuzz" \
		"$(INSTAR_DEV_IMAGE)" \
		bash -c "cargo fuzz run $(FUZZ_TARGET) -- -max_total_time=$(FUZZ_DURATION) $(FUZZ_RUN_FLAGS)"

# Produce a per-function coverage report for one fuzz target against
# its current corpus. Used to answer "does this target actually reach
# the code it claims to fuzz?" -- a target that runs clean while
# reaching nothing looks identical to one that found no bug.
# Usage: make fuzz-coverage FUZZ_TARGET=fuzz_vhd_bat
#        make fuzz-coverage FUZZ_TARGET=fuzz_vhd_bat FUZZ_COVERAGE_FILTER=locator
# A filter reports per-function counts across every crate; narrow that
# with FUZZ_COVERAGE_SOURCES if the report is too wide to read.
FUZZ_COVERAGE_FILTER ?=
FUZZ_COVERAGE_SOURCES ?=
fuzz-coverage: instar-devcontainer
	@if [ -z "$(FUZZ_TARGET)" ]; then \
		echo "Error: FUZZ_TARGET=<name> is required"; \
		exit 1; \
	fi
	@echo "Generating coverage for $(FUZZ_TARGET)..."
	docker run --rm \
		-u "$(shell id -u):$(shell id -g)" \
		-e HOME=/build \
		-e CARGO_HOME=/build/.cargo \
		-v "$(CURDIR):/workspace" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/registry:/build/.cargo/registry" \
		-v "$(CURDIR)/$(CARGO_CACHE_DIR)/git:/build/.cargo/git" \
		-w "/workspace/src/fuzz" \
		"$(INSTAR_DEV_IMAGE)" \
		bash -c '/workspace/tools/fuzz-coverage.sh $(FUZZ_TARGET) "$(FUZZ_COVERAGE_FILTER)" $(FUZZ_COVERAGE_SOURCES)'

# Run the seven snapshot shell harnesses (tools/snapshot-*.sh):
# live byte-parity verification of `instar snapshot` against
# qemu-img — 241 assertions across the create/delete/apply
# matrices, the refusal batteries, and the CLI-parity checks.
# Runs inside the devcontainer (which ships the qemu-utils the
# harnesses compare against and matches the glibc the instar
# binary was built with), with /dev/kvm passed through. The
# scripts resolve $INSTAR relative to the repo root, so the
# container's /workspace mount finds the built binary. set -e
# stops at the first failing harness.
snapshot-harnesses: instar-devcontainer
	@if [ ! -f "$(SRC_DIR)/target/release/instar" ]; then \
		echo "Error: instar not built. Run 'make instar' first."; \
		exit 1; \
	fi
	docker run --rm \
		--device=/dev/kvm \
		-u "$(shell id -u):$(shell id -g)" \
		--group-add "$$(stat -c '%g' /dev/kvm)" \
		-e HOME=/build \
		-v "$(CURDIR):/workspace" \
		-w "/workspace" \
		"$(INSTAR_DEV_IMAGE)" \
		bash -c 'set -e; for h in tools/snapshot-*.sh; do \
			echo ""; echo "=== $$h ==="; bash "$$h"; done'

# Run Python integration tests only (on host)
# Runs all test files except malicious image tests (explicit opt-in via test-malicious)
test-integration: instar test-venv
	@echo "Running Python integration tests..."
	cd $(TESTS_DIR) && ../$(VENV_DIR)/bin/stestr run \
		--exclude-regex test_info_malicious \
		--concurrency $(STESTR_CONCURRENCY)

# Run tests inside the devcontainer for consistent environment
# This ensures consistent glibc, paths, and other system dependencies
#
# INSTAR_REQUIRE_LIBVHDI is passed through without a value, so it is set
# inside the container only when the caller set it. CI sets it, which
# turns a silently-skipping libvhdi oracle into a failure instead of an
# invisible skip; see tests/base.py:_require_vhdiinfo.
#
# The venv is built with --system-site-packages for the other half of
# that oracle: python3-libvhdi installs the pyvhdi binding into the
# image's dist-packages, and an isolated venv would not see it, so the
# suite would report the package missing on an image that has it.
test-container: instar-devcontainer instar
	@echo "Running tests inside container..."
	@if [ ! -d "$(TESTDATA_PATH)" ]; then \
		echo "Error: Test data not found at $(TESTDATA_PATH)"; \
		echo "Set INSTAR_TESTDATA_PATH or ensure instar-testdata is a sibling directory."; \
		exit 1; \
	fi
	docker run --rm \
		--device=/dev/kvm \
		-u "$(shell id -u):$(shell id -g)" \
		--group-add "$$(stat -c '%g' /dev/kvm)" \
		-e HOME=/build \
		-e INSTAR_TESTDATA_PATH=/testdata \
		-e INSTAR_REQUIRE_LIBVHDI \
		-v "$(CURDIR):/workspace" \
		-v "$(TESTDATA_PATH):/testdata:ro" \
		-w "/workspace" \
		"$(INSTAR_DEV_IMAGE)" \
		bash -c '\
			echo "Setting up test environment..."; \
			python3 -m venv --system-site-packages /build/test-venv && \
			/build/test-venv/bin/pip install -q -r tests/requirements.txt && \
			echo "Running tests (excluding test_info_malicious)..."; \
			cd tests && \
			/build/test-venv/bin/stestr run \
				--exclude-regex "test_info_malicious" \
				--concurrency $(STESTR_CONCURRENCY) \
		'

# Run core integration tests inside container (info, check, security, version, oslo-crossval)
# Excludes convert and compare tests which are split into separate targets
#
# INSTAR_REQUIRE_LIBVHDI is passed through without a value, so it is set
# inside the container only when the caller set it. CI sets it, which
# turns a silently-skipping libvhdi oracle into a failure instead of an
# invisible skip; see tests/base.py:_require_vhdiinfo.
#
# INSTAR_REQUIRE_ZSTD is the same bargain for the two ZSTD
# backing-chain tests, which need a qemu-img that produces ZSTD and a
# qemu-io to write the fixture's differing cluster; see
# tests/test_check_formats.py, TestZstdBackingChain. The two convert
# targets pass it through as well, not just this one: the class is in
# this selection today, and a variable that reaches the tests only
# because of which selection their module falls in is a requirement
# waiting to go quiet. tools/ci/check-test-partition.py asserts that
# whichever pull-request job claims the class is one that sets it.
#
# INSTAR_REQUIRE_STRACE is the same bargain again, for the test that
# injects latency into a host read to prove a slow read does not fail a
# guest operation. strace can be installed and still be unable to
# inject -- an old build, or a container that cannot ptrace -- so that
# test probes the capability rather than the binary, and this variable
# is what makes a failed probe red here instead of a skip that reads as
# a pass; see tests/test_slow_host_read.py.
#
# INSTAR_REQUIRE_LANDLOCK and INSTAR_REQUIRE_SECCOMP are the same bargain
# for TestInfoFileUrl in tests/test_info_safe.py, which accepts a fetcher
# running without a layer only when the kernel says it cannot provide one.
# Unset, a container that stopped providing Landlock or the seccomp kill
# action would turn the assertion that the policy applied into the weaker
# one that its absence was reported, and the run would stay green; set,
# that substitution is a failure. test-rust passes the same two through
# for the fetcher's own tests.
#
# The selection is listed before it is run so the run has a discovery
# count to be checked against: a crashed stestr worker leaves a totals
# block that exits 0, and tools/ci/check-stestr-run.sh needs the count
# to tell that run from a complete one. The count is printed rather
# than passed, because the guard runs outside this container.
#
# The venv is built with --system-site-packages for the other half of
# that oracle: python3-libvhdi installs the pyvhdi binding into the
# image's dist-packages, and an isolated venv would not see it, so the
# suite would report the package missing on an image that has it.
test-container-core: instar-devcontainer instar
	@echo "Running core integration tests inside container..."
	@if [ ! -d "$(TESTDATA_PATH)" ]; then \
		echo "Error: Test data not found at $(TESTDATA_PATH)"; \
		echo "Set INSTAR_TESTDATA_PATH or ensure instar-testdata is a sibling directory."; \
		exit 1; \
	fi
	docker run --rm \
		--device=/dev/kvm \
		-u "$(shell id -u):$(shell id -g)" \
		--group-add "$$(stat -c '%g' /dev/kvm)" \
		-e HOME=/build \
		-e INSTAR_TESTDATA_PATH=/testdata \
		-e INSTAR_REQUIRE_LANDLOCK \
		-e INSTAR_REQUIRE_LIBVHDI \
		-e INSTAR_REQUIRE_SECCOMP \
		-e INSTAR_REQUIRE_STRACE \
		-e INSTAR_REQUIRE_ZSTD \
		-v "$(CURDIR):/workspace" \
		-v "$(TESTDATA_PATH):/testdata:ro" \
		-w "/workspace" \
		"$(INSTAR_DEV_IMAGE)" \
		bash -c '\
			echo "Setting up test environment..."; \
			python3 -m venv --system-site-packages /build/test-venv && \
			/build/test-venv/bin/pip install -q -r tests/requirements.txt && \
			cd tests && \
			if [ ! -d .stestr ]; then /build/test-venv/bin/stestr init > /dev/null; fi && \
			/build/test-venv/bin/stestr list \
				--exclude-regex "(test_convert\.|test_compare\.|test_info_malicious)" \
				> /tmp/stestr-list.txt && \
			echo "selection contains $$(grep -c . /tmp/stestr-list.txt) tests" && \
			echo "Running core tests (excluding convert, compare, malicious)..."; \
			/build/test-venv/bin/stestr run \
				--exclude-regex "(test_convert\.|test_compare\.|test_info_malicious)" \
				--concurrency $(STESTR_CONCURRENCY) \
		'

# Run QCOW2/VMDK/RAW convert + compare tests inside container
test-container-convert-qcow2: instar-devcontainer instar
	@echo "Running QCOW2/VMDK/RAW convert + compare tests inside container..."
	@if [ ! -d "$(TESTDATA_PATH)" ]; then \
		echo "Error: Test data not found at $(TESTDATA_PATH)"; \
		echo "Set INSTAR_TESTDATA_PATH or ensure instar-testdata is a sibling directory."; \
		exit 1; \
	fi
	docker run --rm \
		--device=/dev/kvm \
		-u "$(shell id -u):$(shell id -g)" \
		--group-add "$$(stat -c '%g' /dev/kvm)" \
		-e HOME=/build \
		-e INSTAR_TESTDATA_PATH=/testdata \
		-e INSTAR_REQUIRE_ZSTD \
		-v "$(CURDIR):/workspace" \
		-v "$(TESTDATA_PATH):/testdata:ro" \
		-w "/workspace" \
		"$(INSTAR_DEV_IMAGE)" \
		bash -c '\
			echo "Setting up test environment..."; \
			python3 -m venv /build/test-venv && \
			/build/test-venv/bin/pip install -q -r tests/requirements.txt && \
			cd tests && \
			if [ ! -d .stestr ]; then /build/test-venv/bin/stestr init > /dev/null; fi && \
			/build/test-venv/bin/stestr list \
				--exclude-regex "Vhd" \
				"(test_convert\.|test_compare\.)" \
				> /tmp/stestr-list.txt && \
			echo "selection contains $$(grep -c . /tmp/stestr-list.txt) tests" && \
			echo "Running QCOW2/VMDK/RAW convert + compare tests..."; \
			/build/test-venv/bin/stestr run \
				--exclude-regex "Vhd" \
				--concurrency $(STESTR_CONCURRENCY) \
				"(test_convert\.|test_compare\.)" \
		'

# Run VHD/VHDX convert tests inside container
test-container-convert-vhd: instar-devcontainer instar
	@echo "Running VHD/VHDX convert tests inside container..."
	@if [ ! -d "$(TESTDATA_PATH)" ]; then \
		echo "Error: Test data not found at $(TESTDATA_PATH)"; \
		echo "Set INSTAR_TESTDATA_PATH or ensure instar-testdata is a sibling directory."; \
		exit 1; \
	fi
	docker run --rm \
		--device=/dev/kvm \
		-u "$(shell id -u):$(shell id -g)" \
		--group-add "$$(stat -c '%g' /dev/kvm)" \
		-e HOME=/build \
		-e INSTAR_TESTDATA_PATH=/testdata \
		-e INSTAR_REQUIRE_ZSTD \
		-v "$(CURDIR):/workspace" \
		-v "$(TESTDATA_PATH):/testdata:ro" \
		-w "/workspace" \
		"$(INSTAR_DEV_IMAGE)" \
		bash -c '\
			echo "Setting up test environment..."; \
			python3 -m venv /build/test-venv && \
			/build/test-venv/bin/pip install -q -r tests/requirements.txt && \
			cd tests && \
			if [ ! -d .stestr ]; then /build/test-venv/bin/stestr init > /dev/null; fi && \
			/build/test-venv/bin/stestr list \
				"test_convert\.TestConvert.*Vhd" \
				> /tmp/stestr-list.txt && \
			echo "selection contains $$(grep -c . /tmp/stestr-list.txt) tests" && \
			echo "Running VHD/VHDX convert tests..."; \
			/build/test-venv/bin/stestr run \
				--concurrency $(STESTR_CONCURRENCY) \
				"test_convert\.TestConvert.*Vhd" \
		'

# The merge-queue / nightly split of the distro matrix.
#
# These two targets are the one place that split is defined. The two
# selections are exact complements of what a matrix entry runs today,
# and tools/ci/check-test-partition.py reads both regexes out of the
# recipes below rather than keeping its own copy, so the halves cannot
# drift apart without the guard noticing.
# tools/ci/run-matrix-entry.sh lifts the selector out of the recipe for
# the same reason, which is why the regexes are written out here
# literally instead of through a make variable.
#
# Six VHD conversion tests do not gate a merge. They are half the
# matrix suite's execute time and all of its stestr worker imbalance:
# one worker drew the three VirtualPC cases and ran 2197 seconds while
# another finished in 913 and idled. They already run on every pull
# request through the convert-vhd job, so an instar-side regression is
# still caught at pull-request time; what this gives up is only the
# distro axis, and that axis moves when a distro ships a new qemu, not
# when instar changes, so a nightly run across all seven distros is
# still a finer cadence than the signal.
#
# Which six is not restated in prose here. They are the alternation in
# test-container-matrix-nightly's regex below, and the negated copy of
# it in this target's; tools/ci/check-test-partition.py reads both
# recipes and fails if the two stop being exact complements or if a test
# is claimed by both. A prose list would be a third copy that nothing
# checks, and it is the only one of the three that can drift silently.
#
# They are named by test id rather than by class deliberately.
# TestConvertVhdToRaw and TestConvertVhdCompare also hold sub-second
# fixed and zero-filled cases -- test_convert_vhd_fixed,
# test_convert_vhd_d2v_zerofilled and
# test_compare_vhd_d2v_zerofilled_vs_raw -- which stay on the gate and
# which a class-level selector would move off it for no gain.
# TestConvertVhdToQcow2Roundtrip is the one class that holds only moved
# tests, so it alone could be selected whole; naming all six by id keeps
# one rule instead of two, and stops a sub-second case added to that
# class later from falling off the gate silently.
#
# A literal "$" in a recipe is written "$$" so make passes it through;
# both regexes anchor the test id with "$" to keep a future test whose
# name merely starts with one of the six out of the selection.
#
# The --exclude-regex mirrors what tools/test-package-functional.sh
# excludes from the matrix run itself (the malicious-image tests, and
# the benchmark set, which has no differential-oracle value), so this
# target reproduces a matrix entry's selection exactly rather than
# approximately.
#
# INSTAR_REQUIRE_LIBVHDI and --system-site-packages are here for the
# same reason as in test-container-core: the queue selection includes
# the differencing tests whose oracle is libvhdi, and an isolated venv
# would not see the image's pyvhdi binding, so the suite would report
# the package missing on an image that has it.
test-container-matrix-queue: instar-devcontainer instar
	@echo "Running the merge-queue matrix selection inside container..."
	@if [ ! -d "$(TESTDATA_PATH)" ]; then \
		echo "Error: Test data not found at $(TESTDATA_PATH)"; \
		echo "Set INSTAR_TESTDATA_PATH or ensure instar-testdata is a sibling directory."; \
		exit 1; \
	fi
	docker run --rm \
		--device=/dev/kvm \
		-u "$(shell id -u):$(shell id -g)" \
		--group-add "$$(stat -c '%g' /dev/kvm)" \
		-e HOME=/build \
		-e INSTAR_TESTDATA_PATH=/testdata \
		-e INSTAR_REQUIRE_LIBVHDI \
		-v "$(CURDIR):/workspace" \
		-v "$(TESTDATA_PATH):/testdata:ro" \
		-w "/workspace" \
		"$(INSTAR_DEV_IMAGE)" \
		bash -c '\
			echo "Setting up test environment..."; \
			python3 -m venv --system-site-packages /build/test-venv && \
			/build/test-venv/bin/pip install -q -r tests/requirements.txt && \
			echo "Running the merge-queue selection..."; \
			cd tests && \
			/build/test-venv/bin/stestr run \
				--exclude-regex "(test_info_malicious|test_bench)" \
				--concurrency $(STESTR_CONCURRENCY) \
				"^(?!(?:test_convert\.TestConvertVhdToQcow2Roundtrip\.test_hyperv_vhd_qcow2_roundtrip|test_convert\.TestConvertVhdToQcow2Roundtrip\.test_virtualpc_vhd_qcow2_roundtrip|test_convert\.TestConvertVhdToRaw\.test_convert_hyperv_dynamic_vhd|test_convert\.TestConvertVhdToRaw\.test_convert_virtualpc_vhd|test_convert\.TestConvertVhdCompare\.test_compare_hyperv_vhd_vs_raw|test_convert\.TestConvertVhdCompare\.test_compare_virtualpc_vhd_vs_raw)$$)" \
		'

# The nightly half of the split above: the six heavy VHD conversion
# tests, named by test id, run across all seven distros once a day
# instead of on every merge. See test-container-matrix-queue for the
# argument and for why the regexes are literal here.
#
# Three things the queue target carries are deliberately absent. Its
# --exclude-regex has nothing to match: this selection is six named ids
# in test_convert, none of them a malicious-image or benchmark test.
# INSTAR_REQUIRE_LIBVHDI and --system-site-packages are for the
# differencing tests, whose oracle is libvhdi -- those live in
# test_differencing and are the only callers of the pyvhdi helpers in
# tests/base.py, so nothing in this selection can reach that oracle and
# an isolated venv costs it nothing. All three go back in if this
# selection ever grows past the six.
test-container-matrix-nightly: instar-devcontainer instar
	@echo "Running the nightly matrix selection inside container..."
	@if [ ! -d "$(TESTDATA_PATH)" ]; then \
		echo "Error: Test data not found at $(TESTDATA_PATH)"; \
		echo "Set INSTAR_TESTDATA_PATH or ensure instar-testdata is a sibling directory."; \
		exit 1; \
	fi
	docker run --rm \
		--device=/dev/kvm \
		-u "$(shell id -u):$(shell id -g)" \
		--group-add "$$(stat -c '%g' /dev/kvm)" \
		-e HOME=/build \
		-e INSTAR_TESTDATA_PATH=/testdata \
		-v "$(CURDIR):/workspace" \
		-v "$(TESTDATA_PATH):/testdata:ro" \
		-w "/workspace" \
		"$(INSTAR_DEV_IMAGE)" \
		bash -c '\
			echo "Setting up test environment..."; \
			python3 -m venv /build/test-venv && \
			/build/test-venv/bin/pip install -q -r tests/requirements.txt && \
			echo "Running the nightly selection..."; \
			cd tests && \
			/build/test-venv/bin/stestr run \
				--concurrency $(STESTR_CONCURRENCY) \
				"^(?:test_convert\.TestConvertVhdToQcow2Roundtrip\.test_hyperv_vhd_qcow2_roundtrip|test_convert\.TestConvertVhdToQcow2Roundtrip\.test_virtualpc_vhd_qcow2_roundtrip|test_convert\.TestConvertVhdToRaw\.test_convert_hyperv_dynamic_vhd|test_convert\.TestConvertVhdToRaw\.test_convert_virtualpc_vhd|test_convert\.TestConvertVhdCompare\.test_compare_hyperv_vhd_vs_raw|test_convert\.TestConvertVhdCompare\.test_compare_virtualpc_vhd_vs_raw)$$" \
		'

# Run CI-suitable tests (safe + caution)
# Runs all test files except malicious image tests
test-ci: instar test-venv
	@echo "Running CI tests (safe images)..."
	cd $(TESTS_DIR) && ../$(VENV_DIR)/bin/stestr run \
		--exclude-regex test_info_malicious \
		--concurrency $(STESTR_CONCURRENCY)

# Run all tests including malicious (explicit opt-in)
test-malicious: instar test-venv
	@echo "WARNING: Running tests including malicious images"
	@echo "This will process known malicious disk images."
	@echo ""
	cd $(TESTS_DIR) && ../$(VENV_DIR)/bin/stestr run \
		--concurrency $(STESTR_CONCURRENCY)

# Run tests and show output (useful for seeing diffs during development)
test-report: instar test-venv
	@echo "Running tests with verbose output..."
	cd $(TESTS_DIR) && ../$(VENV_DIR)/bin/stestr run --serial -- --verbose

# Clean test artifacts
clean-tests:
	@echo "Cleaning test artifacts..."
	rm -rf $(TESTS_DIR)/.venv
	rm -rf $(TESTS_DIR)/__pycache__
	rm -rf $(TESTS_DIR)/helpers/__pycache__
	rm -rf $(TESTS_DIR)/.stestr
	@echo "Test cleanup complete."

# =============================================================================
# Release Targets
# =============================================================================

# All Cargo.toml files that carry the workspace version
CARGO_TOML_FILES := \
	src/vmm/Cargo.toml \
	src/shared/Cargo.toml \
	src/core/Cargo.toml \
	src/crates/qcow2/Cargo.toml \
	src/crates/vmdk/Cargo.toml \
	src/crates/vhd/Cargo.toml \
	src/crates/vhdx/Cargo.toml \
	src/crates/luks/Cargo.toml \
	src/crates/raw/Cargo.toml \
	src/crates/measure/Cargo.toml \
	src/crates/create/Cargo.toml \
	src/crates/rebase/Cargo.toml \
	src/crates/resize/Cargo.toml \
	src/crates/commit/Cargo.toml \
	src/operations/info/Cargo.toml \
	src/operations/copy/Cargo.toml \
	src/operations/check/Cargo.toml \
	src/operations/compare/Cargo.toml \
	src/operations/convert/Cargo.toml \
	src/operations/measure/Cargo.toml \
	src/operations/create/Cargo.toml \
	src/operations/rebase/Cargo.toml \
	src/operations/resize/Cargo.toml \
	src/operations/commit/Cargo.toml \
	src/operations/snapshot/Cargo.toml \
	crates/guest-protocol/Cargo.toml

# Rewrite the install examples that name a release (the pages listed in
# tools/ci/check-install-versions.py), so a tagged tree installs its own
# version, then set every Cargo.toml in CARGO_TOML_FILES to VERSION. Each
# half fails if anything did not take. The examples go first because the
# script is the only thing that validates VERSION, and it writes nothing
# when VERSION is malformed. tools/propose-release.sh runs this to bump
# the version on its release branch; it changes files only, and commits
# nothing.
#
# Usage: make set-version VERSION=x.y.z
set-version:
ifndef VERSION
	$(error VERSION is not set. Usage: make set-version VERSION=x.y.z)
endif
	@echo "Setting version to $(VERSION) in the install examples..."
	@python3 -I tools/ci/check-install-versions.py --set "$(VERSION)"
	@echo ""
	@echo "Setting version to $(VERSION) in all Cargo.toml files..."
	@for f in $(CARGO_TOML_FILES); do \
		if [ ! -f "$$f" ]; then \
			echo "Error: $$f not found"; \
			exit 1; \
		fi; \
		sed -i 's/^version = ".*"/version = "$(VERSION)"/' "$$f"; \
		echo "  updated $$f"; \
	done
	@echo ""
	@echo "Verifying all versions match..."
	@MISMATCH=0; \
	for f in $(CARGO_TOML_FILES); do \
		VER=$$(grep '^version = ' "$$f" | head -1 | \
			sed 's/version = "//;s/"//'); \
		if [ "$$VER" != "$(VERSION)" ]; then \
			echo "  MISMATCH: $$f has version $$VER"; \
			MISMATCH=1; \
		fi; \
	done; \
	if [ $$MISMATCH -ne 0 ]; then \
		echo "Error: version mismatch detected"; \
		exit 1; \
	fi
	@echo "All versions set to $(VERSION)."

# A release is two steps, so that the version bump goes through the merge
# queue and the tagged commit has the CI run the release workflow requires:
# propose-release opens a pull request with the bump, and, once that has
# merged through the queue, tag-release tags the merged commit and pushes
# the tag. See "Releases" in docs/development/releases.md.
#
# Usage: make propose-release VERSION=x.y.z
#        make tag-release VERSION=x.y.z [COMMIT=<sha>]
propose-release:
ifndef VERSION
	$(error VERSION is not set. Usage: make propose-release VERSION=x.y.z)
endif
	tools/propose-release.sh $(VERSION)

tag-release:
ifndef VERSION
	$(error VERSION is not set. Usage: make tag-release VERSION=x.y.z [COMMIT=<sha>])
endif
	tools/tag-release.sh $(VERSION) $(COMMIT)

# Check that the version in src/vmm/Cargo.toml matches a release tag,
# the same check the release workflow's check-version job runs. TAG may
# omit the leading v: release-version.sh passes any ref that is not
# refs/tags/v* without comparing, so the v is added here rather than
# letting TAG=x.y.z report success unchecked.
#
# Usage: make check-version TAG=vx.y.z
check-version:
ifndef TAG
	$(error TAG is not set. Usage: make check-version TAG=vx.y.z)
endif
	tools/release-version.sh check refs/tags/v$(patsubst v%,%,$(TAG))
