# syntax=docker/dockerfile:1
#
# Minimal RELEASE BUILD image for instar.
#
# This image exists to fix the glibc floor of the released `instar`
# host binary. It is built on debian:bullseye (glibc 2.31) so a single
# artifact runs on every distro in the matrix CI down to Rocky/RHEL 9
# (glibc 2.34) and Ubuntu 22.04 LTS (2.35). glibc is forward-compatible
# only: build on the oldest glibc you intend to support.
#
# It carries ONLY the toolchain needed to produce the binary and the
# .deb/.rpm packages: a C toolchain (the host binary's linker),
# protobuf-compiler (micropb-gen codegen), a PINNED Rust nightly with
# rust-src + llvm-tools (the guest ops cross-build for
# x86_64-unknown-none via build-std), cargo-binutils (rust-objcopy,
# which flattens each guest ELF in build.sh), and cargo-deb /
# cargo-generate-rpm (packaging).
#
# It deliberately does NOT carry the test/fuzz tooling (qemu-utils, the
# libyal *-utils parsers, cargo-fuzz, cargo-audit, gh) — that lives on
# the separate dev/test image (src/.devcontainer/Dockerfile). See
# the container sections of docs/development/building.md.
#
# NOTE: debian:bullseye is minimal and ships no compiler, unlike the
# devcontainers base image the dev image builds on — build-essential is
# installed explicitly here for the host binary's linker.
#
# DO NOT BUMP THIS TAG. It is deliberately old: the base's glibc IS the
# product here, not an implementation detail, and a newer Debian is
# strictly worse for it. Renovate proposed trixie in #488 and the bump
# raised the binary's floor to GLIBC_2.39, which broke Rocky 9, Ubuntu
# 22.04 and Debian 12 in the merge queue matrix. renovate.json now
# excludes this file; tools/ci/check-glibc-floor.sh fails the build if
# the floor rises again by any other route.
#
# That instruction is not unconditional, it just is not yours to decide
# alone. The successors and what each costs in support matrix are
# written up under "bullseye reached end of life: apt is pinned to a
# snapshot" in docs/development/building.md. Read that before changing this
# line -- bookworm is NOT a drop-in, it drops Rocky 9.
FROM debian:bullseye

# bullseye LTS ended 2026-08-31 and the deb.debian.org view of it is
# gone: the final bullseye-security Release expired 2026-09-07
# 21:13 UTC, and even before that the CDN was 404ing pool objects its
# own index still advertised (gnupg2, glibc, xz-utils -- see #550).
# archive.debian.org carries `debian/dists/bullseye` but still has no
# `debian-security/dists/bullseye-security`, so it is not a complete
# replacement.
#
# So apt is pointed at a FROZEN snapshot.debian.org timestamp instead,
# chosen just after the last bullseye-security publication so the image
# gets the final security state of the suite. This is the option
# docs/development/building.md names as the one to reach for when the deadline
# arrives before a decision does: it keeps glibc 2.31 and the published
# support matrix exactly as they are, and costs a build toolchain that
# no longer receives updates. That trade is deliberate -- the shipped
# binary's security posture rests on the Rust toolchain and our own
# code, not on this image's C library.
#
# Check-Valid-Until must be off: a snapshot serves the historical
# Release file verbatim, including its long-past Valid-Until. That is
# safe here precisely because the snapshot is immutable and pinned --
# it is not a licence to skip verification, gpg signature checking
# against the shipped bullseye keyring stays on.
#
# These are http:// URLs, not https://, for the same reason the base
# image's own sources are: debian:bullseye ships no ca-certificates,
# and this is the layer that installs it. Integrity comes from the
# Release signature, exactly as it did before.
#
# Acquire::Retries is set in the same layer, and matters more here than
# it would against deb.debian.org. A transient fetch failure in this
# image does not fail a build, it ejects a pull request from the merge
# queue: this image is only built there for a docs-only change, so there
# is no PR-gate run to catch it first (#531). snapshot.debian.org is a
# single origin behind a CDN rather than the deb.debian.org mirror
# network, so pinning to it traded the 404 failure mode away and left
# the transport one slightly more exposed. In the occurrence on PR #560,
# one object out of 150 died with a TCP reset 10 seconds in, after
# 125 MB had already come down from the same host at 15.3 MB/s, and the
# very next object succeeded. apt retries the failed object, so it does
# not re-download the other 149; three attempts is enough for a reset
# and still fails promptly on a genuinely missing object.
ARG DEBIAN_SNAPSHOT=20260901T000000Z
RUN rm -f /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources && \
    printf '%s\n' \
    "deb http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}/ bullseye main" \
    "deb http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}/ bullseye-updates main" \
    "deb http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}/ bullseye-security main" \
    > /etc/apt/sources.list && \
    printf '%s\n' 'Acquire::Check-Valid-Until "false";' \
    > /etc/apt/apt.conf.d/99no-check-valid-until && \
    printf '%s\n' 'Acquire::Retries "3";' \
    > /etc/apt/apt.conf.d/99retries

# Build toolchain only:
# - build-essential: cc/ld for linking the host `instar` VMM binary
# - protobuf-compiler: protoc for micropb-gen (guest-protocol codegen)
# - curl, ca-certificates: fetch rustup
# - git: cargo fetching git dependencies, if any
# - python3, python3-pip: only to install maturin, below, which packs
#   the built binaries into the PyPI wheel. maturin's `build` is a native
#   binary and resolves no interpreter for `bindings = "bin"`; only
#   tools/build-wheel.sh's own checks run Python.
# - unzip: tools/build-wheel.sh unpacks the built wheel to check it.
# - rpm: NOT for building the package -- cargo-generate-rpm does that.
#   It is here purely so /usr/lib/rpm/find-requires exists. With
#   `auto-req = "auto"` (src/vmm/Cargo.toml) cargo-generate-rpm uses
#   find-requires when that path is present and otherwise falls back to
#   its builtin `ldd -v` parser, which is subtly wrong: it strips spaces
#   out of the ldd line, so a WEAK version reference prints as
#   "libc.so.6 (GLIBC_2.25) [WEAK]" and becomes the dependency
#   "libc.so.6(GLIBC_2.25)[WEAK](64bit)". Nothing Provides that, so the
#   .rpm is uninstallable on every RPM distro. rpm's own elfdeps ignores
#   VER_FLG_WEAK and emits the plain "libc.so.6(GLIBC_2.25)(64bit)".
#   This is latent until a toolchain starts marking glibc version needs
#   weak -- nightly-2026-08-17 did, and broke the whole RPM half of the
#   matrix. See docs/development/building.md, "RPM dependency generation".
RUN apt-get update && apt-get install -y \
    build-essential \
    ca-certificates \
    curl \
    git \
    protobuf-compiler \
    python3 \
    python3-pip \
    rpm \
    unzip \
    && rm -rf /var/lib/apt/lists/*

# Create a shared build directory that any user can use
RUN mkdir -p /build && chmod 777 /build

# Install Rust nightly via rustup into /build.
# Use umask 0000 so directories are world-writable (any host uid can
# write to the cargo cache when this image runs `docker run -u <uid>`).
#
# The nightly is PINNED, identical to the dev image
# (src/.devcontainer/Dockerfile). build.sh invokes cargo WITHOUT a
# `+nightly` override precisely so it uses this default toolchain; a
# floating nightly would arrive without rust-src and without the pin's
# protection against broken nightlies. Keep this ARG in lockstep with
# the dev image; .github/workflows/rust-nightly-bump.yml test-builds
# both images against a candidate nightly before bumping either.
ARG RUST_NIGHTLY=nightly-2026-12-28
ENV CARGO_HOME=/build/.cargo
ENV RUSTUP_HOME=/build/.rustup
RUN umask 0000 && curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | \
    sh -s -- -y --default-toolchain "${RUST_NIGHTLY}"

# Add cargo to PATH
ENV PATH="/build/.cargo/bin:${PATH}"

# Guest ops cross-build for x86_64-unknown-none via build-std, so
# rust-src and llvm-tools-preview are required (world-writable so any
# host uid can update).
RUN umask 0000 && rustup component add rust-src llvm-tools-preview

# Cargo tool versions are PINNED, and every `cargo install` below runs
# with --locked, for the reasons documented at length in
# src/.devcontainer/Dockerfile: --locked stops a broken transitive
# dependency published upstream from breaking every from-scratch image
# build (tinyvec 1.13.0, 2026-09-03), and the pins put the tool versions
# under the fleet preset's 3-day minimumReleaseAge.
#
# These are the same crates and the same versions the dev image installs.
# Renovate raises one PR per crate covering every occurrence, so both
# images move together; do not bump one file alone. Note that the
# packageRules entry disabling this file in renovate.json is scoped to
# the docker datasource -- the debian:bullseye base stays frozen (its
# glibc 2.31 sets the floor of the shipped binary) while these crate
# pins are still managed.

# renovate: datasource=crate depName=cargo-binutils
ARG CARGO_BINUTILS_VERSION=0.4.0
# cargo-binutils provides rust-objcopy (build.sh flattens each guest
# ELF to a flat .bin with it).
RUN --mount=type=cache,target=/build/.cargo/registry,sharing=locked \
    --mount=type=cache,target=/build/.cargo/git,sharing=locked \
    umask 0000 && cargo install --locked cargo-binutils@"${CARGO_BINUTILS_VERSION}"

# renovate: datasource=crate depName=cargo-deb
ARG CARGO_DEB_VERSION=3.8.0
# renovate: datasource=crate depName=cargo-generate-rpm
ARG CARGO_GENERATE_RPM_VERSION=0.21.0
# Packaging tools for `make deb` / `make rpm`. Both run with --no-build
# against artifacts produced by `make instar`, so they only package.
RUN --mount=type=cache,target=/build/.cargo/registry,sharing=locked \
    --mount=type=cache,target=/build/.cargo/git,sharing=locked \
    umask 0000 && cargo install --locked \
        cargo-deb@"${CARGO_DEB_VERSION}" \
        cargo-generate-rpm@"${CARGO_GENERATE_RPM_VERSION}"

# maturin, at an exact version and checked against PyPI's own hashes for
# it, which is why it is pip and not `cargo install`: the wheel is a
# published artifact, and this installs the same bytes PyPI publishes
# instead of compiling maturin from source on every from-scratch image
# build. Installed here, where the image build has the network, because
# tools/build-wheel.sh runs where `make instar` ran and downloads nothing
# of its own. It goes to /usr/local/bin, on PATH for whatever uid the
# build runs as.
COPY requirements.txt /build/wheel-requirements.txt
RUN pip3 install --quiet --no-cache-dir --require-hashes -r /build/wheel-requirements.txt

# Verify installation (mirrors the dev image's final check, minus the
# test/fuzz tools this image intentionally omits).
RUN rustc --version && cargo --version && rust-objcopy --version \
    && cargo deb --version && cargo generate-rpm --version \
    && maturin --version && protoc --version
