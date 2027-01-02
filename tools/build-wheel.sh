#!/bin/bash
# Build the instar PyPI wheel from the artifacts `make instar` produced.
#
# Usage: tools/build-wheel.sh
# Output: src/target/wheels/instar-<version>-py3-none-manylinux_2_31_x86_64.whl
#
# Runs inside the release build image, which `make wheel` starts it in, and
# compiles nothing: maturin re-runs the `cargo build --release` build.sh
# already ran. See "The PyPI wheel" in docs/development/building.md.
#
# The wheel is written to the container's own filesystem and copied into
# src/target/wheels/ only once every check below has passed, so a failed
# check leaves nothing behind to be mistaken for output.

set -euo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$REPO_ROOT"

RELEASE_DIR="src/target/release"
DATA_DIR="src/vmm/wheel-data"
LIBDIR="$DATA_DIR/data/lib/instar"
OUT_DIR="$REPO_ROOT/src/target/wheels"
STAGE_DIR=$(mktemp -d)
# The staged payload must not outlive the run: a leftover wheel-data/ is what
# would let a bare `maturin build` succeed and package stale binaries.
trap 'rm -rf "$STAGE_DIR" "$DATA_DIR" src/vmm/LICENSE' EXIT

if ! command -v maturin >/dev/null 2>&1; then
    echo "Error: maturin not found. Run this inside the release build image ('make wheel'). If you did, the image predates the wheel build: remove it (docker image rm -f instar-release) and re-run." >&2
    exit 1
fi

# Written by `make wheel` on the host, as it is for the .deb and the .rpm,
# rather than here: this runs in the release build image, whose Python is
# bullseye's 3.9, and the repository's tooling is not held to that.
if [ ! -f src/vmm/wheel-readme.md ]; then
    echo "Error: src/vmm/wheel-readme.md is missing; run 'make wheel'." >&2
    exit 1
fi

# Read the roster first: a manifest problem should be reported before a
# missing artefact sends the reader to build.sh instead.
ASSETS=$(tools/ci/package-manifest-assets.sh deb)

MISSING=""
while read -r path _mode; do
    name=$(basename "$path")
    [ -f "$RELEASE_DIR/$name" ] || MISSING="$MISSING $name"
done <<< "$ASSETS"
if [ -n "$MISSING" ]; then
    echo "Error: build artifacts missing:$MISSING" >&2
    echo "       run 'make instar' first" >&2
    exit 1
fi

# Staged from scratch every time. A payload dropped from the manifest must
# leave the wheel with it, and maturin packages whatever the directory
# holds.
rm -rf "$DATA_DIR"
mkdir -p "$LIBDIR"
# Apache-2.0 section 4(a): the licence accompanies every distributed copy, as
# it does in the .deb and .rpm. maturin ships licence files found beside
# pyproject.toml.
cp LICENSE src/vmm/LICENSE
while read -r path mode; do
    name=$(basename "$path")
    case "$path" in
        /usr/bin/*)
            # maturin packages this one itself, from the cargo build.
            if [ "$name" != instar ]; then
                echo "Error: $name installs to /usr/bin, and only instar can: the wheel puts" >&2
                echo "       one command on PATH. Move it to /usr/lib/instar or teach this script." >&2
                exit 1
            fi
            ;;
        /usr/lib/instar/*)
            install -m "$mode" "$RELEASE_DIR/$name" "$LIBDIR/$name"
            ;;
        *)
            echo "Error: unexpected asset path $path" >&2
            exit 1
            ;;
    esac
done <<< "$ASSETS"
echo "Staged $(find "$LIBDIR" -type f | wc -l) file(s) in $LIBDIR"

# --compatibility manylinux_2_31: the floor docs/installation.md promises,
# which is the release image's glibc. --auditwheel check rather than the
# default repair: a library outside the policy is a decision to make, not
# something to paper over by bundling bullseye's copy of it into a wheel
# where the host's own belongs.
echo "Building the wheel..."
# Recorded before maturin runs: it invokes cargo in the same target directory
# and would overwrite the binary a later comparison reads.
BUILT_SHA=$(sha256sum < "$RELEASE_DIR/instar")
cd src/vmm
maturin build --release \
    --compatibility manylinux_2_31 \
    --auditwheel check \
    --out "$STAGE_DIR"
cd "$REPO_ROOT"

shopt -s nullglob
WHEELS=("$STAGE_DIR"/*.whl)
shopt -u nullglob
if [ "${#WHEELS[@]}" -ne 1 ]; then
    echo "Error: expected one wheel in $STAGE_DIR, found ${#WHEELS[@]}" >&2
    exit 1
fi
WHEEL="${WHEELS[0]}"
case "$(basename "$WHEEL")" in
    instar-*-py3-none-manylinux_2_31_x86_64.whl) ;;
    *)
        echo "Error: wheel is named $(basename "$WHEEL"); expected instar-*-py3-none-manylinux_2_31_x86_64.whl" >&2
        exit 1
        ;;
esac

# Everything below reads the wheel's own copies rather than what went in,
# so the checks are of the artefact that would be published.
UNPACKED="$STAGE_DIR/unpacked"
unzip -q "$WHEEL" -d "$UNPACKED"

WHEEL_BIN=$(find "$UNPACKED" -path '*.data/scripts/instar' -type f)
if [ -z "$WHEEL_BIN" ]; then
    echo "Error: $WHEEL holds no instar executable under *.data/scripts/" >&2
    exit 1
fi
WHEEL_LIBDIR=$(find "$UNPACKED" -path '*.data/data/lib/instar' -type d)
if [ -z "$WHEEL_LIBDIR" ]; then
    echo "Error: $WHEEL holds no lib/instar directory; did the wheel data stage?" >&2
    exit 1
fi

if ! ls "$UNPACKED"/*.dist-info/licenses/LICENSE >/dev/null 2>&1 &&
   ! ls "$UNPACKED"/*.dist-info/LICENSE >/dev/null 2>&1; then
    echo "Error: $WHEEL carries no licence file under *.dist-info/" >&2
    exit 1
fi

# The wheel's instar must be the binary make instar built, as the README
# claims for every package: a maturin that rebuilt rather than reused it
# would pass the checks below on a different binary.
if [ "$(sha256sum < "$WHEEL_BIN")" != "$BUILT_SHA" ]; then
    echo "Error: the wheel's instar differs from $RELEASE_DIR/instar: maturin rebuilt the binary" >&2
    echo "       rather than reusing the one 'make instar' built." >&2
    exit 1
fi

# Every staged file is in the wheel, and nothing else is: an extra file
# under the libdir would be installed and loaded with the rest.
STAGED=$(cd "$LIBDIR" && find . -type f | sort)
PACKAGED=$(cd "$WHEEL_LIBDIR" && find . -type f | sort)
if [ "$STAGED" != "$PACKAGED" ]; then
    echo "Error: the wheel's lib/instar is not what was staged:" >&2
    diff <(echo "$STAGED") <(echo "$PACKAGED") >&2 || true
    exit 1
fi

# A wheel carries one bit per file, not a mode: pip installs an entry marked
# executable as 0o777 & ~umask | 0o111 and every other entry as
# 0o666 & ~umask. So the staged 755 and 644 survive only as that bit, and
# this checks the bit, against the same roster. The fetcher is a process the
# VMM spawns and the payloads are data it reads into a guest, so a payload
# marked executable is wrong in the direction that matters.
WHEEL_MODES=$(python3 -I tools/ci/wheel-entry-modes.py "$WHEEL" | sort)
EXPECTED_RAW=$(while read -r path mode; do
    case "$path" in
        /usr/lib/instar/*) ;;
        *) continue ;;
    esac
    case "$mode" in
        755) echo "$(basename "$path") executable" ;;
        644) echo "$(basename "$path") data" ;;
        *)
            echo "Error: $(basename "$path") is packaged $mode, which this script does not know" >&2
            echo "       how to express in a wheel (755 is executable, 644 is data)." >&2
            exit 1
            ;;
    esac
done <<< "$ASSETS")
EXPECTED_MODES=$(printf '%s\n' "$EXPECTED_RAW" | sort)
if [ "$WHEEL_MODES" != "$EXPECTED_MODES" ]; then
    echo "Error: the wheel's libdir entries are not marked as the manifest has them:" >&2
    diff <(echo "$EXPECTED_MODES") <(echo "$WHEEL_MODES") >&2 || true
    exit 1
fi
echo "The wheel marks the fetcher executable and every payload as data"

# The floor is the product here, as it is for the .deb and .rpm: a wheel
# tagged manylinux_2_31 whose binaries need a newer glibc installs happily
# and then fails to start. maturin's policy check covers the binary it
# built; instar-fetch ships through the wheel data, where it does not look.
for binary in "$WHEEL_BIN" "$WHEEL_LIBDIR/instar-fetch"; do
    tools/ci/check-glibc-floor.sh "$binary"

    # dlopen and the loader search a binary's RPATH before the host's own
    # directories, so a path baked in here would outrank the system's
    # libraries wherever the wheel is installed.
    DYNAMIC=$(readelf -d "$binary")
    SEARCH_PATHS=$(grep -E '\((RPATH|RUNPATH)\)' <<< "$DYNAMIC" || true)
    if [ -n "$SEARCH_PATHS" ]; then
        echo "Error: $(basename "$binary") names a library search path, which it must not:" >&2
        echo "$SEARCH_PATHS" >&2
        exit 1
    fi
done
echo "Neither binary names an RPATH or RUNPATH"

mkdir -p "$OUT_DIR"
rm -f "$OUT_DIR"/instar-*.whl
cp "$WHEEL" "$OUT_DIR/"
echo ""
echo "Built wheel:"
ls -l "$OUT_DIR/$(basename "$WHEEL")"
