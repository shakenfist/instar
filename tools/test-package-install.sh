#!/bin/bash
# Smoke-test an instar Linux package by installing it in a fresh
# container and exercising the binary against /dev/kvm.
#
# Usage: tools/test-package-install.sh <package> <distro-image>
#
# Examples:
#   tools/test-package-install.sh src/target/debian/instar_*.deb debian:trixie
#   tools/test-package-install.sh src/target/generate-rpm/instar-*.rpm rockylinux:9
#
# Requires:
#   - docker on the host
#   - /dev/kvm accessible to docker (passed through to the container)
#   - qemu-utils on the host (for fixture creation)
#
# What this verifies:
#   - The package installs cleanly with the distro's native installer.
#   - Every /usr/bin and /usr/lib/instar asset of this package type's
#     manifest lands on disk at the mode the manifest gives it, and
#     src/operations/ names nothing the manifest omits.
#   - instar starts up and responds to --help.
#   - instar can perform an info operation against KVM, which exercises
#     the guest binary resolver finding files at /usr/lib/instar/.
#   - instar can create a qcow2 and map it, exercising per-operation
#     guest binaries (create.bin, map.bin) beyond the original v0.2
#     roster, including a KVM write path.
#
# The test is intentionally minimal: format-correctness coverage lives
# in the existing functional test suite. This script exists to catch
# packaging regressions (asset paths, runtime dependencies, mode bits,
# resolver fallback logic).

set -euo pipefail

if [ $# -ne 2 ]; then
    echo "Usage: $0 <package> <distro-image>" >&2
    exit 2
fi

PKG_PATH="$1"
DISTRO_IMAGE="$2"

if [ ! -f "$PKG_PATH" ]; then
    echo "Error: package not found: $PKG_PATH" >&2
    exit 1
fi

PKG_PATH=$(realpath "$PKG_PATH")
PKG_DIR=$(dirname "$PKG_PATH")
PKG_FILE=$(basename "$PKG_PATH")

REPO_ROOT=$(realpath "$(dirname "$0")/..")

APT_MOUNT=()
DNF_MOUNT=()
case "$PKG_FILE" in
    *.deb)
        # apt-get install <abs-path> requires the leading ./ or absolute
        # path to disambiguate from a package name lookup.
        #
        # Through the shared apt wrapper, when there is one, for the same
        # reason the rpm arm has one: a Debian or Ubuntu
        # mirror caught part way through publishing answers with a hash
        # sum mismatch or a 404 for a payload its own index still names,
        # and fails this leg for reasons that have nothing to do with
        # the package. See "Distro mirrors, apt and dnf" in
        # docs/development/ci.md.
        # shellcheck source=tools/ci/apt-wrapper.sh
        . "$REPO_ROOT/tools/ci/apt-wrapper.sh"
        INSTALL_CMD="$APT_CONTAINER update -qq && $APT_CONTAINER install -y -q /pkg/${PKG_FILE}"
        ;;
    *.rpm)
        # dnf install accepts an absolute path directly. -y to skip
        # confirmation, --setopt=install_weak_deps=False to avoid
        # pulling unnecessary recommends.
        #
        # Through the shared dnf wrapper, when there is one, because even a
        # local .rpm has its Requires resolved against the distro's
        # repositories: a mirror serving metadata that names repodata it
        # has already rotated away fails this leg for reasons that have
        # nothing to do with the package. See "Distro mirrors, apt and dnf"
        # in docs/development/ci.md.
        # shellcheck source=tools/ci/dnf-wrapper.sh
        . "$REPO_ROOT/tools/ci/dnf-wrapper.sh"
        INSTALL_CMD="$DNF_CONTAINER install -y --setopt=install_weak_deps=False /pkg/${PKG_FILE}"
        ;;
    *)
        echo "Error: unsupported package extension: $PKG_FILE" >&2
        exit 1
        ;;
esac

# Derive the expected guest-binary roster from src/operations/ so the
# check tracks the source tree: core.bin plus <op>.bin per operation.
if [ ! -d "$REPO_ROOT/src/operations" ]; then
    echo "Error: cannot derive operation roster: $REPO_ROOT/src/operations not found" >&2
    exit 1
fi
EXPECTED_BINS="core.bin"
for op in "$REPO_ROOT"/src/operations/*/; do
    EXPECTED_BINS="$EXPECTED_BINS $(basename "$op").bin"
done

# The libdir holds one file that loop cannot see: instar-fetch, a host
# executable the VMM spawns rather than a guest payload, so 755 where
# the .bin files are 644. Rather than name it here -- a second list to
# forget the next time a non-operation binary ships -- read the roster
# and its modes out of the manifest that ships the package under test.
# Each half then catches what the other cannot: the loop above catches
# an operation missing from the manifest, and the manifest catches a
# file the loop could never have enumerated.
MANIFEST="$REPO_ROOT/src/vmm/Cargo.toml"
case "$PKG_FILE" in
    *.deb)
        # ["target/release/<name>", "<dir>/", "<mode>"]
        SECTION=$(sed -n '/^\[package.metadata.deb\]/,/^\[/p' "$MANIFEST" \
            | sed -n '/^assets = \[/,/^\]/p')
        EXPECTED_FILES=$(echo "$SECTION" \
            | sed -nE 's#^ *\["target/release/([^"]+)", *"(usr/bin|usr/lib/instar)/", *"0*([0-7][0-7][0-7])"\],?$#/\2/\1 \3#p')
        ;;
    *.rpm)
        # { source = "target/release/<name>", dest = "/<dir>/<name>", mode = "0<mode>" }
        SECTION=$(sed -n '/^\[package.metadata.generate-rpm\]/,/^\[/p' "$MANIFEST" \
            | sed -n '/^assets = \[/,/^\]/p')
        EXPECTED_FILES=$(echo "$SECTION" \
            | sed -nE 's#^ *\{ *source = "target/release/[^"]+", *dest = "(/usr/bin/[^"/]+|/usr/lib/instar/[^"/]+)", *mode = "0*([0-7][0-7][0-7])" *\},?$#\1 \2#p')
        ;;
    *)
        echo "Error: no manifest parser for $PKG_FILE" >&2
        exit 1
        ;;
esac
# An asset spelled in a form the parser above does not match (a renaming
# dest, a four-digit mode) would otherwise drop out of the roster
# unchecked, so every line naming an installed path must have parsed.
ASSET_LINES=$(echo "$SECTION" | grep -vE '^[[:space:]]*#' | grep -cE 'usr/(bin|lib/instar)' || true)
PARSED_LINES=$(echo "$EXPECTED_FILES" | grep -c . || true)
if [ "$ASSET_LINES" != "$PARSED_LINES" ]; then
    echo "Error: $MANIFEST names $ASSET_LINES installed path(s) for $PKG_FILE but only $PARSED_LINES parsed; candidates:" >&2
    echo "$SECTION" | grep -vE '^[[:space:]]*#' | grep -E 'usr/(bin|lib/instar)' >&2
    exit 1
fi
if [ -z "$EXPECTED_FILES" ]; then
    echo "Error: no /usr/bin or /usr/lib/instar assets for $PKG_FILE in $MANIFEST" >&2
    exit 1
fi
if ! echo "$EXPECTED_FILES" | grep -qxE '/usr/bin/instar [0-7]{3}'; then
    echo "Error: $MANIFEST does not install /usr/bin/instar for $PKG_FILE" >&2
    exit 1
fi

if ! echo "$EXPECTED_FILES" | grep -qxE '/usr/lib/instar/instar-fetch [0-7]{3}'; then
    echo "Error: $MANIFEST does not install /usr/lib/instar/instar-fetch for $PKG_FILE" >&2
    exit 1
fi

# Every operation binary must be one of them. A .bin that reached
# src/operations/ and not the manifest would otherwise be reported as a
# missing file after a long install, or -- if it is missing from only
# one of the two manifests -- pass on whichever package still ships it.
MISSING_FROM_MANIFEST=""
for b in $EXPECTED_BINS; do
    if ! echo "$EXPECTED_FILES" | cut -d' ' -f1 | grep -Fxq "/usr/lib/instar/$b"; then
        MISSING_FROM_MANIFEST="$MISSING_FROM_MANIFEST $b"
    fi
done
if [ -n "$MISSING_FROM_MANIFEST" ]; then
    echo "Error: not in the packaging manifest for $PKG_FILE:$MISSING_FROM_MANIFEST" >&2
    echo "       add them to src/vmm/Cargo.toml and rebuild the package" >&2
    exit 1
fi

# Generate a tiny qcow2 fixture on the host. 1 MiB is the smallest
# qemu-img will produce; instar info parses the header and reports
# the format, so this is sufficient for a smoke test.
WORKDIR=$(mktemp -d)
trap 'rm -rf "$WORKDIR"' EXIT
qemu-img create -q -f qcow2 "$WORKDIR/fixture.qcow2" 1M

echo "=== Smoke-testing $PKG_FILE on $DISTRO_IMAGE ==="

docker run --rm \
    --device /dev/kvm \
    -v "$PKG_DIR:/pkg:ro" \
    -v "$WORKDIR:/work:ro" \
    "${APT_MOUNT[@]}" \
    "${DNF_MOUNT[@]}" \
    "$DISTRO_IMAGE" \
    bash -c "
        set -euo pipefail

        echo '--- Installing package ---'
        $INSTALL_CMD

        echo ''
        echo '--- Verifying file layout ---'
        # Mode as well as presence: the fetcher is installed 755 and the
        # guest payloads 644, and a file installed with the other one is
        # a packaging regression this test exists to catch.
        MISSING=0
        while read -r f mode; do
            [ -n \"\$f\" ] || continue
            if [ ! -e \"\$f\" ]; then
                echo \"FAIL: missing \$f\"
                MISSING=1
                continue
            fi
            installed=\$(stat -c '%a' \"\$f\")
            if [ \"\$installed\" != \"\$mode\" ]; then
                echo \"FAIL: \$f installed \$installed, packaged \$mode\"
                MISSING=1
            else
                echo \"OK: \$f \$installed\"
            fi
        done <<'ROSTER'
$EXPECTED_FILES
ROSTER
        if [ \"\$MISSING\" -ne 0 ]; then
            echo 'FAIL: packaged file layout does not match the manifest'
            exit 1
        fi
        test -x /usr/bin/instar

        echo ''
        echo '--- instar --help ---'
        instar --help >/dev/null

        echo ''
        echo '--- instar info /work/fixture.qcow2 ---'
        # Exercises the full resolver -> KVM path. The binary is at
        # /usr/bin/instar so current_exe().parent() is /usr/bin/, which
        # has no core.bin; the resolver must fall back to
        # /usr/lib/instar/ for this command to work.
        instar info /work/fixture.qcow2

        echo ''
        echo '--- instar create -f qcow2 /tmp/created.qcow2 1M ---'
        # A post-v0.2 subcommand with its own guest binary
        # (create.bin), exercising a KVM write path from the
        # installed package.
        instar create -f qcow2 /tmp/created.qcow2 1M

        echo ''
        echo '--- instar map /tmp/created.qcow2 ---'
        # A second post-v0.2 guest binary (map.bin), reading back the
        # image created above.
        instar map /tmp/created.qcow2
    "

echo ''
echo "PASS: $PKG_FILE installs and runs on $DISTRO_IMAGE"
