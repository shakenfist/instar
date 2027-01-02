#!/bin/bash
# Smoke-test the instar PyPI wheel by installing it in a fresh container
# and exercising the binary against /dev/kvm.
#
# Usage: tools/test-wheel-install.sh <wheel> <python-image>
# Example:
#   tools/test-wheel-install.sh src/target/wheels/instar-*.whl python:3.13-slim
#
# Requires docker, /dev/kvm reachable from it, and qemu-utils on the host.
#
# This is tools/test-package-install.sh for the third packaging format,
# against the same roster, and it is the only test of the layout the wheel
# installs into: the packages put the payloads at /usr/lib/instar, which the
# resolver looks for by name, while the wheel puts them under the prefix it
# was installed into. See "Running against an installed
# package (distro matrix)" in docs/testing/running.md.

set -euo pipefail

if [ $# -ne 2 ]; then
    echo "Usage: $0 <wheel> <python-image>" >&2
    exit 2
fi

WHEEL_PATH="$1"
PYTHON_IMAGE="$2"

if [ ! -f "$WHEEL_PATH" ]; then
    echo "Error: wheel not found: $WHEEL_PATH" >&2
    echo "       run 'make wheel' first" >&2
    exit 1
fi

WHEEL_PATH=$(realpath "$WHEEL_PATH")
WHEEL_DIR=$(dirname "$WHEEL_PATH")
WHEEL_FILE=$(basename "$WHEEL_PATH")
REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)

# The same roster the packages are checked against, rerooted: /usr/bin and
# /usr/lib/instar become <prefix>/bin and <prefix>/lib/instar. Deriving it
# rather than listing it is what keeps the three formats shipping one set of
# files.
PREFIX=/opt/instar-venv
EXPECTED_FILES=$("$REPO_ROOT/tools/ci/package-manifest-assets.sh" deb \
    | sed -e "s#^/usr/bin/#$PREFIX/bin/#" -e "s#^/usr/lib/instar/#$PREFIX/lib/instar/#")

# Generate a tiny qcow2 fixture on the host, as the package smoke test does.
WORKDIR=$(mktemp -d)
trap 'rm -rf "$WORKDIR"' EXIT
qemu-img create -q -f qcow2 "$WORKDIR/fixture.qcow2" 1M

echo "=== Smoke-testing $WHEEL_FILE on $PYTHON_IMAGE ==="

docker run --rm \
    --device /dev/kvm \
    -v "$WHEEL_DIR:/wheel:ro" \
    -v "$WORKDIR:/work:ro" \
    -e "PREFIX=$PREFIX" \
    -e "WHEEL_FILE=$WHEEL_FILE" \
    "$PYTHON_IMAGE" \
    bash -c "
        set -euo pipefail

        echo '--- Installing the wheel ---'
        # A virtual environment, as pipx installs into one. pip refuses a
        # wheel whose platform tag this interpreter does not support, so
        # this also checks the tag is installable at all.
        python3 -m venv \"\$PREFIX\"
        \"\$PREFIX/bin/pip\" install --no-index --no-cache-dir \
            \"/wheel/\$WHEEL_FILE\"

        echo ''
        echo '--- Verifying file layout ---'
        # The execute bit rather than the mode. A wheel carries one bit per
        # file, not a mode: pip installs an entry marked executable as
        # 0o777 & ~umask | 0o111 and every other entry as 0o666 & ~umask,
        # so the manifest's 755 and 644 arrive exactly only when the umask
        # is 022. The bit is the part the format can promise, and it is the
        # part that matters -- a guest payload is data the VMM reads, and
        # the fetcher is a process it spawns.
        BAD=0
        while read -r f mode; do
            [ -n \"\$f\" ] || continue
            if [ ! -e \"\$f\" ]; then
                echo \"FAIL: missing \$f\"
                BAD=1
                continue
            fi
            installed=\$(stat -c '%a' \"\$f\")
            case \"\$mode\" in
                755) want=executable ;;
                644) want=data ;;
                *)
                    echo \"FAIL: \$f is packaged \$mode, which this test does not know\"
                    BAD=1
                    continue
                    ;;
            esac
            if [ -x \"\$f\" ]; then got=executable; else got=data; fi
            if [ \"\$want\" != \"\$got\" ]; then
                echo \"FAIL: \$f is \$got (\$installed), packaged \$mode so it must be \$want\"
                BAD=1
            else
                echo \"OK: \$f \$installed (\$got)\"
            fi
        done <<'ROSTER'
$EXPECTED_FILES
ROSTER
        if [ \"\$BAD\" -ne 0 ]; then
            echo 'FAIL: installed file layout does not match the manifest'
            exit 1
        fi

        echo ''
        echo '--- Only instar is on PATH ---'
        # Everything the venv had before the wheel is a Python tool
        # (python*, pip*, activate*); instar must be the only addition.
        STRAYS=\$(find \"\$PREFIX/bin\" -mindepth 1 -printf '%f\\n' \
            | grep -vE '^(instar|python[0-9.]*|pip[0-9.]*|activate.*|Activate.ps1)\$' || true)
        if [ -n \"\$STRAYS\" ]; then
            echo \"FAIL: the wheel put more than instar on PATH:\"
            echo \"\$STRAYS\"
            exit 1
        fi
        echo 'OK: instar is the only command installed'

        echo ''
        echo '--- Nothing is at /usr/lib/instar ---'
        # Otherwise the operations below would prove nothing about the
        # prefix candidate: the system candidate could be serving them.
        if [ -e /usr/lib/instar ]; then
            echo 'FAIL: /usr/lib/instar exists, so this image cannot test the prefix layout'
            exit 1
        fi
        echo 'OK: the prefix libdir is the only one'

        echo ''
        echo '--- instar --help ---'
        \"\$PREFIX/bin/instar\" --help >/dev/null

        echo ''
        echo '--- instar info /work/fixture.qcow2 ---'
        \"\$PREFIX/bin/instar\" info /work/fixture.qcow2

        echo ''
        echo '--- instar create -f qcow2 /tmp/created.qcow2 1M ---'
        \"\$PREFIX/bin/instar\" create -f qcow2 /tmp/created.qcow2 1M

        echo ''
        echo '--- instar map /tmp/created.qcow2, through a pipx-style symlink ---'
        mkdir -p /root/.local/bin
        ln -s \"\$PREFIX/bin/instar\" /root/.local/bin/instar
        /root/.local/bin/instar map /tmp/created.qcow2
    "

echo ''
echo "PASS: $WHEEL_FILE installs and runs on $PYTHON_IMAGE"
