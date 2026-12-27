#!/bin/bash
# Capture the exact `qemu-img --version` string every matrix-CI distro
# ships in its stock package. This is the empirical input to qemu
# output-profile selection (docs/output-formats.md): instar's output
# profile is chosen from the detected qemu-img major.minor.patch, so we
# must know each distro's real version string (including distro
# suffixes and the epoch form) rather than assume it.
#
# Usage: tools/probe-qemu-versions.sh
#
# Requires:
#   - docker on the host (pulls the distro base images if not cached)
#
# For each distro it installs the qemu-img-providing package with the
# native package manager and prints one line:
#   <distro-image><TAB><raw qemu-img --version first line>
# so the output is a paste-ready table for bucketing distros by the
# qemu version profile they select.
#
# The distro lists mirror tools/verify-glibc-floor.sh; override them for a
# narrower run (an empty list skips that arm), e.g.:
#   DEB_DISTROS="debian:12" RPM_DISTROS="rockylinux:9" \
#       tools/probe-qemu-versions.sh

set -uo pipefail

# apt ships qemu-img inside qemu-utils; dnf ships it as qemu-img.
# Rocky 10 is not published in the Docker Official `rockylinux` library
# (which stops at 9); use the maintained `rockylinux/rockylinux` org repo.
DEB_DISTROS="${DEB_DISTROS-debian:12 debian:13 ubuntu:22.04 ubuntu:24.04}"
RPM_DISTROS="${RPM_DISTROS-fedora:latest rockylinux:9 rockylinux/rockylinux:10}"

REPO_ROOT=$(realpath "$(dirname "$0")/..")
APT_MOUNT=()
APT_CONTAINER=''
if [ -n "$DEB_DISTROS" ]; then
    # shellcheck source=tools/ci/apt-wrapper.sh
    . "${REPO_ROOT}/tools/ci/apt-wrapper.sh"
fi
DNF_MOUNT=()
DNF_CONTAINER=''
if [ -n "$RPM_DISTROS" ]; then
    # shellcheck source=tools/ci/dnf-wrapper.sh
    . "${REPO_ROOT}/tools/ci/dnf-wrapper.sh"
fi

RESULTS=""
FAILED=""

probe_one() {
    local distro="$1"
    local install_cmd="$2"
    echo "### probing $distro ..." >&2
    local out
    # The install is grouped before it is redirected because every
    # install_cmd below is an `||` or `&&` list, and a redirection on a
    # list binds to its last command alone -- leaving the first arm
    # writing to the container's stdout, which is what `out` captures
    # and the version table is built from. The dnf wrapper merges dnf's
    # stderr into its stdout so that it can match on it, so an unredirected
    # arm now puts dnf's errors in the table rather than on the stderr this
    # discards.
    if out=$(docker run --rm \
            "${APT_MOUNT[@]}" \
            "${DNF_MOUNT[@]}" \
            "$distro" bash -c "
            set -e
            { $install_cmd; } >/dev/null 2>&1
            qemu-img --version | head -1
        " 2>/dev/null); then
        RESULTS="${RESULTS}${distro}"$'\t'"${out}"$'\n'
    else
        FAILED="$FAILED $distro"
        RESULTS="${RESULTS}${distro}"$'\t'"<probe failed>"$'\n'
    fi
}

for distro in $DEB_DISTROS; do
    # Through the apt wrapper, if any, for the reason the rpm arm has
    # one: a mirror mid-push should read as a slow probe rather than
    # a distro whose qemu-img version this table then records as
    # unknown.
    probe_one "$distro" "$APT_CONTAINER update -qq && $APT_CONTAINER install -y -qq qemu-utils"
done
for distro in $RPM_DISTROS; do
    # EL renamed/split the qemu-img package across releases (qemu-img on
    # EL9, provided by qemu-kvm-tools on some EL10 spins). Install by the
    # binary it provides so the probe is package-name agnostic.
    # Through the dnf wrapper, if any, so that a mirror mid-rotation reads
    # as a slow probe rather than an unsupported distro. The fallback arm gets
    # a short deadline of its own: the retrying is worth paying once per
    # install, not once per arm, and by the time the second arm runs the
    # first has already spent five minutes establishing that the mirrors are
    # unwell.
    probe_one "$distro" "$DNF_CONTAINER install -y -q qemu-img || \
        DNF_RETRY_TIMEOUT=60 $DNF_CONTAINER install -y -q /usr/bin/qemu-img"
done

echo ""
echo "============================================================"
echo "matrix distro qemu-img versions"
echo "============================================================"
printf '%s' "$RESULTS"

if [ -n "$FAILED" ]; then
    echo ""
    echo "WARNING: probe failed on:$FAILED" >&2
    exit 1
fi
