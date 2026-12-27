#!/usr/bin/env bash
#
# Tests for tools/ci/dnf-wrapper.sh, for the reason test-apt-wrapper.sh
# gives: a shim that stopped failing under Actions without its wrapper would
# pass every run until a mirror broke.
#
# Pure bash: no dnf, no docker, no network.
set -uo pipefail

SHIM="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/dnf-wrapper.sh"
failures=0

# check NAME WANTED [VARIABLE=VALUE...]: what the shim chose with only those
# variables set, or its exit status and message.
check() {
    local name="$1" want="$2" got rc
    shift 2
    # No -u: an unset variable would exit 1 too, and hide a shim that did not.
    # shellcheck disable=SC2016  # expanded by the inner bash
    got="$(env -i "$@" bash -c '. "$1"
        echo "${DNF_MOUNT[*]}|${#DNF_MOUNT[@]}|${DNF_CONTAINER}"' _ "${SHIM}" 2>&1)"
    rc=$?
    if [ "${rc}" -ne 0 ]; then
        case "${got}" in
            *'DNF_SH is not set'*) got="exit ${rc}: DNF_SH is not set" ;;
            *) got="exit ${rc}: ${got}" ;;
        esac
    fi
    if [ "${got}" != "${want}" ]; then
        echo "FAIL: ${name}: wanted '${want}', got '${got}'" >&2
        failures=$((failures + 1))
    fi
}

check 'with DNF_SH' '-v /x/dnf.sh:/dnf.sh:ro|2|/dnf.sh' DNF_SH=/x/dnf.sh
check 'with DNF_SH under Actions' '-v /x/dnf.sh:/dnf.sh:ro|2|/dnf.sh' DNF_SH=/x/dnf.sh GITHUB_ACTIONS=true
check 'Actions without DNF_SH' 'exit 1: DNF_SH is not set' GITHUB_ACTIONS=true
check 'Actions with an empty DNF_SH' 'exit 1: DNF_SH is not set' DNF_SH= GITHUB_ACTIONS=true
check 'by hand' '|0|dnf'

if [ "${failures}" -ne 0 ]; then
    echo "${failures} failure(s)" >&2
    exit 1
fi
echo 'dnf-wrapper: all branches ok'
