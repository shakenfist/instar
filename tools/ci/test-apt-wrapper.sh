#!/usr/bin/env bash
#
# Tests for tools/ci/apt-wrapper.sh, which is sourced and so is run here in
# subshells with a controlled environment.
#
# The branch worth a test is the one that fails under Actions without
# APT_GET_SH: a shim that stopped failing there would pass every run, and
# the lost retries would be found at the next held lock.
#
# Pure bash: no apt, no sudo, no network.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SHIM="${REPO_ROOT}/tools/ci/apt-wrapper.sh"
failures=0

check() {
    local name="$1" want="$2" got="$3"
    if [ "${want}" != "${got}" ]; then
        echo "FAIL: ${name}: wanted '${want}', got '${got}'" >&2
        failures=$((failures + 1))
    fi
}

# Wrapper path given: used on the host, mounted into the container, and the
# container runs it as root with no sudo.
got="$(env -i APT_GET_SH=/x/apt-get.sh bash -c \
    "source '${SHIM}'; echo \"\${APT_HOST[*]}|\${APT_MOUNT[*]}|\${APT_CONTAINER}\"")"
check 'with APT_GET_SH' '/x/apt-get.sh|-v /x/apt-get.sh:/apt-get.sh:ro|/apt-get.sh' "${got}"

# Under Actions with no path: an error, and nothing after the source runs.
out="$(env -i GITHUB_ACTIONS=true bash -c "source '${SHIM}'; echo survived" 2>&1)"
rc=$?
check 'Actions without APT_GET_SH: status' 1 "${rc}"
case "${out}" in
    *'APT_GET_SH is not set'*) ;;
    *) check 'Actions without APT_GET_SH: message' 'names APT_GET_SH' "${out}" ;;
esac
case "${out}" in
    *survived*) check 'Actions without APT_GET_SH: stops' 'no further output' "${out}" ;;
esac

# By hand: plain sudo apt-get on the host, nothing mounted, and a container
# gets plain apt-get.
got="$(env -i bash -c \
    "source '${SHIM}'; echo \"\${APT_HOST[*]}|\${#APT_MOUNT[@]}|\${APT_CONTAINER}\"")"
check 'by hand' 'sudo apt-get|0|apt-get' "${got}"

if [ "${failures}" -ne 0 ]; then
    echo "${failures} failure(s)" >&2
    exit 1
fi
echo 'apt-wrapper: all branches ok'
