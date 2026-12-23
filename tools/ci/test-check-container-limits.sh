#!/usr/bin/env bash
#
# Tests for tools/ci/check-container-limits.sh.
#
# The guard's whole value is that it fails, so each way the cap can be
# lost is rendered into a throwaway Makefile and the guard is required
# to notice. The real Makefile must pass.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CHECK="${REPO_ROOT}/tools/ci/check-container-limits.sh"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

FAILURES=0

start() { echo "--- $1"; }
ok() { echo "    ok: $1"; }
fail() { echo "    FAIL: $1" >&2; FAILURES=$((FAILURES + 1)); }

# A Makefile whose two targets run docker with `$1` as the limit flags.
# The flags sit on the fifth continuation line, past any fixed window.
fixture() {
    local flags="$1"
    mkdir -p "${WORK}/root"
    {
        for target in test-rust test-rust-one; do
            printf '%s:\n\tdocker run --rm \\\n\t\t-u 1000 \\\n\t\t-e A=b \\\n\t\t-e C=d \\\n\t\t%s \\\n\t\timage cargo test\n' \
                "${target}" "${flags}"
        done
    } > "${WORK}/root/Makefile"
}

# expect <name> <status> <stderr fragment> <flags>
expect() {
    local name="$1" want="$2" fragment="$3" flags="$4" err status
    start "${name}"
    fixture "${flags}"
    err="$(CHECK_LIMITS_ROOT="${WORK}/root" "${CHECK}" 2>&1 >/dev/null)"
    status=$?
    if [ "${status}" -ne "${want}" ]; then
        fail "exit ${status}, wanted ${want}: ${err}"
    elif [ -n "${fragment}" ] && ! grep -qF -- "${fragment}" <<< "${err}"; then
        fail "stderr does not mention '${fragment}': ${err}"
    else
        ok "exit ${status}"
    fi
}

start 'the real Makefile passes'
if "${CHECK}" >/dev/null 2>&1; then ok 'passes'; else fail 'the real Makefile fails the guard'; fi

expect 'a fully capped run passes' 0 '' '--memory=1g --memory-swap=1g --pids-limit=4'
expect 'no --memory fails' 1 'no --memory' '--pids-limit=4'
expect '--memory without --memory-swap fails' 1 'without --memory-swap' '--memory=1g --pids-limit=4'
expect 'unequal swap fails' 1 'have to be equal' '--memory=1g --memory-swap=2g --pids-limit=4'
expect 'no --pids-limit fails' 1 'no --pids-limit' '--memory=1g --memory-swap=1g'

start 'a Makefile with no docker run is an error'
printf 'test-rust:\n\techo hi\ntest-rust-one:\n\techo hi\n' > "${WORK}/root/Makefile"
if CHECK_LIMITS_ROOT="${WORK}/root" "${CHECK}" >/dev/null 2>&1; then
    fail 'passed with no docker run'
else
    ok 'fails'
fi

if [ "${FAILURES}" -ne 0 ]; then
    echo "${FAILURES} case(s) failed" >&2
    exit 1
fi
echo 'all cases passed'
