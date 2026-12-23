#!/usr/bin/env bash
#
# Tests for tools/ci/apt-get.sh, run against a fake apt-get, and the
# guard that every apt-get in tools/ and the workflows goes through it.
#
# The wrapper only does anything when a runner's own apt job holds a
# lock, or a distro mirror is part way through publishing -- neither of
# which a CI run arranges on purpose. A retry loop that had stopped
# retrying, or that retried every failure, would pass every ordinary run
# and be discovered on the next unlucky boot or mirror push.
#
# Pure bash: no sudo, no apt, no network. APT_LISTS_PARTIAL points the
# discard at a temporary directory, so these tests cannot touch the
# machine's own apt state.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="${REPO_ROOT}/tools/ci/apt-get.sh"
WORK="$(mktemp -d)"
trap 'rm -rf -- "${WORK}"' EXIT

# The fake takes one outcome per call from a queue, falling back to
# FAKE_DEFAULT once the queue is empty, and appends its arguments to
# calls.txt. A queue rather than a failure count because the wrapper
# calls apt-get itself to recover, and a test has to be able to say what
# each call -- its own and the recovery's -- answers.
FAKE="${WORK}/fake-apt-get"
cat >"${FAKE}" <<'EOF'
#!/usr/bin/env bash
echo "$*" >>"${FAKE_DIR}/calls.txt"
outcome="$(sed -n 1p "${FAKE_DIR}/outcomes.txt")"
sed -i 1d "${FAKE_DIR}/outcomes.txt" 2>/dev/null
[ -n "${outcome}" ] || outcome="${FAKE_DEFAULT}"
case "${outcome}" in
    lock)
        echo 'E: Could not get lock /var/lib/apt/lists/lock. It is held by process 1 (apt-get)' >&2
        exit 100 ;;
    mirror)
        echo 'E: Failed to fetch http://deb.debian.org/debian/dists/trixie/InRelease  Hash Sum mismatch' >&2
        echo 'E: Some index files failed to download.' >&2
        exit 100 ;;
    unreachable)
        echo 'E: Failed to fetch http://deb.debian.org/debian/pool/main/j/jq_1.7.1-3_amd64.deb  Unable to connect to deb.debian.org:80:' >&2
        exit 100 ;;
    ok) echo 'fake apt-get: done'; exit 0 ;;
    *) echo 'E: Unable to locate package nonesuch' >&2; exit "${outcome}" ;;
esac
EOF
chmod +x "${FAKE}"

FAILURES=0

fail() {
    # "FAIL: <case>", the shape the rest of tools/ci's test scripts use
    # and the one $HOME/bin/mutation-check reads a failing case from.
    printf 'FAIL: %s\n' "$1" >&2
    FAILURES=$((FAILURES + 1))
}

run() {
    # run OUTCOMES DEFAULT TIMEOUT ARGS... -- sets STATUS, CALLS, OUTPUT
    # OUTCOMES is whitespace-separated, one per call to the fake.
    # The outer timeout turns a wrapper that never gives up into a
    # failed assertion (exit 124) rather than a hung CI step.
    local outcomes="$1" default="$2" timeout="$3"
    shift 3
    rm -f "${WORK}/calls.txt"
    touch "${WORK}/calls.txt"
    # An array rather than an unquoted expansion: the split is
    # deliberate, one outcome per call, and an empty list writes an
    # empty queue so the fake falls straight through to FAKE_DEFAULT.
    local outcome_list
    read -ra outcome_list <<<"${outcomes}"
    : >"${WORK}/outcomes.txt"
    [ "${#outcome_list[@]}" -eq 0 ] \
        || printf '%s\n' "${outcome_list[@]}" >"${WORK}/outcomes.txt"
    rm -rf "${WORK}/partial"
    mkdir -p "${WORK}/partial"
    OUTPUT="$(FAKE_DIR="${WORK}" FAKE_DEFAULT="${default}" APT_GET="${FAKE}" \
        APT_LOCK_TIMEOUT="${timeout}" APT_LOCK_RETRY_INTERVAL=1 \
        APT_MIRROR_RETRY_INTERVAL=1 APT_LISTS_PARTIAL="${WORK}/partial" \
        timeout 20 "${SCRIPT}" "$@" 2>&1)"
    STATUS=$?
    CALLS=$(wc -l <"${WORK}/calls.txt")
}

# Success first time: one call, the option first, the arguments in order.
run '' ok 300 install -y jq
[ "${STATUS}" -eq 0 ] || fail "success: exit ${STATUS}, wanted 0"
[ "${CALLS}" -eq 1 ] || fail "success: ${CALLS} calls, wanted 1"
[ "$(cat "${WORK}/calls.txt")" = '-o DPkg::Lock::Timeout=300 install -y jq' ] \
    || fail "success: apt-get got '$(cat "${WORK}/calls.txt")'"
[[ "${OUTPUT}" == *'fake apt-get: done'* ]] \
    || fail "success: apt-get's output did not reach the caller"

# A held lock is retried until it is released, and nothing else is run
# in between: a lock failure did nothing, so there is nothing to undo.
run 'lock lock' ok 300 update
[ "${STATUS}" -eq 0 ] || fail "lock released: exit ${STATUS}, wanted 0"
[ "${CALLS}" -eq 3 ] || fail "lock released: ${CALLS} calls, wanted 3"
[ -d "${WORK}/partial" ] \
    || fail 'lock released: the partial downloads were discarded for a lock'

# Any other failure is returned at once, with its own status.
run '' 42 3 install -y nonesuch
[ "${STATUS}" -eq 42 ] || fail "other failure: exit ${STATUS}, wanted 42"
[ "${CALLS}" -eq 1 ] || fail "other failure: ${CALLS} calls, wanted 1 (it was retried)"

# A lock that is never released fails the step once the deadline passes,
# with apt-get's status and a message saying why.
run '' lock 2 update
[ "${STATUS}" -eq 100 ] || fail "wedged lock: exit ${STATUS}, wanted 100"
[ "${CALLS}" -ge 2 ] && [ "${CALLS}" -le 4 ] \
    || fail "wedged lock: ${CALLS} calls, wanted 2-4 inside a 2s deadline"
[[ "${OUTPUT}" == *'still held after 2s'* ]] \
    || fail 'wedged lock: no message naming the deadline'

# The frontend wait shares that one deadline: a retry is offered only
# what is left of it, never the whole timeout again.
first="$(sed -n 1p "${WORK}/calls.txt")"
last="$(sed -n '$p' "${WORK}/calls.txt")"
[ "${first}" = '-o DPkg::Lock::Timeout=2 update' ] \
    || fail "wedged lock: first call got '${first}'"
[ "${last}" != "${first}" ] \
    || fail "wedged lock: the last retry was offered the full timeout again"

# A mirror mid-push is retried, and the partial downloads are discarded
# first so that a half-fetched index cannot be reused. `update` is
# retried as it stands: no second update is inserted before it.
run 'mirror' ok 300 update
[ "${STATUS}" -eq 0 ] || fail "mirror on update: exit ${STATUS}, wanted 0"
[ "${CALLS}" -eq 2 ] || fail "mirror on update: ${CALLS} calls, wanted 2"
[ ! -d "${WORK}/partial" ] \
    || fail 'mirror on update: the partial downloads were not discarded'

# A mirror failure on anything else is retried after an `update`,
# because a rotated payload stays missing while the local index names
# it. The recovery update is the bare command, without the lock option.
run 'unreachable ok' ok 300 install -y -q /pkg/instar.deb
[ "${STATUS}" -eq 0 ] || fail "mirror on install: exit ${STATUS}, wanted 0"
[ "${CALLS}" -eq 3 ] || fail "mirror on install: ${CALLS} calls, wanted 3"
[ "$(sed -n 2p "${WORK}/calls.txt")" = 'update' ] \
    || fail "mirror on install: call 2 was '$(sed -n 2p "${WORK}/calls.txt")', wanted the recovery update"
# The lock option carries what is left of the deadline, not the whole
# timeout, so only the command behind it is asserted here.
[[ "$(sed -n 3p "${WORK}/calls.txt")" == *'install -y -q /pkg/instar.deb' ]] \
    || fail "mirror on install: the retry was '$(sed -n 3p "${WORK}/calls.txt")', not the original command"

# A failed recovery update is not a reason to stop: the retry still runs.
run 'unreachable 1 ok' ok 300 install -y -q /pkg/instar.deb
[ "${STATUS}" -eq 0 ] || fail "failed recovery: exit ${STATUS}, wanted 0"
[ "${CALLS}" -eq 3 ] || fail "failed recovery: ${CALLS} calls, wanted 3"

# A mirror that keeps failing fails the step at the deadline, with
# apt-get's status and a message that does not claim to know the cause.
run '' mirror 2 update
[ "${STATUS}" -eq 100 ] || fail "wedged mirror: exit ${STATUS}, wanted 100"
[ "${CALLS}" -ge 2 ] || fail "wedged mirror: ${CALLS} calls, wanted at least 2"
[[ "${OUTPUT}" == *'still failing after 2s of retries'* ]] \
    || fail 'wedged mirror: no message naming the deadline'
[[ "${OUTPUT}" != *'still held after'* ]] \
    || fail 'wedged mirror: reported as a lock'

# An answer about the package is not a mirror failure, even though
# "Unable to locate package" is what a missing index looks like
# downstream. It is returned at once.
run '' 100 3 install -y nonesuch
[ "${STATUS}" -eq 100 ] || fail "unknown package: exit ${STATUS}, wanted 100"
[ "${CALLS}" -eq 1 ] || fail "unknown package: ${CALLS} calls, wanted 1 (it was retried)"

# Every apt-get that resolves against a distro mirror goes through the
# wrapper, which is a claim about its callers rather than about the
# wrapper -- and the claim the deb arms of the container legs quietly
# broke for as long as the wrapper was only about locks (#955). So it is
# checked here, as tools/ci/test-dnf.sh checks the same thing for dnf: a
# direct apt-get in a script under tools/ or in a workflow fails the
# suite unless its line says why, with a trailing
# "# direct apt-get: <reason>". Comments are skipped, and so are the
# wrapper calling apt-get itself and this file's fake.
direct_apt='(^|[^-./[:alnum:]_])apt-get +(-[^ ]+ +)*(install|update|upgrade|dist-upgrade|full-upgrade|reinstall|remove|purge)( |$)'
while IFS= read -r hit; do
    fail "direct apt-get, not through tools/ci/apt-get.sh: ${hit}"
done < <(cd "${REPO_ROOT}" \
    && grep -nE "${direct_apt}" tools/*.sh tools/*/*.sh .github/workflows/*.yml \
    | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' \
    | grep -v '# direct apt-get: ' \
    | grep -vE '^tools/ci/(test-)?apt-get\.sh:')

if [ "${FAILURES}" -ne 0 ]; then
    echo "apt-get: ${FAILURES} assertion(s) failed" >&2
    exit 1
fi
echo 'apt-get: contract holds'
