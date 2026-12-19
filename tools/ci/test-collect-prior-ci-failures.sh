#!/usr/bin/env bash
#
# Tests for tools/ci/collect-prior-ci-failures.sh.
#
# The collector runs only on the pull-request path of test-drift-fix.yml,
# against a pull request that has already failed CI, so nothing else
# executes it. Its whole subject is a distinction that cannot be seen by
# reading the output -- a log that held no failure lines and a log that
# could not be read produce the same empty file -- so each state is
# driven here and checked by the key=value pairs it writes.
#
# The GitHub API is stubbed: a `gh` on PATH ahead of the real one answers
# from fixtures this script writes, and can be told to fail the log
# fetch for some check runs or all of them. Nothing reaches the network.
#
# Needs bash, coreutils and jq.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
COLLECTOR="${REPO_ROOT}/tools/ci/collect-prior-ci-failures.sh"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

FAILURES=0

start() { echo "--- $1"; }
ok() { echo "    ok: $1"; }
fail() { echo "    FAIL: $1" >&2; FAILURES=$((FAILURES + 1)); }

mkdir -p "${WORK}/bin"
cat > "${WORK}/bin/gh" <<'STUB'
#!/usr/bin/env bash
# Answers the three calls the collector makes, from files the test
# wrote. STUB_UNREADABLE lists the check-run ids whose log fetch fails,
# or holds "all".
set -euo pipefail
args="$*"
case "${args}" in
    *pulls/*)
        printf 'deadbeefcafe\n'
        ;;
    *check-runs*)
        # Real gh applies --jq and, with --paginate, prints one object
        # per line; the fixtures hold the array those objects came from.
        case "${args}" in
            *--paginate*) ;;
            *) echo 'stub gh: check-runs read without --paginate' >&2; exit 65 ;;
        esac
        jq -c '.[]' "${STUB_RUNS}"
        ;;
    *logs)
        run_id="${args%/logs}"
        run_id="${run_id##*/}"
        if [ "${STUB_UNREADABLE:-}" = 'all' ]; then
            echo 'gh: HTTP 404' >&2
            exit 1
        fi
        for unreadable in ${STUB_UNREADABLE:-}; do
            if [ "${unreadable}" = "${run_id}" ]; then
                echo 'gh: HTTP 404' >&2
                exit 1
            fi
        done
        cat "${STUB_LOGS}/${run_id}"
        ;;
    *)
        echo "stub gh: unexpected call: $*" >&2
        exit 64
        ;;
esac
STUB
chmod +x "${WORK}/bin/gh"

mkdir -p "${WORK}/logs"
cat > "${WORK}/runs.json" <<'JSON'
[{"name": "integration-core", "id": 111}, {"name": "integration-convert-qcow2", "id": 222}]
JSON
cat > "${WORK}/runs-none.json" <<'JSON'
[]
JSON
# One log with failures in it, one without. The clean log is a real
# stestr totals block: it matches the wide prompt pattern ("Passed:")
# and must still not read as a failure, nor must the Actions epilogue
# every failed job ends with.
cat > "${WORK}/logs/111" <<'LOG'
2026-12-18T00:00:00.0000000Z ======================================================================
2026-12-18T00:00:00.0000000Z FAILED: tests.test_convert.TestConvert.test_qcow2_to_raw
2026-12-18T00:00:00.0000000Z MismatchError: !=
LOG
cat > "${WORK}/logs/clean" <<'LOG'
2026-12-18T00:00:00.0000000Z Ran: 1422 tests in 300.0000 sec.
2026-12-18T00:00:00.0000000Z  - Passed: 1422
2026-12-18T00:00:00.0000000Z  - Failed: 0
2026-12-18T00:00:00.0000000Z ##[error]Process completed with exit code 1.
2026-12-18T00:00:00.0000000Z Error: Process completed with exit code 1.
LOG
cp "${WORK}/logs/clean" "${WORK}/logs/222"

run_collector() {
    local output="$1"
    shift
    : > "${output}"
    env PATH="${WORK}/bin:${PATH}" \
        STUB_RUNS="${WORK}/runs.json" \
        STUB_LOGS="${WORK}/logs" \
        "$@" \
        "${COLLECTOR}" shakenfist/instar 1234 \
        "${WORK}/failures.txt" "${output}"
}

value() {
    sed -n "s/^$2=//p" "$1"
}

start 'failure lines in a readable log are reported'
if run_collector "${WORK}/out-found.txt" STUB_UNREADABLE= >/dev/null; then
    if [ "$(value "${WORK}/out-found.txt" has_prior_failures)" = 'true' ] \
        && [ "$(value "${WORK}/out-found.txt" prior_failures_unknown)" = 'false' ] \
        && [ "$(value "${WORK}/out-found.txt" log_fetch_failures)" = '0' ]; then
        ok 'reported prior failures'
    else
        fail "wrong state: $(tr '\n' ' ' < "${WORK}/out-found.txt")"
    fi
else
    fail 'collector exited non-zero on readable logs'
fi

start 'the failure file carries the lines the prompt needs'
if grep -q 'test_qcow2_to_raw' "${WORK}/failures.txt" \
    && grep -q 'integration-core' "${WORK}/failures.txt"; then
    ok 'failure file names the test and the check run'
else
    fail 'failure file is missing the failure lines'
fi

start 'clean logs are reported as no prior failures'
cp "${WORK}/logs/clean" "${WORK}/logs/111"
if run_collector "${WORK}/out-clean.txt" STUB_UNREADABLE= >/dev/null; then
    if [ "$(value "${WORK}/out-clean.txt" has_prior_failures)" = 'false' ] \
        && [ "$(value "${WORK}/out-clean.txt" prior_failures_unknown)" = 'false' ]; then
        ok 'reported no prior failures, and knew it'
    else
        fail "wrong state: $(tr '\n' ' ' < "${WORK}/out-clean.txt")"
    fi
else
    fail 'collector exited non-zero on clean logs'
fi

start 'every log unreadable is not an all-clear'
if run_collector "${WORK}/out-unknown.txt" STUB_UNREADABLE=all >/dev/null 2>&1; then
    if [ "$(value "${WORK}/out-unknown.txt" prior_failures_unknown)" = 'true' ] \
        && [ "$(value "${WORK}/out-unknown.txt" log_fetch_failures)" = '2' ]; then
        ok 'reported the state as unknown'
    else
        fail "a total fetch failure read as: $(tr '\n' ' ' < "${WORK}/out-unknown.txt")"
    fi
else
    fail 'collector exited non-zero rather than reporting unknown'
fi

start 'one unreadable log and one clean log is unknown'
cp "${WORK}/logs/clean" "${WORK}/logs/222"
if run_collector "${WORK}/out-mixed.txt" STUB_UNREADABLE=111 >/dev/null 2>&1; then
    if [ "$(value "${WORK}/out-mixed.txt" prior_failures_unknown)" = 'true' ] \
        && [ "$(value "${WORK}/out-mixed.txt" has_prior_failures)" = 'false' ]; then
        ok 'an unread log beside a clean one is not an all-clear'
    else
        fail "wrong state: $(tr '\n' ' ' < "${WORK}/out-mixed.txt")"
    fi
else
    fail 'collector exited non-zero on a mixed read'
fi

start 'one unreadable log of two is not unknown when the other found failures'
cat > "${WORK}/logs/222" <<'LOG'
2026-12-18T00:00:00.0000000Z FAILED: tests.test_map.TestMap.test_vmdk_extents
LOG
if run_collector "${WORK}/out-partial.txt" STUB_UNREADABLE=111 >/dev/null 2>&1; then
    if [ "$(value "${WORK}/out-partial.txt" prior_failures_unknown)" = 'false' ] \
        && [ "$(value "${WORK}/out-partial.txt" has_prior_failures)" = 'true' ] \
        && [ "$(value "${WORK}/out-partial.txt" log_fetch_failures)" = '1' ]; then
        ok 'read what it could and said how much it could not'
    else
        fail "wrong state: $(tr '\n' ' ' < "${WORK}/out-partial.txt")"
    fi
else
    fail 'collector exited non-zero on a partial read'
fi

start 'a head with no failed check run needs no log'
: > "${WORK}/out-noruns.txt"
if env PATH="${WORK}/bin:${PATH}" \
    STUB_RUNS="${WORK}/runs-none.json" \
    STUB_LOGS="${WORK}/logs" \
    STUB_UNREADABLE=all \
    "${COLLECTOR}" shakenfist/instar 1234 \
    "${WORK}/failures.txt" "${WORK}/out-noruns.txt" >/dev/null; then
    if [ "$(value "${WORK}/out-noruns.txt" has_prior_failures)" = 'false' ] \
        && [ "$(value "${WORK}/out-noruns.txt" prior_failures_unknown)" = 'false' ] \
        && [ "$(value "${WORK}/out-noruns.txt" failed_check_runs)" = '0' ]; then
        ok 'answered without reading a log'
    else
        fail "wrong state: $(tr '\n' ' ' < "${WORK}/out-noruns.txt")"
    fi
else
    fail 'collector exited non-zero on a head with no failed check runs'
fi

echo
if [ "${FAILURES}" -ne 0 ]; then
    echo "${FAILURES} test(s) failed" >&2
    exit 1
fi
echo 'all tests passed'
