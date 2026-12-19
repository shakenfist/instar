#!/usr/bin/env bash
#
# Collect the failure lines from a pull request's already-failed CI runs.
#
# test-drift-fix.yml runs this before it starts: a pull request whose
# tests pass on this runner but failed in its own CI is an intermittent
# failure worth fixing, and the logs are the only record of it.
#
# The fetch and the filter are separate so that a log that could not be
# read is distinguishable from a log with nothing in it: both would
# otherwise contribute no lines, and "no lines" reads as "no prior
# failures". Three states, not two:
#
#   has_prior_failures=true   failure lines were found
#   has_prior_failures=false  the head has no failed check run, or every
#                             log was read and held nothing
#   prior_failures_unknown    the head has failed check runs, no failure
#                             line was found, and at least one log could
#                             not be read
#
# The counts are written to the output file in GitHub Actions'
# key=value form, and also printed, so the step log says which state it
# reached and on what evidence.
#
# Usage: collect-prior-ci-failures.sh REPO PR_NUMBER FAILURE_FILE OUTPUT_FILE
#
# Needs gh (authenticated through GH_TOKEN) and jq.

set -euo pipefail

if [ "$#" -ne 4 ]; then
    printf 'usage: %s REPO PR_NUMBER FAILURE_FILE OUTPUT_FILE\n' \
        "$(basename "$0")" >&2
    exit 2
fi

REPO="$1"
PR_NUMBER="$2"
FAILURE_FILE="$3"
OUTPUT_FILE="$4"

# The patterns a test failure leaves in a job log. Kept here rather than
# in the workflow so the tests below drive the same list CI does.
# The wide list is what the prompt is given. Only the narrow one decides
# whether a run counts as having failed: the totals block of a passing
# stestr run says "Passed: N" and "Failed 0 test", which are context for
# a failure and not evidence of one. A bare "Error:" is only in the wide list: every failed
# Actions job ends "Error: Process completed with exit code 1", whatever failed.
FAILURE_PATTERN='FAILED|Traceback|MismatchError|AssertionError|Error:|Failed [0-9]+ test|Passed:|make:.*Error'
FAILURE_MARKER='FAILED|Traceback|MismatchError|AssertionError|make:.*Error'
# Lines one check run may add to the prompt.
MAX_LINES_PER_RUN=200

emit() {
    printf '%s\n' "$1" >> "${OUTPUT_FILE}"
    printf 'collect-prior-ci-failures: %s\n' "$1"
}

: > "${FAILURE_FILE}"

HEAD_SHA="$(gh api "repos/${REPO}/pulls/${PR_NUMBER}" --jq '.head.sha')"
printf 'Pull request #%s head is %s\n' "${PR_NUMBER}" "${HEAD_SHA}"

# Only GitHub Actions jobs have a log at actions/jobs/ID/logs; a failed
# check run from another app would 404 and read as an unreadable log.
# A failure that belongs to another app is therefore out of scope, not
# unknown: it is not counted, and a PR whose only failure is one reads clean.
# For a GitHub Actions check run the check-run id is the job id (the
# trailing component of its details_url), so .id is what the log
# endpoint wants.
# Paginated: a head has more check runs than one page of 30, and a
# failure on a later page that is never fetched reads as no failure.
FAILED_RUNS="$(gh api --paginate "repos/${REPO}/commits/${HEAD_SHA}/check-runs?per_page=100" \
    --jq '.check_runs[] | select(.conclusion == "failure" and .app.slug == "github-actions") | {name, id}' \
    | jq -s '.')"

RUN_IDS="$(printf '%s' "${FAILED_RUNS}" | jq -r '.[].id')"
RUN_COUNT=0
if [ -n "${RUN_IDS}" ]; then
    RUN_COUNT="$(printf '%s\n' "${RUN_IDS}" | wc -l | tr -d ' ')"
fi
printf 'Failed check runs on that commit: %s\n' "${RUN_COUNT}"

# A head with nothing failed is a real answer, and the only one that can
# be given without reading a log.
if [ "${RUN_COUNT}" -eq 0 ]; then
    emit 'failed_check_runs=0'
    emit 'log_fetch_failures=0'
    emit 'prior_failures_unknown=false'
    emit 'has_prior_failures=false'
    exit 0
fi

FETCH_FAILURES=0
MATCHED=0

while read -r RUN_ID; do
    [ -n "${RUN_ID}" ] || continue
    RUN_NAME="$(printf '%s' "${FAILED_RUNS}" \
        | jq -r --argjson id "${RUN_ID}" '.[] | select(.id == $id) | .name')"

    # The fetch and the filter are separated deliberately. Piping one
    # into the other is what hid the fetch's exit status, and with it
    # the difference this script exists to report.
    LOG="$(mktemp)"
    if ! gh api "repos/${REPO}/actions/jobs/${RUN_ID}/logs" > "${LOG}" 2>/dev/null </dev/null; then
        FETCH_FAILURES=$((FETCH_FAILURES + 1))
        printf 'Could not read the log of check run %s (%s)\n' \
            "${RUN_NAME}" "${RUN_ID}"
        rm -f "${LOG}"
        continue
    fi

    # Only a run that matched the narrow marker is written, so the prompt
    # holds no section for a log that read clean.
    if grep -qE "${FAILURE_MARKER}" "${LOG}"; then
        MATCHED=$((MATCHED + 1))
        printf '=== Failures from check run: %s (%s) ===\n' \
            "${RUN_NAME}" "${RUN_ID}" >> "${FAILURE_FILE}"
        grep -E "${FAILURE_PATTERN}" "${LOG}" | head -n "${MAX_LINES_PER_RUN}" >> "${FAILURE_FILE}" || true
        printf '\n' >> "${FAILURE_FILE}"
    fi
    rm -f "${LOG}"
done <<< "${RUN_IDS}"

emit "failed_check_runs=${RUN_COUNT}"
emit "log_fetch_failures=${FETCH_FAILURES}"

# Nothing found while some log was unreadable is not an all-clear: the
# unread log may hold the failure.
if [ "${FETCH_FAILURES}" -gt 0 ] && [ "${MATCHED}" -eq 0 ]; then
    emit 'prior_failures_unknown=true'
    emit 'has_prior_failures=false'
    printf 'Found no failure lines, and %s of the %s failed check runs could\n' \
        "${FETCH_FAILURES}" "${RUN_COUNT}" >&2
    printf 'not be read, so whether this pull request has prior CI failures\n' >&2
    printf 'is unknown.\n' >&2
    exit 0
fi

emit 'prior_failures_unknown=false'
if [ "${MATCHED}" -gt 0 ]; then
    emit 'has_prior_failures=true'
else
    emit 'has_prior_failures=false'
fi
