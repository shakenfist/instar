#!/usr/bin/env bash
#
# Decide whether a stestr run is a result at all.
#
# A stestr worker that dies mid-stream drops every remaining test in
# that worker, and stestr then prints a totals block for the tests it
# did see and exits 0 if none of them failed. The run looks green and
# ran a fraction of the suite: a 454-of-3253 run exited 0 here once.
# The subunit v2 packet-size limit is one real cause (a test attaching
# more than ~4MB of captured output raises "ValueError: Length too
# long"); a worker that crashes for any other reason shows up as an
# elapsed time of N/A in the summary.
#
# A selection in which every test skipped is the complement: a skip
# reports a result, so it counts towards "Ran", and a run that executed
# nothing satisfies any length floor exactly as a run that executed
# everything.
#
# A third shape is neither: a test stestr never resolved, printed with
# an empty elapsed time and left at "inprogress". A failing `subTest`
# produces it, and the run then reads as a worker crash rather than as
# the assertion failure it is. That one is reported by name here, so
# the diagnosis does not cost a second run (#975).
#
# These checks lived only inside tools/test-package-functional.sh, so
# the single pull-request job that runs every integration test --
# `integration-core` -- was the one job that could not tell a full run
# from a truncated one (#663). They are here so both callers share one
# implementation.
#
# Usage: tools/ci/check-stestr-run.sh OUTPUT_FILE EXPECTED
#
#   OUTPUT_FILE  the captured stdout+stderr of `stestr run`
#   EXPECTED     how many test ids the selection's discovery found: a
#                number, or the word "in-output" to read it from the
#                "selection contains N tests" line the run printed
#                before running. The run must have executed at least
#                that many; load-time cases make a real run longer than
#                the listing, never shorter, so fewer means truncated.
#                Zero is refused in either spelling: a selection that
#                matched nothing clears every floor there is.
#
# EXPECTED used to be optional, and the one caller that could leave it
# off did. `integration-core` ran the four shape guards below with no
# length floor at all -- the one guard the 454-of-3253 run actually
# needed -- while the step above it claimed the run was checked for
# truncation. A floor that can be omitted is a floor that will be, so
# it is now required and there is no mode that silently checks less.
#
# Exits 0 with a one-line summary when the run is trustworthy, 1 when
# it is not, naming which guard refused it, and 2 when it was called
# wrongly (no output file, a non-numeric EXPECTED) -- never a pass.
#
# It expects one run per file, and refuses a file holding two: every
# total it reads is the last one, so a second run would hide whatever
# the first did.
#
# It reads the totals block subunit-trace prints, which is stestr's
# default. A run invoked with --no-subunit-trace prints "Ran N tests"
# with no colon and no worker balance, and is refused here for having
# no totals block rather than passed on a format this cannot read.
set -uo pipefail

OUTPUT_FILE="${1:-}"
EXPECTED="${2:-}"

if [ -z "$OUTPUT_FILE" ] || [ -z "$EXPECTED" ]; then
    echo "usage: $0 OUTPUT_FILE EXPECTED|in-output" >&2
    exit 2
fi
if [ ! -f "$OUTPUT_FILE" ]; then
    echo "Error: no stestr output at $OUTPUT_FILE, so nothing can be" >&2
    echo "checked. Treat it as a failure rather than a pass." >&2
    exit 2
fi
# One run per file. Every number below is read with `tail -n1`, so a
# file holding two runs would be judged entirely on the second and the
# first would pass unexamined -- including a first run that was
# truncated. No caller can produce that today: the three CI steps and
# tools/test-package-functional.sh each tee exactly one `stestr run`
# into a file they truncate. That is why this refuses the shape instead
# of checking both blocks: a guard whose value is that it cannot pass a
# run it did not look at should not quietly look at half a file.
TOTALS_BLOCKS=$(grep -cE "^Ran: [0-9]+ tests" "$OUTPUT_FILE" || true)
if [ "$TOTALS_BLOCKS" -gt 1 ]; then
    echo "" >&2
    echo "Error: $OUTPUT_FILE holds $TOTALS_BLOCKS stestr totals blocks," >&2
    echo "so it captured more than one run. This guard checks one run" >&2
    echo "per file -- every total it reads is the last one in the file," >&2
    echo "which would leave the earlier run checked by nothing. Capture" >&2
    echo "each run separately and check each." >&2
    exit 1
fi

if [ "$EXPECTED" = 'in-output' ]; then
    # The count the run itself printed. Both callers print it in the
    # same words, from the same `stestr list` of the same selection, so
    # a caller that cannot derive a count cannot accidentally run with
    # the floor switched off: the line is missing and this refuses.
    EXPECTED=$(sed -n "s/^selection contains \([0-9]*\) tests$/\1/p" \
        "$OUTPUT_FILE" | tail -n1)
    if [ -z "$EXPECTED" ]; then
        echo "" >&2
        echo "Error: the run printed no \"selection contains N tests\"" >&2
        echo "line, so the length floor has nothing to check against." >&2
        echo "The caller is expected to list the selection before running" >&2
        echo "it; a run whose size is unknown is a failure here, not a" >&2
        echo "run with one guard switched off." >&2
        exit 1
    fi
elif ! [ "$EXPECTED" -ge 0 ] 2>/dev/null; then
    echo "Error: EXPECTED must be a number or 'in-output', got" >&2
    echo "'$EXPECTED'" >&2
    exit 2
fi

# One zero check for both spellings. `in-output` refused a count of
# zero while an explicit numeric 0 was accepted and then cleared the
# length floor trivially, so the floor could still be switched off --
# by a caller passing a count it had derived as zero rather than by a
# caller passing none. tools/test-package-functional.sh refuses zero
# itself, so nothing was broken; the asymmetry was the defect, which is
# why this is one check above both paths and not a second copy of the
# message inside the numeric branch.
if [ "$EXPECTED" -eq 0 ]; then
    echo "" >&2
    echo "Error: the selection matched no tests at all. A selector" >&2
    echo "that matches nothing exits zero with everything passing," >&2
    echo "which is indistinguishable from a green run." >&2
    exit 1
fi

# Two shapes, because one of them is not the bare phrase. The whole
# captured output is searched, so a test that prints or asserts "Length
# too long" in its own output would make a complete run unreportable --
# including the tests of this guard. Anchoring on the traceback shape
# fixes that, but it also narrows what the package suite's own copy
# used to catch: that matched the phrase anywhere, so the limit
# reported on a line of its own, or wrapped in some other exception
# name, stops being caught. Hence the second alternative, which is the
# bare message as a whole line and nothing else. Captured output
# carries it inside a sentence or behind a prefix, so the false
# positive stays fixed while the one failure mode this script exists
# for is caught in either shape.
if grep -qE "(ValueError|subunit).*Length too long|^Length too long: [0-9]+$" \
        "$OUTPUT_FILE"; then
    echo "" >&2
    echo "Error: a stestr worker died on the subunit packet-size limit" >&2
    echo "(a test attached >4MB of captured output). The run is PARTIAL:" >&2
    echo "the tests remaining in that worker never executed." >&2
    exit 1
fi

# A test that never reached a final status. subunit-trace prints one
# line per test as it resolves, carrying its elapsed time; a test the
# stream left unresolved is printed with an empty elapsed time and the
# status it was stuck in:
#
#   {0} tests.test_x.TestX.test_y [] ... inprogress
#
# In this suite that is a failing `subTest`. testtools reports a
# subtest failure against the parent test's id, as a detail named
# `traceback (params)`, and stestr's reporter does not fold it into the
# parent's outcome: the subunit stream carries the failure, the totals
# block does not count it, and the worker is left with no elapsed
# time. A real assertion failure therefore reads as a crashed worker,
# and the only way to find out which assertion failed is to run the
# selection again (#975). `self.subTest` is the suite's dominant
# per-fixture idiom, at 141 call sites across 18 modules, and
# testtools 2.9.2, python-subunit 1.4.6 and stestr 4.2.1 are each the
# newest release there is, so there is no version to move to.
#
# This runs before the N/A check below because the shape trips both,
# and this one can say which test it was. That is the part that was
# lost: the guard already refused these runs, it just blamed the
# worker.
UNFINISHED=$(sed -n 's/^{[0-9]*} \(.*\) \[\] \.\.\. inprogress$/\1/p' \
    "$OUTPUT_FILE")
if [ -n "$UNFINISHED" ]; then
    echo "" >&2
    echo "Error: stestr left these tests with no final status:" >&2
    echo "  ${UNFINISHED//$'\n'/$'\n  '}" >&2
    echo "" >&2
    echo "A test reported as \"inprogress\" with no elapsed time did not" >&2
    echo "finish reporting. In this suite the cause is a failed subTest," >&2
    echo "whose failure stestr records in the subunit stream but leaves" >&2
    echo "out of the totals block, taking the rest of that worker's" >&2
    echo "tests with it. The run is a FAILURE, not a pass and not merely" >&2
    echo "a truncated one: look for \"Captured traceback\" against the" >&2
    echo "test named above." >&2
    exit 1
fi

if grep -qE "^ - Worker [0-9]+ \([0-9]+ tests\) => N/A" "$OUTPUT_FILE"; then
    echo "" >&2
    echo "Error: stestr reported a worker with no elapsed time (N/A)," >&2
    echo "which means that worker crashed rather than finishing. The run" >&2
    echo "is PARTIAL and its result is not trustworthy." >&2
    exit 1
fi

RAN=$(sed -n "s/^Ran: \([0-9]*\) tests.*/\1/p" "$OUTPUT_FILE" | tail -n1)
if [ -z "$RAN" ]; then
    echo "" >&2
    echo "Error: stestr printed no \"Ran: N tests\" total, so the run" >&2
    echo "length cannot be checked. Treat it as a failure." >&2
    exit 1
fi

if [ "$RAN" -lt "$EXPECTED" ]; then
    echo "" >&2
    echo "Error: run executed $RAN tests, fewer than the $EXPECTED ids" >&2
    echo "discovery found for this selection. Since load-time cases make" >&2
    echo "a real run longer than the listing, not shorter, the run was" >&2
    echo "truncated; treat it as a failure, not a pass." >&2
    exit 1
fi

# Skip floor, the complement of the length floor above. The rule is
# "nothing executed at all" and not "fewer than some fraction", because
# there is no legitimate skip rate to compare against: skips are a
# property of the distro, not of the change, and the full suite
# legitimately skips hundreds. Zero executed tests needs no tuning, is
# never legitimate, and is the shape every realistic cause of a
# silently-empty run takes.
SKIPPED=$(sed -n "s/^ *- Skipped: \([0-9]*\).*/\1/p" "$OUTPUT_FILE" | tail -n1)
SKIPPED=${SKIPPED:-0}
EXECUTED=$((RAN - SKIPPED))
if [ "$EXECUTED" -le 0 ]; then
    echo "" >&2
    echo "Error: all $RAN tests in this selection skipped; nothing was" >&2
    echo "actually executed. A skip counts towards the \"Ran\" total" >&2
    echo "that stestr prints, so this run passes the length floor above" >&2
    echo "while testing nothing at all. The usual cause is missing test" >&2
    echo "fixtures, so check the testdata preparation rather than the" >&2
    echo "tests." >&2
    exit 1
fi

echo "check-stestr-run: $EXECUTED of $RAN tests executed," \
    "$SKIPPED skipped, against $EXPECTED discovered; no worker lost."
