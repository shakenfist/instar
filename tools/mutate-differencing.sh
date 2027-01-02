#!/usr/bin/env bash
# Falsification harness for the differencing output path.
#
# This is not a coverage tool and it does not measure anything. It
# answers one question: can the tests that guard `instar create -f
# {vpc,vhdx} -b PARENT` actually fail? Each case breaks one specific
# behaviour in `src/` and demands that one named test notices. A test
# that still passes against a deliberately broken emitter is not
# guarding what its name says it guards.
#
# See docs/testing/differencing.md.
#
# Vocabulary, which is the whole point of the script:
#
#   PASS   -- the mutation applied and the named test FAILED. The test
#             guards the property.
#   FAIL   -- the mutation applied and the named test still passed.
#             The test does not guard the property.
#   BROKEN -- the case proved nothing, for one of four reasons: the
#             mutation could not be applied (the search string is absent,
#             or present more than once); the test command did not run
#             (wrong package name, build error, zero tests matched); the
#             test skipped; or the test does not pass against unmutated
#             source in the first place, so its failure cannot be
#             attributed to the mutation.
#
#             A case that proved nothing is NEVER scored as a PASS.
#             Earlier hand-rolled harnesses did exactly that and
#             reported success for code they had never changed, and this
#             script shipped with a narrower version of the same bug: it
#             read unittest's `FAILED (errors=1)` -- setUpClass raising
#             because the testdata checkout was missing -- as a caught
#             mutation, so a run with no testdata scored PASS for every
#             integration case without evaluating one assertion.
#
# Every edit goes through tools/replace-once.py, which is a literal
# find-and-replace that exits non-zero unless the search string occurs
# exactly once. No regex, no sed, no escaping rules to get wrong.
#
# The original file is copied into .mutation-backups/ (gitignored)
# before each edit and copied back afterwards, including on interrupt.
# Restoring with `git checkout <path>` is deliberately avoided: it
# silently discards uncommitted work.
#
# That backup deliberately lives inside the repository rather than in a
# `mktemp -d`, because a `mktemp -d` dies with the process: a `kill -9`
# mid-case used to leave mutated source in the tree with the only copy
# of the original already gone. A mutation is a small, deliberate,
# COMPILING change -- pre-commit passes on it, `cargo build` passes on
# it -- so nothing downstream would stop someone committing it. Hence
# the second line of defence: this script refuses to start when `src/`
# has uncommitted modifications, so an interrupted run is caught at the
# next invocation instead of at some later commit. Pass
# --allow-dirty-src when you are deliberately working on `src/` and
# know what the modifications are.
#
# Cases that mutate a guest operation (src/operations/) need `make
# instar` to rebuild and re-embed the operation binary before an
# integration test can see the change. The trap restores source, not
# build artefacts, so those cases rebuild again after restoring and the
# script rebuilds once more on exit.
#
# Usage:
#   tools/mutate-differencing.sh              # every case
#   tools/mutate-differencing.sh --list       # names only, run nothing
#   tools/mutate-differencing.sh NAME...      # only the named cases
#   tools/mutate-differencing.sh --self-test  # check the verdict classifier
#   tools/mutate-differencing.sh --check-patterns  # do the mutations still land?
#   tools/mutate-differencing.sh --allow-dirty-src   # run over a dirty src/
#
# The four oracle-* cases need `vhdiinfo` on PATH (Debian:
# libvhdi-utils); the tests they name skip without it, which the
# harness scores as BROKEN.
#
# Exits non-zero if any case is FAIL or BROKEN.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HELPER="${REPO_ROOT}/tools/replace-once.py"
SCRATCH="$(mktemp -d)"

# Where a pristine copy lives and how a leftover one is found, shared
# with tools/mutate/output-integrity.sh so the two harnesses cannot
# disagree about either. Defines GIT_ROOT, BACKUP_DIR, backup_path_for,
# leftover_backups, discard_backup and report_leftover_backups.
# shellcheck source=tools/mutate/backups.sh
. "${REPO_ROOT}/tools/mutate/backups.sh"

# Logs of cases that did not pass. SCRATCH dies with the process, and
# the one moment the cargo or unittest output is actually wanted is
# when something went wrong, so those are copied somewhere that
# survives. Cleared at the start of each run: a stale log read as a
# current one is worse than no log.
LOG_DIR="${BACKUP_DIR}/logs"

# Where the integration tests look for their images. Resolved exactly as
# tests/base.py:_load_manifest resolves it, so the preflight below fails
# for the same reason the tests would.
TESTDATA_PATH="${INSTAR_TESTDATA_PATH:-$(dirname "${REPO_ROOT}")/instar-testdata}"

PASS_COUNT=0
FAIL_COUNT=0
BROKEN_COUNT=0
TOTAL_COUNT=0

# The file currently mutated, and the copy to put back. Empty when no
# mutation is outstanding, which is what makes the trap idempotent.
RESTORE_TO=''
RESTORE_FROM=''
RESTORE_RELATIVE=''
# Set when a copy back failed, so the run cannot exit 0 over a mutated tree.
RESTORE_FAILED='no'
# Whether any case has rebuilt the instar binary from mutated source.
BINARY_DIRTY='no'

LIST_ONLY='no'
ALLOW_DIRTY_SRC='no'
SELF_TEST='no'
CHECK_PATTERNS='no'
SELECTED=()
# Names from SELECTED that matched a real case; see check_selection_matched.
declare -A MATCHED

rebuild_instar() {
    make -C "${REPO_ROOT}" instar >"${SCRATCH}/build.log" 2>&1
}

# shellcheck disable=SC2329  # invoked by the EXIT trap below.
cleanup() {
    local status=$?
    if [ -n "${RESTORE_TO}" ] && [ -f "${RESTORE_FROM}" ]; then
        echo "restoring ${RESTORE_TO}"
        restore_mutation
    fi
    if [ "${BINARY_DIRTY}" = 'yes' ]; then
        echo 'rebuilding instar from restored source'
        rebuild_instar || echo 'WARNING: the final rebuild failed; run make instar by hand'
        BINARY_DIRTY='no'
    fi
    rm -rf -- "${SCRATCH}"
    # A run that left mutated source behind cannot report success, even
    # if every case passed before the restore failed.
    if [ "${RESTORE_FAILED}" = 'yes' ] && [ "${status}" -eq 0 ]; then
        status=1
    fi
    exit "${status}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

usage() {
    echo 'usage: tools/mutate-differencing.sh [--list] [--self-test] [--check-patterns] [--allow-dirty-src] [CASE-NAME...]'
    echo
    echo '  --list              print the case names and what each runs, then stop'
    echo '  --self-test         check the verdict classifier against synthetic'
    echo '                      logs and stop; needs no docker, venv or testdata'
    echo '  --check-patterns    check every mutation still has exactly one place'
    echo '                      to land, and stop; mutates and builds nothing'
    echo '  --allow-dirty-src   run even though src/ has uncommitted modifications'
    echo '  NAME...             run only the named cases (default: all of them)'
    echo
    echo 'Each case breaks one behaviour in src/ and requires one named'
    echo 'test to fail. PASS means the test caught it; FAIL means it did'
    echo 'not; BROKEN means the case proved nothing.'
}

keep_log() {
    # keep_log SOURCE NAME -- preserve a log for a case that did not pass.
    local source="$1" name="$2"
    [ -f "${source}" ] || return 0
    mkdir -p "${LOG_DIR}" 2>/dev/null || return 0
    cp -- "${source}" "${LOG_DIR}/${name}.log" 2>/dev/null || return 0
    printf '       log: %s\n' "${LOG_DIR}/${name}.log"
}

record() {
    # record VERDICT NAME DETAIL
    local verdict="$1" name="$2" detail="$3"
    case "${verdict}" in
        PASS) PASS_COUNT=$((PASS_COUNT + 1)) ;;
        SURVIVOR) PASS_COUNT=$((PASS_COUNT + 1)) ;;
        FAIL) FAIL_COUNT=$((FAIL_COUNT + 1)) ;;
        *) BROKEN_COUNT=$((BROKEN_COUNT + 1)) ;;
    esac
    printf '%-8s %-48s %s\n' "${verdict}" "${name}" "${detail}"
    if [ "${verdict}" != 'PASS' ] && [ "${verdict}" != 'SURVIVOR' ]; then
        keep_log "${SCRATCH}/${name}.log" "${name}"
    fi
}

wanted() {
    # wanted NAME -- is this case selected on the command line?
    #
    # Matches are recorded so the totals block can refuse a selection
    # that named nothing. Without that, a mistyped or renamed case ran
    # no cases and the script printed `0 cases: 0 PASS, 0 FAIL, 0
    # BROKEN` and exited 0 -- a clean bill of health for work never
    # done, which is the failure this script exists to refuse.
    local name="$1" candidate
    if [ "${#SELECTED[@]}" -eq 0 ]; then
        return 0
    fi
    for candidate in "${SELECTED[@]}"; do
        if [ "${candidate}" = "${name}" ]; then
            MATCHED["${name}"]=1
            return 0
        fi
    done
    return 1
}

check_selection_matched() {
    # Every name given on the command line has to correspond to a case.
    local candidate missing=()
    [ "${#SELECTED[@]}" -eq 0 ] && return 0
    for candidate in "${SELECTED[@]}"; do
        [ -n "${MATCHED[${candidate}]+set}" ] || missing+=("${candidate}")
    done
    [ "${#missing[@]}" -eq 0 ] && return 0
    echo >&2
    echo "no such case: ${missing[*]}" >&2
    echo 'Run --list for the case names. Nothing was run for those arguments,' >&2
    echo 'so this is a failure rather than an empty pass.' >&2
    return 1
}

apply_mutation() {
    # apply_mutation NAME RELATIVE_FILE SEARCH REPLACE
    #
    # Copies the file aside, then applies exactly one literal
    # substitution. Returns 0 when the mutation landed, 1 otherwise
    # (having already recorded BROKEN and restored the file).
    local name="$1" relative="$2" search="$3" replace="$4"
    local target="${REPO_ROOT}/${relative}"

    if [ ! -f "${target}" ]; then
        record BROKEN "${name}" "target file is missing: ${relative}"
        return 1
    fi

    RESTORE_FROM="$(backup_path_for "${relative}")"
    if ! mkdir -p -- "${BACKUP_DIR}" || ! cp -- "${target}" "${RESTORE_FROM}"; then
        record BROKEN "${name}" "could not copy ${relative} aside"
        return 1
    fi
    RESTORE_TO="${target}"
    RESTORE_RELATIVE="${relative}"

    if ! python3 "${HELPER}" "${target}" "${search}" "${replace}" \
            >"${SCRATCH}/${name}.mutate.log" 2>&1; then
        record BROKEN "${name}" "$(tail -n 2 "${SCRATCH}/${name}.mutate.log" | tr '\n' ' ')"
        keep_log "${SCRATCH}/${name}.mutate.log" "${name}-mutate"
        restore_mutation
        return 1
    fi
    return 0
}

restore_mutation() {
    # The backup is discarded only if the copy back actually worked.
    # Discarding it unconditionally threw away the one pristine copy at
    # the exact moment it was needed -- a full disk or a read-only
    # mount would leave the tree mutated with nothing to restore from,
    # which is the scenario this directory exists to survive.
    if [ -n "${RESTORE_TO}" ]; then
        if cp -- "${RESTORE_FROM}" "${RESTORE_TO}"; then
            discard_backup "${RESTORE_RELATIVE}"
            RESTORE_TO=''
        else
            RESTORE_FAILED='yes'
            echo >&2
            echo "RESTORE FAILED: ${RESTORE_TO} still holds a mutation." >&2
            echo "  the pristine copy is kept at ${RESTORE_FROM}" >&2
            echo "  restore it with: cp -- ${RESTORE_FROM} ${RESTORE_TO}" >&2
        fi
    fi
}

rust_verdict() {
    # rust_verdict LOGFILE -- classify a `cargo test` run.
    local log="$1"
    if grep -q 'did not match any packages' "${log}"; then
        echo 'BROKEN did not match any packages'
        return
    fi
    if grep -qE '^test result: FAILED' "${log}"; then
        echo 'PASS the test failed, as required'
        return
    fi
    if grep -qE '^test result: ok\. [1-9][0-9]* passed' "${log}"; then
        echo 'FAIL the test still passed against mutated code'
        return
    fi
    if ! grep -qE '^test result:' "${log}"; then
        echo 'BROKEN the test command did not run (build error?)'
        return
    fi
    echo 'BROKEN no test matched the filter'
}

python_verdict() {
    # python_verdict LOGFILE -- classify a `python -m unittest` run.
    #
    # The order here is load-bearing, and one ordering used to be wrong.
    # unittest reports an exception raised outside an assertion as
    # `FAILED (errors=1)` -- setUpClass blowing up, an import error,
    # InstarTestBase._load_manifest raising because the testdata
    # checkout is absent (tests/base.py). That is the same `^FAILED (`
    # line a caught mutation produces, so matching on the word FAILED
    # alone scored PASS for a run in which no assertion was ever
    # evaluated: precisely the unearned pass this script exists to
    # refuse. A genuine catch always surfaces as `failures=`.
    #
    # `skipped=` is tested after `failures=` so that a run which caught
    # the mutation and skipped something else -- `FAILED (failures=1,
    # skipped=1)` -- is scored on the catch rather than on the skip.
    local log="$1" summary
    if ! grep -qE '^Ran [0-9]+ test' "${log}"; then
        echo 'BROKEN the test command did not run'
        return
    fi
    if grep -qE '^Ran 0 tests' "${log}"; then
        echo 'BROKEN no test matched the name'
        return
    fi
    summary="$(grep -E '^(OK|FAILED)\b' "${log}" | tail -1)"
    case "${summary}" in
        '')
            echo 'BROKEN the outcome could not be read from the test output' ;;
        *errors=*)
            echo 'BROKEN the test errored instead of failing; no assertion ran' ;;
        FAILED*failures=*)
            echo 'PASS the test failed, as required' ;;
        *skipped=*)
            echo 'BROKEN the test skipped' ;;
        OK*)
            echo 'FAIL the test still passed against mutated code' ;;
        *)
            echo 'BROKEN the outcome could not be read from the test output' ;;
    esac
}

# A mutation case proves something only if the test it names passes
# against unmutated source. A test that is already red -- broken on
# develop, or red for an environmental reason that fails rather than
# skips -- fails again with the mutation applied and scores PASS
# without the mutation having anything to do with it. That is the same
# false confidence as a mutation that never applied, which
# replace-once.py closes; this closes the other half.
#
# Baselines are run lazily and cached per target, so a run selecting
# one case pays for one baseline, and the 21 distinct targets behind
# the 26 cases are each measured once.
declare -A BASELINE_VERDICT

# 'yes' once the instar binary is known to be built from unmutated
# source, so the integration baselines do not each force a rebuild.
CLEAN_BINARY='no'

ensure_clean_binary() {
    # The integration cases exercise the real binary, so a baseline has
    # to run against one built from clean source.
    [ "${CLEAN_BINARY}" = 'yes' ] && return 0
    rebuild_instar || return 1
    CLEAN_BINARY='yes'
}

rust_baseline_ok() {
    # rust_baseline_ok PACKAGE TEST [CARGO_ARGS...] -- does this test
    # pass against unmutated source? Cached; call only while the tree is
    # clean.
    local package="$1" test_name="$2"
    shift 2
    local key="rust|${package}|${test_name}|$*"
    if [ -z "${BASELINE_VERDICT[${key}]+set}" ]; then
        local log="${SCRATCH}/baseline-${package}-${test_name}.log"
        "${REPO_ROOT}/tools/cargo-in-container.sh" test --release \
            -p "${package}" "$@" -- "${test_name}" >"${log}" 2>&1
        # cargo treats the filter as a substring, so a name that is a
        # prefix of another test would run both and the case could then
        # be scored on the wrong test's failure. Requiring the baseline
        # to have run exactly ONE test -- summed across every test
        # binary in the package, since a filter can match in more than
        # one -- closes that without depending on --exact, which needs
        # the full module path and so matches nothing at all for the
        # unit tests nested in `mod tests`.
        local passed failed
        passed="$(awk '/^test result: ok\. [0-9]+ passed/ {sum += $4} END {print sum + 0}' "${log}")"
        failed="$(grep -cE '^test result: FAILED' "${log}")"
        if [ "${passed}" = '1' ] && [ "${failed}" = '0' ]; then
            BASELINE_VERDICT["${key}"]='ok'
        else
            BASELINE_VERDICT["${key}"]='bad'
        fi
    fi
    [ "${BASELINE_VERDICT[${key}]}" = 'ok' ]
}

python_baseline_ok() {
    # python_baseline_ok TARGET -- does this test pass against
    # unmutated source, without skipping? Cached; call only while the
    # tree is clean.
    local target="$1"
    local key="py|${target}"
    if [ -z "${BASELINE_VERDICT[${key}]+set}" ]; then
        local log="${SCRATCH}/baseline-${target}.log"
        if ! ensure_clean_binary; then
            BASELINE_VERDICT["${key}"]='bad'
        else
            (cd "${REPO_ROOT}/tests" && .venv/bin/python -m unittest "${target}") \
                >"${log}" 2>&1
            # `OK` and nothing else: a baseline that skipped measures
            # nothing, and is the state the oracle cases land in when
            # vhdiinfo is missing.
            if grep -qE '^OK$' "${log}"; then
                BASELINE_VERDICT["${key}"]='ok'
            else
                BASELINE_VERDICT["${key}"]='bad'
            fi
        fi
    fi
    [ "${BASELINE_VERDICT[${key}]}" = 'ok' ]
}

rust_case() {
    # rust_case NAME FILE SEARCH REPLACE PACKAGE TEST [CARGO_ARGS...]
    #
    # The package name is the Cargo package, not the directory. The vmm
    # crate's package is `instar`, not `vmm`; `cargo test -p vmm` says
    # "did not match any packages", which this harness reports as
    # BROKEN rather than as a test that failed.
    local name="$1" relative="$2" search="$3" replace="$4" package="$5" test_name="$6"
    shift 6
    wanted "${name}" || return 0
    TOTAL_COUNT=$((TOTAL_COUNT + 1))
    if [ "${LIST_ONLY}" = 'yes' ]; then
        printf '%-48s rust %s :: %s\n' "${name}" "${package}" "${test_name}"
        return 0
    fi
    if [ "${CHECK_PATTERNS}" = 'yes' ]; then
        check_pattern "${name}" "${relative}" "${search}"
        return 0
    fi

    if ! rust_baseline_ok "${package}" "${test_name}" "$@"; then
        record BROKEN "${name}" "${test_name}: does not pass against unmutated source"
        keep_log "${SCRATCH}/baseline-${package}-${test_name}.log" "${name}-baseline"
        return 0
    fi

    apply_mutation "${name}" "${relative}" "${search}" "${replace}" || return 0

    local log="${SCRATCH}/${name}.log"
    "${REPO_ROOT}/tools/cargo-in-container.sh" test --release \
        -p "${package}" "$@" -- "${test_name}" >"${log}" 2>&1

    restore_mutation
    local verdict
    verdict="$(rust_verdict "${log}")"
    record "${verdict%% *}" "${name}" "${test_name}: ${verdict#* }"
}

rust_survivor_case() {
    # rust_survivor_case NAME FILE SEARCH REPLACE PACKAGE TEST [CARGO_ARGS...]
    #
    # A mutation that is EXPECTED to survive, with the reason recorded
    # at the case. These are here rather than deleted because a
    # surviving mutation is a real result about the tests, and the next
    # person to find it should read the reason instead of concluding
    # the test is weak. check_case_count asserts how many there are
    # against docs/testing/differencing.md, so the prose cannot drift from the
    # script.
    #
    # The verdict is therefore inverted: surviving is SURVIVOR and
    # scores as a pass, and being killed is FAIL -- not because
    # catching a bug is bad, but because it means the documented reason
    # no longer holds and the comment is now lying. Either the test set
    # grew a check the comment does not know about, or the code moved.
    # Read the case, confirm which, and then either promote it to a
    # rust_case or rewrite the reason.
    local name="$1" relative="$2" search="$3" replace="$4" package="$5" test_name="$6"
    shift 6
    wanted "${name}" || return 0
    TOTAL_COUNT=$((TOTAL_COUNT + 1))
    if [ "${LIST_ONLY}" = 'yes' ]; then
        printf '%-48s rust %s :: %s (survivor)\n' "${name}" "${package}" "${test_name}"
        return 0
    fi
    if [ "${CHECK_PATTERNS}" = 'yes' ]; then
        check_pattern "${name}" "${relative}" "${search}"
        return 0
    fi

    if ! rust_baseline_ok "${package}" "${test_name}" "$@"; then
        record BROKEN "${name}" "${test_name}: does not pass against unmutated source"
        keep_log "${SCRATCH}/baseline-${package}-${test_name}.log" "${name}-baseline"
        return 0
    fi

    apply_mutation "${name}" "${relative}" "${search}" "${replace}" || return 0

    local log="${SCRATCH}/${name}.log"
    "${REPO_ROOT}/tools/cargo-in-container.sh" test --release \
        -p "${package}" "$@" -- "${test_name}" >"${log}" 2>&1

    restore_mutation
    local verdict
    verdict="$(rust_verdict "${log}")"
    case "${verdict%% *}" in
        FAIL)
            # The mutation survived, which is what this case asserts.
            record SURVIVOR "${name}" "${test_name}: survived, as documented"
            ;;
        PASS)
            record FAIL "${name}" \
                "${test_name}: killed a mutation documented as surviving; the reason at this case is stale"
            ;;
        *)
            record "${verdict%% *}" "${name}" "${test_name}: ${verdict#* }"
            ;;
    esac
}

integration_case() {
    # integration_case NAME FILE SEARCH REPLACE UNITTEST_TARGET
    #
    # For mutations inside a guest operation. `src/operations/create`
    # is excluded from `cargo test --workspace` (see the Makefile), so
    # a unit test written beside that code would never run -- these
    # have to be caught through the real binary. That means a rebuild
    # before the test and another after the restore, because the trap
    # puts source back and not build artefacts.
    local name="$1" relative="$2" search="$3" replace="$4" target="$5"
    wanted "${name}" || return 0
    TOTAL_COUNT=$((TOTAL_COUNT + 1))
    if [ "${LIST_ONLY}" = 'yes' ]; then
        printf '%-48s integration %s\n' "${name}" "${target}"
        return 0
    fi
    if [ "${CHECK_PATTERNS}" = 'yes' ]; then
        check_pattern "${name}" "${relative}" "${search}"
        return 0
    fi

    if ! python_baseline_ok "${target}"; then
        record BROKEN "${name}" "${target##*.}: does not pass against unmutated source"
        keep_log "${SCRATCH}/baseline-${target}.log" "${name}-baseline"
        return 0
    fi

    apply_mutation "${name}" "${relative}" "${search}" "${replace}" || return 0

    BINARY_DIRTY='yes'
    CLEAN_BINARY='no'
    if ! rebuild_instar; then
        record BROKEN "${name}" "make instar failed against the mutated source"
        restore_mutation
        if rebuild_instar; then
            CLEAN_BINARY='yes'
        fi
        BINARY_DIRTY='no'
        return 0
    fi

    local log="${SCRATCH}/${name}.log"
    (cd "${REPO_ROOT}/tests" && .venv/bin/python -m unittest "${target}") \
        >"${log}" 2>&1

    restore_mutation
    if rebuild_instar; then
        CLEAN_BINARY='yes'
    fi
    BINARY_DIRTY='no'

    local verdict
    verdict="$(python_verdict "${log}")"
    record "${verdict%% *}" "${name}" "${target##*.}: ${verdict#* }"
}

self_test() {
    # The verdict functions are the harness's own logic, and they are
    # the part with no test above them: every other check here is
    # performed BY them. One of them shipped a bug -- `FAILED (errors=1)`
    # read as a caught mutation -- that no amount of running the harness
    # would have surfaced, because the environment it misreads is the
    # one nobody runs it in. So they are checked against synthetic logs,
    # in milliseconds, with no docker, no venv and no testdata.
    local failures=0
    local log="${SCRATCH}/self-test.log"

    assert_verdict() {
        # assert_verdict VERDICT_FN EXPECTED DESCRIPTION -- the log is already
        # written to ${log}.
        local fn="$1" expected="$2" description="$3" got
        got="$("${fn}" "${log}")"
        if [ "${got%% *}" != "${expected}" ]; then
            printf 'self-test FAIL: %s\n  wanted %s, got %s\n' \
                "${description}" "${expected}" "${got}" >&2
            failures=$((failures + 1))
        fi
    }

    printf 'Ran 1 test in 0.1s\n\nFAILED (failures=1)\n' >"${log}"
    assert_verdict python_verdict PASS 'python: a caught mutation'

    printf 'Ran 2 tests in 0.1s\n\nFAILED (failures=1, skipped=1)\n' >"${log}"
    assert_verdict python_verdict PASS 'python: caught, with an unrelated skip'

    printf 'Ran 1 test in 0.1s\n\nFAILED (errors=1)\n' >"${log}"
    assert_verdict python_verdict BROKEN 'python: setUpClass raised; no assertion ran'

    printf 'Ran 1 test in 0.1s\n\nFAILED (errors=1, failures=1)\n' >"${log}"
    assert_verdict python_verdict BROKEN 'python: an error alongside a failure is not trusted'

    printf 'Ran 1 test in 0.1s\n\nOK\n' >"${log}"
    assert_verdict python_verdict FAIL 'python: the test did not notice the mutation'

    printf 'Ran 1 test in 0.1s\n\nOK (skipped=1)\n' >"${log}"
    assert_verdict python_verdict BROKEN 'python: the test skipped'

    printf 'Ran 0 tests in 0.0s\n\nOK\n' >"${log}"
    assert_verdict python_verdict BROKEN 'python: the name matched nothing'

    : >"${log}"
    assert_verdict python_verdict BROKEN 'python: the command did not run'

    printf 'test result: FAILED. 0 passed; 1 failed\n' >"${log}"
    assert_verdict rust_verdict PASS 'rust: a caught mutation'

    printf 'test result: ok. 1 passed; 0 failed\n' >"${log}"
    assert_verdict rust_verdict FAIL 'rust: the test did not notice the mutation'

    printf 'test result: ok. 0 passed; 0 failed\n' >"${log}"
    assert_verdict rust_verdict BROKEN 'rust: the filter matched nothing'

    printf 'error: package ID specification vmm did not match any packages\n' >"${log}"
    assert_verdict rust_verdict BROKEN 'rust: wrong package name'

    : >"${log}"
    assert_verdict rust_verdict BROKEN 'rust: the build failed'

    if [ "${failures}" -ne 0 ]; then
        echo "self-test: ${failures} verdict(s) misclassified" >&2
        return 1
    fi
    echo 'self-test: verdict classification is correct'
    return 0
}

# The number of cases. docs/testing/differencing.md quotes this figure and the
# phase's definition of done asks the two to stay in step, which until
# now was a promise kept by hand. Asserting it makes the drift a
# failure instead of a documentation bug nobody reads.
EXPECTED_CASES=294

check_case_count() {
    # Only meaningful for a whole run; a selection is expected to be short.
    [ "${#SELECTED[@]}" -eq 0 ] || return 0

    # The figure is read out of the document rather than promised to
    # match it by a comment. A branch whose argument is that a claim
    # should be derivable cannot leave its own claim hand-maintained.
    local documented bad='no'
    documented="$(grep -oE 'There are \*\*[0-9]+ cases\*\*' \
        "${REPO_ROOT}/docs/testing/differencing.md" 2>/dev/null | grep -oE '[0-9]+' | head -1)"

    # The reader and survivor counts are quoted in prose too, and three
    # review items in one round were that prose going stale against the
    # script. Derive both from the source of truth -- the case list in
    # this file -- and make docs/testing/differencing.md state them in a form that
    # can be checked, rather than trusting anyone to update two places.
    local reader_actual survivor_actual reader_doc survivor_doc
    reader_actual="$(grep -cE "^rust_(survivor_)?case '(vhd|vhdx)-read-" "${BASH_SOURCE[0]}")"
    survivor_actual="$(grep -cE '^rust_survivor_case ' "${BASH_SOURCE[0]}")"
    reader_doc="$(grep -oE '\*\*[0-9]+ reader cases\*\*' \
        "${REPO_ROOT}/docs/testing/differencing.md" 2>/dev/null | grep -oE '[0-9]+' | head -1)"
    survivor_doc="$(grep -oE '\*\*[0-9]+ survivor cases?\*\*' \
        "${REPO_ROOT}/docs/testing/differencing.md" 2>/dev/null | grep -oE '[0-9]+' | head -1)"
    if [ "${reader_doc:-x}" != "${reader_actual}" ]; then
        echo >&2
        echo "docs/testing/differencing.md says '${reader_doc:-no}' reader cases;" >&2
        echo "this script defines ${reader_actual}." >&2
        bad='yes'
    fi
    if [ "${survivor_doc:-x}" != "${survivor_actual}" ]; then
        echo >&2
        echo "docs/testing/differencing.md says '${survivor_doc:-no}' survivor cases;" >&2
        echo "this script defines ${survivor_actual}." >&2
        bad='yes'
    fi

    # The group counts in the prose went stale the same way: one review
    # round found two groups both described as "the final" N, because
    # a group had been appended without the earlier paragraph being
    # reread. Derive each group from the case names, which are the
    # thing that actually changes when a case is added, and require
    # the document to state it in a checkable form. The sub-counts the
    # prose takes by subtraction ("the other eight", "the last three")
    # cannot drift silently either: any case added to those groups
    # moves one of the figures checked here.
    #
    # Three "##"-separated fields per group: the name used in the error
    # message, the pattern matching the case names, and the regex that
    # finds the figure in the document. No field carries the number
    # itself. The first version of this loop put "14 cases guard" in
    # the label and then branched on that literal to pick a different
    # document regex, so the label named the very figure the check was
    # meant to derive and editing the label broke the branch.
    local group_doc group_actual label pattern doc_pattern spec
    for spec in \
        "cases guarding map, measure and check##^(integration_case '(map|measure|check)-(vhd|vhdx)-refusal-removed'|rust_case 'vhdx-(map-extent|scan-block)-offset-|rust_case 'vhdx-bat-walk-|integration_case 'check-vhdx-(block|region)-)##\\*\\*[0-9]+ cases guard" \
        "refusal cases##^integration_case '(map|measure|check)-(vhd|vhdx)-refusal-removed'##\\*\\*[0-9]+ refusal cases\\*\\*" \
        "device-count cases##^integration_case '(bench|check)-chain-device-count-guard-removed'##\\*\\*[0-9]+ device-count cases\\*\\*" \
        "multi-extent output, host side cases##^rust_case '(concat-|output-table-|output-write-|split-open-|descriptor-token-)##\\*\\*[0-9]+ multi-extent output, host side cases\\*\\*" \
        "split convert cases##^(rust|integration)_case 'convert-split-##\\*\\*[0-9]+ split convert cases\\*\\*" \
        "split measure cases##^(rust|integration)_case 'measure-split-##\\*\\*[0-9]+ split measure cases\\*\\*" \
        "split check cases##^(rust|integration)_case 'check-split-##\\*\\*[0-9]+ split check cases\\*\\*"
    do
        label="${spec%%##*}"
        pattern="${spec#*##}"
        pattern="${pattern%##*}"
        doc_pattern="${spec##*##}"
        group_actual="$(grep -cE "${pattern}" "${BASH_SOURCE[0]}")"
        group_doc="$(grep -oE "${doc_pattern}" \
            "${REPO_ROOT}/docs/testing/differencing.md" 2>/dev/null | grep -oE '[0-9]+' | head -1)"
        if [ "${group_doc:-x}" != "${group_actual}" ]; then
            echo >&2
            echo "docs/testing/differencing.md says '${group_doc:-no}' ${label};" >&2
            echo "this script defines ${group_actual}." >&2
            bad='yes'
        fi
    done

    if [ "${TOTAL_COUNT}" -ne "${EXPECTED_CASES}" ]; then
        echo >&2
        echo "case count is ${TOTAL_COUNT}, but EXPECTED_CASES says ${EXPECTED_CASES}." >&2
        bad='yes'
    fi
    if [ -z "${documented}" ]; then
        echo >&2
        echo 'docs/testing/differencing.md no longer states the case count in the form' >&2
        echo '"There are **N cases**", so it cannot be checked against.' >&2
        bad='yes'
    elif [ "${documented}" -ne "${EXPECTED_CASES}" ]; then
        echo >&2
        echo "docs/testing/differencing.md says ${documented} cases, EXPECTED_CASES says ${EXPECTED_CASES}." >&2
        bad='yes'
    fi
    [ "${bad}" = 'no' ] && return 0
    echo 'Update EXPECTED_CASES and docs/testing/differencing.md together.' >&2
    return 1
}

check_pattern() {
    # check_pattern NAME RELATIVE SEARCH -- does this mutation still have
    # exactly one place to land?
    #
    # The search strings are pinned to src/ byte for byte, indentation
    # included, so a reformat or a refactor of the emitter turns cases
    # BROKEN. Without this, nothing would notice until someone spent the
    # full docker-and-testdata run -- and a harness that has rotted
    # quietly is worse than no harness, because its green is trusted.
    local name="$1" relative="$2" search="$3" count
    count="$(python3 "${HELPER}" --count "${REPO_ROOT}/${relative}" "${search}" 2>&1)" || count="unreadable (${count})"
    # PASS and BROKEN are defined as facts about a mutation that was
    # applied and a test that ran, and neither happens here. A script
    # whose central argument is that a verdict word means exactly one
    # thing should not overload its own vocabulary.
    if [ "${count}" = '1' ]; then
        PASS_COUNT=$((PASS_COUNT + 1))
        printf '%-6s %-48s %s\n' 'LANDS' "${name}" "${relative}"
    else
        BROKEN_COUNT=$((BROKEN_COUNT + 1))
        printf '%-6s %-48s %s\n' 'DRIFT' "${name}" \
            "${relative}: ${count} places to land, expected 1"
    fi
}

# ---------------------------------------------------------------------
# Argument handling
# ---------------------------------------------------------------------

while [ "$#" -gt 0 ]; do
    case "$1" in
        --list) LIST_ONLY='yes' ;;
        --self-test) SELF_TEST='yes' ;;
        --check-patterns) CHECK_PATTERNS='yes' ;;
        --allow-dirty-src) ALLOW_DIRTY_SRC='yes' ;;
        -h|--help) usage; exit 0 ;;
        -*) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
        *) SELECTED+=("$1") ;;
    esac
    shift
done

if [ "${SELF_TEST}" = 'yes' ]; then
    self_test
    exit $?
fi
if [ "${CHECK_PATTERNS}" = 'no' ] && [ ! -x "${REPO_ROOT}/tools/cargo-in-container.sh" ]; then
    echo 'tools/cargo-in-container.sh is missing or not executable' >&2
    exit 2
fi
# REPO_ROOT is derived from this script's own location; GIT_ROOT is what
# git says. They are the same directory for a clone and for a worktree,
# and everything here assumes it: mutations are written under REPO_ROOT
# while the dirty-source check, the backups and the printed restore
# command all use GIT_ROOT. If they ever diverge -- a symlinked tools/,
# a submodule, a stray .git -- the safety check would be inspecting one
# tree while the script mutated another, so refuse rather than guess.
if [ "${REPO_ROOT}" != "${GIT_ROOT}" ]; then
    echo 'refusing to start: the script'"'"'s root and git'"'"'s root disagree.' >&2
    echo "    script: ${REPO_ROOT}" >&2
    echo "    git:    ${GIT_ROOT}" >&2
    echo 'The dirty-source check and the backups follow git; the mutations follow the' >&2
    echo 'script. They have to be the same tree.' >&2
    exit 2
fi
if [ "${LIST_ONLY}" = 'no' ] && [ "${CHECK_PATTERNS}" = 'no' ] \
   && [ ! -d "${TESTDATA_PATH}" ]; then
    echo "testdata not found at ${TESTDATA_PATH}" >&2
    echo 'The integration cases load tests/manifest.json against a testdata checkout;' >&2
    echo 'without it setUpClass raises and unittest reports FAILED (errors=1), which' >&2
    echo 'looks like a caught mutation but is not. Set INSTAR_TESTDATA_PATH or put' >&2
    echo 'instar-testdata beside this checkout.' >&2
    exit 2
fi
if [ "${LIST_ONLY}" = 'no' ] && [ "${CHECK_PATTERNS}" = 'no' ] \
   && [ ! -x "${REPO_ROOT}/tests/.venv/bin/python" ]; then
    echo 'tests/.venv is missing; run make test-venv first' >&2
    exit 2
fi
# Not fatal, but worth saying once rather than four times: the oracle
# cases name tests that skip without libvhdi, and a skipped test scores
# BROKEN here, which reads like a harness fault rather than a missing
# package.
if [ "${LIST_ONLY}" = 'no' ] && [ "${CHECK_PATTERNS}" = 'no' ] \
   && ! command -v vhdiinfo >/dev/null 2>&1; then
    echo 'warning: vhdiinfo is not on PATH (Debian: libvhdi-utils).' >&2
    echo '         The oracle-* cases will report BROKEN: the tests they name' >&2
    echo '         skip without it rather than running.' >&2
    echo >&2
fi

check_src_is_clean() {
    # A mutation is a small, deliberate, COMPILING change: pre-commit
    # and cargo build both pass on mutated source, so a run that was
    # killed before its trap could fire leaves a tree that nothing else
    # in the workflow would object to. Refuse to start on top of that,
    # so the damage is visible here rather than in a later commit.
    local dirty
    dirty="$(git -C "${GIT_ROOT}" status --porcelain -- src/)"
    if [ -z "${dirty}" ]; then
        if report_leftover_backups; then
            echo '  src/ is clean, so those copies are stale; they will be reused or replaced.' >&2
            echo >&2
        fi
        return 0
    fi

    if [ "${ALLOW_DIRTY_SRC}" = 'yes' ]; then
        echo 'warning: src/ has uncommitted modifications and --allow-dirty-src was given.' >&2
        echo "${dirty}" >&2
        echo >&2
        return 0
    fi

    echo 'refusing to start: src/ has uncommitted modifications.' >&2
    echo >&2
    echo "${dirty}" >&2
    echo >&2
    echo 'This harness mutates src/ and restores it afterwards. If an earlier run was' >&2
    echo 'killed (rather than interrupted with Ctrl-C) it can leave its mutation applied,' >&2
    echo 'and a mutation still compiles, so nothing else in the workflow would catch it.' >&2
    echo 'Running now would back up the mutated file as if it were the original.' >&2
    echo >&2
    echo 'Inspect what changed with:' >&2
    echo "    git -C ${GIT_ROOT} diff -- src/" >&2
    echo 'Then restore it:' >&2
    if ! report_leftover_backups; then
        echo "  no backup was kept; discard the modifications with:" >&2
        echo "    git -C ${GIT_ROOT} checkout -- src/" >&2
    fi
    echo >&2
    echo 'If the modifications are your own work in progress and you want them mutated' >&2
    echo 'on top of, re-run with --allow-dirty-src.' >&2
    exit 2
}

if [ "${CHECK_PATTERNS}" = 'yes' ]; then
    echo 'pattern check: no mutation is applied and no test is run.'
    echo
fi
if [ "${LIST_ONLY}" = 'no' ] && [ "${CHECK_PATTERNS}" = 'no' ]; then
    check_src_is_clean
    # Stale logs from an earlier run must not be mistaken for this one's.
    rm -rf -- "${LOG_DIR}"
fi

# ---------------------------------------------------------------------
# The cases
#
# Emitter, in the `create` crate: what a differencing child records
# about its parent and how the parent's path is rendered.
# ---------------------------------------------------------------------

CREATE_LIB='src/crates/create/src/lib.rs'
CREATE_SPARSE='src/crates/create/src/vmdk_sparse.rs'

rust_case 'vhd-locator-platform-code' "${CREATE_LIB}" \
    '                        (b"W2ku", path)' \
    '                        (b"W2ru", path)' \
    create 'vhd_differencing_platform_code_follows_the_path'

rust_case 'vhdx-locator-path-key' "${CREATE_LIB}" \
    '            (vhdx::KEY_ABSOLUTE_WIN32_PATH, path)' \
    '            (vhdx::KEY_RELATIVE_PATH, path)' \
    create 'vhdx_differencing_path_key_follows_the_path'

rust_case 'windows-relative-prefix' "${CREATE_LIB}" \
    'const WINDOWS_RELATIVE_PREFIX: &[u8] = br".\";' \
    'const WINDOWS_RELATIVE_PREFIX: &[u8] = br"_\";' \
    create 'a_bare_name_gains_the_prefix'

rust_case 'separator-collapsing' "${CREATE_LIB}" \
    '        previous_was_separator = is_separator;' \
    '        previous_was_separator = false;' \
    create 'repeated_separators_and_dot_components_collapse'

rust_case 'separator-translation' "${CREATE_LIB}" \
    "        *slot = if is_separator { b'\\\\' } else { *byte };" \
    '        *slot = *byte;' \
    create 'every_separator_is_translated'

rust_case 'dot-slash-consumption' "${CREATE_LIB}" \
    '        if let Some(tail) = rest.strip_prefix(b"./") {' \
    '        if let Some(tail) = rest.strip_prefix(b"../") {' \
    create 'a_leading_dot_slash_is_replaced_not_doubled'

rust_case 'empty-relative-path-refusal' "${CREATE_LIB}" \
    '    if rest.is_empty() {' \
    '    if rest.len() > 4096 {' \
    create 'a_relative_path_that_is_only_dots_is_refused'

rust_case 'backslash-refusal' "${CREATE_LIB}" \
    "    if bytes.contains(&b'\\\\') {" \
    "    if bytes.contains(&b'\\0') {" \
    create 'a_literal_backslash_is_refused_not_rendered'

rust_case 'parent-format-required' "${CREATE_LIB}" \
    '        ImageFormat::Vhd => ImageFormat::Vhd,' \
    '        ImageFormat::Vhd => return true,' \
    create 'a_vpc_child_takes_a_vhd_parent_and_nothing_else'

rust_case 'parent-format-hint-agreement' "${CREATE_LIB}" \
    '    matches!(hint, ImageFormat::Unknown) || hint == detected' \
    '    true' \
    create 'a_hint_the_bytes_disprove_is_refused'

rust_case 'footer-fallback-hint' "${CREATE_LIB}" \
    '        ImageFormat::Raw => matches!(hint, ImageFormat::Unknown | ImageFormat::Vhd),' \
    '        ImageFormat::Raw => true,' \
    create 'a_hint_that_contradicts_vhd_suppresses_the_fallback'

# The backward footer scan, added so a fixed VHD parent is found in the
# last sector rather than only at its offset zero.
rust_case 'vhd-footer-backward-scan' 'src/crates/vhd/src/lib.rs' \
    '    let mut slot = last_sector.len() / FOOTER_SIZE;' \
    '    let mut slot = 1;' \
    vhd 'footer_offset_fixed_4096_sector'

# Read side: how `info` renders a VHDX parent locator back to the user.
VHDX_LIB='src/crates/vhdx/src/lib.rs'

rust_case 'vhdx-posix-relative-rendering' "${VHDX_LIB}" \
    '    let body = match value.strip_prefix(br".\") {' \
    '    let body = match value.strip_prefix(br"._") {' \
    vhdx 'posix_relative_path_undoes_the_windows_rendering'

rust_case 'vhdx-relative-key-convention' "${VHDX_LIB}" \
    '            return Some((relative, true));' \
    '            return Some((relative, false));' \
    vhdx 'only_the_relative_key_is_flagged_as_windows_convention'

# How large a BAT the emitter declares for a differencing child. The
# mutation sizes it by the no-parent rule, which is what instar did
# before: the entries up to the last payload block, rather than whole
# groups of chunk_ratio + 1 entries. At most geometries the shortfall
# vanishes into the 1 MiB region rounding, which is why the named test
# is the one that picks a geometry where it does not.
rust_case 'vhdx-write-differencing-bat-sized-as-dynamic' "${VHDX_LIB}" \
    '        u32::try_from(bat_entry_count(total_blocks_u64, chunk_ratio, has_parent)?).ok()?;' \
    '        u32::try_from(bat_entry_count(total_blocks_u64, chunk_ratio, false)?).ok()?; // MUTATED' \
    create 'vhdx_differencing_bat_region_covers_the_last_group_bitmap'

# The region table and metadata table every VHDX writer shares, written
# the way qemu-img writes them (vhdx_create_new_region_table and
# vhdx_create_new_metadata, qemu 7.0.0 block/vhdx.c). The first sets
# Required on both region entries again, which Disk2VHD and the iotest
# image do and qemu does not. The second flags one virtual-disk item
# IsRequired alone, as instar used to flag all four. No reader instar or
# qemu ships behaves differently on either, so only a test that compares
# the bytes with qemu's sees them.
rust_case 'vhdx-write-region-entries-required' "${VHDX_LIB}" \
    '    let required: u32 = 0;' \
    '    let required: u32 = 1; // MUTATED' \
    vhdx 'region_table_builder'

rust_case 'vhdx-write-virtual-disk-item-flagged-required-only' "${VHDX_LIB}" \
    '    (PAGE_83_DATA_GUID, ITEM_PAGE_83_DATA, 16, VIRTUAL_DISK_ITEM),' \
    '    (PAGE_83_DATA_GUID, ITEM_PAGE_83_DATA, 16, METADATA_ENTRY_IS_REQUIRED), // MUTATED' \
    vhdx 'metadata_builder_writes_qemus_table'

# A fixed image's data start and the BAT filler that places every
# payload block from it, both as qemu-img does (vhdx_create_bat,
# vhdx_block_translate and vhdx_update_bat_table_entry, qemu 7.0.0
# block/vhdx.c). Each of these writes a BAT that qemu-img info accepts
# and that reads back wrong, or at a different offset from qemu's, so
# only a comparison against the pinned structure sees it. The first
# drops the 5 MiB qemu leaves after the BAT region, moving every
# FULLY_PRESENT entry 5 MiB early. The second interleaves sector bitmap
# slots every chunk_ratio entries instead of every chunk_ratio + 1,
# which shifts every payload entry after the first group. The third
# keeps the block offset on a ZERO entry, which Hyper-V refuses. The
# fourth writes a payload entry into a sector bitmap slot, and the fifth
# writes one into the padding past the last entry.
rust_case 'vhdx-write-fixed-data-start-without-the-gap' "${VHDX_LIB}" \
    '        .checked_add(FIXED_DATA_GAP)' \
    '        .checked_add(0) // MUTATED' \
    vhdx 'layout_fixed_data_start_is_4_mib_past_data_start_at_every_pin'

rust_case 'vhdx-write-fixed-bat-interleaved-by-chunk-ratio' "${VHDX_LIB}" \
    '    let group = chunk_ratio.checked_add(1).ok_or(BatFillError::Overflow)?;' \
    '    let group = chunk_ratio.checked_add(0).ok_or(BatFillError::Overflow)?; // MUTATED' \
    vhdx 'fill_fixed_bat_matches_qemu_pins'

rust_case 'vhdx-write-fixed-zero-entry-keeps-the-offset' "${VHDX_LIB}" \
    '                    FixedBlockState::Zero => PAYLOAD_BLOCK_ZERO,' \
    '                    FixedBlockState::Zero => build_bat_entry(PAYLOAD_BLOCK_ZERO, offset), // MUTATED' \
    vhdx 'fill_fixed_bat_matches_qemu_pins'

rust_case 'vhdx-write-fixed-sector-bitmap-slot-given-a-payload-entry' "${VHDX_LIB}" \
    '            let is_sector_bitmap = position_in_group == chunk_ratio;' \
    '            let is_sector_bitmap = position_in_group > chunk_ratio; // MUTATED' \
    vhdx 'fill_fixed_bat_partitions_every_index_like_qemus_forward_map'

rust_case 'vhdx-write-fixed-padding-given-an-entry' "${VHDX_LIB}" \
    '        let entry = if index >= bat_entries {' \
    '        let entry = if index > bat_entries { // MUTATED' \
    vhdx 'fill_fixed_bat_partitions_every_index_like_qemus_forward_map'

# The File Parameters LeaveBlocksAllocated bit plan_vhdx writes, which
# qemu-img sets for a fixed image and only for one
# (vhdx_create_new_metadata, qemu 7.0.0 block/vhdx.c). It changes how no
# reader reads the image, and tells a writer not to free its blocks, so
# setting it on a dynamic image or dropping it from a fixed one writes a
# file every reader opens. The first mutation sets it for both
# subformats, which leaves the two plans' metadata identical; the second
# clears it for both, which a fixed image read back against its pin
# shows.
rust_case 'vhdx-write-leave-blocks-allocated-set-for-dynamic' "${CREATE_LIB}" \
    '        fixed,' \
    '        true, // MUTATED' \
    create 'vhdx_fixed_metadata_differs_from_dynamic_only_in_leave_blocks_allocated'

rust_case 'vhdx-write-leave-blocks-allocated-cleared-for-fixed' "${CREATE_LIB}" \
    '        fixed,' \
    '        false, // MUTATED' \
    create 'vhdx_fixed_round_trips_match_qemu_pins'

# ---------------------------------------------------------------------
# The guest chain walker: composing a differencing VHD or VHDX against
# the device behind it. Everything above this point mutates the code
# that *writes* a differencing image; these mutate the code that reads
# one back.
#
# All of them name a test in the qcow2 crate, because that is where the
# chain walker lives, and all of them need the full input-format feature
# set -- the arms are behind `vhd-input` and `vhdx-input`, so a run
# without them compiles the mutation away and reports a pass nobody
# earned. QCOW2_FEATURES carries that list; it is the same one the
# Makefile and scripts/check-rust.sh use.
#
# Several of these mutations also break a unit test in the `vhd` or
# `vhdx` crate, which is deliberate duplication: the crate test pins the
# helper and the case here pins the arm that calls it, and the two fail
# independently. Running one named test in one package is what keeps
# them separate, since `make test-rust` stops at the first failing crate
# and would never reach the arm.
# ---------------------------------------------------------------------

QCOW2_LIB='src/crates/qcow2/src/lib.rs'
VHD_LIB='src/crates/vhd/src/lib.rs'
VHDX_READ_LIB='src/crates/vhdx/src/lib.rs'
QCOW2_FEATURES='create,vdi-input,parallels-input,qcow1-input,dmg-input,vhd-input,vhdx-input'

# --- VHD: the sector bitmap and its polarity -------------------------

rust_case 'vhd-read-classify-all-child-as-all-parent' "${QCOW2_LIB}" \
    '        VhdChunkOwnership::AllChild
    })' \
    '        VhdChunkOwnership::AllParent // MUTATED
    })' \
    qcow2 'vhd_arm_allocated_block_all_ones_bitmap_reads_wholly_from_child' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhd-read-bitmap-polarity' "${VHD_LIB}" \
    '    (bitmap_byte >> bit) & 1 == 1
}' \
    '    (bitmap_byte >> bit) & 1 == 0 // MUTATED
}' \
    qcow2 'vhd_arm_mixed_bitmap_reads_each_sector_from_the_right_device' \
    --features "${QCOW2_FEATURES}"

# Named against the vhd crate rather than the arm, deliberately. The
# arm calls the coalescer once per ownership run, each time with a
# correct starting byte, so a coalescer that stops at a byte boundary
# serves the same bytes in two runs instead of one and no arm test can
# see it. The run length is the crate's property, so the crate's test
# is the one that guards it. Established by this case failing when it
# named vhd_arm_ownership_run_crossing_a_bitmap_byte.
rust_case 'vhd-read-bitmap-byte-never-advances' "${VHD_LIB}" \
    '        let sector_byte_index = sector / 8;' \
    '        let sector_byte_index = byte_index; // MUTATED' \
    vhd 'ownership_run_crosses_a_bitmap_byte_boundary'

# Also the crate's property rather than the arm's: the arm refuses a
# chunk reaching past its block by a second route, so admitting
# first_sector == sectors_per_block here does not change what the arm
# returns. Established the same way.
rust_case 'vhd-read-block-end-guard-off-by-one' "${VHD_LIB}" \
    '    if sector_count == 0 || bitmap_bytes == 0 || first_sector >= sectors_per_block {' \
    '    if sector_count == 0 || bitmap_bytes == 0 || first_sector > sectors_per_block { // MUTATED' \
    vhd 'ownership_run_refuses_a_request_outside_the_block'

rust_case 'vhd-read-bat-entry-always-block-zero' "${VHD_LIB}" \
    '            return Some(DifferencingBlockLookup::Unallocated);
        }

        // Read BAT entry (u32 BE at table_offset + block_idx * 4)
        let bat_byte_offset = self.table_offset.checked_add(block_idx.checked_mul(4)?)?;' \
    '            return Some(DifferencingBlockLookup::Unallocated);
        }

        // MUTATED
        let bat_byte_offset = self.table_offset;' \
    qcow2 'vhd_arm_second_block_resolves_its_own_bat_entry_and_bitmap' \
    --features "${QCOW2_FEATURES}"

# --- VHD: failing closed at the bottom of a chain --------------------

rust_case 'vhd-read-unallocated-drops-the-guard' "${QCOW2_LIB}" \
    '                        if is_differencing && dev_offset + 1 >= chain_len {
                            return false;
                        }
                        continue;' \
    '                        // MUTATED
                        continue;' \
    qcow2 'vhd_arm_unallocated_block_fails_without_a_following_device' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhd-read-unallocated-guard-ignores-disk-type' "${QCOW2_LIB}" \
    '                        if is_differencing && dev_offset + 1 >= chain_len {' \
    '                        if dev_offset + 1 >= chain_len { // MUTATED' \
    qcow2 'vhd_arm_dynamic_reads_as_a_plain_dynamic_vhd' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhd-read-all-parent-chunk-zero-fills' "${QCOW2_LIB}" \
    '                                    // is a broken image, not the implied
                                    // zero layer a qcow2 chain ends in.
                                    return false;' \
    '                                    // MUTATED
                                    core::ptr::write_bytes(buf, 0, chunk_size as usize);
                                    return true;' \
    qcow2 'vhd_arm_all_parent_owned_chunk_fails_without_a_following_device' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhd-read-classify-swallows-an-undescribed-run' "${QCOW2_LIB}" \
    '        let run = next_vhd_ownership_run(
            call_table,
            state,
            bitmap_host_offset,
            sector,
            sector_byte,
            chunk_size.checked_sub(served)?,
            sector_size,
            input_capacity,
            bytes_read,
        )?;' \
    '        let run = match next_vhd_ownership_run(
            call_table,
            state,
            bitmap_host_offset,
            sector,
            sector_byte,
            chunk_size.checked_sub(served)?,
            sector_size,
            input_capacity,
            bytes_read,
        ) {
            Some(r) => r,
            None => break, // MUTATED
        };' \
    qcow2 'vhd_arm_chunk_crossing_a_block_boundary_is_refused' \
    --features "${QCOW2_FEATURES}"

# --- VHD: the device a run is read from, and in what unit ------------

rust_case 'vhd-read-mixed-arm-pins-device-zero' "${QCOW2_LIB}" \
    '                                    let state = match &mut chain_states.vhd_states[dev_idx] {' \
    '                                    let state = match &mut chain_states.vhd_states[0] { // MUTATED' \
    qcow2 'vhd_arm_composes_a_differencing_child_over_a_differencing_parent' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhd-read-runs-addressed-in-512-byte-sectors' "${QCOW2_LIB}" \
    '            // here rather than left to a reader to rediscover.
            if !read_offset_sectors(
                call_table,
                device_idx,
                run_host,
                buf.add(served as usize),
                run.bytes,
                sector_size,
                scratch,
                bytes_read,
            ) {' \
    '            // here rather than left to a reader to rediscover.
            if !read_offset_sectors(
                call_table,
                device_idx,
                run_host,
                buf.add(served as usize),
                run.bytes,
                512, // MUTATED
                scratch,
                bytes_read,
            ) {' \
    qcow2 'vhd_arm_mixed_bitmap_on_a_large_sector_device' \
    --features "${QCOW2_FEATURES}"

# --- VHD: the narrowed refusal in init_chain_states ------------------
#
# The refusal is no longer unconditional: a differencing child with a
# device behind it in its own chain composes, and only one with nothing
# behind it is refused. Three ways to get that condition wrong, each
# mutating the same clause and each killed by a different case of the
# one named test -- widening it back refuses a chain that should
# compose, removing it admits a child with nothing to compose against,
# and deriving it from the array bound admits a child whose chain is
# one device long inside an array of two.

rust_case 'vhd-read-refusal-widened-to-unconditional' "${QCOW2_LIB}" \
    '                    && !parent_in_chain(chain_config, dev_idx)' \
    '                    && true // MUTATED' \
    qcow2 'vhd_init_refuses_a_differencing_child_with_no_parent_in_its_own_chain' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhd-read-refusal-removed' "${QCOW2_LIB}" \
    '                    && !parent_in_chain(chain_config, dev_idx)' \
    '                    && false // MUTATED' \
    qcow2 'vhd_init_refuses_a_differencing_child_with_no_parent_in_its_own_chain' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhd-read-refusal-names-vhdx' "${QCOW2_LIB}" \
    'send_differencing_refusal(call_table, shared::DifferencingRefusal::STATUS_VHD);' \
    'send_differencing_refusal(call_table, shared::DifferencingRefusal::STATUS_VHDX); // MUTATED' \
    qcow2 'vhd_init_refuses_a_differencing_child_with_no_parent_in_its_own_chain' \
    --features "${QCOW2_FEATURES}"

# Reverts the per-chain judgement to the array-bound form the
# segmentation replaced. The test's two-chain case declares device 1 as
# its own chain, so the segmentation says no parent is behind device 0
# while `dev_idx + 1 >= device_count` says one is -- and a reader that
# believed the latter would compose the child against an unrelated
# image rather than refusing it.
rust_case 'vhd-read-segmentation-reverted-to-device-count' "${QCOW2_LIB}" \
    '                    && !parent_in_chain(chain_config, dev_idx)' \
    '                    && dev_idx + 1 >= device_count // MUTATED' \
    qcow2 'vhd_init_refuses_a_differencing_child_with_no_parent_in_its_own_chain' \
    --features "${QCOW2_FEATURES}"

# --- VHD: the documented survivor ------------------------------------

rust_survivor_case 'vhd-read-classify-stops-at-the-first-mixed-verdict' "${QCOW2_LIB}" \
    '        let run = next_vhd_ownership_run(
            call_table,
            state,
            bitmap_host_offset,
            sector,
            sector_byte,
            chunk_size.checked_sub(served)?,
            sector_size,
            input_capacity,
            bytes_read,
        )?;
        if run.child_owned {
            any_child = true;
        } else {
            any_parent = true;
        }
        served = served.checked_add(run.bytes)?;' \
    '        let run = next_vhd_ownership_run(
            call_table,
            state,
            bitmap_host_offset,
            sector,
            sector_byte,
            chunk_size.checked_sub(served)?,
            sector_size,
            input_capacity,
            bytes_read,
        )?;
        if run.child_owned {
            any_child = true;
        } else {
            any_parent = true;
        }
        if any_child && any_parent {
            break; // MUTATED
        }
        served = served.checked_add(run.bytes)?;' \
    qcow2 'vhd_arm_chunk_crossing_a_block_boundary_is_refused' \
    --features "${QCOW2_FEATURES}"

# --- VHDX: the sector bitmap, which is where it differs from VHD -----

rust_case 'vhdx-read-bitmap-is-most-significant-bit-first' "${VHDX_READ_LIB}" \
    '    let bit = sector_in_group % 8;' \
    '    let bit = 7 - (sector_in_group % 8); // MUTATED' \
    qcow2 'vhdx_arm_mixed_block_reads_each_sector_from_the_right_device' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhdx-read-bitmap-granule-is-512' "${QCOW2_LIB}" \
    '    let logical_sector_size = u64::from(state.logical_sector_size);
    // Round the span up to whole sectors.' \
    '    let logical_sector_size = 512u64; // MUTATED
    let _ = state.logical_sector_size;
    // Round the span up to whole sectors.' \
    qcow2 'vhdx_arm_mixed_block_at_a_four_kilobyte_logical_sector_size' \
    --features "${QCOW2_FEATURES}"

# The VHDX coalescer has the same shape and the same answer: the arm
# re-enters it per run, so the within-call byte advance is the crate's
# property.
rust_case 'vhdx-read-bitmap-byte-never-advances' "${VHDX_READ_LIB}" \
    '        let sector_byte_index = sector / 8;' \
    '        let sector_byte_index = byte_index; // MUTATED' \
    vhdx 'ownership_run_crosses_a_bitmap_byte_boundary'

rust_case 'vhdx-read-bits-numbered-from-the-block' "${VHDX_READ_LIB}" \
    '    let group_first_byte = group.checked_mul(chunk_ratio)?.checked_mul(block_size)?;' \
    '    let group_first_byte = virtual_offset.checked_div(block_size)?.checked_mul(block_size)?; // MUTATED' \
    qcow2 'vhdx_arm_block_later_in_a_chunk_group_uses_its_own_bitmap_bits' \
    --features "${QCOW2_FEATURES}"

# --- VHDX: finding the sector bitmap entry in an interleaved BAT -----

rust_case 'vhdx-read-sb-index-drops-the-chunk-ratio-term' "${VHDX_READ_LIB}" \
    '    group
        .checked_mul(chunk_ratio.checked_add(1)?)?
        .checked_add(chunk_ratio)' \
    '    // MUTATED
    group.checked_mul(chunk_ratio.checked_add(1)?)' \
    qcow2 'vhdx_arm_mixed_block_reads_each_sector_from_the_right_device' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhdx-read-sb-index-drops-the-group-stride' "${VHDX_READ_LIB}" \
    '        .checked_mul(chunk_ratio.checked_add(1)?)?' \
    '        .checked_mul(1)? // MUTATED' \
    qcow2 'vhdx_arm_block_in_the_second_chunk_group_finds_its_own_bitmap' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhdx-read-differencing-bat-sized-as-dynamic' "${VHDX_READ_LIB}" \
    '        let sb_bat_entry_bound = if metadata.has_parent {' \
    '        let sb_bat_entry_bound = if false {  // MUTATED' \
    qcow2 'vhdx_arm_mixed_block_in_a_partial_chunk_group' \
    --features "${QCOW2_FEATURES}"

# --- VHDX: which sector bitmap states may be used --------------------

rust_case 'vhdx-read-sb-accepts-any-state-at-all' "${VHDX_READ_LIB}" \
    '        if state != SB_BLOCK_PRESENT {
            return None;
        }' \
    '        if false { // MUTATED
            return None;
        }' \
    qcow2 'vhdx_arm_sector_bitmap_in_an_undefined_state_fails_the_read' \
    --features "${QCOW2_FEATURES}"

# --- VHDX: absent, zero, and the block boundary ----------------------

rust_case 'vhdx-read-zero-merged-into-not-present' "${QCOW2_LIB}" \
    '                        core::ptr::write_bytes(buf, 0, chunk_size as usize);
                        return true;
                    }
                    Some(VhdxBlockLookup::Present { host_byte_offset }) => (host_byte_offset, None),' \
    '                        continue; // MUTATED
                    }
                    Some(VhdxBlockLookup::Present { host_byte_offset }) => (host_byte_offset, None),' \
    qcow2 'vhdx_arm_zero_and_absent_blocks_differ_for_a_differencing_child' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhdx-read-block-boundary-cap-removed' "${QCOW2_LIB}" \
    '                    if chunk_size > block_bytes_remaining {
                        return false;
                    }' \
    '                    let _ = block_bytes_remaining; // MUTATED' \
    qcow2 'vhdx_arm_chunk_reaching_past_its_payload_block_is_refused' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhdx-read-partially-present-without-a-parent' "${VHDX_READ_LIB}" \
    '                if !self.has_parent {
                    return None;
                }' \
    '                if false { // MUTATED
                    return None;
                }' \
    qcow2 'vhdx_arm_partially_present_without_a_parent_is_refused' \
    --features "${QCOW2_FEATURES}"

# --- VHDX: failing closed at the bottom of a chain -------------------

rust_case 'vhdx-read-absent-block-drops-the-guard' "${QCOW2_LIB}" \
    '                        if has_parent {
                            let remaining = match devices_behind(chain_len, dev_offset) {
                                Some(r) => r,
                                None => return false,
                            };
                            if remaining == 0 {
                                return false;
                            }
                        }
                        continue;' \
    '                        // MUTATED
                        continue;' \
    qcow2 'vhdx_arm_absent_block_fails_without_a_following_device' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhdx-read-all-parent-chunk-zero-fills' "${QCOW2_LIB}" \
    '                            // not the implied zero layer a qcow2 chain
                            // ends in.
                            return false;' \
    '                            // MUTATED
                            core::ptr::write_bytes(buf, 0, chunk_size as usize);
                            return true;' \
    qcow2 'vhdx_arm_all_parent_owned_chunk_fails_without_a_following_device' \
    --features "${QCOW2_FEATURES}"

# --- VHDX: reading from part way into a sector -----------------------

rust_case 'vhdx-read-run-ignores-the-leading-sector-byte' "${QCOW2_LIB}" \
    '    let run_bytes = u64::from(run.sectors)
        .checked_mul(logical_sector_size)?
        .checked_sub(sector_byte)?;' \
    '    let run_bytes = u64::from(run.sectors).checked_mul(logical_sector_size)?; // MUTATED' \
    qcow2 'vhdx_arm_mixed_chunk_at_an_unaligned_virtual_offset' \
    --features "${QCOW2_FEATURES}"

# --- VHDX: the narrowed refusal in init_chain_states -----------------
#
# The VHDX twins of the four VHD cases above; see the reasoning there.

rust_case 'vhdx-read-refusal-names-vhd' "${QCOW2_LIB}" \
    'send_differencing_refusal(call_table, shared::DifferencingRefusal::STATUS_VHDX);' \
    'send_differencing_refusal(call_table, shared::DifferencingRefusal::STATUS_VHD); // MUTATED' \
    qcow2 'vhdx_init_refuses_a_differencing_child_with_no_parent_in_its_own_chain' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhdx-read-refusal-widened-to-unconditional' "${QCOW2_LIB}" \
    '                if state.has_parent && !parent_in_chain(chain_config, dev_idx) {' \
    '                if state.has_parent && true { // MUTATED' \
    qcow2 'vhdx_init_refuses_a_differencing_child_with_no_parent_in_its_own_chain' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhdx-read-refusal-removed' "${QCOW2_LIB}" \
    '                if state.has_parent && !parent_in_chain(chain_config, dev_idx) {' \
    '                if state.has_parent && false { // MUTATED' \
    qcow2 'vhdx_init_refuses_a_differencing_child_with_no_parent_in_its_own_chain' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhdx-read-segmentation-reverted-to-device-count' "${QCOW2_LIB}" \
    '                if state.has_parent && !parent_in_chain(chain_config, dev_idx) {' \
    '                if state.has_parent && dev_idx + 1 >= device_count { // MUTATED' \
    qcow2 'vhdx_init_refuses_a_differencing_child_with_no_parent_in_its_own_chain' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhdx-read-mixed-chunk-zero-fills-the-parent-share' "${QCOW2_LIB}" \
    '                                // chunk cannot be served, and zeros
                                // would be wrong data reported as
                                // success.
                                return false;' \
    '                                // MUTATED
                                core::ptr::write_bytes(buf, 0, chunk_size as usize);' \
    qcow2 'vhdx_arm_mixed_chunk_fails_without_a_following_device' \
    --features "${QCOW2_FEATURES}"

# --- VHDX: no block begins inside the headers ------------------------
#
# Offset zero is its own guard, independent of the overlap test below:
# the file identifier and headers are fixed structure, not region
# table entries, so a region table a writer never touches would leave
# nothing for the overlap test to catch there. Each case mutates only
# the zero check, leaving the overlap check beside it intact, so a
# mutation that silently relied on the other guard to cover for it
# would still be caught.

rust_case 'vhdx-read-sb-offset-zero-accepted' "${VHDX_READ_LIB}" \
    '        if file_offset == 0 {
            return None;
        }' \
    '        if false { // MUTATED
            return None;
        }' \
    qcow2 'vhdx_arm_block_at_file_offset_zero_is_refused' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhdx-read-full-payload-offset-zero-accepted' "${VHDX_READ_LIB}" \
    '                if file_offset == 0 {
                    return None;
                }
                if self.block_overlaps_a_declared_region(file_offset, u64::from(self.block_size)) {
                    return None;
                }
                let intra_block_offset = virtual_offset % self.block_size as u64;
                Some(VhdxBlockLookup::Present {' \
    '                if false { // MUTATED
                    return None;
                }
                if self.block_overlaps_a_declared_region(file_offset, u64::from(self.block_size)) {
                    return None;
                }
                let intra_block_offset = virtual_offset % self.block_size as u64;
                Some(VhdxBlockLookup::Present {' \
    qcow2 'vhdx_arm_block_at_file_offset_zero_is_refused' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhdx-read-partial-payload-offset-zero-accepted' "${VHDX_READ_LIB}" \
    '                if file_offset == 0 {
                    return None;
                }
                if self.block_overlaps_a_declared_region(file_offset, u64::from(self.block_size)) {
                    return None;
                }
                let intra_block_offset = virtual_offset % self.block_size as u64;
                Some(VhdxBlockLookup::PartiallyPresent {' \
    '                if false { // MUTATED
                    return None;
                }
                if self.block_overlaps_a_declared_region(file_offset, u64::from(self.block_size)) {
                    return None;
                }
                let intra_block_offset = virtual_offset % self.block_size as u64;
                Some(VhdxBlockLookup::PartiallyPresent {' \
    qcow2 'vhdx_arm_block_at_file_offset_zero_is_refused' \
    --features "${QCOW2_FEATURES}"

# --- VHDX: no block begins inside the BAT or metadata region ---------
#
# A low-water mark fixed at 1 MiB could not catch this one: an offset
# inside the BAT or metadata region of a small image is still above
# 1 MiB. The check is now an overlap test against every region the
# image declares, which SPEC(VHDX) does not promise precedes the
# blocks it coexists with -- see the trailing-region case below for
# the layout that makes that matter. Each case here mutates only the
# overlap check, leaving the offset-zero guard beside it intact.

rust_case 'vhdx-read-sb-offset-inside-region-accepted' "${VHDX_READ_LIB}" \
    '        if self.block_overlaps_a_declared_region(file_offset, u64::from(SB_BLOCK_SIZE)) {
            return None;
        }' \
    '        if false { // MUTATED
            return None;
        }' \
    qcow2 'vhdx_arm_block_inside_a_declared_region_is_refused' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhdx-read-full-payload-offset-inside-region-accepted' "${VHDX_READ_LIB}" \
    '                if self.block_overlaps_a_declared_region(file_offset, u64::from(self.block_size)) {
                    return None;
                }
                let intra_block_offset = virtual_offset % self.block_size as u64;
                Some(VhdxBlockLookup::Present {' \
    '                if false { // MUTATED
                    return None;
                }
                let intra_block_offset = virtual_offset % self.block_size as u64;
                Some(VhdxBlockLookup::Present {' \
    qcow2 'vhdx_arm_block_inside_a_declared_region_is_refused' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhdx-read-partial-payload-offset-inside-region-accepted' "${VHDX_READ_LIB}" \
    '                if self.block_overlaps_a_declared_region(file_offset, u64::from(self.block_size)) {
                    return None;
                }
                let intra_block_offset = virtual_offset % self.block_size as u64;
                Some(VhdxBlockLookup::PartiallyPresent {' \
    '                if false { // MUTATED
                    return None;
                }
                let intra_block_offset = virtual_offset % self.block_size as u64;
                Some(VhdxBlockLookup::PartiallyPresent {' \
    qcow2 'vhdx_arm_block_inside_a_declared_region_is_refused' \
    --features "${QCOW2_FEATURES}"

# The overlap check narrowed back to differencing images only. Every
# case above drives a differencing child, so all three still pass: it
# is the plain dynamic read -- the one the fix quietly tightened, and
# the one a reader of the issue would not expect to be affected --
# that this catches.

rust_case 'vhdx-read-overlap-check-gated-on-has-parent' "${VHDX_READ_LIB}" \
    '                if self.block_overlaps_a_declared_region(file_offset, u64::from(self.block_size)) {
                    return None;
                }
                let intra_block_offset = virtual_offset % self.block_size as u64;
                Some(VhdxBlockLookup::Present {' \
    '                if self.has_parent // MUTATED
                    && self.block_overlaps_a_declared_region(file_offset, u64::from(self.block_size))
                {
                    return None;
                }
                let intra_block_offset = virtual_offset % self.block_size as u64;
                Some(VhdxBlockLookup::Present {' \
    qcow2 'vhdx_arm_dynamic_block_inside_a_declared_region_is_refused' \
    --features "${QCOW2_FEATURES}"

# "Any entry in the region table" is any of the first eight, and the
# two entries every fixture writes both sit at the front -- so the
# claim rested on entries no test had ever moved. Stopping the scan
# after the BAT and metadata entries leaves every case above passing.

rust_case 'vhdx-read-region-scan-stops-before-the-eighth-entry' "${VHDX_READ_LIB}" \
    '        let mut region_count: u32 = 0;

        for i in 0..entry_count.min(8) {' \
    '        let mut region_count: u32 = 0;

        for i in 0..entry_count.min(2) { // MUTATED: scan stops after BAT + metadata' \
    qcow2 'vhdx_overlap_check_covers_the_eighth_region_table_entry' \
    --features "${QCOW2_FEATURES}"

# The regression the overlap test exists to prevent, which none of the
# cases above can catch: a bound that refuses everything below the end
# of the highest region. Every "inside a region" case still passes
# under it, because a block inside a region is also below that mark.
# Only a region declared *after* the blocks tells the two apart.

rust_case 'vhdx-read-overlap-replaced-by-a-high-water-mark' "${VHDX_READ_LIB}" \
    '        self.regions[..self.region_count as usize]
            .iter()
            .any(|&(region_offset, region_length)| {
                ranges_overlap(offset, len, region_offset, region_length)
            })' \
    '        // MUTATED: overlap test replaced by a high-water mark
        let _ = len;
        let mark = self.regions[..self.region_count as usize]
            .iter()
            .map(|&(region_offset, region_length)| region_offset + u64::from(region_length))
            .max()
            .unwrap_or(0);
        offset < mark' \
    qcow2 'vhdx_arm_block_before_a_trailing_region_is_not_refused' \
    --features "${QCOW2_FEATURES}"

# A region declaring zero length names no bytes, so it overlaps
# nothing. Dropping the early answer restores a predicate that reduced
# to `offset < region_offset < end` for an empty region: it waved
# through an entry at or below the block's start and refused one whose
# offset fell strictly inside the block. Every case above keeps passing,
# because the only zero-length entries they carry sit at offset 0.

rust_case 'vhdx-read-empty-region-not-answered-early' "${VHDX_READ_LIB}" \
    '    if len == 0 || region_len == 0 {
        return false;
    }' \
    '    if false { // MUTATED: empty ranges no longer answered early
        return false;
    }' \
    qcow2 'vhdx_zero_length_region_inside_a_block_does_not_refuse_it' \
    --features "${QCOW2_FEATURES}"

# --- VHDX: the device a mixed chunk resumes on -----------------------

rust_case 'vhdx-read-mixed-arm-pins-device-zero' "${QCOW2_LIB}" \
    '                            let state = match &mut chain_states.vhdx_states[dev_idx] {
                                Some(s) => s,
                                None => return false,
                            };
                            // compressed_buf becomes the sub-sector' \
    '                            let state = match &mut chain_states.vhdx_states[0] { // MUTATED
                                Some(s) => s,
                                None => return false,
                            };
                            // compressed_buf becomes the sub-sector' \
    qcow2 'vhdx_arm_composes_a_differencing_child_over_a_differencing_parent' \
    --features "${QCOW2_FEATURES}"

# --- VHDX: a chunk group of no sectors is not a small group ----------

rust_case 'vhdx-read-zero-sector-group-allowed' "${VHDX_READ_LIB}" \
    '        if sectors == 0 {
            return None;
        }' \
    '        if false { // MUTATED
            return None;
        }' \
    vhdx 'sectors_per_chunk_group_refuses_a_degenerate_geometry'

# --- qcow2: a subcluster allocated at host offset zero ---------------
#
# Not a differencing-format case, but the same class of wrong answer
# and found by the chain-compose fuzz target: a span the reader never
# wrote, returned under success (#650). qemu calls such an entry
# INVALID and fails the read, and so does instar, by name. The first
# case removes the refusal, so the read returns success over a buffer
# nothing wrote. The second is the vacuity guard: it removes the
# classifier's alloc-bit check, so that if the classification ever
# stops calling the entry Invalid, the refusal arm is never reached
# and the first case would be testing dead code.
rust_case 'qcow2-subcluster-alloc-at-host-zero-not-refused' "${QCOW2_LIB}" \
    '                        send_refused_l2_entry(
                            call_table,
                            dev_idx as u32,
                            RefusedL2Entry::Invalid { virtual_offset },
                        );
                        return false;' \
    '                        let _ = virtual_offset;
                        return true; // MUTATED: the refusal removed' \
    qcow2 'extended_l2_wide_path_refuses_an_alloc_bit_at_host_zero' \
    --features "${QCOW2_FEATURES}"

rust_case 'qcow2-subcluster-alloc-at-host-zero-not-invalid' "${QCOW2_LIB}" \
    '        ClusterType::Unallocated => {
            if alloc_bits != 0 {
                SubclusterType::Invalid' \
    '        ClusterType::Unallocated => {
            if false { // MUTATED
                SubclusterType::Invalid' \
    qcow2 'extended_l2_alloc_bit_at_host_zero_is_invalid' \
    --features "${QCOW2_FEATURES}"

# A chunk handed to a qcow2 device with smaller clusters than the
# chunk spans several of its clusters, which are not adjacent on the
# host. Removing the split makes the backing device read one cluster's
# worth from the first host cluster and leave the rest of the buffer
# as it was, under success.
rust_case 'qcow2-chunk-not-split-at-backing-clusters' "${QCOW2_LIB}" \
    '                if chunk_crosses_granule(virtual_offset, chunk_size, qcow2_cluster_size) {' \
    '                if false { // MUTATED' \
    qcow2 'sc_unallocated_runs_split_at_smaller_backing_clusters' \
    --features "${QCOW2_FEATURES}"

# --- External data devices: in the chain's segment, not a layer -------
#
# The host puts a data-file image's data device, and a VMDK flat
# descriptor's extents, in the slots after the image, inside its
# segment, and marks each with FLAG_DATA_DEVICE (#792). The reader steps
# over a marked device at the top of its device loop, chain init checks
# that the marks are where the host puts them, and the descriptor's
# extent walk stops at the end of its run of marked devices.
#
# The first three cases remove the reader's skip, each caught by a
# different test, because the reader reaches the next device in two
# different ways -- a `continue` for a wholly unallocated cluster, and a
# descent for a run of unallocated subclusters -- and the data device
# can be the last device in the chain or sit in front of a backing
# file. One check covers all of them, so one test catching it would not
# show the others are guarded.
DATA_DEVICE_SKIP='        if chain_config.devices[dev_idx].is_data_device() {
            continue;
        }'
DATA_DEVICE_SKIP_REMOVED='        if false { // MUTATED: a data device read as a layer
            continue;
        }'

rust_case 'qcow2-data-device-read-as-the-next-layer' "${QCOW2_LIB}" \
    "${DATA_DEVICE_SKIP}" "${DATA_DEVICE_SKIP_REMOVED}" \
    qcow2 'sc_issue_792_unallocated_cluster_in_a_data_file_image_reads_the_backing_file' \
    --features "${QCOW2_FEATURES}"

rust_case 'qcow2-data-device-read-at-the-bottom-of-the-chain' "${QCOW2_LIB}" \
    "${DATA_DEVICE_SKIP}" "${DATA_DEVICE_SKIP_REMOVED}" \
    qcow2 'sc_issue_792_unallocated_cluster_without_a_backing_file_reads_zeros' \
    --features "${QCOW2_FEATURES}"

rust_case 'qcow2-data-device-read-by-a-subcluster-descent' "${QCOW2_LIB}" \
    "${DATA_DEVICE_SKIP}" "${DATA_DEVICE_SKIP_REMOVED}" \
    qcow2 'sc_issue_792_unallocated_subcluster_runs_descend_past_the_data_device' \
    --features "${QCOW2_FEATURES}"

# The extent walk back to its old bound, the whole extent table rather
# than the device's own run of it: a read past a descriptor's last
# extent takes the entry after it -- under `compare`, the first extent
# of the other input's descriptor -- as one more extent of this one.
rust_case 'vmdk-descriptor-extent-walk-unbounded' "${QCOW2_LIB}" \
    '    let extents = chain_config.device_extents(dev_idx);' \
    '    let extents = &chain_config.extents // MUTATED
        [..(chain_config.extent_count as usize).min(shared::MAX_CHAIN_EXTENTS)];' \
    qcow2 'vmdk_descriptor_extent_walk_stops_at_its_last_extent' \
    --features "${QCOW2_FEATURES}"

# One case per clause of ChainConfig::data_devices_are_owned, which
# lives in the shared crate and is caught through chain init in the
# qcow2 crate. Each named test holds a config that breaks only the
# clause its case removes, so no clause can be deleted behind another.
# The fourth narrows "the slot after the owner" to "any slot after the
# owner", which is the looser reading of where a data device may sit,
# and the last lets one owner claim a run of marked devices rather than
# the single slot a qcow2's data file takes.
SHARED_LIB='src/shared/src/lib.rs'

rust_case 'chain-config-data-device-at-a-chain-top-accepted' "${SHARED_LIB}" \
    '                .is_some_and(|top| top.is_data_device())' \
    '                .is_some_and(|_| false) // MUTATED' \
    qcow2 'init_chain_states_refuses_a_data_device_at_the_top_of_a_chain' \
    --features "${QCOW2_FEATURES}"

rust_case 'chain-config-data-device-index-on-any-device-accepted' "${SHARED_LIB}" \
    '            if info.is_data_device() || !matches!(info.detected_format(), ImageFormat::Qcow2) {' \
    '            if false { // MUTATED' \
    qcow2 'init_chain_states_refuses_a_data_device_index_on_a_device_that_cannot_own_one' \
    --features "${QCOW2_FEATURES}"

rust_case 'chain-config-data-device-index-not-checked' "${SHARED_LIB}" \
    '            if data != owner + 1 || data >= device_count || !devices[data].is_data_device() {' \
    '            if false { // MUTATED' \
    qcow2 'init_chain_states_refuses_a_data_device_index_that_misses_the_next_slot' \
    --features "${QCOW2_FEATURES}"

rust_case 'chain-config-data-device-index-any-later-slot' "${SHARED_LIB}" \
    '            if data != owner + 1 || data >= device_count || !devices[data].is_data_device() {' \
    '            if data <= owner || data >= device_count || !devices[data].is_data_device() { // MUTATED' \
    qcow2 'init_chain_states_refuses_a_data_device_index_that_misses_the_next_slot' \
    --features "${QCOW2_FEATURES}"

rust_case 'chain-config-unclaimed-data-device-accepted' "${SHARED_LIB}" \
    '            .all(|(info, &claimed)| claimed || !info.is_data_device())' \
    '            .all(|(_, &claimed)| claimed || true) // MUTATED' \
    qcow2 'init_chain_states_refuses_a_data_device_no_image_claims' \
    --features "${QCOW2_FEATURES}"

rust_case 'chain-config-qcow2-claims-a-run' "${SHARED_LIB}" \
    '            claimed[data] = true;' \
    '            let mut d = data; // MUTATED
            while d < device_count && devices[d].is_data_device() {
                claimed[d] = true;
                d += 1;
            }' \
    qcow2 'init_chain_states_refuses_a_second_data_device_after_a_qcow2' \
    --features "${QCOW2_FEATURES}"

# The host half. The first writes data devices unmarked, which the
# guest reads as #792 did; the second passes an info operation's flags
# through with the mark intact, so an image could make the guest step
# over it. Both are caught by reading the host's config back as the
# guest's own type. The vmm crate's package is `instar`.
VMM_MAIN_LIB='src/vmm/src/main.rs'
VMM_SERIAL_LIB='src/vmm/src/serial.rs'
VMM_FAILURE_LIB='src/vmm/src/serial/failure.rs'
VMM_OUTPUT_EXTENTS_LIB='src/vmm/src/output_extents.rs'
VMM_CHAIN_DISCOVERY_LIB='src/vmm/src/chain_discovery.rs'
VMM_CHAIN_DEVICES_LIB='src/vmm/src/chain_devices.rs'
VMM_IMAGE_INPUT_LIB='src/vmm/src/image_input.rs'
VMM_REBASE_LIB='src/vmm/src/commands/rebase.rs'
VMM_COMMIT_LIB='src/vmm/src/commands/commit.rs'

rust_case 'vmm-data-device-written-unmarked' "${VMM_CHAIN_DEVICES_LIB}" \
    '            guest_mem.write_obj(
                shared::ChainDeviceInfo::FLAG_DATA_DEVICE,
                device_field!(dev_offset, flags),
            )?;' \
    '            guest_mem.write_obj(0u32, device_field!(dev_offset, flags))?; // MUTATED' \
    instar 'write_chain_device_entries_marks_every_data_device_and_nothing_else'

rust_case 'vmm-image-flags-keep-the-data-device-mark' "${VMM_CHAIN_DEVICES_LIB}" \
    '            image.flags & !shared::ChainDeviceInfo::FLAG_DATA_DEVICE,' \
    '            image.flags, // MUTATED' \
    instar 'write_chain_device_entries_marks_every_data_device_and_nothing_else'

# A VMDK descriptor's extents are laid out into one device twice over,
# once for the table the guest reads and once to open the files as that
# device. The first case measures the files per pass again, which is
# what let the two passes put one extent at two offsets: a file that
# grew between them moved every later extent's base in one pass only,
# and the guest then read inside the wrong extent and was told it
# succeeded. The second reads a length the host never got as zero, which
# stacks every later extent on top of it. The third guesses FLAT for an
# extent that arrived with no kind, which reads a sparse extent's header
# as data. The fourth attaches a descriptor for writing, where a write
# across the member boundary cannot be routed to a file. The fifth and
# sixth restore an unguarded open on a path the descriptor named, and
# the last stops requiring a member to be a regular file, which reads a
# lengthless node's whole extent as zeros and calls it a success.

rust_case 'vmm-descriptor-layout-measured-per-pass' "${VMM_CHAIN_DEVICES_LIB}" \
    '        let file_length = extent.file_length.clone().map_err(|e| {
            format!(
                "VMDK descriptor '"'"'{}'"'"' extent '"'"'{}'"'"': {e}",
                terminal_safe_path(&image.path),
                terminal_safe_path(&extent.path)
            )
        })?;' \
    '        let file_length = std::fs::metadata(&extent.path) // MUTATED
            .map_err(|e| {
                format!(
                    "VMDK descriptor '"'"'{}'"'"' extent '"'"'{}'"'"': {e}",
                    terminal_safe_path(&image.path),
                    terminal_safe_path(&extent.path)
                )
            })?
            .len();' \
    instar 'a_descriptors_layout_ignores_a_file_that_changed_after_discovery'

rust_case 'vmm-descriptor-layout-unmeasured-extent-is-zero' "${VMM_CHAIN_DEVICES_LIB}" \
    '        let file_length = extent.file_length.clone().map_err(|e| {
            format!(
                "VMDK descriptor '"'"'{}'"'"' extent '"'"'{}'"'"': {e}",
                terminal_safe_path(&image.path),
                terminal_safe_path(&extent.path)
            )
        })?;' \
    '        let file_length = extent.file_length.clone().unwrap_or(0); // MUTATED' \
    instar 'layout_descriptor_extents_refuses_an_extent_it_could_not_measure'

rust_case 'vmm-descriptor-extent-with-no-kind-read-as-flat' "${VMM_CHAIN_DEVICES_LIB}" \
    '            None => {
                return Err(format!(
                    "internal error: VMDK descriptor '"'"'{}'"'"' extent '"'"'{}'"'"' reached device \
                     attachment without the kind its descriptor line declared",
                    terminal_safe_path(&image.path),
                    terminal_safe_path(&extent.path)
                )
                .into());
            }
        };' \
    '            None => shared::ChainExtent::KIND_FLAT, // MUTATED
        };' \
    instar 'layout_descriptor_extents_refuses_an_extent_whose_kind_did_not_arrive'

rust_case 'vmm-descriptor-attached-for-writing' "${VMM_CHAIN_DEVICES_LIB}" \
    '        if is_rw && image.is_vmdk_descriptor() {' \
    '        if false { // MUTATED' \
    instar 'open_chain_devices_rw_refuses_a_vmdk_descriptor_in_a_writable_slot'

# The backing-file allowlist says where an extent path may point, not
# what kind of file it may point at, and opening a FIFO blocks with no
# timeout. Both cases restore the unguarded open: the first in the one
# place the host reads an extent's own header, which `instar info`
# reaches, and the second in the device a descriptor's extents make up.
CHAIN_LIB='src/vmm/src/chain.rs'
BACKING_LIB='src/vmm/src/backing.rs'

rust_case 'vmm-extent-header-read-opens-anything' "${CHAIN_LIB}" \
    '    let mut file = crate::backing::open_input(path, PathOrigin::Walked)
        .map_err(|e| format!("could not be opened: {e}"))?;
    if !file.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return Err("is not a regular file".to_string());
    }' \
    '    let mut file = std::fs::File::open(path) // MUTATED
        .map_err(|e| format!("could not be opened: {e}"))?;' \
    instar 'chain::tests::a_fifo_extent_reports_no_cluster_size_without_blocking'

rust_case 'vmm-concatenated-member-opens-anything' "${BACKING_LIB}" \
    '            let file = open_without_following(path)?;' \
    '            let file = File::open(path)?; // MUTATED' \
    instar 'test_concatenated_fifo_member_does_not_block'

rust_case 'vmm-concatenated-member-length-not-required' "${BACKING_LIB}" \
    '            let metadata = file.metadata()?;
            if !metadata.is_file() {' \
    '            let metadata = file.metadata()?; // MUTATED
            if false {' \
    instar 'test_concatenated_refuses_a_character_device_member'

# `commit` probes its backing file for writability, and with no `-b` that
# path is the overlay's own recorded reference. Restoring the open by name
# puts back the window where the probe answers for a symlink's target and
# the commit writes something else.
rust_case 'vmm-commit-write-probe-follows-a-symlink' "${BACKING_LIB}" \
    '        PathOrigin::Walked => openat2_no_symlinks(
            path,
            libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOCTTY,
            OpenDirection::Write,
        ),' \
    '        PathOrigin::Walked => OpenOptions::new().read(true).write(true).open(path), // MUTATED' \
    instar 'a_walked_write_target_is_opened_without_following_a_symlink'

# An external data file holds the image's content, so the subcommands that
# read an image read it. Dropping the read side of that classification is
# what would let a FIFO named as one reach the blocking open again.
rust_case 'vmm-data-file-read-side-ungated' 'src/vmm/src/fetch/scope.rs' \
    '            Self::Refuse(Refusal::DataFile { op }) if op != "create" => Some(op),' \
    '            Self::Refuse(Refusal::DataFile { op }) if false => Some(op), // MUTATED' \
    instar 'a_data_file_is_gated_in_the_direction_the_subcommand_opens_it'

# The walk tags each hop it takes `Walked`, which is what sends the probe
# of that image through the proved open rather than through a second open
# of the name. Tagging the hop `Argument` instead is the state before the
# chain carried an origin at all: the probe opens the reference blocking,
# and a FIFO named as a backing file waits there for a writer. The test
# below has a timeout, so the hang is what fails it.
integration_case 'vmm-chain-hop-origin-not-carried' "${VMM_CHAIN_DISCOVERY_LIB}" \
    '                        current = backing_resolved;
                        origin = PathOrigin::Walked;' \
    '                        current = backing_resolved;
                        origin = PathOrigin::Argument; // MUTATED' \
    'test_input_gate.TestWalkedReferenceType.test_fifo_backing_reference_is_refused_from_the_descriptor'

# The gate stats a relative backing reference where the operation will
# open it, beside the image. Skipping it instead is the state in which
# `rebase -b base.qcow2 overlay.qcow2` passed the gate and then blocked on
# a FIFO of that name beside the overlay, with no output: the #1173 hang
# reached through the one argument shape the gate did not resolve.
rust_case 'vmm-relative-backing-reference-ungated' 'src/vmm/src/fetch/scope.rs' \
    '            let Some(dir) = anchor.as_deref().and_then(std::path::Path::parent) else {
                continue;
            };
            path = dir.join(&path);' \
    '            continue; // MUTATED' \
    instar 'fetch::scope::tests::a_relative_backing_reference_is_judged_beside_the_image'

# A chain says where its own top came from. Deriving it from the position
# instead calls index 0 an argument in every chain -- including the
# parents-only sub-chain `rebase` attaches, whose every entry is a
# reference an image named. That is the inference `AGENTS.md` forbids, and
# it opens a walked path by name.
rust_case 'vmm-chain-top-origin-derived-from-position' "${CHAIN_LIB}" \
    '        if position == 0 {
            self.top_origin
        } else {
            PathOrigin::Walked
        }' \
    '        if position == 0 {
            PathOrigin::Argument // MUTATED
        } else {
            PathOrigin::Walked
        }' \
    instar 'open_chain_devices_rw_refuses_a_walked_image_in_a_writable_slot'

# A descriptor's own allocation is measured from the descriptor the
# resolution read. Zeroing it is what a failed re-open of the name reported
# before the figure came back with the extents: an allocation of zero, which
# is a readable empty descriptor and not a failure.
rust_case 'vmm-descriptor-length-not-measured' "${CHAIN_LIB}" \
    '    let descriptor_size = descriptor_metadata.len();' \
    '    let descriptor_size = 0; // MUTATED' \
    instar 'chain::tests::a_resolution_reports_the_length_of_the_descriptor_it_read'

# A walked top is handed to chain discovery already physical, so
# canonicalising it is the second, symlink-following resolution of the name
# the walk proved -- and `commit` is the caller that reaches it that way.
rust_case 'vmm-walked-top-canonicalised-again' "${VMM_CHAIN_DISCOVERY_LIB}" \
    '    let mut current = match top_origin {
        PathOrigin::Walked => top_image.to_path_buf(),' \
    '    let mut current = match top_origin {
        PathOrigin::Walked => top_image.canonicalize().map_err(|e| {
            ChainError::PathResolutionError(format!("{}: {}", top_image.display(), e))
        })?, // MUTATED' \
    instar 'a_walked_top_is_not_resolved_again_by_chain_discovery'

# The descriptor peek is the first open of a walked path, so flattening its
# failure to "not a descriptor" hides a kernel without openat2, a seccomp
# policy that blocks it, and a symlink planted since the walk.
rust_case 'vmm-walked-peek-failure-flattened' "${VMM_CHAIN_DISCOVERY_LIB}" \
    '            Err(_) if origin == PathOrigin::Argument => false,' \
    '            Err(_) => false, // MUTATED' \
    instar 'a_walked_top_is_not_resolved_again_by_chain_discovery'

# An argument reaches its open through a stat the gate took earlier, so the
# descriptor is what answers for the file type. Opening by name again is the
# blocking open #1173 is about, arriving after the gate rather than before.
rust_case 'vmm-argument-input-type-trusted-from-the-gate' "${BACKING_LIB}" \
    '            open_image_file(path, PathOrigin::Argument)?' \
    '            File::open(path)? // MUTATED' \
    instar 'backing::tests::an_argument_naming_a_fifo_is_refused_through_its_own_descriptor'

# --- qcow2 data-file entries qemu refuses (#803) ----------------------
#
# qemu's read path applies two rules to an image with an external data
# file, after the entry has classified as valid: a compressed entry is
# refused, and so is a host cluster offset that is not the guest
# cluster offset (block/qcow2-cluster.c:668-675 and :696-704 at
# v10.0.0). Before instar applied them, the second shape read the data
# file at the entry's offset and returned the wrong bytes under success.
#
# The first two cases remove one rule each, caught through the chain
# reader by a test that reads every entry shape the rule covers through
# both arms. The third removes the rules' deference to the invalid-entry
# refusal, which qemu reaches first. The fourth removes the reader's
# refusal arm, so a refused entry reads as success over a buffer nothing
# wrote. The fifth and sixth remove the rule from the classic measure
# walk and the extended map walk, which qemu-img map and measure fail on
# too. The last two are the host's half: the decoder no longer captures
# the refusal, or the run loops no longer see it, and either way the
# reason falls back to the generic failure text.
rust_case 'qcow2-data-file-compressed-entry-read' "${QCOW2_LIB}" \
    '        SubclusterType::Compressed => Some(DataFileEntryViolation::Compressed),' \
    '        SubclusterType::Compressed => None, // MUTATED' \
    qcow2 'sc_data_file_compressed_entry_is_refused_by_name' \
    --features "${QCOW2_FEATURES}"

rust_case 'qcow2-data-file-host-offset-not-checked' "${QCOW2_LIB}" \
    '            && l2_entry & L2_OFFSET_MASK != guest_cluster_offset =>' \
    '            && false => // MUTATED' \
    qcow2 'sc_data_file_host_offset_that_is_not_the_guest_offset_is_refused' \
    --features "${QCOW2_FEATURES}"

rust_case 'qcow2-data-file-rules-before-invalid' "${QCOW2_LIB}" \
    '        SubclusterType::Invalid => None,
        SubclusterType::Compressed => Some(DataFileEntryViolation::Compressed),' \
    '        SubclusterType::Compressed => Some(DataFileEntryViolation::Compressed), // MUTATED' \
    qcow2 'sc_data_file_invalid_entry_is_refused_as_invalid_first' \
    --features "${QCOW2_FEATURES}"

rust_case 'qcow2-data-file-entry-not-refused' "${QCOW2_LIB}" \
    '                        send_refused_l2_entry(
                            call_table,
                            dev_idx as u32,
                            RefusedL2Entry::DataFile {
                                virtual_offset,
                                violation,
                            },
                        );
                        return false;' \
    '                        let _ = (virtual_offset, violation);
                        return true; // MUTATED: the refusal removed' \
    qcow2 'sc_data_file_host_offset_that_is_not_the_guest_offset_is_refused' \
    --features "${QCOW2_FEATURES}"

rust_case 'qcow2-data-file-measure-walk-unchecked' "${QCOW2_LIB}" \
    '        RefusedL2Entry::check_data_file(entry, 0, false, has_data_file, v)?;' \
    '        // MUTATED: the data-file rules removed' \
    qcow2 'metadata_walks_refuse_data_file_entries_as_qemu_does' \
    --features "${QCOW2_FEATURES}"

rust_case 'qcow2-data-file-map-walk-unchecked' "${QCOW2_LIB}" \
    '    RefusedL2Entry::check_data_file(l2_entry, sc_bitmap, true, has_data_file, virtual_offset)?;' \
    '    // MUTATED: the data-file rules removed' \
    qcow2 'metadata_walks_refuse_data_file_entries_as_qemu_does' \
    --features "${QCOW2_FEATURES}"

rust_case 'vmm-data-file-refusal-not-captured' "${VMM_SERIAL_LIB}" \
    '                    self.last_data_file_entry = Some((err.sector, err.status));' \
    '                    // MUTATED: the refusal not captured' \
    instar 'add_byte_captures_the_data_file_entry_refusal'

rust_case 'vmm-data-file-refusal-not-rendered' "${VMM_FAILURE_LIB}" \
    '            || self.last_data_file_entry.is_some()' \
    '            // MUTATED: the data-file refusal not rendered' \
    instar 'data_file_entry_error_names_qemu_wording_for_each_rule'

# The same pair for qemu's two host-offset corruption rules (#812),
# which are a third refusal behind the same predicate and the same
# renderer entry point. Without these, deleting either the capture or
# the disjunct leaves the refusal raised and never shown -- which is
# what #665 was, and what the pair above exists to stop happening again.
rust_case 'vmm-malformed-l2-refusal-not-captured' "${VMM_SERIAL_LIB}" \
    '                    self.last_malformed_l2_entry = Some((err.sector, err.status));' \
    '                    // MUTATED: the refusal not captured' \
    instar 'add_byte_captures_the_malformed_l2_entry_refusal'

rust_case 'vmm-malformed-l2-refusal-not-rendered' "${VMM_FAILURE_LIB}" \
    '            || self.last_malformed_l2_entry.is_some()' \
    '            // MUTATED: the host-offset refusal not rendered' \
    instar 'malformed_l2_entry_error_names_qemu_wording_for_each_rule'

# ---------------------------------------------------------------------
# The VHDX metadata table and parent locator (#576, #662). Each rule
# that decides whether a metadata table or a locator is sound, broken
# in turn. The overlap check is only as good as the extents it is
# given, so the two rules that decide those extents -- one slot per
# GUID, and never less than the bytes the reader reads -- are cases of
# their own beside the check itself.
# ---------------------------------------------------------------------

rust_case 'vhdx-metadata-duplicate-item-accepted' "${VHDX_LIB}" \
    '        if found[slot].is_some() {' \
    '        if false && found[slot].is_some() { // MUTATED' \
    vhdx 'metadata_region_refuses_a_recognised_item_listed_twice'

rust_case 'vhdx-metadata-extent-trusts-declared-length' "${VHDX_LIB}" \
    '        Some((u64::from(offset), u64::from(declared.max(read_size))))' \
    '        Some((u64::from(offset), u64::from(declared.max(read_size & 0)))) // MUTATED' \
    vhdx 'metadata_region_refuses_an_item_over_one_declaring_a_short_length'

rust_case 'vhdx-metadata-overlap-check-removed' "${VHDX_LIB}" \
    '            if ranges_overlap(a_off, a_len, b_off, u32::try_from(b_len).ok()?) {' \
    '            if false && ranges_overlap(a_off, a_len, b_off, u32::try_from(b_len).ok()?) { // MUTATED' \
    vhdx 'metadata_region_refuses_a_locator_laid_over_the_fixed_items'

rust_case 'vhdx-locator-capacity-bound-refused' "${VHDX_LIB}" \
    '            None | Some(VhdxParentLocatorDefect::EntryCountExceedsCapacity) => Ok(self),' \
    '            None => Ok(self), Some(VhdxParentLocatorDefect::EntryCountExceedsCapacity) => Err(VhdxParentLocatorRefusal::Malformed(VhdxParentLocatorDefect::EntryCountExceedsCapacity)), // MUTATED' \
    vhdx 'a_locator_with_more_entries_than_retained_is_still_usable'

rust_case 'vhdx-locator-item-defect-accepted' "${VHDX_LIB}" \
    '            None | Some(VhdxParentLocatorDefect::EntryCountExceedsCapacity) => Ok(self),' \
    '            None | Some(_) => Ok(self), // MUTATED' \
    vhdx 'a_locator_whose_count_exceeds_its_item_is_not_usable'

rust_case 'vhdx-locator-foreign-type-accepted' "${VHDX_LIB}" \
    '            return Err(VhdxParentLocatorRefusal::ForeignLocatorType);' \
    '            // MUTATED: a foreign LocatorType accepted' \
    vhdx 'a_locator_of_a_foreign_type_is_not_usable'

# ---------------------------------------------------------------------
# A VHD whose footer copy at offset 0 fails its checksum (#583). Probed
# as a VHD by its cookie, as qemu probes it, and refused by the reader.
# Each case breaks one link: detection calling the file raw again (which
# had `convert` exit 0 and write the VHD's own structures out as disk
# content), `info` not verifying the copy, the host not capturing the
# refusal's marker, and the host exiting 0 when no result arrives.
# ---------------------------------------------------------------------

FOOTER_COPY_TEST='test_differencing.test_malformed.TestVhdFooterCopyChecksum.test_a_differencing_child_is_refused'
INFO_OP='src/operations/info/src/main.rs'
SHARED_DETECTION='src/shared/src/format_detection.rs'

rust_case 'vhd-header-detection-gated-on-checksum' "${SHARED_DETECTION}" \
    '    if vhd_cookie == VHD_COOKIE {
        return ImageFormat::Vhd;
    }' \
    '    if vhd_cookie == VHD_COOKIE && vhd_footer_checksum_holds(buffer) { // MUTATED
        return ImageFormat::Vhd;
    }' \
    shared 'a_header_footer_copy_is_a_vhd_by_its_cookie_alone'

rust_case 'vmm-vhd-footer-checksum-refusal-not-captured' "${VMM_SERIAL_LIB}" \
    '                    self.vhd_footer_checksum_refused = true;' \
    '                    // MUTATED: the refusal not captured' \
    instar 'info_names_a_vhd_footer_checksum_refusal_in_qemus_wording'

integration_case 'info-vhd-footer-copy-unverified' "${INFO_OP}" \
    '            if head_cookie == VHD_COOKIE && !vhd_footer_checksum_holds(&buffer[..input_sector_size])' \
    '            if false && head_cookie == VHD_COOKIE && !vhd_footer_checksum_holds(&buffer[..input_sector_size])' \
    "${FOOTER_COPY_TEST}"

integration_case 'info-host-no-result-exits-zero' "${VMM_MAIN_LIB}" \
    '    if !saw_info_result {' \
    '    if false && !saw_info_result { // MUTATED' \
    "${FOOTER_COPY_TEST}"

# ---------------------------------------------------------------------
# Two chains in one device array, which is `compare` alone.
#
# `compare` is the only operation that reads two images at once, and it
# does it by packing both backing chains into the single device array
# the guest walks: the host writes one `ChainSegment` per chain, and the
# guest derives image2's first device by adding the two chain lengths.
# Every case below breaks one piece of that arithmetic, and each needs a
# test with a differencing child in a *second* chain to notice -- index
# 0 is the one position at which an array-absolute device offset and a
# chain-relative one agree, so a single-chain test cannot fail for any
# of these reasons.
#
# They are integration cases rather than unit ones because two of them
# mutate the host's segmentation, which no guest unit test can reach,
# and because the property being asserted is a user-visible verdict:
# the wrong answers here are "identical" and "a difference at some
# other offset", both of which exit in a way a weaker test accepts.
# ---------------------------------------------------------------------

COMPARE_OP='src/operations/compare/src/main.rs'
VMM_MAIN='src/vmm/src/main.rs'
TWO_CHAINS='test_differencing.test_composition.TestDifferencingCompareTwoChains'
TWO_CHAINS_OWN_PARENT="${TWO_CHAINS}.test_compare_reads_each_chain_against_its_own_parent"
TWO_CHAINS_LOOKALIKE="${TWO_CHAINS}"
TWO_CHAINS_LOOKALIKE+='.test_compare_refuses_a_child_against_the_image2_that_would_look_identical'
TWO_CHAINS_OFFSET="${TWO_CHAINS}"
TWO_CHAINS_OFFSET+='.test_compare_reports_the_offset_of_one_altered_parent_owned_sector'
TWO_CHAINS_IDENTICAL="${TWO_CHAINS}.test_compare_two_differencing_chains_are_identical"

# image2 read from image1's chain start. The two chains then are the
# same chain, so every comparison reports "identical" -- the one wrong
# verdict that looks like success. The named test alters one chain's
# parent and expects a difference at that sector's offset, so it is the
# case this cannot slip past.
integration_case 'compare-op-image2-read-starts-at-image1' "${COMPARE_OP}" \
    '            image2_start,
            image2_device_count,
            virtual_offset,
            buf2,' \
    '            0, // MUTATED
            image2_device_count,
            virtual_offset,
            buf2,' \
    "${TWO_CHAINS_OWN_PARENT}"

# The host declares one segment spanning both chains instead of one per
# chain. `ChainSegment::covers` still accepts it -- it tiles the array
# exactly -- so nothing refuses the config; what changes is that a
# differencing child at index 0 of a two-device array now has the
# *other image* counted as the device behind it, which is issue #614
# exactly. The named test is the one whose image2 a wrongly composed
# read agrees with byte for byte, so the mutation's answer there is
# "identical" rather than anything that looks like a failure.
integration_case 'compare-host-segments-collapsed-into-one' "${VMM_MAIN}" \
    '    let segments = [
        shared::ChainSegment {
            first: 0,
            count: chain1_written as u32,
        },
        shared::ChainSegment {
            first: chain1_written as u32,
            count: chain2_written as u32,
        },
    ];' \
    '    // MUTATED
    let segments = [shared::ChainSegment {
        first: 0,
        count: (chain1_written + chain2_written) as u32,
    }];' \
    "${TWO_CHAINS_LOOKALIKE}"

# Each segment keeps its position but takes the other chain's length.
# The segmentation still tiles the array, so the host writes it and the
# guest accepts it; it is simply wrong whenever the two chains are
# different lengths. The named test compares a two-image chain against
# a one-image raw file, so image1's segment shrinks to one device and
# its differencing child is refused instead of composed.
integration_case 'compare-host-segments-sized-from-the-other-chain' "${VMM_MAIN}" \
    '    let segments = [
        shared::ChainSegment {
            first: 0,
            count: chain1_written as u32,
        },
        shared::ChainSegment {
            first: chain1_written as u32,
            count: chain2_written as u32,
        },
    ];' \
    '    let segments = [
        shared::ChainSegment {
            first: 0,
            count: chain2_written as u32, // MUTATED
        },
        shared::ChainSegment {
            first: chain2_written as u32,
            count: chain1_written as u32,
        },
    ];' \
    "${TWO_CHAINS_OFFSET}"

# The segmentation reverted to the array bound, caught where a user
# would meet it rather than in a unit test. `vhd-read-segmentation-
# reverted-to-device-count` already kills this clause from inside the
# `qcow2` crate; this case asserts the same revert is visible as a
# wrong answer from the command line, because that is the form issue
# #614 was reported in. The named test is the one whose image2 a child
# composed against "the next device in the array" matches byte for
# byte, so the mutation's verdict there is "identical".
integration_case 'compare-read-vhd-refusal-reverted-to-device-count' "${QCOW2_LIB}" \
    '                    && !parent_in_chain(chain_config, dev_idx)' \
    '                    && dev_idx + 1 >= device_count // MUTATED' \
    "${TWO_CHAINS_LOOKALIKE}"

# "Is there a parent behind me" asked with the device's array index
# rather than its offset within its own chain. Identical for chain 1,
# whose segment begins at 0, and wrong for chain 2: its child is told
# nothing is behind it and is refused. Only a test whose image2 is
# itself a differencing child can see this, which is why it is the one
# named.
integration_case 'compare-read-parent-in-chain-offset-is-array-absolute' "${QCOW2_LIB}" \
    '            devices_behind(seg.count as usize, dev_idx - seg.first as usize).unwrap_or(0) > 0' \
    '            devices_behind(seg.count as usize, dev_idx).unwrap_or(0) > 0 // MUTATED' \
    "${TWO_CHAINS_IDENTICAL}"

# ---------------------------------------------------------------------
# bench and rebase. Both read through the shared chain walker with no
# guest code of their own to mutate; the properties worth falsifying
# are the host-side capability flag (bench), the two places rebase's
# own build had to grow to reach that walker at all (the Cargo.toml
# feature list and the chain-reader's format allowlist), and the
# typed refusal rendering rebase gained alongside them.
# ---------------------------------------------------------------------

REBASE_OP='src/operations/rebase/src/main.rs'
REBASE_CARGO='src/operations/rebase/Cargo.toml'
BENCH_COMPOSES='test_differencing.test_composition.TestDifferencingBenchComposes'
BENCH_END="${BENCH_COMPOSES}.test_bench_reads_to_the_end_of_the_full_virtual_size"
REBASE_COMPOSES='test_differencing.test_in_place.TestDifferencingRebaseThroughChain'
REBASE_DETACH="${REBASE_COMPOSES}.test_rebase_detach_composes_the_differencing_backing_chain"
REBASE_REFUSAL="${REBASE_COMPOSES}.test_rebase_old_chain_refusal_is_the_typed_message"
REBASE_TWO_CHAINS="${REBASE_COMPOSES}.test_rebase_onto_a_new_backing_keeps_the_two_chains_apart"

# The shared input resolve's discovery call reverted to `Unsupported`: a
# differencing source refuses in the host walk before the guest ever
# runs, so bench's full-virtual-size range probe sees a refusal rather
# than a reading. The call is shared by every reading operation that
# composes a chain, so bench is the one that catches it, not the only one
# the mutation reaches.
integration_case 'bench-host-capability-reverted-to-unsupported' "${VMM_IMAGE_INPUT_LIB}" \
    '            let chain = discover_backing_chain(
                path,
                PathOrigin::Argument,
                sector_size,
                &security_config,
                ChainUse::Compose,
                DifferencingComposition::Supported,
            )' \
    '            let chain = discover_backing_chain(
                path,
                PathOrigin::Argument,
                sector_size,
                &security_config,
                ChainUse::Compose,
                DifferencingComposition::Unsupported, // MUTATED
            )' \
    "${BENCH_END}"

# rebase's own Cargo.toml never gained the `vhd-input` / `vhdx-input`
# features: the host still resolves and attaches the differencing
# parent (rebase's capability to compose one is set host-side), but
# the qcow2 crate's VHD arm is not compiled into this binary, so
# `init_chain_states` cannot recognise the format at all. Caught
# through the real binary, so `make instar` after the Cargo.toml edit
# is load-bearing.
integration_case 'rebase-cargo-missing-vhd-vhdx-features' "${REBASE_CARGO}" \
    'qcow2 = { path = "../../crates/qcow2", features = ["create", "vhd-input", "vhdx-input", "vdi-input", "parallels-input", "qcow1-input", "dmg-input"] }' \
    'qcow2 = { path = "../../crates/qcow2", features = ["create", "vdi-input", "parallels-input", "qcow1-input", "dmg-input"] } # MUTATED' \
    "${REBASE_DETACH}"

# The chain reader's own format allowlist narrowed back to qcow2/raw.
# The qcow2 crate's VHD/VHDX composing arm is compiled in (the
# Cargo.toml features above are intact), but `read_chain_cluster`'s
# pre-flight loop refuses the format name before ever calling it, so
# the differencing child in the old chain is declined rather than
# read.
integration_case 'rebase-read-chain-cluster-vhd-vhdx-disallowed' "${REBASE_OP}" \
    '            ImageFormat::Qcow2 | ImageFormat::Raw | ImageFormat::Vhd | ImageFormat::Vhdx => {}' \
    '            ImageFormat::Qcow2 | ImageFormat::Raw => {} // MUTATED' \
    "${REBASE_DETACH}"

# `compressed_buf` pointed back at `CHAIN_CACHES`, aliasing the first
# chain device's own L1/BAT cache slot. A differencing VHD chunk's
# mixed-ownership arm genuinely writes through that parameter as its
# sub-sector bounce buffer, so the alias corrupts the cached sector
# mid-lookup -- the actual defect this step found and fixed, now
# pinned by the test that caught it.
integration_case 'rebase-compressed-buf-aliases-chain-caches' "${REBASE_OP}" \
    '    let compressed_buf = CHAIN_READ_COMPRESSED as *mut u8;' \
    '    let compressed_buf = CHAIN_CACHES as *mut u8; // MUTATED' \
    "${REBASE_DETACH}"

# Only the first chain gets a segment, so a rebase carrying both an
# old and a new chain stops accounting for the second chain's devices
# -- the host's own device-count check catches it before the config is
# written, which is the check that replaced a `debug_assert_eq!` that
# would have compiled to nothing in the shipping build. A detach has
# one chain and is unaffected, which is the point: the detach cases
# above keep passing and only the two-chain test fails, so it is that
# test, not them, that reaches the multi-segment path at all.
integration_case 'rebase-second-chain-gets-no-segment' "${VMM_REBASE_LIB}" \
    '        if count > 0 {
            segments.push(shared::ChainSegment {
                first: written as u32,
                count: count as u32,
            });' \
    '        if count > 0 && segments.is_empty() { // MUTATED
            segments.push(shared::ChainSegment {
                first: written as u32,
                count: count as u32,
            });' \
    "${REBASE_TWO_CHAINS}"

# The new `differencing_refusal_error` call site removed from
# `run_rebase_guest`: a differencing refusal in the old or new chain
# still fails the run, but renders the pre-existing generic
# ERROR_PARSE_FAILED text ("the overlay's header could not be
# parsed") instead of naming the format and the reason.
# The needle is the refusal block alone. It used to run on through the
# end of the function and into the next one's doc comment, which made
# the case BROKEN whenever that unrelated comment was edited. The
# `("rebase", ...)` argument pair is what makes this unique.
integration_case 'rebase-differencing-refusal-call-site-removed' "${VMM_REBASE_LIB}" \
    '    if serial_decoder.last_differencing_refusal.is_some() {
        return Err(serial_decoder
            .differencing_refusal_error("rebase", DifferencingComposition::Supported)
            .into());
    }' \
    '    // MUTATED: differencing_refusal_error call site removed' \
    "${REBASE_REFUSAL}"

# commit's own discovery call, for its backing's own ancestor chain,
# reverted the other way: `Unsupported` is the one that is correct here
# (commit's guest reads only the overlay and the backing and ignores
# whatever ancestor devices the host attaches beyond those), and
# flipping it to `Supported` makes the host try to resolve a
# differencing ancestor's own parent instead of recording it
# unresolved. The fixture that notices has that parent missing on
# purpose, so the mutated walk fails during host-side chain discovery,
# before KVM is even opened, where the unmutated walk never looked for
# it at all.
COMMIT_ANCESTOR='test_differencing.test_in_place.TestDifferencingCommitDoesNotOpenTheAncestor'
COMMIT_ANCESTOR_ABSENT="${COMMIT_ANCESTOR}.test_commit_succeeds_when_the_differencing_ancestors_parent_is_absent"

integration_case 'commit-host-capability-reverted-to-supported' "${VMM_COMMIT_LIB}" \
    '    let backing_chain_full = discover_backing_chain(
        &resolved_backing_path,
        backing_origin,
        sector_size,
        &security_config,
        ChainUse::ComposeTopOnly,
        DifferencingComposition::Unsupported,
    )' \
    '    let backing_chain_full = discover_backing_chain(
        &resolved_backing_path,
        backing_origin,
        sector_size,
        &security_config,
        ChainUse::ComposeTopOnly,
        DifferencingComposition::Supported, // MUTATED
    )' \
    "${COMMIT_ANCESTOR_ABSENT}"

# ---------------------------------------------------------------------
# The other half of the policy: map, measure and check still refuse a
# differencing source, each in its own code rather than through
# `init_chain_states`. Nothing above lifts these six guards -- they are
# what stops a later phase doing so by accident, by making the deletion
# visible as a failing, named test rather than a silent behaviour
# change. Each operation has one guard per format: a VHD arm testing
# the footer's disk type, and a VHDX arm testing the metadata's
# `has_parent` flag (map and measure read `VhdxState::has_parent`
# directly; check reads it off the metadata it already parsed).
# ---------------------------------------------------------------------

MAP_OP='src/operations/map/src/main.rs'
MEASURE_OP='src/operations/measure/src/main.rs'
CHECK_OP='src/operations/check/src/main.rs'
MAP_REFUSES='test_differencing.test_refusal.TestDifferencingMapStillRefuses.test_map_refuses_with_its_own_message'
MEASURE_REFUSES='test_differencing.test_refusal.TestDifferencingRefusal.test_measure_refuses_every_differencing_source'
CHECK_REFUSES='test_differencing.test_refusal.TestDifferencingRefusal.test_check_refuses_every_differencing_source'

integration_case 'map-vhd-refusal-removed' "${MAP_OP}" \
    '            if state.disk_type == vhd::DISK_TYPE_DIFFERENCING {' \
    '            if state.disk_type == vhd::DISK_TYPE_DIFFERENCING && false { // MUTATED' \
    "${MAP_REFUSES}"

integration_case 'map-vhdx-refusal-removed' "${MAP_OP}" \
    '            if state.has_parent {' \
    '            if state.has_parent && false { // MUTATED' \
    "${MAP_REFUSES}"

integration_case 'measure-vhd-refusal-removed' "${MEASURE_OP}" \
    '            if state.disk_type == vhd::DISK_TYPE_DIFFERENCING {' \
    '            if state.disk_type == vhd::DISK_TYPE_DIFFERENCING && false { // MUTATED' \
    "${MEASURE_REFUSES}"

integration_case 'measure-vhdx-refusal-removed' "${MEASURE_OP}" \
    '            if state.has_parent {' \
    '            if state.has_parent && false { // MUTATED' \
    "${MEASURE_REFUSES}"

integration_case 'check-vhd-refusal-removed' "${CHECK_OP}" \
    '    if footer.disk_type == vhd::DISK_TYPE_DIFFERENCING {' \
    '    if footer.disk_type == vhd::DISK_TYPE_DIFFERENCING && false { // MUTATED' \
    "${CHECK_REFUSES}"

integration_case 'check-vhdx-refusal-removed' "${CHECK_OP}" \
    '    if metadata.has_parent {' \
    '    if metadata.has_parent && false { // MUTATED' \
    "${CHECK_REFUSES}"

# Four more on the same three operations, and the one place they are not
# merely non-composing but were answering differently from the readers.
# `map` and `measure` do not go through `block_lookup` at all: each
# walks the whole BAT once, through `VhdxState::map_extents` and
# `VhdxState::scan_allocation`. Until `block_lookup`'s two guards
# reached both walks, `map` reported a payload block declared inside
# the metadata region -- or at file offset zero, where the headers live
# -- as data living at that offset, and `measure` counted its bytes,
# while `convert` refused to read that same block (issue #634, and
# #547 for the offset-zero half).
#
# Two cases per walk, one per guard, because neither guard subsumes
# the other: a block at offset zero does not overlap a declared region
# in this geometry, and a block inside a region has a non-zero offset.
# A single case per walk would have let either guard be deleted
# silently.
#
# These are `rust_case` rather than `integration_case` because the
# walks are crate functions a unit test can drive directly, and because
# the fixture is a hand-patched BAT entry that no image in
# instar-testdata carries. Each case reverts one call site only, so the
# other three keep passing and the verdict names the walk and the guard
# that was lost.

rust_case 'vhdx-map-extent-offset-inside-region-accepted' "${VHDX_READ_LIB}" \
    '                    if self.block_overlaps_a_declared_region(file_offset, block_size) {
                        self.block_table_malformed = true;
                        return None;
                    }' \
    '                    if false {
                        // MUTATED: map no longer applies the overlap test
                        self.block_table_malformed = true;
                        return None;
                    }' \
    qcow2 'vhdx_map_and_measure_refuse_a_block_inside_the_metadata_region' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhdx-scan-block-offset-inside-region-accepted' "${VHDX_READ_LIB}" \
    '                    if self.block_overlaps_a_declared_region(file_offset, block_size) {
                        malformed = true;
                        return false;
                    }' \
    '                    let _ = block_size;
                    if false {
                        // MUTATED: measure no longer applies the overlap test
                        malformed = true;
                        return false;
                    }' \
    qcow2 'vhdx_map_and_measure_refuse_a_block_inside_the_bat_region' \
    --features "${QCOW2_FEATURES}"

# The other guard of the pair, one case per walk. The overlap test
# cannot stand in for this one: in the fixture geometry a 1 MiB block
# at offset zero ends exactly where the first declared region begins,
# so the two touch without overlapping and the overlap test returns
# false -- which is why dropping this guard leaves all four cases above
# passing. The two tests named here assert that independence directly,
# recomputing the overlap from the image's own region table rather than
# from the predicate under test.

rust_case 'vhdx-map-extent-offset-zero-accepted' "${VHDX_READ_LIB}" \
    '                    if file_offset == 0 {
                        self.block_table_malformed = true;
                        return None;
                    }' \
    '                    if false {
                        // MUTATED: map no longer refuses a present block at offset zero
                        self.block_table_malformed = true;
                        return None;
                    }' \
    qcow2 'vhdx_map_refuses_a_present_block_at_file_offset_zero' \
    --features "${QCOW2_FEATURES}"

rust_case 'vhdx-scan-block-offset-zero-accepted' "${VHDX_READ_LIB}" \
    '                    if file_offset == 0 {
                        malformed = true;
                        return false;
                    }' \
    '                    if false {
                        // MUTATED: measure no longer refuses a present block at offset zero
                        malformed = true;
                        return false;
                    }' \
    qcow2 'vhdx_measure_refuses_a_present_block_at_file_offset_zero' \
    --features "${QCOW2_FEATURES}"

# One more on the shared walk itself rather than on either guard.
#
# All four cases above are refusal cases, and a refusal case cannot see
# a miscount: measured, disabling the sector-bitmap skip in
# `for_each_payload_bat_entry` leaves every one of them passing,
# because a walk whose payload bookkeeping has drifted still reaches
# the malformed entry and still refuses it. What drifts is where the
# walk stops -- the `payload_seen >= total_payload_blocks` cap arrives
# one slot early per chunk group -- so the observable is a count, on a
# well-formed image, of blocks declared either side of a group
# boundary. This case is the reason that test exists.

rust_case 'vhdx-bat-walk-counts-the-bitmap-slots' "${VHDX_READ_LIB}" \
    '        let slot_in_group = i % group;
        if slot_in_group >= chunk_ratio as u64 {' \
    '        let slot_in_group = i % group;
        if false {
            // MUTATED: the shared walk no longer skips bitmap slots
            let _ = slot_in_group;' \
    qcow2 'vhdx_scan_counts_a_block_in_each_chunk_group' \
    --features "${QCOW2_FEATURES}"

# The same case at 4096-byte logical sectors, against the 4K sibling
# test. `for_each_payload_bat_entry` takes chunk_ratio as a runtime
# argument rather than a sector-size-specific constant, so the search
# string above is the same line and the same mutation; only the test
# it is measured against -- and so the chunk_ratio value the drifted
# walk trips over -- differs. Kept as its own case rather than folded
# into the one above because a case names exactly one test, and the
# 4K test is the one that pins this stride.
rust_case 'vhdx-bat-walk-counts-the-bitmap-slots-at-4k-sectors' "${VHDX_READ_LIB}" \
    '        let slot_in_group = i % group;
        if slot_in_group >= chunk_ratio as u64 {' \
    '        let slot_in_group = i % group;
        if false {
            // MUTATED: the shared walk no longer skips bitmap slots
            let _ = slot_in_group;' \
    qcow2 'vhdx_scan_counts_a_block_in_each_chunk_group_at_4k_sectors' \
    --features "${QCOW2_FEATURES}"

# The fourth answer, which for a long time was no answer at all.
# `check` builds no `VhdxState`: it has its own file identifier, dual
# header CRC-32C, region table 1+2 cross-validation, metadata parsing
# and BAT walk, so none of the reader guards above reach it. Measured
# at the CLI before it had the pair: on an image whose first payload
# BAT entry was repointed at the metadata region, at the BAT region or
# at file offset zero, `convert` exited 1 and `map` and `measure`
# refused by name, while `check` printed "No errors were found on the
# image." and exited 0 for all three.
#
# `integration_case` rather than `rust_case`: the arm lives in a
# `no_std` guest binary with no `std` test harness to drive it, so the
# only way to observe the verdict is the exit code of the real command.
#
# Three cases. Two are one per guard, for the same reason the two walks
# get one each -- a block at offset zero does not overlap a declared
# region in this geometry and a block inside one has a non-zero offset,
# so a single case would let either be deleted silently. The third is
# the one no "inside a region" case can catch: an overlap test
# degraded into a high-water mark, which refuses every block below the
# highest region's end. Every malformed case still passes under it, and
# only a region declared *after* the blocks -- which SPEC(VHDX) allows
# -- tells the two apart.

CHECK_BLOCK_TESTS='test_differencing.test_malformed.TestVhdxBlockOffsetsNamingTheImagesOwnStructure'
CHECK_BLOCK_COUNTED="${CHECK_BLOCK_TESTS}.test_check_counts_a_block_naming_the_images_own_structure"
CHECK_BLOCK_TRAILING="${CHECK_BLOCK_TESTS}"
CHECK_BLOCK_TRAILING="${CHECK_BLOCK_TRAILING}.test_every_operation_accepts_a_region_declared_after_the_blocks"

CHECK_OVERLAP_CALL=$'                        vhdx::ranges_overlap(\n'
CHECK_OVERLAP_CALL+=$'                            file_offset,\n'
CHECK_OVERLAP_CALL+=$'                            block_size as u64,\n'
CHECK_OVERLAP_CALL+=$'                            region_offset,\n'
CHECK_OVERLAP_CALL+=$'                            region_length,\n'
CHECK_OVERLAP_CALL+=$'                        )'

integration_case 'check-vhdx-block-offset-zero-not-counted' "${CHECK_OP}" \
    '                if file_offset == 0 {' \
    '                if file_offset == 0 && false { // MUTATED' \
    "${CHECK_BLOCK_COUNTED}"

integration_case 'check-vhdx-block-inside-a-region-not-counted' "${CHECK_OP}" \
    "${CHECK_OVERLAP_CALL}" \
    '                        // MUTATED: check no longer tests a block against the regions
                        let _ = (file_offset, block_len, region_offset, region_length);
                        false' \
    "${CHECK_BLOCK_COUNTED}"

integration_case 'check-vhdx-region-test-replaced-by-a-high-water-mark' "${CHECK_OP}" \
    "${CHECK_OVERLAP_CALL}" \
    '                        // MUTATED: overlap test replaced by a high-water mark
                        file_offset < region_offset + u64::from(region_length)' \
    "${CHECK_BLOCK_TRAILING}"

# ---------------------------------------------------------------------
# A VHDX's partial last block, and the BAT entry count. When the virtual
# size is not a multiple of the block size, the last payload block
# holds only the remainder, and qemu allocates a fixed image's partial
# last block only that far (#797). `check` sizes that block from its
# payload index for the end-of-file bound, and as a whole block for the
# declared-region overlap test, because its slot is still a whole block
# and a dynamic grow makes it whole in place. The BAT holds
# n + (n - 1) / chunk_ratio entries for n payload blocks with no parent
# (SPEC(VHDX) 2.5, qemu's vhdx_calc_bat_entries, #626); n + n / c has
# one entry too many whenever the blocks exactly fill their last chunk.
#
# Three cases are `check`'s, through the real binary, for the reason
# the region cases above give. Clamping the block to the whole block
# size calls qemu's own fixed image truncated. Taking the length from
# the BAT index rather than the payload index agrees with it only
# inside the first chunk, so only the image whose partial block lies
# past the first chunk notices; the host qemu-img writes it at test
# time. Sizing the overlap test by the short length lets a region sit
# in the unused tail of the slot, which only the crafted image with a
# region declared there tells apart. The fourth counts n + n / c,
# caught by the crate test at each group edge.
# ---------------------------------------------------------------------

PARTIAL_TESTS='test_vhdx_fixed_fixtures.TestVhdxFixedReads'

integration_case 'check-vhdx-partial-last-block-clamped-to-the-block-size' "${CHECK_OP}" \
    '                    Some(remaining) => remaining.min(block_size as u64),' \
    '                    Some(_remaining) => block_size as u64, // MUTATED' \
    "${PARTIAL_TESTS}.test_vhdx_fixed_17M_bsz_off_data_check"

integration_case 'check-vhdx-partial-last-block-sized-by-the-bat-index' "${CHECK_OP}" \
    $'                let block_len = match payload_block_idx\n                    .checked_mul(block_size as u64)' \
    $'                let block_len = match bat_idx // MUTATED\n                    .checked_mul(block_size as u64)' \
    "${PARTIAL_TESTS}.test_vhdx_fixed_4608_5M_block_1M_bsz_off_check"

CHECK_OVERLAP_SHORT=$'                        vhdx::ranges_overlap(\n'
CHECK_OVERLAP_SHORT+=$'                            file_offset,\n'
CHECK_OVERLAP_SHORT+=$'                            block_len, // MUTATED\n'
CHECK_OVERLAP_SHORT+=$'                            region_offset,\n'
CHECK_OVERLAP_SHORT+=$'                            region_length,\n'
CHECK_OVERLAP_SHORT+=$'                        )'

integration_case 'check-vhdx-partial-last-block-overlap-by-its-short-length' "${CHECK_OP}" \
    "${CHECK_OVERLAP_CALL}" "${CHECK_OVERLAP_SHORT}" \
    "${PARTIAL_TESTS}.test_region_in_the_unused_tail_of_the_partial_last_block_is_a_corruption"

rust_case 'vhdx-bat-entry-count-the-old-rule' "${VHDX_LIB}" \
    $'    let sb_entries = total_payload_blocks\n        .checked_sub(1)?\n        .checked_div(u64::from(chunk_ratio))?;' \
    $'    let sb_entries = total_payload_blocks.checked_div(u64::from(chunk_ratio))?; // MUTATED' \
    vhdx 'bat_entry_count_at_group_edges'

# ---------------------------------------------------------------------
# bench and check attaching an over-deep chain. Issue #633: every other
# operation that attaches a backing chain (convert/dd, commit, rebase,
# compare) refuses one whose device count exceeds MAX_CHAIN_DEVICES
# before KVM opens; bench and check did not, and reached
# `DeviceSet::add_device`'s own defensive assert with KVM and the VM
# already created, panicking instead of failing cleanly. Caught through
# the real binary: the guard is host CLI code in a function with no
# `#[cfg(test)]` module of its own, so the test fixture's device count
# (not merely its backing-pointer depth) has to come from the command
# line.
# ---------------------------------------------------------------------

DEVICE_COUNT_TESTS='test_adversarial.TestAdversarialChainDeviceCount'
BENCH_DEVICE_COUNT="${DEVICE_COUNT_TESTS}.test_bench_chain_device_count_17_refused"
CHECK_DEVICE_COUNT="${DEVICE_COUNT_TESTS}.test_check_chain_device_count_17_refused"

integration_case 'bench-chain-device-count-guard-removed' "${VMM_MAIN}" \
    '        let chain_device_count = chain.total_devices();
        if chain_device_count > MAX_CHAIN_DEVICES {' \
    '        let chain_device_count = chain.total_devices();
        if false {
            // MUTATED: bench no longer refuses an over-deep chain' \
    "${BENCH_DEVICE_COUNT}"

integration_case 'check-chain-device-count-guard-removed' "${VMM_MAIN}" \
    '    if let Some(chain_device_count) = chain.as_ref().map(|c| c.total_devices()) {
        if chain_device_count > MAX_CHAIN_DEVICES {' \
    '    if let Some(chain_device_count) = chain.as_ref().map(|c| c.total_devices()) {
        if false {
            // MUTATED: check no longer refuses an over-deep chain' \
    "${CHECK_DEVICE_COUNT}"

# ---------------------------------------------------------------------
# The create guest operation. Caught through the real binary only.
# ---------------------------------------------------------------------

CREATE_OP='src/operations/create/src/main.rs'
CONVERT_OP='src/operations/convert/src/main.rs'
VMM_VHDX_OUTPUT='src/vmm/src/vhdx_output.rs'
ROUND_TRIP='test_create.TestCreateSmoke.test_create_vhd_and_vhdx_differencing_round_trip'
MISMATCH='test_create.TestCreateSmoke.test_create_vhd_and_vhdx_reject_mismatched_parent_format'
FIXED_PARENT='test_create.TestCreateSmoke.test_create_vhd_differencing_from_a_fixed_parent'
DIFF_BACKING='test_differencing.test_refusal.TestDifferencingCreateRefusesAsBacking'
DIFF_BACKING="${DIFF_BACKING}.test_create_refuses_a_differencing_backing_file"

# The same-format-child leg: a vpc child offered a differencing VHD
# parent, and a vhdx child offered a differencing VHDX parent, which
# DIFF_BACKING above never exercises (it always requests a qcow2
# child).
DIFF_BACKING_SAME_FMT='test_differencing.test_refusal.TestDifferencingCreateRefusesAsBacking'
DIFF_BACKING_SAME_FMT="${DIFF_BACKING_SAME_FMT}.test_create_refuses_a_differencing_backing_file_for_a_same_format_child"

integration_case 'create-op-vhd-parent-identity' "${CREATE_OP}" \
    '        (ParentIdentity::Vhd { uuid, timestamp }, true) => (uuid, timestamp),' \
    '        (ParentIdentity::Vhd { .. }, true) => ([0u8; 16], 0),' \
    "${ROUND_TRIP}"

integration_case 'create-op-vhdx-parent-identity' "${CREATE_OP}" \
    '        (ParentIdentity::Vhdx { data_write_guid }, true) => data_write_guid,' \
    '        (ParentIdentity::Vhdx { .. }, true) => [0u8; 16],' \
    "${ROUND_TRIP}"

# The `-F` hint is part of the parent-format check, not just detection:
# a hint the parent's bytes disprove is refused. Dropping the hint from
# the call leaves the bytes to decide alone.
#
# Note what is NOT mutated here: the `(_, true) => Err(
# ERROR_PARENT_FORMAT_MISMATCH)` arms of `vhd_opts_from` and
# `vhdx_opts_from`. The operation refuses a wrong-format parent at the
# `parent_format_matches` call site above them and a format-right but
# identity-less parent immediately after, which the code comment there
# says makes those arms unreachable. A single substitution in an
# unreachable arm cannot change any observable behaviour, so there is
# no honest case to write for them.
integration_case 'create-op-parent-format-mismatch' "${CREATE_OP}" \
    $'        if !parent_format_matches(\n            target,\n            probe.format,\n            ImageFormat::from_u32(config.backing_format),\n        ) {' \
    $'        if !parent_format_matches(\n            target,\n            probe.format,\n            ImageFormat::Unknown,\n        ) {' \
    "${MISMATCH}"

integration_case 'create-op-vhd-differencing-refusal' "${CREATE_OP}" \
    '            if footer.disk_type == vhd::DISK_TYPE_DIFFERENCING {' \
    '            if footer.disk_type == vhd::DISK_TYPE_FIXED {' \
    "${DIFF_BACKING}"

integration_case 'create-op-vhdx-differencing-refusal' "${CREATE_OP}" \
    '            if state.has_parent {' \
    '            if state.has_parent && capacity == 0 {' \
    "${DIFF_BACKING}"

# The same two arms again, but caught by the same-format-child leg
# rather than the qcow2-child one above, so a target-specific
# regression in either arm cannot hide behind a child format that
# happens not to trip it.
integration_case 'create-op-vhd-differencing-refusal-vpc-child' "${CREATE_OP}" \
    '            if footer.disk_type == vhd::DISK_TYPE_DIFFERENCING {' \
    '            if footer.disk_type == vhd::DISK_TYPE_FIXED {' \
    "${DIFF_BACKING_SAME_FMT}"

integration_case 'create-op-vhdx-differencing-refusal-vhdx-child' "${CREATE_OP}" \
    '            if state.has_parent {' \
    '            if state.has_parent && capacity == 0 {' \
    "${DIFF_BACKING_SAME_FMT}"

# The backing probe reads the parent's LAST sector, which is the only
# place a fixed VHD keeps its footer.
integration_case 'create-op-footer-reads-the-last-sector' "${CREATE_OP}" \
    '        && (call_table.read_input_sector)(0, capacity - 1, header_ptr, sector_size)' \
    '        && (call_table.read_input_sector)(0, 0, header_ptr, sector_size)' \
    "${FIXED_PARENT}"

# A fixed VHDX, from the host's CLI to the guest's BAT stream. Each
# mutation below still writes a file every reader opens, so only the
# comparison with the pinned qemu-img structure sees it. The first
# writes a dynamic image when a fixed one was asked for, into a file
# the host has already made the fixed length. The second ignores the
# host's block_state_zero=off, so every payload entry is ZERO. The
# third stops the BAT stream one 64 KiB slot early: the 128 GiB pin
# case needs sixteen slots, so its last 8192 entries are left a hole
# and read as NOT_PRESENT. The fourth has the host open a fixed output
# as it opens a dynamic one, sparse and with the generous capacity
# hint, which leaves the file ending with the metadata region instead
# of at qemu-img's length.
#
# Not a case: streaming the BAT after the metadata instead of before
# it. A finished file cannot show the order its sectors were written
# in, and the guest op is out of `cargo test`'s reach, so the order is
# a reviewed property of emit_vhdx_fixed_bat's call site rather than a
# mutated one.
FIXED_PIN='test_create.TestCreateVhdxFixedPinLayout.test_pin_cases'

integration_case 'create-op-vhdx-subformat-ignored' "${CREATE_OP}" \
    '        1 => VhdxSubformat::Fixed,' \
    '        1 => VhdxSubformat::Dynamic, // MUTATED' \
    "${FIXED_PIN}"

integration_case 'create-op-vhdx-block-state-flag-ignored' "${CREATE_OP}" \
    '        block_state_zero: config.flags & CreateConfig::FLAG_VHDX_FULLY_PRESENT == 0,' \
    '        block_state_zero: true, // MUTATED' \
    "${FIXED_PIN}"

integration_case 'create-op-vhdx-fixed-bat-one-slot-short' "${CREATE_OP}" \
    '    while written < total {' \
    '    while written.saturating_add(MAX_SECTOR_SIZE as u64) < total { // MUTATED' \
    "${FIXED_PIN}"

integration_case 'create-host-vhdx-fixed-output-opened-sparse' "${VMM_MAIN}" \
    '    let fixed_vhdx = fixed_vhdx_geometry(args, virtual_size, block_size);' \
    '    let fixed_vhdx: Option<vhdx::VhdxLayout> = None; // MUTATED' \
    "${FIXED_PIN}"

# The host's own refusal of a backing file for a fixed VHDX. Without it
# the guest's planner still refuses, but with "invalid option for target
# format", which does not say what is wrong; and `-b` with no size is
# told it needs a size. The host unit test drives validate_create_args
# through the same resolution the CLI uses.
rust_case 'create-host-vhdx-fixed-backing-refusal-removed' "${VMM_MAIN}" \
    $'    if args.backing.is_some() {\n        return Err("create: vhdx subformat=fixed cannot have a backing file".into());' \
    $'    if args.backing.is_some() && false { // MUTATED\n        return Err("create: vhdx subformat=fixed cannot have a backing file".into());' \
    instar 'vhdx_fixed_refuses_a_backing_file'

# The host's handling of a fixed VHDX the filesystem cannot store. With
# it gone, an EFBIG from extending the output is reported like any
# other open failure, which does not say the file was too long, and the
# empty file the open created is left behind. The host unit test of
# fixed_vhdx_open_error cannot see this, because it never opens a file.
# The test target hits EFBIG through a file-size limit, so it runs on
# every filesystem; the 16 TiB test beside it fails the same way, but
# only where ext4 or another ceiling makes it run. The body mutated here
# serves convert as well, so the convert case below mutates the same
# lines against its own test.
integration_case 'create-host-vhdx-fixed-efbig-mapping-removed' "${VMM_VHDX_OUTPUT}" \
    $'    BackingStore::open(path, false, Some(device_len), false).map_err(|e| {\n        if e.raw_os_error() == Some(libc::EFBIG) {\n            opened.remove_created();\n        }\n        fixed_vhdx_open_error(op, &e, filename, geometry).into()\n    })' \
    $'    BackingStore::open(path, false, Some(device_len), false).map_err(|e| { // MUTATED\n        format!(\"{op}: open \'{}\' for write failed: {}\", filename, e).into()\n    })' \
    'test_create.TestCreateVhdxFixedLarge.test_file_size_limit_is_refused_like_a_filesystem_ceiling'

# A fixed VHDX convert, from the host's CLI gate to the guest's BAT
# stream and in-place payload. Each mutation below still writes a file a
# reader opens (or fails the convert outright), so the comparison with a
# live qemu-img convert, or its refusal, is what sees it. The first makes
# the guest write a dynamic image when a fixed one was asked for, into a
# file the host has already made the fixed length, so the metadata flag
# and BAT differ from qemu's. The second stops the BAT stream one 64 KiB
# slot early: a small image's whole BAT fits one slot, so the mutated
# guard never fires and the BAT is left a hole, read as NOT_PRESENT. The
# third writes every non-zero payload block at the data region start
# instead of its own fixed slot (a payload that is packed, not in place):
# the BAT still names the fixed slots, so qemu reads holes where data
# should be and `qemu-img compare` diverges. The fourth sizes and opens
# the output as a dynamic convert would, sparse and with the dynamic
# capacity hint, which is shorter than the fixed file length, so the
# guest's capacity check refuses the convert.
FIXED_CONVERT='test_convert.test_vhdx.TestConvertVhdxFixed.test_raw_source_matches_qemu'

integration_case 'convert-op-vhdx-fixed-flag-ignored' "${CONVERT_OP}" \
    '    if vhdx_fixed {' \
    '    if false { // MUTATED' \
    "${FIXED_CONVERT}"

integration_case 'convert-op-vhdx-fixed-bat-one-slot-short' "${CONVERT_OP}" \
    '    while written < bat_total {' \
    '    while written.saturating_add(MAX_SECTOR_SIZE as u64) < bat_total { // MUTATED' \
    "${FIXED_CONVERT}"

integration_case 'convert-op-vhdx-fixed-payload-not-in-place' "${CONVERT_OP}" \
    '            let block_file_offset = geometry.fixed_data_start + block_idx as u64 * block_size;' \
    '            let block_file_offset = geometry.fixed_data_start; // MUTATED' \
    "${FIXED_CONVERT}"

integration_case 'convert-host-vhdx-fixed-output-sized-as-dynamic' "${VMM_MAIN}" \
    '    let is_vhdx_fixed = is_vhdx_output && exec.flags & CONVERT_CONFIG_FLAG_VHDX_FIXED != 0;' \
    '    let is_vhdx_fixed = false; // MUTATED' \
    "${FIXED_CONVERT}"

# The convert host's handling of a fixed VHDX the filesystem cannot
# store, mirroring create's. With the EFBIG mapping gone, extending the
# output is reported like any other open failure, which does not say the
# file was too long, and the empty file the open created is left behind.
# The test target hits EFBIG through a file-size limit, so it runs on
# every filesystem; the 16 TiB convert test beside it fails the same
# way, but only where ext4 or another ceiling makes it run.
# This mutates the same lines as the create case above, deliberately.
# Both operations open their fixed output through one
# open_fixed_vhdx_output, which takes the operation's name as a prefix,
# so there is one place to break and two tests that must each notice:
# sharing the helper would otherwise have left convert's ceiling
# refusal resting on create's test.
integration_case 'convert-host-vhdx-fixed-efbig-mapping-removed' "${VMM_VHDX_OUTPUT}" \
    $'    BackingStore::open(path, false, Some(device_len), false).map_err(|e| {\n        if e.raw_os_error() == Some(libc::EFBIG) {\n            opened.remove_created();\n        }\n        fixed_vhdx_open_error(op, &e, filename, geometry).into()\n    })' \
    $'    BackingStore::open(path, false, Some(device_len), false).map_err(|e| { // MUTATED\n        format!(\"{op}: open \'{}\' for write failed: {}\", filename, e).into()\n    })' \
    'test_convert.test_vhdx.TestConvertVhdxFixedLarge.test_file_size_limit_is_refused_like_a_filesystem_ceiling'

# Fixed VHDX measure, from the host's -o parser to the guest's calculator.
# The prediction is checked against the length of the file a fixed VHDX
# convert writes, so each mutation below changes the number and no longer
# matches it. The first drops the flag bit on the host, so a fixed
# target is measured as a dynamic one. The second returns the data
# region start where the whole file length belongs, so the payload is
# left out of the prediction. The third restores the old refusal of
# subformat=fixed, which fails the measure outright.
FIXED_MEASURE='test_measure.TestMeasureVhdxFixed.test_matches_the_convert_output'
MEASURE_CRATE='src/crates/measure/src/lib.rs'

integration_case 'measure-host-vhdx-fixed-flag-ignored' "${VMM_MAIN}" \
    '    if args.target_format == "vhdx" && overrides.vhdx_fixed == Some(true) {' \
    '    if false { // MUTATED' \
    "${FIXED_MEASURE}"

integration_case 'measure-vhdx-fixed-returns-data-start' "${MEASURE_CRATE}" \
    '    MeasureOutput::try_new(geometry.fixed_file_length, geometry.fixed_file_length)' \
    '    MeasureOutput::try_new(geometry.data_start, geometry.data_start) // MUTATED' \
    "${FIXED_MEASURE}"

integration_case 'measure-host-vhdx-fixed-arm-refused' "${VMM_MAIN}" \
    '                    "fixed" => out.vhdx_fixed = Some(true),' \
    $'                    "fixed" => return Err("measure: -O vhdx -o subformat=fixed is not yet supported".into()), // MUTATED' \
    "${FIXED_MEASURE}"

# ---------------------------------------------------------------------
# The libvhdi oracle cross-check.
#
# These four are the only cases whose test reads instar's output with a
# parser instar did not write, so they are the only ones that can catch
# a field written consistently into the wrong place. They need
# `vhdiinfo` on PATH (Debian: libvhdi-utils); without it the tests skip
# and the harness reports BROKEN, which is the honest verdict -- the
# mutation applied and nothing looked at it.
# ---------------------------------------------------------------------

ORACLE_VHD='test_differencing.test_oracle.TestDifferencingLibvhdiOracle'
ORACLE_VHD="${ORACLE_VHD}.test_libvhdi_reads_a_vhd_child_as_naming_its_parent"
ORACLE_VHDX='test_differencing.test_oracle.TestDifferencingLibvhdiOracle'
ORACLE_VHDX="${ORACLE_VHDX}.test_libvhdi_reads_a_vhdx_child_as_naming_its_parent"

# The same two identity mutations as the round-trip cases above, but
# caught by the oracle rather than by instar reading its own bytes
# back. The point is not redundancy: the round-trip test compares the
# child's parent-identity fields against the parent's, both read by
# hand-rolled struct reads written from the same understanding of the
# format that produced them, so a field placed consistently wrong
# agrees with itself. libvhdi has no such loop to close.
integration_case 'oracle-vhd-parent-identity' "${CREATE_OP}" \
    '        (ParentIdentity::Vhd { uuid, timestamp }, true) => (uuid, timestamp),' \
    '        (ParentIdentity::Vhd { .. }, true) => ([0u8; 16], 0),' \
    "${ORACLE_VHD}"

integration_case 'oracle-vhdx-parent-identity' "${CREATE_OP}" \
    '        (ParentIdentity::Vhdx { data_write_guid }, true) => data_write_guid,' \
    '        (ParentIdentity::Vhdx { .. }, true) => [0u8; 16],' \
    "${ORACLE_VHDX}"

# The parent unicode name keeps the path AS TYPED, which is the field
# libvhdi (and qemu's block/vpc.c) resolve a VHD parent through. This
# mutation strips the directory from it, leaving the locator table
# untouched -- the shape of the defect round 4 of #581's review found,
# where producer and consumer disagreed about typed versus rendered.
# A bare parent name cannot see it, so only the subdirectory leg of the
# oracle test fires: that leg is why the test carries two path shapes.
#
# The call site is assembled line by line rather than written inline:
# replace-once takes a literal, and a six-line literal on one argument
# line is unreadable. Every fragment here must match the source byte
# for byte, indentation included, or replace-once reports BROKEN.
NAME_CALL_HEAD=$'                vhd::build_dynamic_header_parent(\n'
NAME_CALL_HEAD+=$'                    dyn_header_region,\n'
NAME_CALL_HEAD+=$'                    &opts.parent_unique_id,\n'
NAME_CALL_HEAD+=$'                    opts.parent_timestamp,\n'

NAME_CALL_SEARCH="${NAME_CALL_HEAD}"
NAME_CALL_SEARCH+=$'                    path,\n'
NAME_CALL_SEARCH+=$'                )'

NAME_CALL_REPLACE="${NAME_CALL_HEAD}"
NAME_CALL_REPLACE+=$'                    match path.rfind(\'/\') {\n'
NAME_CALL_REPLACE+=$'                        Some(index) => &path[index + 1..],\n'
NAME_CALL_REPLACE+=$'                        None => path,\n'
NAME_CALL_REPLACE+=$'                    },\n'
NAME_CALL_REPLACE+=$'                )'

integration_case 'oracle-vhd-parent-name-keeps-its-directory' "${CREATE_LIB}" \
    "${NAME_CALL_SEARCH}" "${NAME_CALL_REPLACE}" "${ORACLE_VHD}"

# The VHDX File Parameters `HasParent` bit. `round_trip.rs` pins it
# against a plan built from a constant GUID, and nothing in the Python
# suite asserted it at all before the oracle did -- the round-trip
# test's VHD arm checks `disk_type == 4` and its VHDX arm has no
# equivalent. libvhdi reads the bit back as "Disk type: Differential".
# The trailing `);` is part of the needle: `parent_path.is_some()` is
# now the argument to two calls -- this one, and the BAT sizing in
# `plan_vhdx` -- and only `build_metadata`'s ends the statement. The BAT
# sizing has its own case, `vhdx-write-differencing-bat-sized-as-dynamic`.
integration_case 'oracle-vhdx-has-parent-bit' "${CREATE_LIB}" \
    '        parent_path.is_some(),
    );' \
    '        false,
    );' \
    "${ORACLE_VHDX}"

# --- the split VMDK descriptor emitter ---------------------------------
#
# build_split_descriptor writes the text qemu writes for a
# twoGbMaxExtentSparse or twoGbMaxExtentFlat image, and the tests pin it
# byte for byte against the descriptors qemu-img produced. Each case
# breaks one property of that text that a reader would not notice:
# every one still parses as a descriptor.

VMDK_LIB='src/crates/vmdk/src/lib.rs'
VMDK_DESCRIPTOR='src/crates/vmdk/src/descriptor.rs'

rust_case 'vmdk-split-descriptor-drops-tools-version' "${VMDK_DESCRIPTOR}" \
    '    cursor.put(b"ddb.toolsVersion = \"2147483647\"\n");' \
    '    // MUTATED' \
    vmdk 'split_descriptor_sparse_5g_text'

rust_case 'vmdk-split-descriptor-sparse-named-flat' "${VMDK_DESCRIPTOR}" \
    'SplitKind::Sparse => (b"twoGbMaxExtentSparse", b" SPARSE \"", b"-s", b"\"\n"),' \
    'SplitKind::Sparse => (b"twoGbMaxExtentSparse", b" SPARSE \"", b"-f", b"\"\n"), // MUTATED' \
    vmdk 'split_descriptor_sparse_5g_text'

rust_case 'vmdk-split-descriptor-index-width-two' "${VMDK_DESCRIPTOR}" \
    '        cursor.put(format_u64_padded(index + 1, 3, &mut num_buf));' \
    '        cursor.put(format_u64_padded(index + 1, 2, &mut num_buf)); // MUTATED' \
    vmdk 'split_descriptor_index_padding_is_a_floor'

rust_case 'vmdk-split-descriptor-last-extent-not-clamped' "${VMDK_LIB}" \
    '            self.last_extent_sectors
        } else {' \
    '            SPLIT_EXTENT_SECTORS // MUTATED
        } else {' \
    vmdk 'split_layout_sectors_of_extent'

rust_case 'vmdk-split-descriptor-blank-line-after-ddb-removed' "${VMDK_DESCRIPTOR}" \
    '    cursor.put(b"#DDB\n\n");' \
    '    cursor.put(b"#DDB\n"); // MUTATED' \
    vmdk 'split_descriptor_sparse_5g_text'

rust_case 'vmdk-split-descriptor-flat-drops-start-offset' "${VMDK_DESCRIPTOR}" \
    'SplitKind::Flat => (b"twoGbMaxExtentFlat", b" FLAT \"", b"-f", b"\" 0\n"),' \
    'SplitKind::Flat => (b"twoGbMaxExtentFlat", b" FLAT \"", b"-f", b"\"\n"), // MUTATED' \
    vmdk 'split_descriptor_flat_5g_text'

rust_case 'vmdk-split-descriptor-put-truncates-a-line' "${VMDK_DESCRIPTOR}" \
    '        if let Some(dst) = self.buf.get_mut(self.pos..end) {
            dst.copy_from_slice(bytes);
        }' \
    '        // MUTATED
        let fits = self.buf.len().saturating_sub(self.pos).min(bytes.len());
        if let Some(dst) = self.buf.get_mut(self.pos..self.pos + fits) {
            dst.copy_from_slice(&bytes[..fits]);
        }' \
    vmdk 'split_descriptor_short_buffer_returns_needed_length'

# The split flat create's refusals, and the cleanup that keeps a failed
# create from deleting what it did not make. Each is a property of
# host code in the vmm crate, so each is broken there. The first three
# turn a refusal into a plan that succeeds, which the named test sees
# as `unwrap_err` on an `Ok`; the fourth is caught by an assertion on
# the surviving file.
#
# The cleanup's bookkeeping is no longer the split writer's own: one
# CreatedOutputFiles now serves every create path, so its case mutates
# created_files.rs while the refusals above stay in vmdk_create.rs.
# Its test moved with it and kept its name.

VMM_VMDK_CREATE='src/vmm/src/vmdk_create.rs'
VMM_CREATED_FILES='src/vmm/src/created_files.rs'

rust_case 'vmdk-split-create-extent-ceiling-off-by-one' "${VMM_VMDK_CREATE}" \
    '    if layout.extent_count > vmdk::MAX_EXTENTS as u64 {' \
    '    if layout.extent_count > vmdk::MAX_EXTENTS as u64 + 1 { // MUTATED' \
    instar 'one_byte_past_the_table_is_refused'

rust_case 'vmdk-split-create-zero-size-guard-removed' "${VMM_VMDK_CREATE}" \
    '    if layout.extent_count == 0 {' \
    '    if false && layout.extent_count == 0 { // MUTATED' \
    instar 'a_zero_size_is_refused_with_its_own_message'

rust_case 'vmdk-split-create-existing-extent-not-refused' "${VMM_VMDK_CREATE}" \
    '        if std::fs::symlink_metadata(path).is_ok() {' \
    '        if false && std::fs::symlink_metadata(path).is_ok() { // MUTATED' \
    instar 'a_derived_extent_that_exists_is_refused_by_name'

rust_case 'vmdk-create-cleanup-removes-every-opened-file' "${VMM_CREATED_FILES}" \
    '        self.opened.push((path.to_path_buf(), !existed));' \
    '        self.opened.push((path.to_path_buf(), true)); // MUTATED' \
    instar 'a_file_that_was_already_there_is_kept'

# The search spans lines because the two flat create paths call
# `remove_created()` on identically indented lines, so no single line
# identifies this one. The case exists because the tests that used to
# cover this call survived its removal: they planted their failure at a
# path the plan refuses, so the writer never ran.
rust_case 'vmdk-split-create-failure-keeps-its-extents' "${VMM_VMDK_CREATE}" \
    $'    let result = write_vmdk_split_flat(descriptor_path, &layout, &paths, &mut opened);\n    let descriptor_len = match result {\n        Ok(n) => n,\n        Err(e) => {\n            opened.remove_created();\n' \
    $'    let result = write_vmdk_split_flat(descriptor_path, &layout, &paths, &mut opened);\n    let descriptor_len = match result {\n        Ok(n) => n,\n        Err(e) => {\n            // MUTATED: no cleanup\n' \
    instar 'split_failure_removes_the_extents_it_created'

# The output extent table the host hands the guest. Each case weakens one
# of the ten rules in `OutputConfig::extents_are_sound`, or the version
# gate in `OutputConfig::is_valid`, and is caught by the one unit test
# that breaks only that rule. The exact-tiling case
# matters most: it weakens the rule to merely ascending, which is the
# read side's weaker rule, and only a run that starts one byte past where
# the previous one ends tells the two apart.

# The zero half of the count rule is defence in depth rather than the
# only guard, so its mutation is expected to survive: a count of zero
# makes the extent slice empty, and the first-entry rule's catch-all
# arm refuses an empty table a few lines later. The explicit check is
# kept so that the count rule reads as self-contained instead of
# depending on a later rule's ordering, and removing it is therefore
# behaviour-preserving today and a trap tomorrow. Established by
# watching this case fail while it named the count rule's own test.
rust_survivor_case 'output-extent-count-non-zero' "${SHARED_LIB}" \
    '        if declared == 0 || declared > MAX_OUTPUT_EXTENTS {' \
    '        if declared > MAX_OUTPUT_EXTENTS { // MUTATED' \
    shared 'output_extent_table_refuses_a_count_the_table_cannot_hold'

rust_case 'output-extent-first-offset-zero' "${SHARED_LIB}" \
    '            Some(first) if first.device_offset == 0 => {}' \
    '            Some(_first) => {} // MUTATED' \
    shared 'output_extent_table_refuses_a_first_extent_away_from_zero'

rust_case 'output-extent-known-kind' "${SHARED_LIB}" \
    '            if !extent.has_known_kind() {' \
    '            if extent.kind == u32::MAX { // MUTATED' \
    shared 'output_extent_table_refuses_an_entry_that_does_not_say_what_it_is'

rust_case 'output-extent-exact-tiling' "${SHARED_LIB}" \
    '                if extent.device_offset != expected {' \
    '                if extent.device_offset < expected { // MUTATED' \
    shared 'output_extent_table_refuses_a_gap_or_an_overlap_between_runs'

rust_case 'output-extent-length-non-zero' "${SHARED_LIB}" \
    '            if extent.reserved_length == 0 {' \
    '            if extent.reserved_length == u64::MAX { // MUTATED' \
    shared 'output_extent_table_refuses_an_extent_with_no_room_reserved'

rust_case 'output-extent-run-end-overflow' "${SHARED_LIB}" \
    '            run_end = match extent.device_offset.checked_add(extent.reserved_length) {' \
    '            run_end = match Some(extent.device_offset.wrapping_add(extent.reserved_length)) { // MUTATED' \
    shared 'output_extent_table_refuses_a_run_that_leaves_the_device'

rust_case 'output-extent-spans-sum-overflow' "${SHARED_LIB}" \
    '            span_total = match span_total.checked_add(extent.virtual_span) {' \
    '            span_total = match Some(span_total.wrapping_add(extent.virtual_span)) { // MUTATED' \
    shared 'output_extent_table_refuses_spans_that_do_not_sum'

rust_case 'output-extent-run-whole-sectors' "${SHARED_LIB}" \
    '            if !extent.reserved_length.is_multiple_of(VMDK_SECTOR_SIZE) {' \
    '            if extent.reserved_length == u64::MAX { // MUTATED' \
    shared 'output_extent_table_refuses_a_run_that_is_not_whole_sectors'

rust_case 'output-extent-span-non-zero' "${SHARED_LIB}" \
    '            if extent.virtual_span == 0 {' \
    '            if extent.virtual_span == u64::MAX { // MUTATED' \
    shared 'output_extent_table_refuses_an_extent_covering_no_span'

rust_case 'output-extent-span-whole-sectors' "${SHARED_LIB}" \
    '            if !extent.virtual_span.is_multiple_of(VMDK_SECTOR_SIZE) {' \
    '            if extent.virtual_span == u64::MAX { // MUTATED' \
    shared 'output_extent_table_refuses_a_span_that_is_not_whole_sectors'

# The skew gate on the output config page, not one of the table rules:
# the version half of it is what the structure's own doc comment
# promises, and nothing else in the tree refuses a page written to
# another layout.
rust_case 'output-config-version-gate' "${SHARED_LIB}" \
    '        self.magic == Self::MAGIC && self.version == Self::VERSION && self.extent_count > 0' \
    '        self.magic == Self::MAGIC && self.extent_count > 0 // MUTATED' \
    shared 'output_config_rejects_a_version_it_does_not_know'

# Not a table rule either but the room rule an extent's writer asks
# before it writes a byte, which is a method on the entry so that it
# has somewhere to be tested: the operation that calls it is a
# freestanding binary excluded from the workspace, and the command line
# cannot reach the refusal because the host reserves every run on the
# same rule. The mutation is the boundary and not the direction, `<`
# for `<=`, which refuses a run its span and metadata exactly fill --
# every run instar lays out. Replacing the whole condition with `true`
# while it was inline in the operation was survived by all 17
# integration tests of the subformat, which is why the rule moved here.
rust_case 'output-extent-run-holds-exact-fit' "${SHARED_LIB}" \
    '            Some(needed) => needed <= self.reserved_length,' \
    '            Some(needed) => needed < self.reserved_length, // MUTATED' \
    shared 'output_extent_run_holds_a_span_and_metadata_that_exactly_fill_it'

# The host half of a multi-extent output: the concatenated writer, the
# layout the guest is handed, the open path that refuses before it
# creates anything, and the ordering that keeps a descriptor from
# naming extents that are not finished. Each case weakens one refusal
# and names the test that breaks only that refusal. A write spanning two
# members is refused rather than divided, because dividing it would put
# part of one guest write in each file with nothing on either side able
# to tell.
rust_case 'concat-write-leaves-the-run' "${BACKING_LIB}" \
    '        if end > run_end {' \
    '        if false && end > run_end { // MUTATED' \
    instar 'test_concatenated_write_straddling_a_boundary_is_refused'

rust_case 'concat-write-past-the-end' "${BACKING_LIB}" \
    '            .position(|m| offset >= m.start && offset - m.start < m.declared_len);
        let Some(index) = position else {' \
    '            .position(|m| offset >= m.start && offset - m.start < m.declared_len)
            .or(Some(members.len() - 1)); // MUTATED
        let Some(index) = position else {' \
    instar 'test_concatenated_write_past_the_end_is_refused'

rust_case 'concat-write-member-boundary' "${BACKING_LIB}" \
    '            .position(|m| offset >= m.start && offset - m.start < m.declared_len);' \
    '            .position(|m| offset >= m.start && offset - m.start <= m.declared_len); // MUTATED' \
    instar 'test_concatenated_write_on_either_side_of_a_boundary'

rust_case 'output-write-run-whole-device-sectors' "${VMM_OUTPUT_EXTENTS_LIB}" \
    '        if !extent.reserved_length.is_multiple_of(sector_size) {' \
    '        if false && !extent.reserved_length.is_multiple_of(sector_size) { // MUTATED' \
    instar 'write_output_config_refuses_a_run_that_is_not_whole_device_sectors'

rust_case 'output-write-capacity-whole-device-sectors' "${VMM_OUTPUT_EXTENTS_LIB}" \
    '    if !device_capacity.is_multiple_of(sector_size) {' \
    '    if false && !device_capacity.is_multiple_of(sector_size) { // MUTATED' \
    instar 'write_output_config_refuses_a_device_that_is_not_whole_sectors'

# The over-capacity case widens the comparison by one whole device
# sector rather than one byte: by the time the comparison runs, the runs
# and the capacity are both whole device sectors, so a total can differ
# from the capacity only in sector steps and a one-byte widening is
# behaviour-preserving rather than a missing test.
rust_case 'output-write-total-over-capacity' "${VMM_OUTPUT_EXTENTS_LIB}" \
    '    if reserved_total > device_capacity {' \
    '    if reserved_total > device_capacity.saturating_add(sector_size) { // MUTATED' \
    instar 'write_output_config_refuses_a_table_the_device_cannot_hold'

rust_case 'output-write-total-equal-capacity-accepted' "${VMM_OUTPUT_EXTENTS_LIB}" \
    '    if reserved_total > device_capacity {' \
    '    if reserved_total >= device_capacity { // MUTATED' \
    instar 'write_output_config_refuses_a_table_the_device_cannot_hold'

# The runs a multi-extent store opens with come from the laid-out
# extent table and from nowhere else, so the one thing a caller still
# supplies is the list of files. Pairing a list of the wrong length
# would open a store that is not the device the guest was told about.
rust_case 'output-table-members-count' "${VMM_OUTPUT_EXTENTS_LIB}" \
    '        if paths.len() != self.extents.len() {' \
    '        if false && paths.len() != self.extents.len() { // MUTATED' \
    instar 'output_extent_table_refuses_a_path_list_that_is_not_one_per_extent'

rust_case 'split-open-existing-extent-refuses-before-any-open' "${VMM_VMDK_CREATE}" \
    '        if std::fs::symlink_metadata(path).is_ok() {' \
    '        if false && std::fs::symlink_metadata(path).is_ok() { // MUTATED' \
    instar 'a_pre_existing_third_extent_refuses_before_the_first_is_opened'

rust_case 'split-open-extent-ceiling-refuses-before-any-open' "${VMM_VMDK_CREATE}" \
    '    if layout.extent_count > vmdk::MAX_EXTENTS as u64 {' \
    '    if false && layout.extent_count > vmdk::MAX_EXTENTS as u64 { // MUTATED' \
    instar 'a_count_the_table_cannot_hold_is_refused_with_nothing_opened'

rust_case 'concat-write-failure-is-sticky' "${BACKING_LIB}" \
    '                if result.is_err() {
                    *writes = ConcatWrites::Failed;
                }' \
    '                if result.is_err() {
                    // MUTATED: failure not recorded
                }' \
    instar 'test_concatenated_finish_extents_refuses_after_a_failed_write'

rust_case 'concat-finalise-marks-the-store-finalised' "${BACKING_LIB}" \
    '            *writes = ConcatWrites::Finalised;' \
    '            *writes = ConcatWrites::Open; // MUTATED' \
    instar 'test_concatenated_write_after_finish_extents_is_refused'

rust_case 'concat-second-finalise-refused' "${BACKING_LIB}" \
    $'        match writes {\n            ConcatWrites::Open => {}' \
    $'        match writes {\n            ConcatWrites::Open | ConcatWrites::Finalised => {} // MUTATED' \
    instar 'test_concatenated_write_after_finish_extents_is_refused'

rust_case 'concat-failed-store-not-finalised' "${BACKING_LIB}" \
    $'        match writes {\n            ConcatWrites::Open => {}' \
    $'        match writes {\n            ConcatWrites::Open | ConcatWrites::Failed => {} // MUTATED' \
    instar 'test_concatenated_finish_extents_refuses_after_a_failed_write'

rust_case 'concat-write-after-failure-refused' "${BACKING_LIB}" \
    $'                match writes {\n                    ConcatWrites::Open => {}' \
    $'                match writes {\n                    ConcatWrites::Open | ConcatWrites::Failed => {} // MUTATED' \
    instar 'test_concatenated_finish_extents_refuses_after_a_failed_write'

rust_case 'concat-finalise-length-past-the-run' "${BACKING_LIB}" \
    '            if *length > member.declared_len {' \
    '            if *length > member.declared_len + 1 { // MUTATED' \
    instar 'test_concatenated_finish_extents_refuses_a_length_past_the_run'

rust_case 'concat-finalise-length-count' "${BACKING_LIB}" \
    '        if true_lengths.len() != members.len() {' \
    '        if false && true_lengths.len() != members.len() { // MUTATED' \
    instar 'test_concatenated_finish_extents_refuses_the_wrong_number_of_lengths'

rust_case 'descriptor-token-extent-count-cross-check' "${VMM_VMDK_CREATE}" \
    '    if finished.extent_count() != paths.extents.len() {' \
    '    if false && finished.extent_count() != paths.extents.len() { // MUTATED' \
    instar 'a_descriptor_naming_more_extents_than_were_finished_is_refused'

# The constructor's own soundness rules, which are the guest's rules for
# the table published beside the store: a run of no bytes, which nothing
# addresses, and one that is not whole sectors. Both are refused before
# any member is opened, so the mutants also demonstrate the refusal is
# not just late but absent.
rust_case 'concat-open-zero-reserved-length' "${BACKING_LIB}" \
    '            if *declared_len == 0 {' \
    '            if false && *declared_len == 0 { // MUTATED' \
    instar 'test_concatenated_rw_refuses_a_run_no_extent_table_could_describe'

rust_case 'concat-open-run-whole-sectors' "${BACKING_LIB}" \
    '            if !declared_len.is_multiple_of(shared::VMDK_SECTOR_SIZE) {' \
    '            if false && !declared_len.is_multiple_of(shared::VMDK_SECTOR_SIZE) { // MUTATED' \
    instar 'test_concatenated_rw_refuses_a_run_no_extent_table_could_describe'

# An extent and the descriptor naming it are files of one output, so a
# mode that drifts from the one every other output file gets is a
# difference nothing else would notice. The mutant narrows the mode
# rather than widening it: a widened one is behaviour-preserving under
# the usual umask, since 0666 & ~022 is 0644 again, so the obvious
# mutant here would have proved nothing.
rust_case 'concat-open-member-mode' "${BACKING_LIB}" \
    '                .mode(0o644)' \
    '                .mode(0o600) // MUTATED' \
    instar 'test_concatenated_rw_member_mode_matches_the_descriptor'

# The probe in the locking pass -- the file set to the length it has --
# is the only thing refusing a member that is not a regular file: there
# is no file-type check, on the argument that `set_len` answers EINVAL
# for a FIFO. Its ordering is tools/mutate/image-lock.sh's case.
rust_case 'concat-open-member-length-probe-checked' "${BACKING_LIB}" \
    '            file.set_len(current_len)?;' \
    '            let _ = file.set_len(current_len); // MUTATED' \
    instar 'test_concatenated_rw_refuses_a_fifo_member'

# An overflowing end used to be computed before the match on storage, so
# it returned without passing through the arm that records a failed
# write, and a token could still be issued. The mutant puts the early
# check back.
rust_case 'concat-write-overflow-recorded' "${BACKING_LIB}" \
    '    pub fn write_at(&mut self, offset: u64, buf: &[u8]) -> io::Result<()> {
        self.refuse_if_spooled()?;
        let file = match &mut self.storage {' \
    '    pub fn write_at(&mut self, offset: u64, buf: &[u8]) -> io::Result<()> {
        self.refuse_if_spooled()?;
        let _end = Self::checked_end(offset, buf.len())?; // MUTATED
        let file = match &mut self.storage {' \
    instar 'test_concatenated_overflowing_write_marks_the_store_failed'

# Which arm of SplitOpenError a constructor failure becomes is decided
# by whether the record of opened files grew, because the enum's arms
# promise "nothing was made" and "a member failed". The mutant decides
# it by neither, and calls every failure an I/O one.
rust_case 'split-open-refusal-not-an-io-failure' "${VMM_VMDK_CREATE}" \
    '        if opened.opened.len() == recorded_before {' \
    '        if false && opened.opened.len() == recorded_before { // MUTATED' \
    instar 'a_reserved_length_no_extent_table_could_describe_is_refused'

# The virtual-offset resolver and the gate that decides whether a
# published table is read at all. The resolver's guards are each the
# only thing between a bad offset and a write to the wrong place on the
# device, and a guest panic is a halt rather than an error, so the
# arithmetic ones matter most. The reserved-run test is written in span
# terms so that the device-address `checked_add` is independently
# killable; its case names the test that holds it to account.
rust_case 'output-locate-span-walk' "${SHARED_LIB}" \
    '            if within >= extent.virtual_span {' \
    '            if within > extent.virtual_span { // MUTATED' \
    shared 'output_location_resolves_every_boundary_of_every_extent'

rust_case 'output-locate-device-offset-overflow' "${SHARED_LIB}" \
    '            let device_offset = extent.device_offset.checked_add(within)?;' \
    '            let device_offset = extent.device_offset.wrapping_add(within); // MUTATED' \
    shared 'locate_virtual_refuses_a_device_offset_that_overflows'

rust_case 'output-locate-reserved-run' "${SHARED_LIB}" \
    '            if within >= extent.reserved_length {' \
    '            if within > extent.reserved_length { // MUTATED' \
    shared 'locate_virtual_refuses_a_byte_outside_the_reserved_run'

rust_case 'output-locate-remaining-in-span' "${SHARED_LIB}" \
    '            let remaining_in_span = extent.virtual_span - within;' \
    '            let remaining_in_span = extent.virtual_span; // MUTATED' \
    shared 'output_location_resolves_every_boundary_of_every_extent'

rust_case 'output-verify-absent-page-length' "${SHARED_LIB}" \
    '    if result.ptr.is_null() || result.len == 0 {' \
    '    if result.ptr.is_null() { // MUTATED' \
    shared 'verify_output_config_refuses_a_page_that_is_not_there'

rust_case 'output-verify-absent-page-null' "${SHARED_LIB}" \
    '    if result.ptr.is_null() || result.len == 0 {' \
    '    if result.len == 0 { // MUTATED' \
    shared 'verify_output_config_refuses_a_null_page_of_any_length'

rust_case 'output-verify-short-page' "${SHARED_LIB}" \
    '    if result.len < core::mem::size_of::<OutputConfig>() {' \
    '    if result.len < core::mem::size_of::<OutputConfig>() - 1 { // MUTATED' \
    shared 'verify_output_config_refuses_a_page_shorter_than_the_structure'

rust_case 'output-verify-valid' "${SHARED_LIB}" \
    '    if !config.is_valid() {' \
    '    if !config.is_valid() && false { // MUTATED' \
    shared 'verify_output_config_refuses_a_page_this_build_does_not_read'

rust_case 'output-verify-sound' "${SHARED_LIB}" \
    '    if !config.extents_are_sound() {' \
    '    if !config.extents_are_sound() && false { // MUTATED' \
    shared 'verify_output_config_refuses_a_table_that_is_not_what_the_host_lays_out'

# The device-sector rule is the gate's alone: `extents_are_sound` takes
# `&self` and cannot ask the device how large its sectors are, so these
# three are the only thing holding the guest to it. Unreachable from
# `create`, which forces a 512-byte output sector, which is also why
# the first two name a test built on a mock device of 65536.
rust_case 'output-verify-device-sector-rule' "${SHARED_LIB}" \
    '        .all(|extent| extent.reserved_length.is_multiple_of(device_sector))' \
    '        .all(|extent| extent.reserved_length.is_multiple_of(device_sector) || true) // MUTATED' \
    shared 'verify_output_config_refuses_a_run_that_is_not_whole_device_sectors'

# The bug the rule was added for: holding a run to the 512-byte VMDK
# sector, which `extents_are_sound` has already checked, rather than to
# the sector size of the device being written.
rust_case 'output-verify-device-sector-is-the-devices' "${SHARED_LIB}" \
    '        .all(|extent| extent.reserved_length.is_multiple_of(device_sector))' \
    '        .all(|extent| extent.reserved_length.is_multiple_of(VMDK_SECTOR_SIZE)) // MUTATED' \
    shared 'verify_output_config_refuses_a_run_that_is_not_whole_device_sectors'

# `is_multiple_of` answers for a zero divisor without dividing; the
# spelling that looks equivalent faults on one. In a guest a divide
# fault is a halt with no result sent, so the gate must not contain
# one.
rust_case 'output-verify-device-sector-no-divide' "${SHARED_LIB}" \
    '        .all(|extent| extent.reserved_length.is_multiple_of(device_sector))' \
    '        .all(|extent| extent.reserved_length % device_sector == 0) // MUTATED' \
    shared 'verify_output_config_refuses_a_device_whose_sectors_have_no_size'

rust_case 'output-verify-capacity-bound' "${SHARED_LIB}" \
    '        Some(reserved_total) => reserved_total <= device_bytes,' \
    '        Some(reserved_total) => reserved_total < device_bytes, // MUTATED' \
    shared 'verify_output_config_accepts_a_table_that_exactly_fills_the_device'

rust_case 'output-verify-capacity-refusal' "${SHARED_LIB}" \
    '        Some(reserved_total) => reserved_total <= device_bytes,' \
    '        Some(_reserved_total) => true, // MUTATED' \
    shared 'verify_output_config_refuses_a_table_the_device_has_no_room_for'

rust_case 'output-verify-capacity-in-bytes' "${SHARED_LIB}" \
    '    let device_bytes = (call_table.get_output_capacity)().saturating_mul(device_sector);' \
    '    let device_bytes = (call_table.get_output_capacity)().saturating_mul(1 + 0 * device_sector); // MUTATED' \
    shared 'verify_output_config_measures_the_device_in_bytes_not_sectors'

# The reserved-total sum's overflow arm is unreachable once the table
# has passed `extents_are_sound`: the runs tile exactly from zero with
# no run end overflowing, so the total is the last run's end and cannot
# wrap. The arm is kept because a wrapped total compares small and would
# admit the one table nothing before it refuses, and no test can reach
# it without breaking the rule that precedes it. Established by watching
# this case fail while it named the capacity test.
#
# The search string carries the comment line above the arm because
# `None => false,` on its own is a substring of the same arm in
# `OutputExtent::run_holds`, and the harness refuses a mutation with
# two places to land.
rust_survivor_case 'output-verify-reserved-total-overflow' "${SHARED_LIB}" \
    '        // before this refuses.
        None => false,' \
    '        // before this refuses.
        None => true, // MUTATED' \
    shared 'verify_output_config_refuses_a_table_the_device_has_no_room_for'

# ---------------------------------------------------------------------
# The per-extent sparse planner, in the `create` crate: the header and
# the two grain directories a twoGbMaxExtentSparse extent is written
# from. The directories' contents are the one part of such an extent
# that no structural comparison against qemu-img covers, because the
# structural parser reads neither copy.
# ---------------------------------------------------------------------

# Each directory addresses the grain tables immediately following
# itself, so the two copies hold different entries. Filling both as
# the redundant copy writes a primary directory that points into the
# redundant copy's tables.
rust_case 'create-sparse-directories-both-redundant' "${CREATE_SPARSE}" \
    'vmdk::fill_grain_directory(&geometry, vmdk::GrainDirectoryCopy::Primary, 0, gd_region)' \
    'vmdk::fill_grain_directory(&geometry, vmdk::GrainDirectoryCopy::Redundant, 0, gd_region) // MUTATED' \
    create 'the_two_directories_hold_different_bytes'

# The same confusion the other way round, and the one that only the
# entry-by-entry test sees: a redundant directory addressing the
# primary copy's tables.
rust_case 'create-sparse-directories-both-primary' "${CREATE_SPARSE}" \
    '        vmdk::GrainDirectoryCopy::Redundant,' \
    '        vmdk::GrainDirectoryCopy::Primary, // MUTATED' \
    create 'each_directory_addresses_the_tables_that_follow_it'

# A redundant-directory offset of zero clears FLAG_USE_RGD, so the
# header declares flags 1 and no redundant copy for an extent that has
# one. Every qemu-created extent of every pinned version carries flags
# 3.
rust_case 'create-sparse-header-use-rgd' "${CREATE_SPARSE}" \
    '        geometry.rgd_offset_sectors,' \
    '        0, // MUTATED' \
    create 'the_header_flags_declare_the_redundant_directory'

# Every write in an extent's plan is its base plus a VMDK sector count,
# so a base inside a sector puts the whole extent's metadata where no
# whole-sector write can land.
rust_case 'create-sparse-extent-base-is-a-whole-sector' "${CREATE_SPARSE}" \
    '    if !opts.device_offset.is_multiple_of(SECTOR) {' \
    '    if false && !opts.device_offset.is_multiple_of(SECTOR) { // MUTATED' \
    create 'a_device_offset_that_is_not_a_whole_sector_is_refused'

# ---------------------------------------------------------------------
# Split convert: the refusals and the sparse writer behind `convert -O
# vmdk --subformat twoGbMaxExtent{Flat,Sparse}`.
#
# A mutation that nothing can reach is not a test that failed to
# notice. The straddling-sector cases name the `vmdk` crate's own unit
# tests for that reason: the host gives the output device the smaller
# of the sector size and the grain, so the metadata region always ends
# on a device-sector boundary and convert never produces a straddling
# sector. A mutant of that rule judged through convert would survive
# because nothing reaches it, which reads the same as a missing test.
# ---------------------------------------------------------------------

SPLIT_FLAT_TEST='test_convert_vmdk_split_flat'
SPLIT_SPARSE_TEST='test_convert_vmdk_split_sparse'
SPLIT_FLAT_REFUSALS="${SPLIT_FLAT_TEST}.TestConvertVmdkSplitFlatRefusals"
SPLIT_SPARSE_REFUSALS="${SPLIT_SPARSE_TEST}.TestConvertVmdkSplitSparseRefusals"
SPARSE_WRITER_LIB='src/crates/vmdk/src/sparse_writer.rs'
VMM_VMDK_CONVERT_GUEST='src/operations/convert/src/vmdk_split.rs'

# The 64-extent ceiling is one comparison in the layout both split
# writers share. Removing it is asserted through convert's flat path
# and its sparse path separately, because the sparse one derives a
# geometry per extent and runs a guest writer the flat one does not,
# and each reaches the comparison by its own route. The unit test is
# the host's own, before any guest exists.
rust_case 'convert-split-ceiling-unit' "${VMM_VMDK_CREATE}" \
    '    if layout.extent_count > vmdk::MAX_EXTENTS as u64 {' \
    '    if false && layout.extent_count > vmdk::MAX_EXTENTS as u64 { // MUTATED' \
    instar 'one_byte_past_the_table_is_refused_before_anything_is_created'

integration_case 'convert-split-ceiling-flat' "${VMM_VMDK_CREATE}" \
    '    if layout.extent_count > vmdk::MAX_EXTENTS as u64 {' \
    '    if false && layout.extent_count > vmdk::MAX_EXTENTS as u64 { // MUTATED' \
    "${SPLIT_FLAT_REFUSALS}.test_one_byte_past_the_ceiling_is_refused_and_writes_nothing"

integration_case 'convert-split-ceiling-sparse' "${VMM_VMDK_CREATE}" \
    '    if layout.extent_count > vmdk::MAX_EXTENTS as u64 {' \
    '    if false && layout.extent_count > vmdk::MAX_EXTENTS as u64 { // MUTATED' \
    "${SPLIT_SPARSE_REFUSALS}.test_one_byte_past_the_ceiling_is_refused_and_writes_nothing"

# One extent too many admitted rather than the whole refusal removed:
# 128 GiB + 1 is exactly 65 extents, so a ceiling of 65 lets it through.
integration_case 'convert-split-ceiling-off-by-one' "${VMM_VMDK_CREATE}" \
    '    if layout.extent_count > vmdk::MAX_EXTENTS as u64 {' \
    '    if layout.extent_count > vmdk::MAX_EXTENTS as u64 + 1 { // MUTATED' \
    "${SPLIT_FLAT_REFUSALS}.test_one_byte_past_the_ceiling_is_refused_and_writes_nothing"

# `-c` is refused for each split subformat by an arm of its own.
integration_case 'convert-split-flat-compression-accepted' "${VMM_MAIN_LIB}" \
    '                "twoGbMaxExtentFlat" => {
                    if args.compress {' \
    '                "twoGbMaxExtentFlat" => {
                    if args.compress && false { // MUTATED' \
    "${SPLIT_FLAT_REFUSALS}.test_compression_is_refused_with_the_split_subformat"

integration_case 'convert-split-sparse-compression-accepted' "${VMM_MAIN_LIB}" \
    '                "twoGbMaxExtentSparse" => {
                    if args.compress {' \
    '                "twoGbMaxExtentSparse" => {
                    if args.compress && false { // MUTATED' \
    "${SPLIT_SPARSE_REFUSALS}.test_compression_is_refused_with_the_split_subformat"

# The subformat allowlist: the arm that admits each name. Misspelling
# the name sends it to the "unsupported subformat" arm.
integration_case 'convert-split-flat-subformat-not-admitted' "${VMM_MAIN_LIB}" \
    '                "twoGbMaxExtentFlat" => {
                    if args.compress {' \
    '                "twoGbMaxExtentFlatMUTATED" => {
                    if args.compress {' \
    "${SPLIT_FLAT_TEST}.TestConvertVmdkSplitFlat.test_every_extent_holds_the_source_bytes_it_covers"

integration_case 'convert-split-sparse-subformat-not-admitted' "${VMM_MAIN_LIB}" \
    '                "twoGbMaxExtentSparse" => {
                    if args.compress {' \
    '                "twoGbMaxExtentSparseMUTATED" => {
                    if args.compress {' \
    "${SPLIT_FLAT_REFUSALS}.test_the_sparse_split_subformat_is_accepted_beside_this_one"

# The straddling sector, judged against the crate's own test for the
# reason given above. The rule is that it is written once, holding the
# metadata tail and the first grain's leading bytes together.
#
# Emitting it as soon as the first grain has filled it, as any other
# sector is, writes it again in `finish` with the metadata in it.
# shellcheck disable=SC2016  # the backticks are source text, not a substitution.
rust_case 'convert-split-straddle-emitted-early' "${SPARSE_WRITER_LIB}" \
    '                    if !self.in_straddle {
                        // `file_offset` is inside the sector that has' \
    '                    if true { // MUTATED
                        // `file_offset` is inside the sector that has' \
    vmdk 'the_straddling_sector_is_written_once_with_metadata_and_grains_together'

# Never writing it at all loses the metadata tail and the grain bytes
# queued behind it.
rust_case 'convert-split-straddle-never-written' "${SPARSE_WRITER_LIB}" \
    '        if self.straddle_len != 0 {
            self.placement' \
    '        if false && self.straddle_len != 0 { // MUTATED
            self.placement' \
    vmdk 'the_straddling_sector_is_written_once_with_metadata_and_grains_together'

# Starting the straddle buffer with nothing held lets the first grain
# overwrite the room the metadata tail needs.
rust_case 'convert-split-straddle-grains-over-metadata' "${SPARSE_WRITER_LIB}" \
    '            held: straddle_len,' \
    '            held: 0, // MUTATED' \
    vmdk 'the_straddling_sector_is_written_once_with_metadata_and_grains_together'

# The entry for a grain that was never allocated stays 0. A writer that
# fills every entry reads back correctly and differs from qemu-img only
# in bytes, so the unit test and the byte comparison are both named.
rust_case 'convert-split-hole-entry-populated' "${SPARSE_WRITER_LIB}" \
    '                    if self.is_allocated(next_grain) {' \
    '                    if true { // MUTATED' \
    vmdk 'a_hole_stays_zero_in_both_tables_and_takes_no_room'

# The same entry through the guest: the crate is compiled into the
# convert operation, so the pins test sees it with a rebuilt binary.
integration_case 'convert-split-hole-entry-populated-guest' "${SPARSE_WRITER_LIB}" \
    '                    if self.is_allocated(next_grain) {' \
    '                    if true { // MUTATED' \
    "${SPLIT_SPARSE_TEST}.TestConvertVmdkSplitSparsePins.test_the_whole_reduced_result_matches_the_pin"

# Writing an all-zero grain instead of skipping it: the table entry is
# then populated honestly and the file is longer, which no read-back
# notices.
integration_case 'convert-split-zero-grain-written' "${VMM_VMDK_CONVERT_GUEST}" \
    '            let placed = if skip_zeros && is_all_zeros(data, grain_len) {' \
    '            let placed = if false && skip_zeros && is_all_zeros(data, grain_len) { // MUTATED' \
    "${SPLIT_SPARSE_TEST}.TestConvertVmdkSplitSparsePins.test_the_whole_reduced_result_matches_the_pin"

# ---------------------------------------------------------------------
# split measure
#
# `measure -O vmdk` for twoGbMaxExtentFlat and twoGbMaxExtentSparse is
# arithmetic in the measure crate, reached through the guest. The crate
# is an ordinary workspace member, so its terms are broken with rust_case
# and judged by the crate's own unit tests. The guest's subformat match
# is in measure-op, which `cargo test --workspace` excludes, so it can
# only be judged through the real binary and tests/test_measure_vmdk_split.py.
# ---------------------------------------------------------------------

SPLIT_MEASURE_TEST='test_measure_vmdk_split'
SPLIT_MEASURE_AGAINST_CREATE="${SPLIT_MEASURE_TEST}.TestMeasureVmdkSplitFlatAgainstCreate"

# The short tail extent has an overhead of its own. Charging it a full
# extent's is the bug the 2049 MiB case exists for.
rust_case 'measure-split-tail-full-overhead' "${MEASURE_CRATE}" \
    '        let last = vmdk_sparse_extent_overhead(layout.last_extent_sectors, grain_size_sectors)?;' \
    '        let last = vmdk_sparse_extent_overhead(vmdk::SPLIT_EXTENT_SECTORS, grain_size_sectors)?; // MUTATED' \
    measure 'vmdk_split_sparse_2049m_gives_the_short_tail_its_own_overhead'

# The number of full-size extents: counting the tail among them.
rust_case 'measure-split-full-extent-count' "${MEASURE_CRATE}" \
    '        let full_extents = layout.extent_count - 1;' \
    '        let full_extents = layout.extent_count; // MUTATED' \
    measure 'vmdk_split_sparse_4g_has_two_full_extents'

# The descriptor bound's per-extent coefficient, set well below what
# the pinned 11-extent descriptor needs (512 + 11 * 16 = 688 < 690).
rust_case 'measure-split-descriptor-coefficient-too-small' "${MEASURE_CRATE}" \
    'const SPLIT_DESCRIPTOR_BYTES_PER_EXTENT: u64 = 128;' \
    'const SPLIT_DESCRIPTOR_BYTES_PER_EXTENT: u64 = 16; // MUTATED' \
    measure 'vmdk_split_descriptor_bound_covers_the_pinned_descriptors'

# The extent count the flat descriptor is sized for, one short.
rust_case 'measure-split-flat-extent-count' "${MEASURE_CRATE}" \
    '    let layout = vmdk::split_layout(s.virtual_size, vmdk::SplitKind::Flat);
    let descriptor = vmdk_split_descriptor_bound(layout.extent_count)?;' \
    '    let layout = vmdk::split_layout(s.virtual_size, vmdk::SplitKind::Flat);
    let descriptor = vmdk_split_descriptor_bound(layout.extent_count - 1)?; // MUTATED' \
    measure 'vmdk_split_flat_5g_is_three_extents'

# The span the flat extents tile: the last extent's length instead of
# the whole disk's.
rust_case 'measure-split-flat-span' "${MEASURE_CRATE}" \
    '    let extent_bytes = layout
        .total_sectors
        .checked_mul(512)' \
    '    let extent_bytes = layout
        .last_extent_sectors // MUTATED
        .checked_mul(512)' \
    measure 'vmdk_split_flat_5g_is_three_extents'

# The guest used to fall back to monolithicSparse for any subformat
# number it did not name, so a split target was measured as a different
# layout and reported as a success. Restoring the fallback in place of
# the two split arms must be killed through the real binary: the guest
# is excluded from the workspace tests, and a wrong answer with exit 0
# is the failure this phase exists to prevent.
integration_case 'measure-split-guest-fallback-restored' "${MEASURE_OP}" \
    '        3 => VmdkSubformat::TwoGbMaxExtentSparse,
        4 => VmdkSubformat::TwoGbMaxExtentFlat,
        _ => return Err(MeasureError::InvalidOption),' \
    '        _ => VmdkSubformat::MonolithicSparse, // MUTATED' \
    "${SPLIT_MEASURE_AGAINST_CREATE}.test_the_prediction_covers_exactly_what_create_writes"

# ---------------------------------------------------------------------
# split check
#
# `check` over a twoGbMaxExtentSparse or twoGbMaxExtentFlat descriptor
# validates every extent, in two places. The host refuses an extent
# whose header it cannot use, or whose file is shorter than the
# metadata that header declares, when it lays the descriptor out as a
# device; those guards are in ordinary workspace code and are judged by
# their own unit tests with rust_case, and again through the real binary
# where the wiring from discovery to the exit code is the property. The
# guest's per-extent walk is in the check operation, which `cargo test
# --workspace` excludes, so it can only be judged through the real
# binary and tests/test_check_vmdk_split.py.
#
# The two truncation mutants that matter are on the same comparison.
# `device_len` is the extent's length rounded up to a whole sector, and
# comparing the raw file length with the declared metadata instead
# refuses a file one byte into the last metadata sector, which qemu-img
# opens. A comparison that is only off by one is caught by the same
# boundary test.
# ---------------------------------------------------------------------

SPLIT_CHECK_TEST='test_check_vmdk_split'
SPLIT_CHECK_REFUSED="${SPLIT_CHECK_TEST}.TestCheckSplitRefusedAtDiscovery"
SPLIT_CHECK_WALK="${SPLIT_CHECK_TEST}.TestCheckSplitFoundByTheWalk"
SPLIT_CHECK_SOUND="${SPLIT_CHECK_TEST}.TestCheckSplitSound"
SPLIT_CHECK_NOT_ONE='a_sparse_extent_that_is_not_one_is_refused_with_the_reason'
SPLIT_CHECK_SHORTER='layout_descriptor_extents_refuses_a_sparse_extent_shorter_than_its_metadata'
SPLIT_CHECK_SECTORS='layout_descriptor_extents_measures_a_sparse_extent_against_its_metadata_in_sectors'
SPLIT_CHECK_UNUSABLE='layout_descriptor_extents_refuses_a_sparse_extent_whose_header_was_unusable'
SPLIT_CHECK_ABSENT_HEADER='layout_descriptor_extents_refuses_a_sparse_extent_whose_header_did_not_arrive'
SPLIT_CHECK_FLAT='layout_descriptor_extents_does_not_apply_the_metadata_test_to_a_flat_extent'
SPLIT_CHECK_EXTENT_NAMED='resolve_descriptor_names_an_absent_extent_as_an_extent'

# The magic is checked before any field is decoded. Without the check a
# file that is not VMDK4 reaches the parse and is refused, if at all, for
# some other reason, or is attached.
rust_case 'check-split-magic-unchecked' "${CHAIN_LIB}" \
    '    if magic != vmdk::VMDK4_MAGIC {
        return Err(' \
    '    if false && magic != vmdk::VMDK4_MAGIC { // MUTATED
        return Err(' \
    instar "${SPLIT_CHECK_NOT_ONE}"

# `read_exact` is what makes a short file an error. A single `read`
# returns the bytes there are and leaves the rest of the header zero, so
# a short file would be judged by what the zeros decode to.
rust_case 'check-split-header-read-not-exact' "${CHAIN_LIB}" \
    '    file.read_exact(&mut header).map_err(|e| {' \
    '    file.read(&mut header).map(|_| ()).map_err(|e| { // MUTATED' \
    instar "${SPLIT_CHECK_NOT_ONE}"

# A short file is named as one rather than reported as an unreadable
# header, which sends the reader looking for an I/O error.
rust_case 'check-split-short-file-not-named' "${CHAIN_LIB}" \
    '        if e.kind() == std::io::ErrorKind::UnexpectedEof {' \
    '        if false && e.kind() == std::io::ErrorKind::UnexpectedEof { // MUTATED' \
    instar "${SPLIT_CHECK_NOT_ONE}"

# Only a regular file is read. A directory opens for reading and then
# fails in the read, which is a refusal for the wrong reason, and a FIFO
# or device would be read at all.
rust_case 'check-split-regular-file-unchecked' "${CHAIN_LIB}" \
    '    if !file.metadata().map(|m| m.is_file()).unwrap_or(false) {' \
    '    if !file.metadata().map(|_| true).unwrap_or(false) { // MUTATED' \
    instar "${SPLIT_CHECK_NOT_ONE}"

# The truncation refusal removed outright.
rust_case 'check-split-truncation-check-removed' "${VMM_CHAIN_DEVICES_LIB}" \
    '                    if device_len < header.overhead_bytes {' \
    '                    if false && device_len < header.overhead_bytes { // MUTATED' \
    instar "${SPLIT_CHECK_SHORTER}"

# An extent exactly as long as its metadata is not truncated.
rust_case 'check-split-truncation-off-by-one' "${VMM_CHAIN_DEVICES_LIB}" \
    '                    if device_len < header.overhead_bytes {' \
    '                    if device_len <= header.overhead_bytes { // MUTATED' \
    instar "${SPLIT_CHECK_SECTORS}"

# The raw file length in place of the rounded one refuses a file one
# byte into the last metadata sector, which qemu-img opens.
rust_case 'check-split-truncation-raw-length' "${VMM_CHAIN_DEVICES_LIB}" \
    '                    if device_len < header.overhead_bytes {' \
    '                    if file_length < header.overhead_bytes { // MUTATED' \
    instar "${SPLIT_CHECK_SECTORS}"

# Every extent is measured, not the first alone: a truncated second
# extent is what the test builds.
rust_case 'check-split-truncation-first-extent-only' "${VMM_CHAIN_DEVICES_LIB}" \
    '        if kind == shared::ChainExtent::KIND_SPARSE {
            match &extent.sparse_header {' \
    '        if kind == shared::ChainExtent::KIND_SPARSE && device_offset == 0 { // MUTATED
            match &extent.sparse_header {' \
    instar "${SPLIT_CHECK_SHORTER}"

# A flat extent has no header to measure, so applying the test to one
# reaches the arm for a header that never arrived.
rust_case 'check-split-flat-extent-measured' "${VMM_CHAIN_DEVICES_LIB}" \
    '        if kind == shared::ChainExtent::KIND_SPARSE {
            match &extent.sparse_header {' \
    '        if true { // MUTATED
            match &extent.sparse_header {' \
    instar "${SPLIT_CHECK_FLAT}"

# The reason discovery gave for an unusable header is what refuses the
# extent. Dropping the arm attaches the extent and leaves the guest to
# fail, or to say nothing.
IFS= read -r -d '' CHECK_SPLIT_UNUSABLE_ARM <<'ARM' || true
                Some(Err(reason)) => {
                    return Err(format!(
                        "VMDK descriptor '{}' extent '{}' {reason}",
                        terminal_safe_path(&image.path),
                        terminal_safe_path(&extent.path)
                    )
                    .into());
                }
ARM
CHECK_SPLIT_UNUSABLE_ARM="${CHECK_SPLIT_UNUSABLE_ARM%$'\n'}"
rust_case 'check-split-unusable-header-attached' "${VMM_CHAIN_DEVICES_LIB}" \
    "${CHECK_SPLIT_UNUSABLE_ARM}" \
    '                Some(Err(reason)) => {
                    let _ = reason; // MUTATED
                }' \
    instar "${SPLIT_CHECK_UNUSABLE}"

# A sparse extent whose header was never read is a host bug, and
# skipping it silently would skip the length test with it.
IFS= read -r -d '' CHECK_SPLIT_NO_HEADER_ARM <<'ARM' || true
                None => {
                    return Err(format!(
                        "internal error: VMDK descriptor '{}' sparse extent '{}' reached \
                         device attachment without the header read when it was discovered",
                        terminal_safe_path(&image.path),
                        terminal_safe_path(&extent.path)
                    )
                    .into());
                }
ARM
CHECK_SPLIT_NO_HEADER_ARM="${CHECK_SPLIT_NO_HEADER_ARM%$'\n'}"
rust_case 'check-split-missing-header-skipped' "${VMM_CHAIN_DEVICES_LIB}" \
    "${CHECK_SPLIT_NO_HEADER_ARM}" \
    '                None => {} // MUTATED' \
    instar "${SPLIT_CHECK_ABSENT_HEADER}"

# An absent extent is an extent file, not a backing file. The path
# resolver's own error is the backing-file one and the mapping is what
# renames it where a descriptor's extents are resolved.
rust_case 'check-split-extent-not-found-unmapped' "${CHAIN_LIB}" \
    '                ChainError::BackingFileNotFound(path) => ChainError::ExtentFileNotFound(path),' \
    '                ChainError::BackingFileNotFound(path) => ChainError::BackingFileNotFound(path), // MUTATED' \
    instar "${SPLIT_CHECK_EXTENT_NAMED}"

# The wording is the other half: the right variant printed as the old
# one.
rust_case 'check-split-extent-not-found-worded-as-backing' "${CHAIN_LIB}" \
    '                write!(f, "Extent file not found: {}", path.display())' \
    '                write!(f, "Backing file not found: {}", path.display()) // MUTATED' \
    instar "${SPLIT_CHECK_EXTENT_NAMED}"

# The same host guards through the real binary, where what matters is
# that discovery's answer becomes exit 1 with no guest report.
integration_case 'check-split-unusable-header-attached-binary' "${VMM_CHAIN_DEVICES_LIB}" \
    "${CHECK_SPLIT_UNUSABLE_ARM}" \
    '                Some(Err(reason)) => {
                    let _ = reason; // MUTATED
                }' \
    "${SPLIT_CHECK_REFUSED}.test_overwritten_magic_is_refused"

integration_case 'check-split-truncation-check-removed-binary' "${VMM_CHAIN_DEVICES_LIB}" \
    '                    if device_len < header.overhead_bytes {' \
    '                    if false && device_len < header.overhead_bytes { // MUTATED' \
    "${SPLIT_CHECK_REFUSED}.test_truncation_below_the_metadata_is_refused"

integration_case 'check-split-truncation-raw-length-binary' "${VMM_CHAIN_DEVICES_LIB}" \
    '                    if device_len < header.overhead_bytes {' \
    '                    if file_length < header.overhead_bytes { // MUTATED' \
    "${SPLIT_CHECK_REFUSED}.test_the_truncation_boundary_is_sharp_to_the_byte"

integration_case 'check-split-extent-not-found-unmapped-binary' "${CHAIN_LIB}" \
    '                ChainError::BackingFileNotFound(path) => ChainError::ExtentFileNotFound(path),' \
    '                ChainError::BackingFileNotFound(path) => ChainError::BackingFileNotFound(path), // MUTATED' \
    "${SPLIT_CHECK_REFUSED}.test_an_absent_extent_is_refused_for_both_subformats"

# The guest walk. Each damaged-extent test sweeps the first, second and
# last extent of a three-extent image, so a walk that does not reach an
# extent, or reaches it at the wrong place, is judged on the extent it
# misses.
#
# Walking only the first extent is the false clean this work closed.
integration_case 'check-split-walk-first-extent-only' "${CHECK_OP}" \
    '    for extent in extents {
        if extent.kind != ChainExtent::KIND_SPARSE {' \
    '    for extent in extents.iter().take(1) { // MUTATED
        if extent.kind != ChainExtent::KIND_SPARSE {' \
    "${SPLIT_CHECK_WALK}.test_grain_table_entry_past_eof"

# A later extent is walked into a result of its own, and what it found
# has to be folded back into the one that sets the exit code.
integration_case 'check-split-later-errors-not-folded' "${CHECK_OP}" \
    '        if !first {
            result.corruptions' \
    '        if false && !first { // MUTATED
            result.corruptions' \
    "${SPLIT_CHECK_WALK}.test_grain_table_entry_past_eof"

# Offsets inside an extent count from that extent's file, and `base` is
# what turns one into a place in the device. Dropping it reads extent
# one's bytes for every extent, so even a sound image reports errors.
integration_case 'check-split-base-dropped-from-reads' "${CHECK_OP}" \
    '        base.checked_add(offset)?,' \
    '        offset, // MUTATED' \
    "${SPLIT_CHECK_SOUND}.test_sound_split_sparse_is_clean"

# The header is read from the extent's own sector. Reading extent one's
# for every extent hands the walk a header that is not the extent's.
#
# This and the next case are judged by the sound-image test and not by a
# damage test, deliberately. Each reads the wrong extent's bytes, so
# every later extent reports errors whatever is wrong with it, and a
# damage test that only asks for exit 2 is satisfied by the wrong
# reason: measured, the damage tests still pass against both mutants.
integration_case 'check-split-header-read-from-first-extent' "${CHECK_OP}" \
    '        let sector = extent.device_offset / sector_size as u64;' \
    '        let sector = 0; // MUTATED' \
    "${SPLIT_CHECK_SOUND}.test_sound_split_sparse_is_clean"

# The same confusion one level down: the walk is handed a base of zero,
# so the tables it reads are extent one's.
integration_case 'check-split-base-not-passed-to-walk' "${CHECK_OP}" \
    '                extent.file_length,
                extent.device_offset,
            );' \
    '                extent.file_length,
                0, // MUTATED
            );' \
    "${SPLIT_CHECK_SOUND}.test_sound_split_sparse_is_clean"

# Each extent is bounded by its own file, so a truncated extent is
# found by the walk. Bounding it by the whole device lets an entry past
# the end address the next extent's bytes. The truncation boundary test
# is what notices: the damaged grain table entry in the next-extent test
# is also a mismatch with the redundant table, so that test exits 2
# without the bound.
integration_case 'check-split-extent-bound-is-the-device' "${CHECK_OP}" \
    '                bound,
                extent.file_length,
                extent.device_offset,
            );' \
    '                u64::MAX, // MUTATED
                extent.file_length,
                extent.device_offset,
            );' \
    "${SPLIT_CHECK_REFUSED}.test_the_truncation_boundary_is_sharp_to_the_byte"

# The bound is the file's length in whole sectors, as a single-file
# image's is. The raw length refuses a grain that starts inside the last,
# partly filled sector, which the device does hold and qemu-img reads.
integration_case 'check-split-extent-bound-not-rounded' "${CHECK_OP}" \
    '        .checked_next_multiple_of(sector_size as u64)
        .unwrap_or(u64::MAX)' \
    '        .checked_add(0) // MUTATED
        .unwrap_or(u64::MAX)' \
    "${SPLIT_CHECK_TEST}.TestCheckSplitMustNotTighten.test_truncation_inside_the_grain_data_is_clean"

# A flat extent has no metadata to walk, and walking its payload as a
# sparse image reads garbage for a header. Only a descriptor led by a
# sparse extent reaches the walk, so the test rewrites a split-sparse
# image to name a flat extent second.
integration_case 'check-split-flat-extent-walked' "${CHECK_OP}" \
    '        if extent.kind != ChainExtent::KIND_SPARSE {
            continue;
        }' \
    '        if false && extent.kind != ChainExtent::KIND_SPARSE { // MUTATED
            continue;
        }' \
    "${SPLIT_CHECK_SOUND}.test_a_flat_extent_after_a_sparse_one_is_not_walked"

# ---------------------------------------------------------------------
# Totals
# ---------------------------------------------------------------------

if [ "${LIST_ONLY}" = 'yes' ]; then
    echo "${TOTAL_COUNT} cases"
    check_selection_matched || exit 2
    check_case_count || exit 1
    exit 0
fi

echo
if [ "${CHECK_PATTERNS}" = 'yes' ]; then
    echo "${TOTAL_COUNT} patterns: ${PASS_COUNT} land, ${BROKEN_COUNT} drifted"
else
    echo "${TOTAL_COUNT} cases: ${PASS_COUNT} PASS, ${FAIL_COUNT} FAIL, ${BROKEN_COUNT} BROKEN"
fi

check_selection_matched || exit 2
check_case_count || exit 1

if [ "${FAIL_COUNT}" -ne 0 ] || [ "${BROKEN_COUNT}" -ne 0 ]; then
    if [ "${CHECK_PATTERNS}" = 'no' ]; then
        echo "the log of each case above that did not pass is kept under ${LOG_DIR}"
    fi
    exit 1
fi
exit 0
