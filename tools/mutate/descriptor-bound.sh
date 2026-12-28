#!/usr/bin/env bash
#
# Mutation checks for the VMDK descriptor read bound (#1158).
#
# Each case breaks one part of the guard that refuses a descriptor
# longer than MAX_DESCRIPTOR_BYTES, rebuilds the crate, and requires a
# named Rust test to fail. Five parts have a mutant: the comparison, its
# direction, the cap's own value, the regular-file check, and the byte
# read past the bound. Most fixtures are sized off that one constant,
# the shape whose tests stop discriminating: refusing everything
# satisfies the two over-the-bound cases and refusing nothing the case
# on the bound. The cap's value needs the one fixture that is not sized
# off it. That the read runs to EOF has no case: a read of a regular
# file returns the whole request, and no unit test can tell.
#
# Every file is restored from a copy taken before the run, never with
# `git checkout`, which would discard uncommitted work in the same
# directory. Those copies are tools/mutate/backups.sh's, shared with the
# other harnesses. Each test runs under `timeout`, and a timeout counts
# as the mutant being killed.
#
# Usage: tools/mutate/descriptor-bound.sh [--list | --check-patterns] [CASE_NAME...]
# Exits 0 when every case's test failed as it should, 1 naming the
# mutants that survived. --check-patterns counts every case's search
# literal without mutating, building or running anything, and is what
# pre-commit runs: each literal is pinned byte for byte, indentation
# included, so a rework of the read leaves a case with nowhere to land
# -- and a case that cannot land is a guard that stopped being checked.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}" || {
    echo "ERROR: cannot enter the repository root ${REPO_ROOT}." >&2
    exit 1
}

CHECK_PATTERNS='no'
# --list prints a line for each test a case names, in the format of
# tools/mutate-differencing.sh --list, and changes and builds nothing.
# tools/ci/check-mutation-test-ids.py reads it.
LIST_ONLY='no'
WANTED=()
for arg in "$@"; do
    case "${arg}" in
        --check-patterns) CHECK_PATTERNS='yes' ;;
        --list) LIST_ONLY='yes' ;;
        -*)
            printf 'ERROR: unknown option %s\n' "${arg}" >&2
            printf 'usage: tools/mutate/descriptor-bound.sh [--list | --check-patterns] [CASE_NAME...]\n' >&2
            exit 2
            ;;
        *) WANTED+=("${arg}") ;;
    esac
done

RUST_TEST_TIMEOUT="${RUST_TEST_TIMEOUT:-300}"

# Where a pristine copy lives and how a leftover one is found. Defines
# GIT_ROOT, BACKUP_DIR, backup_path_for, leftover_backups,
# discard_backup and report_leftover_backups.
# shellcheck source=tools/mutate/backups.sh
. "${REPO_ROOT}/tools/mutate/backups.sh"

# Set when a copy back failed, so a run cannot exit 0 over a tree it
# left mutated.
RESTORE_FAILED='no'

CHAIN='src/vmm/src/chain.rs'

FILES=("${CHAIN}")

# The tests the cases name, as CRATE:FILTER.
BOUND='instar:chain::tests::resolve_descriptor'

restore() {
    local f backup
    for f in "${FILES[@]}"; do
        backup="$(backup_path_for "${f}")"
        if ! cp -- "${backup}" "${f}"; then
            printf 'ERROR: could not restore %s from %s\n' "${f}" "${backup}" >&2
            RESTORE_FAILED='yes'
        fi
    done
}

# shellcheck disable=SC2329  # invoked by the EXIT trap below.
cleanup() {
    local status=$?
    restore
    local f
    for f in "${FILES[@]}"; do
        discard_backup "${f}"
    done
    rm -rf -- "${SCRATCH}"
    if [ "${RESTORE_FAILED}" = 'yes' ] && [ "${status}" -eq 0 ]; then
        status=1
    fi
    exit "${status}"
}

# Only a run that mutates takes a backup, and only such a run installs
# the trap that copies it back. --check-patterns reads the files and
# changes nothing, and it is what pre-commit runs -- over the very files
# being committed -- so it must not be able to write one of them back
# from a copy taken a second earlier.
if [ "${CHECK_PATTERNS}" = 'no' ] && [ "${LIST_ONLY}" = 'no' ]; then
    # A run killed hard leaves its copies behind and its mutation in the
    # tree, and a mutation compiles and passes pre-commit. Starting on
    # top of that would back the mutant up as if it were the original.
    if report_leftover_backups; then
        printf '\nrefusing to start: an earlier mutation run did not finish, so the tree may\n' >&2
        printf 'hold a mutation and the copies above are the only pristine ones. Restore each\n' >&2
        printf 'file with the command shown -- or delete the copy if you have established the\n' >&2
        printf 'file is already right -- and re-run.\n' >&2
        exit 2
    fi
    if ! mkdir -p -- "${BACKUP_DIR}"; then
        printf 'ERROR: cannot create %s to keep pristine copies in.\n' "${BACKUP_DIR}" >&2
        exit 2
    fi
    for f in "${FILES[@]}"; do
        if ! cp -- "${f}" "$(backup_path_for "${f}")"; then
            printf 'ERROR: cannot copy %s aside; nothing was mutated.\n' "${f}" >&2
            for g in "${FILES[@]}"; do discard_backup "${g}"; done
            exit 2
        fi
    done
    # Installed only now that there is something to restore from, and
    # `exit 130` on a signal so the EXIT trap runs the restore: an
    # interrupt is exactly when a mutated chain.rs is sitting in the
    # working tree.
    # Build and test output, created here rather than at the top of the
    # script: --check-patterns reads nothing of it, and a directory made
    # on that path would outlive every one of pre-commit's runs, since
    # the trap that removes it is the one being installed now. Dies with
    # the process, unlike the pristine copies, which have to survive it.
    SCRATCH="$(mktemp -d)"
    trap cleanup EXIT
    trap 'exit 130' INT TERM
fi

SURVIVORS=()
KILLED=0
RAN=0
# Every case's name, whether or not this run selected it, so a CASE_NAME
# that names none of them can be told from one that names a case the run
# is skipping.
ALL_CASES=()

# case NAME FILE SEARCH REPLACE TEST...
#
# SEARCH must occur exactly once in FILE, so a refactor that moves the
# guarded code rots the case loudly instead of mutating nothing. A TEST
# is CRATE:FILTER, passed to `make test-rust-one`.
case_() {
    local name="$1" file="$2" search="$3" replace="$4"; shift 4
    local tests=("$@")

    ALL_CASES+=("${name}")
    if [ "${#WANTED[@]}" -gt 0 ] && ! printf '%s\n' "${WANTED[@]}" | grep -qxF "${name}"; then
        return 0
    fi
    RAN=$((RAN + 1))
    if [ "${LIST_ONLY}" = 'yes' ]; then
        local target
        for target in "${tests[@]}"; do
            printf '%-48s rust %s :: %s\n' "${name}" "${target%%:*}" "${target#*:}"
        done
        return 0
    fi
    [ "${CHECK_PATTERNS}" = 'yes' ] || printf '=== %s\n' "${name}"

    local count
    count="$(python3 -I tools/replace-once.py --count "${file}" "${search}")"
    if [ "${count}" != '1' ]; then
        printf 'ERROR: %s: %d places to land in %s, expected 1\n' \
            "${name}" "${count}" "${file}" >&2
        SURVIVORS+=("${name} (pattern drifted)")
        return 0
    fi
    # --check-patterns stops here: the literal lands, which is the whole
    # question, and mutating or building would make it the slow run.
    if [ "${CHECK_PATTERNS}" = 'yes' ]; then
        return 0
    fi

    python3 -I tools/replace-once.py "${file}" "${search}" "${replace}" || {
        printf 'ERROR: %s: the mutation did not apply to %s\n' "${name}" "${file}" >&2
        SURVIVORS+=("${name} (mutation did not apply)")
        return 0
    }

    local status=0 t crate filter
    for t in "${tests[@]}"; do
        crate="${t%%:*}"
        filter="${t#*:}"
        # `docker run` proxies the signal to the container, and `--init`
        # in the target gives it a PID 1 that passes it on, so the
        # timeout stops the test rather than orphaning a container that
        # runs on for days. A module of unit tests is seconds, so a few
        # minutes is already proof that one is hanging.
        timeout -k 60 "${RUST_TEST_TIMEOUT}" make test-rust-one \
            RUST_TEST_CRATE="${crate}" RUST_TEST_FILTER="${filter}" \
            > "${SCRATCH}/test.log" 2>&1
        status=$?
        if [ "${status}" -ne 0 ]; then
            if [ "${status}" -eq 124 ]; then
                printf '    killed by %s (timed out, which counts)\n' "${t}"
            else
                printf '    killed by %s\n' "${t}"
            fi
            KILLED=$((KILLED + 1))
            restore
            return 0
        fi
    done
    printf '    SURVIVED: %s all passed against the mutant\n' "${tests[*]}" >&2
    SURVIVORS+=("${name}")
    restore
}

# --- The comparison that refuses -------------------------------------

# The guard gone, which is the tree as issue #1158 found it: the prefix
# is parsed and an extent line past the cut is simply not seen, so
# `convert` writes a short disk and exits 0.
case_ 'the-bound-is-not-enforced' "${CHAIN}" \
    '    if buf.len() > MAX_DESCRIPTOR_BYTES {' \
    '    if false { // MUTATED' \
    "${BOUND}_refuses_one_a_byte_past_the_cap" \
    "${BOUND}_refuses_rather_than_dropping_an_extent_past_the_cap"

# Refusing on the bound as well as past it. Nothing about a descriptor
# of exactly MAX_DESCRIPTOR_BYTES bytes is unreadable, so this one
# refuses an image instar can describe -- the failure the two refusal
# cases above cannot see, because a guard that refuses everything
# satisfies both of them.
case_ 'the-bound-refuses-a-descriptor-sitting-on-it' "${CHAIN}" \
    '    if buf.len() > MAX_DESCRIPTOR_BYTES {' \
    '    if buf.len() >= MAX_DESCRIPTOR_BYTES { // MUTATED' \
    "${BOUND}_accepts_one_exactly_at_the_cap"

# The cap put back to the 8 KiB that issue #1158 found. The cases above
# are sized off the constant and so pass; only the fixed-size test does
# not.
case_ 'the-cap-is-the-old-8k' "${CHAIN}" \
    'pub const MAX_DESCRIPTOR_BYTES: usize = 65536;' \
    'pub const MAX_DESCRIPTOR_BYTES: usize = 8192; // MUTATED' \
    "${BOUND}_keeps_an_extent_past_the_old_8k_cap"

# The regular-file check neutered, so a device node or a FIFO named as
# a descriptor is opened and read. Both tests see the refusal lose its
# reason rather than disappear: `O_NONBLOCK` keeps the read from
# blocking, and a device or a writerless FIFO reads as an empty file,
# which is refused anyway for declaring no extents. Production callers
# gate this check behind the descriptor peek, which already answers
# "not a descriptor" for a device or a FIFO, so these tests reach the
# guard directly.
case_ 'the-descriptor-need-not-be-a-regular-file' "${CHAIN}" \
    '    if !descriptor_metadata.is_file() {
        return Err(ChainError::PathResolutionError(format!(' \
    '    if false { // MUTATED
        return Err(ChainError::PathResolutionError(format!(' \
    "${BOUND}_refuses_a_device_node" \
    "${BOUND}_refuses_a_fifo_without_blocking"

# --- The byte that tells the two cases apart --------------------------

# The probe byte dropped, so the read stops at the bound and a file one
# byte longer is indistinguishable from one that ends there. The
# comparison then never fires and the prefix is parsed, which is the
# original bug reached by a different route.
case_ 'the-read-takes-no-probe-byte' "${CHAIN}" \
    '    file.take(MAX_DESCRIPTOR_BYTES as u64 + 1)' \
    '    file.take(MAX_DESCRIPTOR_BYTES as u64) // MUTATED' \
    "${BOUND}_refuses_one_a_byte_past_the_cap" \
    "${BOUND}_refuses_rather_than_dropping_an_extent_past_the_cap"

# A mistyped name selects no case, and every count below would then
# report a clean run of nothing. Checked before the summaries for that
# reason, and `exit 2` rather than 1 to say the run never happened.
if [ "${#WANTED[@]}" -gt 0 ]; then
    UNKNOWN=()
    for want in "${WANTED[@]}"; do
        printf '%s\n' "${ALL_CASES[@]}" | grep -qxF "${want}" || UNKNOWN+=("${want}")
    done
    if [ "${#UNKNOWN[@]}" -gt 0 ]; then
        printf 'ERROR: named on the command line but not a case here:\n' >&2
        printf '  %s\n' "${UNKNOWN[@]}" >&2
        printf '\nthe cases are:\n' >&2
        printf '  %s\n' "${ALL_CASES[@]}" >&2
        exit 2
    fi
fi

if [ "${LIST_ONLY}" = 'yes' ]; then
    printf '%d cases\n' "${RAN}"
    exit 0
fi

if [ "${CHECK_PATTERNS}" = 'yes' ]; then
    if [ "${#SURVIVORS[@]}" -gt 0 ]; then
        printf '\n%d of %d search literals have drifted:\n' \
            "${#SURVIVORS[@]}" "${RAN}" >&2
        printf '  %s\n' "${SURVIVORS[@]}" >&2
        printf '\nA case that cannot land is a guard nothing is checking. Update the\n' >&2
        printf 'literal to the code as it now stands, or drop the case and say why.\n' >&2
        exit 1
    fi
    printf 'descriptor-bound: all %d search literals have exactly one place to land.\n' \
        "${RAN}"
    exit 0
fi

printf '\n%d of %d mutants killed\n' "${KILLED}" "${RAN}"
if [ "${#SURVIVORS[@]}" -gt 0 ]; then
    printf 'ERROR: these mutants survived, so what they broke is not guarded:\n' >&2
    printf '  %s\n' "${SURVIVORS[@]}" >&2
    exit 1
fi
exit 0
