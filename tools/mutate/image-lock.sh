#!/usr/bin/env bash
#
# Mutation checks for the advisory write lock and how it refuses
# (#1006, #1116, #1102).
#
# Each case breaks one of the properties this change added, rebuilds,
# and requires a named test to fail. A test that still passes against a
# deliberately broken tree is not guarding what its name says it
# guards, and reading the guard cannot tell "this holds" from "this
# cannot fail". A test matching only a message's first words passes
# against a Rust `Custom { .. }` dump, so the refusal cases assert the
# whole line.
#
# Not covered, and deliberately: the `warn!` on a filesystem that
# cannot lock has no case, because reaching it needs a mount whose
# `fcntl` answers ENOLCK or EOPNOTSUPP and the suite has no such mount
# to offer.
#
# Every file is restored from a copy taken before the run, never with
# `git checkout`, which would discard uncommitted work in the same
# directory. Where those copies live and how one an interrupted run
# left behind is found again are tools/mutate/backups.sh's, shared with
# the other harnesses here. Each test runs under `timeout`, and a
# timeout counts as the mutant being killed.
#
# Usage: tools/mutate/image-lock.sh [--list | --check-patterns] [CASE_NAME...]
# Exits 0 when every case's test failed as it should, 1 naming the
# mutants that survived.
#
# --check-patterns counts every case's search literal without mutating,
# building or running anything, and is what pre-commit runs. Each
# literal is pinned byte for byte, indentation included, so a refactor
# of the code a case mutates leaves that case with nowhere to land --
# and a case that cannot land is a guard that silently stopped being
# checked.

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
            printf 'usage: tools/mutate/image-lock.sh [--list | --check-patterns] [CASE_NAME...]\n' >&2
            exit 2
            ;;
        *) WANTED+=("${arg}") ;;
    esac
done

TEST_TIMEOUT="${TEST_TIMEOUT:-900}"
RUST_TEST_TIMEOUT="${RUST_TEST_TIMEOUT:-300}"

# Defines GIT_ROOT, BACKUP_DIR, backup_path_for, leftover_backups,
# discard_backup and report_leftover_backups.
# shellcheck source=tools/mutate/backups.sh
. "${REPO_ROOT}/tools/mutate/backups.sh"

SCRATCH="$(mktemp -d)"
BINARY_DIRTY='no'
RESTORE_FAILED='no'

IMAGE_LOCK='src/vmm/src/image_lock.rs'
VMM_MAIN='src/vmm/src/main.rs'
BACKING='src/vmm/src/backing.rs'
SHARED='src/shared/src/lib.rs'
SECURITY_DOC='docs/security.md'

FILES=("${IMAGE_LOCK}" "${VMM_MAIN}" "${BACKING}" "${SHARED}" "${SECURITY_DOC}")

restore() {
    # Every file, not just the mutated one: a case that failed between
    # the mutation and the restore is exactly the case that cannot say
    # which file it left changed.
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
    if [ "${BINARY_DIRTY}" = 'yes' ]; then
        echo 'rebuilding instar from restored source'
        timeout 1800 make instar > "${SCRATCH}/build.log" 2>&1 \
            || echo 'WARNING: the final rebuild failed; run make instar by hand' >&2
        BINARY_DIRTY='no'
    fi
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
    trap cleanup EXIT
    trap 'exit 130' INT TERM
fi

SURVIVORS=()
KILLED=0
RAN=0

# case NAME FILE SEARCH REPLACE TEST...
#
# SEARCH must occur exactly once in FILE, so a refactor that moves the
# guarded code rots the case loudly instead of mutating nothing.
#
# A test is a Python module path, `RUST:` and a cargo test filter, or
# `CHECK:` and a repository script that must exit non-zero. The last is
# for the properties a document asserts: the write-lock site enumeration
# is kept true by a script, not by a test, and a case that cannot
# express that could not check it.
case_() {
    local name="$1" file="$2" search="$3" replace="$4"; shift 4
    local tests=("$@")

    if [ "${#WANTED[@]}" -gt 0 ] && ! printf '%s\n' "${WANTED[@]}" | grep -qxF "${name}"; then
        return 0
    fi
    RAN=$((RAN + 1))
    if [ "${LIST_ONLY}" = 'yes' ]; then
        local target
        for target in "${tests[@]}"; do
            case "${target}" in
                RUST:*)
                    target="${target#RUST:}"
                    printf '%-48s rust %s :: %s\n' "${name}" "${target%%:*}" "${target#*:}"
                    ;;
                # A script, so neither kind of test: a third word says so.
                CHECK:*) printf '%-48s check %s\n' "${name}" "${target#CHECK:}" ;;
                *) printf '%-48s integration %s\n' "${name}" "${target}" ;;
            esac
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
    if [ "${CHECK_PATTERNS}" = 'yes' ]; then
        return 0
    fi

    python3 -I tools/replace-once.py "${file}" "${search}" "${replace}" || {
        printf 'ERROR: %s: the mutation did not apply to %s\n' "${name}" "${file}" >&2
        SURVIVORS+=("${name} (mutation did not apply)")
        return 0
    }

    # A documentation mutant changes no code, so the binary stays
    # whatever the last build left and no rebuild is owed.
    if [ "${file}" != "${SECURITY_DOC}" ]; then
        BINARY_DIRTY='yes'
        if ! timeout 1800 make instar > "${SCRATCH}/build.log" 2>&1; then
            printf '    killed (does not compile)\n'
            KILLED=$((KILLED + 1))
            restore
            return 0
        fi
    fi

    local status=0 t
    for t in "${tests[@]}"; do
        if [ "${t#RUST:}" != "${t}" ]; then
            # `RUST:<crate>:<filter>`, because these tests are spread
            # across two crates: the renderers and the two-pass open are
            # the `instar` crate's, the refusal marker is `shared`'s.
            #
            # `docker run` proxies the signal to the container, and
            # `--init` in the target gives it a PID 1 that passes it on,
            # so the timeout stops the test rather than orphaning a
            # container that runs on for days.
            local spec="${t#RUST:}"
            timeout -k 60 "${RUST_TEST_TIMEOUT}" make test-rust-one \
                RUST_TEST_CRATE="${spec%%:*}" \
                RUST_TEST_FILTER="${spec#*:}" \
                > "${SCRATCH}/test.log" 2>&1
        elif [ "${t#CHECK:}" != "${t}" ]; then
            timeout 300 "${t#CHECK:}" > "${SCRATCH}/test.log" 2>&1
        else
            ( cd tests && timeout "${TEST_TIMEOUT}" ./.venv/bin/python -m unittest "${t}" \
                > "${SCRATCH}/test.log" 2>&1 )
        fi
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

LOCK_SUITE='test_image_lock'

# --- #1006: the refusal the user actually reads ------------------------

# `main` printing the boxed error with `{:?}` again, which for an
# `io::Error` is the `Custom { kind: WouldBlock, .. }` struct and not
# the sentence inside it. A test that matched only the message's first
# words would survive this.
case_ 'refusal-reaches-main-as-a-debug-dump' "${VMM_MAIN}" \
    '                match image_lock::refusal_message(err.as_ref()) {
                    Some(refusal) => eprintln!("Error: {refusal:?}"),
                    None => eprintln!("Error: {err:?}"),
                }' \
    '                eprintln!("Error: {err:?}"); // MUTATED' \
    "${LOCK_SUITE}"

# The path rendered with `{:?}`, which double-quotes it and escapes the
# quotes again on the way out through `main`.
case_ 'refusal-renders-the-path-with-debug' "${IMAGE_LOCK}" \
    '                "{REFUSAL} on '"'"'{}'"'"': is another process using the image?",
                crate::escape::terminal_safe_path(path)' \
    '                "{REFUSAL} on {path:?}: is another process using the image?" // MUTATED' \
    'RUST:instar:image_lock::tests::the_refusal_quotes_the_path_without_debug_escaping' \
    "${LOCK_SUITE}"

# The caller's own "open ... for write failed" kept in front of the
# refusal, which names the path twice and reads as two stacked
# failures.
case_ 'open-failure-wraps-the-refusal-in-its-context' "${IMAGE_LOCK}" \
    '    if is_refusal(err) {
        err.to_string()' \
    '    if false {
        err.to_string() // MUTATED' \
    'RUST:instar:image_lock::tests::open_failure_replaces_the_context_for_a_refusal_only' \
    "${LOCK_SUITE}"

# --- #1006: what a refused multi-file output leaves behind -------------

# Each member emptied as it is locked, so a refusal on the last one
# arrives with the first already destroyed.
case_ 'split-output-emptied-before-every-lock-is-held' "${BACKING}" \
    '            let current_len = file.metadata()?.len();
            file.set_len(current_len)?;
            opened.push((file, start, *declared_len));' \
    '            image_lock::truncate_if_regular(&file)?; // MUTATED
            file.set_len(*declared_len)?;
            opened.push((file, start, *declared_len));' \
    'RUST:instar:backing::tests::test_concatenated_rw_refused_on_a_later_member_empties_nothing'

# The extendability probe dropped, so a member that can never be given a
# length is found out only in the second pass -- by which time the open
# of every later member has created it.
case_ 'extendability-probed-after-the-later-members-exist' "${BACKING}" \
    '            let current_len = file.metadata()?.len();
            file.set_len(current_len)?;
' \
    '            // MUTATED
' \
    'RUST:instar:backing::tests::test_concatenated_rw_refuses_a_fifo_member'

# --- #1006: the enumeration the audit record rests on ------------------

# The count put back to what it was before `run_resize_raw` joined the
# list: both security pages would assert a property of a set that no
# longer has that size.
case_ 'documented-lock-site-count-is-stale' "${SECURITY_DOC}" \
    'reach one of the five
places the lock is taken' \
    'reach one of the four
places the lock is taken' \
    'CHECK:tools/ci/check-image-lock-sites.py'

# --- #1102: the refusal marker the host dispatches on ------------------

# The marker colliding with a sibling the host compares in the same
# `convert` failure branch, which would report the wrong refusal rather
# than none.
case_ 'luks-structured-target-marker-collides' "${SHARED}" \
    'pub const OPERATION: &'"'"'static str = "luks-structured-target";' \
    'pub const OPERATION: &'"'"'static str = "differencing-refusal"; // MUTATED' \
    'RUST:shared:luks_structured_target_marker_c_string_matches_operation'

if [ "${LIST_ONLY}" = 'yes' ]; then
    rm -rf -- "${SCRATCH}"
    if [ "${RAN}" -lt "${#WANTED[@]}" ]; then
        printf 'ERROR: %d case(s) named on the command line, %d found.\n' "${#WANTED[@]}" "${RAN}" >&2
        exit 2
    fi
    printf '%d cases\n' "${RAN}"
    exit 0
fi

if [ "${CHECK_PATTERNS}" = 'yes' ]; then
    if [ "${#SURVIVORS[@]}" -ne 0 ]; then
        printf '\n%d of %d search literals have drifted:\n' \
            "${#SURVIVORS[@]}" "${RAN}" >&2
        printf '  %s\n' "${SURVIVORS[@]}" >&2
        printf '\nA case that cannot land is a guard nothing is checking. Update the\n' >&2
        printf 'literal to the code as it now stands, or drop the case and say why.\n' >&2
        exit 1
    fi
    printf 'image-lock: all %d search literals have exactly one place to land.\n' "${RAN}"
    exit 0
fi

restore
timeout 1800 make instar > "${SCRATCH}/build.log" 2>&1 || {
    echo 'ERROR: the restored tree does not build.' >&2
    exit 1
}
BINARY_DIRTY='no'

printf '\n%d cases run, %d killed.\n' "${RAN}" "${KILLED}"
if [ "${#SURVIVORS[@]}" -ne 0 ]; then
    printf 'SURVIVED:\n' >&2
    printf '  %s\n' "${SURVIVORS[@]}" >&2
    exit 1
fi
echo 'image-lock: every mutant was killed.'
