#!/usr/bin/env bash
#
# Mutation checks for the remote input's address policy and for the
# fetcher's diagnostic bitset.
#
# Each case breaks one of the guards added for the review round that
# found the NAT64 gap, rebuilds the crate, and requires a named Rust
# test to fail. A test that still passes against a deliberately broken
# tree is not guarding what its name says it guards, and reading the
# guard cannot tell "this holds" from "this cannot fail" -- which is the
# whole reason a deny list's tests are worth doubting: a table of
# refused addresses is satisfied by a function that refuses everything,
# and a table of permitted ones by a function that refuses nothing.
#
# These cases live here rather than in tools/mutate-differencing.sh or
# tools/mutate/output-integrity.sh because each of those exists for one
# change and asserts its own counts; this is the set for the address
# policy, kept runnable so a later round can re-run it and add to it
# rather than re-improvising the mutations.
#
# Every file is restored from a copy taken before the run, never with
# `git checkout`, which would discard uncommitted work in the same
# directory. Where those copies live and how one an interrupted run left
# behind is found again are tools/mutate/backups.sh's, shared with the
# other harnesses. Each test runs under `timeout`, and a timeout
# counts as the mutant being killed.
#
# Unlike the harnesses that rebuild `instar`, no case here needs its binary
# or the integration suite: every guard is reachable from a Rust unit
# test, so a case is a crate rebuild and one test module rather than a
# full `make instar` and a Python suite.
#
# Usage: tools/mutate/address-policy.sh [--list | --check-patterns] [CASE_NAME...]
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
            printf 'usage: tools/mutate/address-policy.sh [--list | --check-patterns] [CASE_NAME...]\n' >&2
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

# Build and test output. Dies with the process: the logs are wanted only
# while the run is still going, unlike the pristine copies, which have
# to survive it.
SCRATCH="$(mktemp -d)"

# Set when a copy back failed, so a run cannot exit 0 over a tree it
# left mutated.
RESTORE_FAILED='no'

ADDRESS='src/vmm/src/fetch/address.rs'
REPORT='src/fetch/src/report.rs'
INPUT='src/vmm/src/fetch/input.rs'
REMOTE='src/fetch/src/remote.rs'

FILES=("${ADDRESS}" "${REPORT}" "${INPUT}" "${REMOTE}")

# The test modules the cases name, as CRATE:FILTER.
SCREEN='instar:fetch::address::tests'
BITSET='instar-fetch:report::tests'
ANCHOR='instar:fetch::input::tests'
OPENING='instar-fetch:remote::tests'

restore() {
    # Every file, not just the mutated one: a case that failed between
    # the mutation and the restore is exactly the case that cannot say
    # which file it left changed, and copying back a file that was never
    # touched costs nothing.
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
    # interrupt is exactly when a mutated address.rs is sitting in the
    # working tree.
    trap cleanup EXIT
    trap 'exit 130' INT TERM
fi

SURVIVORS=()
KILLED=0
RAN=0

# case NAME FILE SEARCH REPLACE TEST...
#
# SEARCH must occur exactly once in FILE, so a refactor that moves the
# guarded code rots the case loudly instead of mutating nothing. A TEST
# is CRATE:FILTER, passed to `make test-rust-one`.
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

# --- The third IPv4 embedding, which is the routable one ---------------

# The NAT64 arm gone, which is the tree as the review found it: an
# IPv6-only network with a gateway carries 64:ff9b::169.254.169.254 to
# the IPv4 metadata service, and the IPv4 half of the list never sees
# that address.
case_ 'nat64-prefixes-are-not-screened' "${ADDRESS}" \
    '    if is_nat64(addr) {
        return Err(DeniedClass::Nat64);
    }
' \
    '' \
    "${SCREEN}::every_denied_range_is_refused_under_its_own_class"

# Only the well-known prefix, missing RFC 8215's local-use /48 -- the
# half a network that runs its own translation uses.
case_ 'nat64-misses-the-local-use-prefix' "${ADDRESS}" \
    '    segments[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] || segments[..3] == [0x0064, 0xff9b, 0x0001]' \
    '    segments[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] // MUTATED' \
    "${SCREEN}::every_denied_range_is_refused_under_its_own_class"

# --- The two tunnel ranges ---------------------------------------------

case_ 'six-to-four-is-not-screened' "${ADDRESS}" \
    '    if is_six_to_four(addr) {
        return Err(DeniedClass::SixToFour);
    }
' \
    '' \
    "${SCREEN}::every_denied_range_is_refused_under_its_own_class"

# Teredo widened from 2001:0000::/32 to the whole of 2001::/16, which
# would refuse the documentation range. The permitted rows are what
# catch a deny list that grew rather than one that shrank.
case_ 'teredo-widened-to-the-whole-2001-prefix' "${ADDRESS}" \
    '    addr.segments()[..2] == [0x2001, 0x0000]' \
    '    addr.segments()[0] == 0x2001 // MUTATED' \
    "${SCREEN}::a_public_address_is_permitted_in_both_families"

# --- The IANA special-purpose IPv4 ranges ------------------------------

case_ 'special-purpose-ranges-are-not-screened' "${ADDRESS}" \
    '    if is_special_purpose(addr) {
        return Err(DeniedClass::SpecialPurpose);
    }
' \
    '' \
    "${SCREEN}::every_denied_range_is_refused_under_its_own_class"

# The benchmarking range widened from 198.18.0.0/15 to 198.0.0.0/8.
case_ 'special-purpose-widened-past-the-benchmarking-range' "${ADDRESS}" \
    '        || (first == 198 && (second == 18 || second == 19))' \
    '        || first == 198 // MUTATED' \
    "${SCREEN}::a_public_address_is_permitted_in_both_families"

# Screened before the broadcast address rather than after it, so
# 255.255.255.255 -- which is inside 240.0.0.0/4 -- is reported as a
# reserved range instead of as the broadcast address somebody typed.
# shellcheck disable=SC2016  # the backticks are the comment's own text
case_ 'special-purpose-screened-before-the-broadcast-address' "${ADDRESS}" \
    '    if addr.is_broadcast() {
        return Err(DeniedClass::Broadcast);
    }
    // Last, because the limited broadcast address is inside `240.0.0.0/4` and
    // is reported as the broadcast address it is.
    if is_special_purpose(addr) {
        return Err(DeniedClass::SpecialPurpose);
    }' \
    '    // MUTATED: the order of the two arms swapped.
    if is_special_purpose(addr) {
        return Err(DeniedClass::SpecialPurpose);
    }
    if addr.is_broadcast() {
        return Err(DeniedClass::Broadcast);
    }' \
    "${SCREEN}::every_denied_range_is_refused_under_its_own_class"

# --- How the loopback variable is read ---------------------------------

# Any non-empty value taken as a yes, which is the reading the review
# found: INSTAR_FETCH_ALLOW_LOOPBACK=false would widen the deny list.
case_ 'any-non-empty-value-allows-loopback' "${ADDRESS}" \
    '        if is(&["1", "true", "yes", "on"]) {' \
    '        if text.is_some_and(|text| !text.is_empty()) { // MUTATED' \
    "${SCREEN}::only_an_explicit_yes_forgives_a_loopback_denial"

# A value that is neither a yes nor a no ignored in silence, so
# somebody who wrote `y` has no way to learn they got nothing.
case_ 'an-unreadable-value-is-ignored-silently' "${ADDRESS}" \
    '        (
            Self::default(),
            Some(format!(
                "instar: {ALLOW_LOOPBACK_VAR} is set to something that is not one of 1, true, yes \
                 or on, so it allows nothing and a loopback address is still refused"
            )),
        )' \
    '        (Self::default(), None) // MUTATED' \
    "${SCREEN}::only_an_explicit_yes_forgives_a_loopback_denial"

# --- The word that records a reported failure class --------------------

# The shift unchecked again. In a release build `1u32 << 32` wraps the
# shift amount rather than failing, so a class past the width of the
# word would take the first class's bit and silence whichever of the two
# spoke second.
case_ 'the-class-bit-shift-is-unchecked' "${REPORT}" \
    '    1u32.checked_shl(index)' \
    '    Some(1u32 << index) // MUTATED' \
    "${BITSET}::a_class_past_the_width_of_the_word_gets_no_bit_rather_than_another_class_bit"

# --- How the trust-anchor variable is read -----------------------------

# The read unbounded again, which is the tree as the second review round
# found it. An oversized regular file is still caught by the length check
# below, so the only case that tells the two guards apart is a file with
# no end: `/dev/zero` read to the end never returns, so this mutant hangs
# rather than failing, and the timeout is the kill.
case_ 'the-anchor-read-is-unbounded' "${INPUT}" \
    '    file.take(MAX_TRUST_ANCHOR_LEN as u64 + 1)
        .read_to_end(&mut anchor)
        .map_err(unreadable)?;' \
    '    let mut file = file; // MUTATED
    file.read_to_end(&mut anchor).map_err(unreadable)?;' \
    "${ANCHOR}::an_endless_anchor_is_refused_rather_than_read_to_the_end"

# The bound not checked after the read, so a file one byte past it is
# passed on and refused by the wire format instead -- in a sentence about
# an open-request field rather than about the variable somebody set.
case_ 'the-anchor-bound-is-not-enforced' "${INPUT}" \
    '    if anchor.len() > MAX_TRUST_ANCHOR_LEN {' \
    '    if false { // MUTATED' \
    "${ANCHOR}::an_oversized_anchor_is_refused_by_the_variable_that_named_it"

# An empty file read as no anchor at all, which leaves the compiled-in
# roots in place while the operator believes they were replaced. This is
# the one misreading of the variable that fails silently rather than
# failing a TLS session.
case_ 'an-empty-anchor-is-read-as-no-anchor' "${INPUT}" \
    '    if anchor.is_empty() {' \
    '    if false { // MUTATED' \
    "${ANCHOR}::an_empty_anchor_is_refused_rather_than_read_as_none"

# The notice dropped, so a run that replaced every public root says
# nothing about having done so. The asymmetry is the point: the variable
# that widens what instar dials prints a line, and the one that narrows
# what it trusts has to as well.
case_ 'narrowing-the-trust-store-is-silent' "${INPUT}" \
    '        Some(format!(
            "instar: {TRUST_ANCHOR_VAR} is set, so this run trusts only the certificate in {} and \
             none of the compiled-in public roots",
            path.display()
        )),' \
    '        None, // MUTATED' \
    "${ANCHOR}::an_anchor_that_fits_is_read_and_announced"

# --- What the fetcher owes the peer on the way out ---------------------

# The init receive back to a bare `?`, which returns with nothing sent.
# The privileged side then sees only a closed socket and reports a
# connection failure in place of the protocol error it was.
case_ 'a-refused-init-datagram-goes-unanswered' "${REMOTE}" \
    '    let init_len = match socket.recv(&mut init) {
        Ok(init_len) => init_len,
        Err(err) => {
            refuse(socket, Status::BadRequest);
            return Err(err);
        }
    };' \
    '    let init_len = socket.recv(&mut init)?; // MUTATED' \
    "${OPENING}::an_init_datagram_the_socket_refuses_is_answered_rather_than_dropped"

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
    printf 'every one of the %d mutation search literals has exactly one place to land\n' \
        "${RAN}"
    if [ "${#SURVIVORS[@]}" -gt 0 ]; then
        printf 'ERROR: %d of them do not:\n' "${#SURVIVORS[@]}" >&2
        printf '  %s\n' "${SURVIVORS[@]}" >&2
        exit 1
    fi
    exit 0
fi

printf '\n%d of %d mutants killed\n' "${KILLED}" "${RAN}"
if [ "${#SURVIVORS[@]}" -gt 0 ]; then
    printf 'ERROR: these mutants survived, so what they broke is not guarded:\n' >&2
    printf '  %s\n' "${SURVIVORS[@]}" >&2
    exit 1
fi
exit 0
