#!/usr/bin/env bash
#
# Tests for which changes the info-output parity gate runs for
# (parity-scope.sh), and for which two trees verify-info-output-parity.sh
# compares. How AUDIT_RANGE is read is test-audit-range.sh's to test.
#
# Nothing here builds instar. The fixture has no tests/manifest.json, which is
# the first thing the gate looks for once it has settled on a base, so a run
# that says "manifest not found" accepted the range and started no build.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# An audit exports the range it is reading, and git exports GIT_DIR to a hook.
for inherited in "${!GIT_@}" "${!AUDIT_RANGE@}"; do
    unset "$inherited"
done
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME='Parity Test' GIT_AUTHOR_EMAIL='test@example.com'
export GIT_COMMITTER_NAME='Parity Test' GIT_COMMITTER_EMAIL='test@example.com'

WORK="$(mktemp -d)" || exit 1
trap 'rm -rf "${WORK}"' EXIT
FIX="${WORK}/clone"

FAILURES=0
start() { echo "--- $1"; }
ok() { echo "    ok: $1"; }

# fail NAME OUTPUT
fail() {
    echo "    FAIL: $1" >&2
    # shellcheck disable=SC2001  # sed anchors per line; bash patterns cannot
    sed 's/^/        /' <<< "$2" >&2
    FAILURES=$((FAILURES + 1))
}

# same NAME WANTED GOT
same() {
    if [ "$2" = "$3" ]; then ok "$1"; else fail "$1" "wanted:
$2
got:
$3"; fi
}

git_in() { git -C "$FIX" "$@"; }

# commit SUBJECT PATH... -- append a line to each path and commit it.
commit() {
    local subject="$1" path
    shift
    for path in "$@"; do
        mkdir -p "$(dirname "${FIX}/${path}")"
        echo "$subject" >> "${FIX}/${path}"
    done
    git_in add -A && git_in commit -q -m "$subject"
}

# land SUBJECT PATH... -- the same as a merge into develop, leaving LANDED.
land() {
    git_in checkout -q -b "topic-$1" develop \
        && commit "$@" \
        && git_in checkout -q develop \
        && git_in merge -q --no-ff -m "merge $1" "topic-$1" \
        && LANDED="$(git_in rev-parse HEAD)"
}

build_fixture() {
    git init -q --bare -b develop "${WORK}/origin.git" \
        && git clone -q "${WORK}/origin.git" "$FIX" 2>/dev/null \
        && git_in checkout -q -B develop || return 1
    mkdir -p "${FIX}/tools/audit"
    cp "${SCRIPT_DIR}/audit-range.sh" "${SCRIPT_DIR}/parity-scope.sh" "${FIX}/tools/audit/"
    cp "${SCRIPT_DIR}/../verify-info-output-parity.sh" "${FIX}/tools/"
    commit base a.rs src/crates/vhd/src/lib.rs || return 1
    land one a.rs notes.txt && M1="$LANDED" || return 1
    # The gate is for the first of these paths and not for the second, which
    # can change the output of info as well.
    land two src/crates/vhdx/src/lib.rs src/operations/info/src/main.rs && M2="$LANDED" || return 1
    git_in push -q origin develop \
        && git_in remote set-head origin develop \
        && git_in checkout -q -b work \
        && commit plan docs/plan.md
}

# parity_names [RANGE] -- the names selected, from the functions wave1.sh uses.
# Exits 9 if the range does not resolve.
parity_names() {
    (
        cd "$FIX" || exit 1
        # shellcheck source=tools/audit/audit-range.sh
        . tools/audit/audit-range.sh
        # shellcheck source=tools/audit/parity-scope.sh
        . tools/audit/parity-scope.sh
        # shellcheck disable=SC2034  # audit_range_resolve reads it
        AUDIT_RANGE="${1:-}"
        audit_range_resolve || exit 9
        audit_scope_parity_names
    ) 2>/dev/null
}

# expect_gate NAME STATUS WANTED [RANGE] -- run the gate, which must exit with
# STATUS and print WANTED.
expect_gate() {
    local out rc
    out="$(AUDIT_RANGE="${4:-}" "${FIX}/tools/verify-info-output-parity.sh" 2>&1)"
    rc=$?
    if [ "$rc" -eq "$2" ] && [[ "$out" == *"$3"* ]]; then
        ok "$1"
    else
        fail "$1" "exit $rc, wanted $2 and: $3
$out"
    fi
}

# expect_base NAME WHERE BASE [RANGE] -- the gate accepts the range, and takes
# its base from there. The SHA as well as the words: a base read off the wrong
# end of a range is described the same way.
expect_base() {
    local out rc
    out="$(AUDIT_RANGE="${4:-}" "${FIX}/tools/verify-info-output-parity.sh" 2>&1)"
    rc=$?
    if [ "$rc" -eq 2 ] && [[ "$out" == *"Base commit ($2): $3"* ]] \
        && [[ "$out" == *'manifest not found'* ]]; then
        ok "$1"
    else
        fail "$1" "exit $rc, wanted 2 and base $3
$out"
    fi
}

M1=''
M2=''
build_fixture || { echo 'FAIL: could not build the fixture' >&2; exit 1; }
BOTH="${M1}^1..${M1} ${M2}^1..${M2}"

start 'the scope selects the files the gate is for'
names="$(parity_names "$BOTH")"
same 'out of the names git prints for two landings' 'src/crates/vhdx/src/lib.rs' "$names"
if grep -q 'operations/info' <<< "$names"; then
    fail 'the info path is left out, as PUSH-AUDIT.md says' "$names"
else
    ok 'the info path is left out, as PUSH-AUDIT.md says'
fi
same 'nothing where nothing matches' '' "$(parity_names "${M1}^1..${M1}")"

start 'the filter over the shapes the tree can hold'
same 'selects both crates and the script, and nothing adjacent' \
    'src/crates/vhd/src/lib.rs
src/crates/vhdx/src/parse.rs
tools/verify-info-output-parity.sh' \
    "$(
        # shellcheck source=tools/audit/parity-scope.sh
        . "${SCRIPT_DIR}/parity-scope.sh"
        audit_scope_parity_filter << 'SHAPES'
src/crates/vhd/src/lib.rs
src/crates/vhdx/src/parse.rs
tools/verify-info-output-parity.sh
src/crates/vhdx-notes.txt
old/src/crates/vhd/src/lib.rs
src/operations/info/src/main.rs
docs/vhdx.md
tools/verify-info-output-parity.sh.orig
SHAPES
    )"

start 'a push-audit branch, whose own commits cannot change the binary'
expect_gate 'is refused instead of reported as parity' 2 \
    'src Makefile, so both trees build the same binary'

start 'which tree is the base'
expect_base 'one landing: its first parent' 'where AUDIT_RANGE starts' \
    "$(git_in rev-parse "${M2}^1")" "${M2}^1..${M2}"
expect_base 'several landings: the first one of them' 'where AUDIT_RANGE starts' \
    "$(git_in rev-parse "${M1}^1")" "$BOTH"
git_in checkout -q -b diverged "${M1}"
commit diverged b.rs
git_in checkout -q work
expect_base 'A...B: their merge base, and not A' 'where AUDIT_RANGE starts' "${M1}" 'diverged...work'

start 'ranges the gate refuses'
expect_gate 'landings given newest first' 9 'in the order they landed' "${M2}^1..${M2} ${M1}^1..${M1}"
expect_gate 'a range that changes nothing' 9 'changes nothing' 'HEAD..HEAD'
git_in checkout -q -b elsewhere develop
commit elsewhere src/crates/vhdx/src/other.rs
git_in checkout -q work
expect_gate 'a range which ends outside this worktree' 2 'ancestor of HEAD' 'develop..elsewhere'
out="$("${FIX}/tools/verify-info-output-parity.sh" --range "${M2}^1..${M2}" 2>&1)"
rc=$?
if [ "$rc" -eq 9 ] && [[ "$out" == *'set AUDIT_RANGE'* ]]; then
    ok 'an argument, which would otherwise be ignored'
else
    fail 'an argument, which would otherwise be ignored' "exit $rc
$out"
fi

start 'an ordinary branch, with AUDIT_RANGE unset'
commit build src/crates/vhdx/src/lib.rs
git_in branch -q -f develop "${M1}"
expect_base 'starts at the remote default branch, not a stale local one' \
    'where this branch left the default branch' "${M2}"
git_in rm -q src/crates/vhd/src/lib.rs
git_in commit -q -m 'delete a parser'
same 'a deleted file is still selected' 'src/crates/vhd/src/lib.rs' "$(parity_names 'HEAD^..HEAD')"
git_in checkout -q "${M2}"
expect_gate 'a branch with nothing on it is refused' 2 'nothing on this branch to compare'
git_in checkout -q work

start 'a range which cannot be read'
# The diff has to open this tree to list the names below it.
lost="$(git_in rev-parse 'HEAD^:src/crates')"
rm -f "${FIX}/.git/objects/${lost:0:2}/${lost:2}"
names="$(parity_names 'HEAD^..HEAD')"
rc=$?
if [ "$rc" -ne 0 ] && [ "$rc" -ne 9 ]; then
    ok 'fails, and is not taken for a range with nothing to check'
else
    fail 'fails, and is not taken for a range with nothing to check' "exit $rc
$names"
fi

if [ "$FAILURES" -ne 0 ]; then
    echo "${FAILURES} failure(s)" >&2
    exit 1
fi
echo 'all parity-scope tests passed'
