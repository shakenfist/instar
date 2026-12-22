#!/usr/bin/env bash
# Prove that a change under review does not alter `instar info` output.
#
# Written for the change that taught crates/vhd and crates/vhdx to parse a
# differencing image's parent locators.
# That change's premise was that parsing alone changes nothing about what
# any operation *does* with what it now knows. Any later change that
# touches those two crates without meaning to change info output can use
# this script as a gate; that is why it lives in tools/ rather than being
# run by hand once.
#
# Host-side chain discovery has since landed, so `instar info` now reports
# a backing file for a VHD/VHDX differencing child (see
# tests/test_differencing.py). The comparison against the base binary
# still holds as-is: it is relative, so a change that alters which images
# report a backing file shows up as a stdout difference.
#
# Usage: tools/verify-info-output-parity.sh [--range REV..REV | --commits-file PATH]
# Base commit selection: this script never hardcodes a base SHA. With no
# options it computes `git merge-base origin/develop HEAD`, and it does not
# fetch for you, so a stale `origin/develop` picks the wrong base -- on a
# push-audit branch it is develop itself, and the gate compared develop with
# develop. PUSH-AUDIT.md's entry for this script and issue #1159 say what
# the options are for, and why a base whose diff to HEAD misses
# BUILD_INPUTS is now refused rather than passed.
#
# What it does:
#   1. Builds the current tree's instar (`make instar`).
#   2. Checks out the merge-base commit into a throwaway git worktree and
#      builds *that* tree's instar the same way.
#   3. For every image in tests/manifest.json that exists locally under
#      ../instar-testdata (or $INSTAR_TESTDATA_PATH), runs plain
#      `instar info FILE` and `instar info --output json FILE` — deliberately
#      NOT verbose (-v): a differencing VHDX costs a few extra sector reads
#      that land in bytes_read, which reaches send_complete and the host's
#      verbose formatter but never the info text or JSON, so a verbose
#      comparison would show a spurious difference that is not a behaviour
#      change — under both binaries and requires byte-identical stdout.
#      Both stdout and stderr are compared, along with the exit status.
#   4. Images absent from the local testdata checkout are skipped and
#      counted, never treated as failures -- except for the handful in
#      REQUIRED_IDS, the differencing fixtures (images with a parent
#      locator) that existed when the parsers were written. Skipping those, or comparing nothing at all, is
#      reported as an error rather than a pass: a gate that compared no
#      image that could have changed proves nothing.
#
# Exit status: 0 if every image matched; 1 on a difference; 2 on a build
# failure or a run that compared nothing; 9 on a bad invocation (--range
# with --commits-file, an unparseable range) from the shared scope library.
#
# Requires: docker (for `make instar`), git, jq, diff. Does not require
# sudo — /dev/kvm must be group-readable/writable by the invoking user (the
# instar-build image runs KVM ops unprivileged when that holds).

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT" || exit 2

# shellcheck source=tools/audit/audit-scope.sh
source "$REPO_ROOT/tools/audit/audit-scope.sh"
# audit_scope_init exits 9 on a bad invocation, with its own message.
# wave1.sh cannot reach that: it hands on argv it has already parsed with
# the same library. A direct caller sees the library's message and the 9.
audit_scope_init "$@"

# The paths `make instar` reads. A scope naming none of them cannot change
# the binary, so comparing two builds of it proves nothing either way.
# `src` is the whole of it bar the recipe: the workspace, the guest
# operations, `src/build.sh` which runs inside the release image, and
# `src/.devcontainer/build` which is that image. Deliberately coarse --
# a path here that turns out not to matter costs a build, while one
# missing from it brings back the false PASS.
BUILD_INPUTS=(src Makefile)

echo "=== Determining base commit ==="
HEAD_SHA="$(git rev-parse HEAD)"
BASE=""
BASE_FROM=""
case "$AUDIT_SCOPE_MODE" in
    commits)
        # The audited commits are listed oldest first, as they are for
        # the audit waves, so the tree before the work is the first
        # one's first parent. The order is checked below: a file from
        # `git log --format=%H` is newest first, and would put the base
        # at the last merge alone. `^1` and not `^`: a merge commit's first
        # parent is the branch it landed on, which is the "before" this
        # comparison wants, and a single-parent commit answers the same
        # either way.
        first="${AUDIT_SCOPE_COMMITS[0]}"
        if ! BASE="$(git rev-parse --verify --quiet "${first}^1")"; then
            echo "error: the first audited commit ($first) has no first parent to" >&2
            echo "       compare against" >&2
            exit 2
        fi
        BASE_FROM="first parent of $first"
        last="${AUDIT_SCOPE_COMMITS[-1]}"
        if ! git merge-base --is-ancestor "$first" "$last"; then
            echo "error: the first audited commit ($first) is not an ancestor of the" >&2
            echo "       last ($last). The file must list commits oldest first," >&2
            echo "       and 'git log --format=%H' emits them newest first (add --reverse)" >&2
            exit 2
        fi
        for commit in "${AUDIT_SCOPE_COMMITS[@]}"; do
            if ! git merge-base --is-ancestor "$commit" HEAD; then
                echo "error: audited commit $commit is not an ancestor of HEAD, so this" >&2
                echo "       worktree does not contain the work it names and building it" >&2
                echo "       would compare something else" >&2
                exit 2
            fi
        done
        ;;
    range)
        if [ "$AUDIT_SCOPE_EXPLICIT" -eq 1 ]; then
            left="${AUDIT_SCOPE_RANGE%%..*}"
            right="${AUDIT_SCOPE_RANGE##*..}"
            if [ -z "$left" ] || [ -z "$right" ]; then
                echo "error: --range $AUDIT_SCOPE_RANGE has an empty side; pass REV..REV" >&2
                exit 2
            fi
            if [ "$AUDIT_SCOPE_RANGE" != "${AUDIT_SCOPE_RANGE/.../}" ]; then
                BASE="$(git merge-base "$left" "$right")"
                BASE_FROM="git merge-base $left $right"
            else
                BASE="$(git rev-parse --verify --quiet "$left")"
                BASE_FROM="left side of $AUDIT_SCOPE_RANGE"
            fi
            if ! git merge-base --is-ancestor "$right" HEAD; then
                echo "error: $right is not an ancestor of HEAD, so this worktree is not" >&2
                echo "       the head side of $AUDIT_SCOPE_RANGE" >&2
                exit 2
            fi
        else
            BASE="$(git merge-base origin/develop HEAD)"
            BASE_FROM="git merge-base origin/develop HEAD"
        fi
        ;;
    *)
        echo "error: unknown audit scope mode: $AUDIT_SCOPE_MODE" >&2
        exit 2
        ;;
esac
if [ -z "$BASE" ]; then
    echo "error: could not resolve a base commit ($BASE_FROM)" >&2
    exit 2
fi
# On develop the merge-base IS HEAD, so without this the script builds
# the same tree twice, finds it byte-identical, and prints PASS having
# compared nothing -- a green result that proves the opposite of what it
# claims. Comparing a commit with itself is a broken invocation, not a
# pass.
if [ "$BASE" = "$HEAD_SHA" ]; then
    echo "error: the base resolved to HEAD itself ($BASE_FROM), so there" >&2
    echo "       is nothing to compare. Run this from a branch that has" >&2
    echo "       commits origin/develop does not, or name the work with" >&2
    echo "       --range / --commits-file." >&2
    exit 2
fi
# The base can differ from HEAD and still reach nothing the build reads,
# which is what a push-audit branch produces: its own commits are plan
# and record files, so the two trees build the same binary and every
# image compares equal. That is the same false PASS as above arriving by
# a different route, so it is the same refusal.
BUILD_SCOPE="$(git diff --name-only "$BASE" HEAD -- "${BUILD_INPUTS[@]}")"
if [ -z "$BUILD_SCOPE" ]; then
    echo "error: nothing between the base ($BASE_FROM) and HEAD touches" >&2
    echo "       ${BUILD_INPUTS[*]}, so both trees build the same binary and" >&2
    echo "       every image would compare equal having proved nothing." >&2
    echo "       On a push-audit branch name the audited merges with" >&2
    echo "       --commits-file, which is what the audit waves do. Only" >&2
    echo "       committed changes count: commit work in progress first." >&2
    exit 2
fi
echo "Base commit ($BASE_FROM): $BASE"
echo "  $(git log -1 --format='%h %s' "$BASE")"
echo "Build inputs changed since the base: $(printf '%s\n' "$BUILD_SCOPE" | grep -c .)"

# Only asked once the base is settled. A wrong invocation is then
# refused on any machine, rather than on a machine that happens to have
# a testdata sibling -- and the tests in tools/audit/test-audit-scope.sh
# can reach the refusals above without one.
TESTDATA_ROOT="${INSTAR_TESTDATA_PATH:-$REPO_ROOT/../instar-testdata}"
MANIFEST="$REPO_ROOT/tests/manifest.json"

if [ ! -f "$MANIFEST" ]; then
    echo "error: manifest not found at $MANIFEST" >&2
    exit 2
fi

if [ ! -d "$TESTDATA_ROOT" ]; then
    echo "error: testdata root not found at $TESTDATA_ROOT (set INSTAR_TESTDATA_PATH)" >&2
    exit 2
fi

echo ""
echo "=== Building current tree's instar ==="
CURRENT_BINARY="$REPO_ROOT/src/target/release/instar"
# Remove the binary first and check make's exit status afterwards. The
# script runs without `set -e` (the comparison loop wants to keep going
# after a failing image), so a failed build would otherwise fall through
# to an existence check that a leftover artifact from an earlier run
# satisfies -- and the script would compare two stale binaries and print
# PASS. A false PASS is the worst thing this script can do, since its
# whole job is to prove that info output did not change.
rm -f "$CURRENT_BINARY"
if ! make -C "$REPO_ROOT" instar; then
    echo "error: building the current tree's instar failed" >&2
    exit 2
fi
if [ ! -x "$CURRENT_BINARY" ]; then
    echo "error: current instar binary not found at $CURRENT_BINARY after build" >&2
    exit 2
fi

echo ""
echo "=== Building base commit's ($BASE) instar in a throwaway worktree ==="
BASE_WORKTREE="$(mktemp -d)"
WORK="$(mktemp -d)"
# cleanup is invoked via 'trap cleanup EXIT' below. ShellCheck 0.11.0
# false-positives SC2329 ("never invoked") here because the script ends
# in an explicit `exit` after a while-read/process-substitution loop.
# shellcheck disable=SC2329
cleanup() {
    if [ -n "${BASE_WORKTREE:-}" ] && [ -d "$BASE_WORKTREE" ]; then
        git -C "$REPO_ROOT" worktree remove --force "$BASE_WORKTREE" >/dev/null 2>&1 || true
        rm -rf "$BASE_WORKTREE"
    fi
    [ -n "${WORK:-}" ] && rm -rf "$WORK"
}
trap cleanup EXIT

git worktree add --detach "$BASE_WORKTREE" "$BASE" >/dev/null
BASE_BINARY="$BASE_WORKTREE/src/target/release/instar"
# The base worktree is freshly created so nothing stale can be here, but
# the exit status is still checked: a base build that fails silently is
# the same false PASS as above, arriving by a different route.
if ! make -C "$BASE_WORKTREE" instar; then
    echo "error: building the base commit's ($BASE) instar failed" >&2
    exit 2
fi
if [ ! -x "$BASE_BINARY" ]; then
    echo "error: base instar binary not found at $BASE_BINARY after build" >&2
    exit 2
fi

echo ""
echo "=== Comparing instar info output ==="

COMPARED=0
SKIPPED=0
FAILED=0
FAILED_IDS=()

# Images that must be present, not merely skipped. These are the
# differencing fixtures that existed when the parsers this script guards
# were written: those parsers read a parent locator, and these were then
# the only images in the manifest that had one. A run that skipped them
# compared nothing that could have changed.
REQUIRED_IDS=(
    vhd-differencing
    vhd-diff-child-aligned
    vhd-diff-locator-conflicting
    vhdx-diff-child
)
# Space-delimited so membership is a `case` glob rather than a nested
# loop over a possibly-empty array.
FOUND_REQUIRED=" "

# id, path as tab-separated records.
while IFS=$'\t' read -r img_id img_path; do
    full_path="$TESTDATA_ROOT/$img_path"

    if [ ! -f "$full_path" ]; then
        SKIPPED=$((SKIPPED + 1))
        continue
    fi

    COMPARED=$((COMPARED + 1))
    entry_failed=0

    for required in "${REQUIRED_IDS[@]}"; do
        if [ "$img_id" = "$required" ]; then
            FOUND_REQUIRED+="$img_id "
        fi
    done

    for mode in human json; do
        if [ "$mode" = "human" ]; then
            cur_out="$WORK/${img_id}.current.human"
            base_out="$WORK/${img_id}.base.human"
            "$CURRENT_BINARY" info "$full_path" >"$cur_out" 2>"$cur_out.stderr"
            cur_rc=$?
            "$BASE_BINARY" info "$full_path" >"$base_out" 2>"$base_out.stderr"
            base_rc=$?
        else
            cur_out="$WORK/${img_id}.current.json"
            base_out="$WORK/${img_id}.base.json"
            "$CURRENT_BINARY" info --output json "$full_path" >"$cur_out" 2>"$cur_out.stderr"
            cur_rc=$?
            "$BASE_BINARY" info --output json "$full_path" >"$base_out" 2>"$base_out.stderr"
            base_rc=$?
        fi

        if [ "$cur_rc" -ne "$base_rc" ]; then
            echo "FAIL: $img_id ($mode): exit code differs (current=$cur_rc base=$base_rc)"
            entry_failed=1
        fi

        if ! cmp -s "$cur_out" "$base_out"; then
            echo "FAIL: $img_id ($mode): stdout differs"
            diff -u "$base_out" "$cur_out" | head -20 | sed 's/^/    /'
            entry_failed=1
        fi

        # stderr as well as stdout. Nothing in the change this script was
        # written for can plausibly write to stderr, but the script is
        # meant to be reused by later changes that can, and a new
        # diagnostic line is exactly the kind of change that would
        # otherwise slip through a stdout-only gate.
        if ! cmp -s "$cur_out.stderr" "$base_out.stderr"; then
            echo "FAIL: $img_id ($mode): stderr differs"
            diff -u "$base_out.stderr" "$cur_out.stderr" | head -20 | sed 's/^/    /'
            entry_failed=1
        fi

    done

    if [ "$entry_failed" -ne 0 ]; then
        FAILED=$((FAILED + 1))
        FAILED_IDS+=("$img_id")
    fi
done < <(jq -r '.images[] | [.id, .path] | @tsv' "$MANIFEST")

echo ""
echo "=== Summary ==="
echo "Compared: $COMPARED"
echo "Skipped (not present locally under $TESTDATA_ROOT): $SKIPPED"
echo "Failed:   $FAILED"

if [ "$FAILED" -ne 0 ]; then
    echo ""
    echo "Failing image ids:"
    for id in "${FAILED_IDS[@]}"; do
        echo "  - $id"
    done
    exit 1
fi

# A gate that compared nothing proves nothing. Zero comparisons is what a
# fresh testdata checkout or a wrong INSTAR_TESTDATA_PATH produces, and
# without this the script would print PASS over it. REQUIRED_IDS is the
# same argument one level down: those images are the only ones whose
# behaviour the parsers this script guards could change, so a run that
# skipped them is a vacuous pass even when it compared two hundred
# others.
if [ "$COMPARED" -eq 0 ]; then
    echo ""
    echo "error: no manifest image was found under $TESTDATA_ROOT, so nothing was compared." >&2
    echo "       Set INSTAR_TESTDATA_PATH, or fetch the testdata checkout." >&2
    exit 2
fi

MISSING_REQUIRED=()
for required in "${REQUIRED_IDS[@]}"; do
    case "$FOUND_REQUIRED" in
        *" $required "*) ;;
        *) MISSING_REQUIRED+=("$required") ;;
    esac
done
if [ "${#MISSING_REQUIRED[@]}" -ne 0 ]; then
    echo ""
    echo "error: these images must be present for this check to mean anything:" >&2
    for id in "${MISSING_REQUIRED[@]}"; do
        echo "  - $id" >&2
    done
    exit 2
fi

echo ""
echo "PASS: instar info output is byte-identical between $BASE and $(git rev-parse HEAD) for all $COMPARED compared images."
exit 0
