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
# Usage: tools/verify-info-output-parity.sh
#
# AUDIT_RANGE names the change under review, as it does for the push audit,
# and unset it is this branch: PUSH-AUDIT.md describes it. The base to compare
# with is the tree from before the first commit in it, and the head is always
# this worktree. On a push-audit branch set it to the audited merges. Left
# unset there, both trees build the same binary, which is refused (#1159).
#
# What it does:
#   1. Builds the current tree's instar (`make instar`).
#   2. Checks out the base commit into a throwaway git worktree and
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
# failure or a run that compared nothing; 9 if the range is bad, or if there
# were arguments, which it does not take.
#
# Requires: docker (for `make instar`), git, jq, diff. Does not require
# sudo — /dev/kvm must be group-readable/writable by the invoking user (the
# instar-build image runs KVM ops unprivileged when that holds).

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT" || exit 2

if (($#)); then
    echo "verify-info-output-parity.sh takes no arguments; set AUDIT_RANGE to name the commits" >&2
    exit 9
fi

# shellcheck source=tools/audit/audit-range.sh
source "$REPO_ROOT/tools/audit/audit-range.sh"
audit_range_resolve || exit 9

# The paths `make instar` reads. A scope naming none of them cannot change
# the binary, so comparing two builds of it proves nothing either way.
# `src` is the whole of it bar the recipe: the workspace, the guest
# operations, `src/build.sh` which runs inside the release image, and
# `src/.devcontainer/build` which is that image. Deliberately coarse --
# a path here that turns out not to matter costs a build, while one
# missing from it brings back the false PASS.
BUILD_INPUTS=(src Makefile)

echo "=== Determining base commit ==="
if ((${#AUDIT_RANGE_MEMBERS[@]} == 0)); then
    echo "error: there is nothing on this branch to compare. Run this from a" >&2
    echo "       branch with changes of its own, or name the work with" >&2
    echo "       AUDIT_RANGE." >&2
    exit 2
fi
# This worktree is what gets built as the current binary, so a range that it
# does not hold would compare the base with something else. The range is in
# landing order, so its last commit answers for all of them.
if ! git merge-base --is-ancestor "$AUDIT_RANGE_HEAD" HEAD; then
    echo "error: $AUDIT_RANGE_HEAD, where the audited range ends, is not an" >&2
    echo "       ancestor of HEAD, so this worktree does not contain the work" >&2
    exit 2
fi
BASE="${AUDIT_RANGE_MEMBERS[0]%%..*}"
if [ -n "${AUDIT_RANGE:-}" ]; then
    BASE_FROM="where AUDIT_RANGE starts"
else
    BASE_FROM="where this branch left the default branch"
fi
# The base can differ from HEAD and still reach nothing the build reads,
# which is what a push-audit branch produces: its own commits are plan
# and record files, so the two trees build the same binary and every
# image compares equal, having proved nothing.
BUILD_SCOPE="$(git diff --name-only "$BASE" HEAD -- "${BUILD_INPUTS[@]}")"
if [ -z "$BUILD_SCOPE" ]; then
    echo "error: nothing between the base ($BASE_FROM) and HEAD touches" >&2
    echo "       ${BUILD_INPUTS[*]}, so both trees build the same binary and" >&2
    echo "       every image would compare equal having proved nothing." >&2
    echo "       On a push-audit branch name the audited merges with" >&2
    echo "       AUDIT_RANGE. Only committed changes count: commit work in" >&2
    echo "       progress first." >&2
    exit 2
fi
echo "Base commit ($BASE_FROM): $BASE"
echo "  $(git log -1 --format='%h %s' "$BASE")"
echo "Build inputs changed since the base: $(printf '%s\n' "$BUILD_SCOPE" | grep -c .)"

# Only asked once the base is settled. A wrong invocation is then
# refused on any machine, rather than on a machine that happens to have
# a testdata sibling -- and the tests in tools/audit/test-parity-scope.sh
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
