#!/usr/bin/env bash
# wave2-mechanical.sh -- pre-push audit, scriptable parts of wave 2.
#
# Runs the mechanical subset of wave 2 checks. The judgment-needing
# parts (missed abstractions, doc accuracy, security analysis) still
# need agents (waves 2a-judgment, 2b, 2c, 2d).
#
# Reports findings as plain text, and never fails because of one. Read the
# output and decide what to fix.
#
# Usage: tools/audit/wave2-mechanical.sh
#
# AUDIT_RANGE says which commits to audit: PUSH-AUDIT.md describes it.
#
# Exit status: 0 if everything was reported, and otherwise
#   1  could not reach the repository root
#   9  the audit range is bad, could not be read, or holds no commits

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT" || exit 1

bold() { printf '\033[1m%s\033[0m\n' "$*"; }

# A failed read leaves nothing to search, which reads as "(none)".
unreadable() {
    echo "FAIL: could not read the audited range" >&2
    exit 9
}

# True if there are commits to look in. Says so if there are not, because
# "(none)" would claim that something had been examined.
scoped() {
    ((${#AUDIT_RANGE_MEMBERS[@]})) && return
    echo "skipped: no commits are audited"
    return 1
}

# touched PATHSPEC... -- the paths the range changed, deleted ones included.
touched() {
    local names
    names=$(audit_range_diff --name-only -- "$@") || return
    sort -u <<< "$names"
}

# diff_added_lines -- read a unified diff on stdin and print each ADDED
# line as "<path>:<line>: <content>".
diff_added_lines() {
    awk -f "$SCRIPT_DIR/diff-added-lines.awk"
}

# show_capped CAP CONTENT -- print CONTENT (one hit per line) capped at CAP
# lines, preceded by a line naming the true total, so that a reader can tell
# the list was cut; or "(none)" when CONTENT is empty.
show_capped() {
    local cap="$1" content="$2" total
    total="$(printf '%s\n' "$content" | grep -c .)"
    if [[ "$total" -eq 0 ]]; then
        echo "(none)"
        return 0
    fi
    if [[ "$total" -gt "$cap" ]]; then
        echo "showing first ${cap} of ${total}:"
    else
        echo "${total} hit(s):"
    fi
    printf '%s\n' "$content" | head -n "$cap"
}

if (($#)); then
    echo "FAIL: wave2-mechanical.sh takes no arguments; set AUDIT_RANGE to name the commits" >&2
    exit 9
fi

# shellcheck source=tools/audit/audit-range.sh
source "$SCRIPT_DIR/audit-range.sh"
# shellcheck source=tools/audit/source-size.sh
source "$SCRIPT_DIR/source-size.sh"
audit_range_resolve || exit 9

RS_DIFF=$(audit_range_diff -- '*.rs') || unreadable

# Deliberately whole-file, not added-lines: a TODO already sitting in a file
# this work touched is worth a reader's attention.
bold "=== wave 2a: TODO / FIXME / HACK anywhere in touched files (not only added lines) ==="
if scoped; then
    # Through a file: the status of a process substitution cannot be waited
    # for before bash 5.0.
    list=$(mktemp) || unreadable
    audit_range_files > "$list" || { rm -f "$list"; unreadable; }
    mapfile -d '' -t files < "$list"
    rm -f "$list"
    HITS=''
    for file in "${files[@]}"; do
        # Piped, and not held in a variable, which would drop the NULs that
        # tell grep a file is binary.
        found=$(audit_range_show "$file" \
            | grep -nIH --label="$file" -E '\b(TODO|FIXME|HACK|XXX)\b' \
            | grep -v 'docs/plans/'
            exit "${PIPESTATUS[0]}") || unreadable
        HITS+="${found:+${HITS:+$'\n'}$found}"
    done
    if [[ -n "$HITS" ]]; then
        echo "$HITS"
    else
        echo "(none)"
    fi
fi
echo

# PUSH-AUDIT.md's source-file-size block, over the two bands the
# source-size ratchet does not cover: files between 800 and 1,500
# lines, which are under its threshold, and workflow YAML, which is not
# on its extension list. Past 1,500 the ratchet has already stopped the
# growth at commit time, so what is left here is the judgement.
# It says for itself that it was skipped, or why it could not measure.
bold "=== wave 2a: source files over ${SOURCE_SIZE_SPLIT} lines that this work grows ==="
source_size_growth || exit 9
echo

bold "=== wave 2a: new #[allow(dead_code)] in changed files ==="
if scoped; then
    DEAD_CODE=$(diff_added_lines <<< "$RS_DIFF" \
        | grep -E 'allow\(dead_code\)' \
        || true)
    show_capped 20 "$DEAD_CODE"
    if [[ -n "$DEAD_CODE" ]]; then
        echo "(if any of the above were added in this branch, consider whether the dead code can be deleted instead)"
    fi
fi
echo

bold "=== wave 2b: new test count in changed files ==="
if scoped; then
    NEW_TESTS=$(grep -cE '^\+\s*#\[test\]' <<< "$RS_DIFF" || true)
    echo "new #[test] functions: $NEW_TESTS"
    CHANGED=$(touched '*.rs') || unreadable
    echo "rust files changed: $(grep -c . <<< "$CHANGED")"
fi
echo

bold "=== wave 2c: doc files touched in changed set ==="
if scoped; then
    DOCS=$(touched README.md ARCHITECTURE.md AGENTS.md docs) || unreadable
    if [[ -n "$DOCS" ]]; then
        echo "$DOCS"
    else
        echo "WARNING: no documentation files touched. Did the changes merit doc updates?"
    fi
fi
echo

bold "=== wave 2c: phase references outside plans directories ==="
# PUSH-AUDIT.md's plan-phase-references block says the audit greps
# README.md and docs/ for a phase number, and that a line which is
# genuinely not about an implementation plan is exempted with a
# trailing marker. Without this the block described a check nobody
# ran, and a contributor reading it would reasonably assume otherwise.
PHASE_REFS=$(grep -rEni 'phase [0-9]' README.md docs/ --include='*.md' \
    | grep -v '^docs/plans/' \
    | grep -v 'audit-ok: phase-reference' \
    || true)
if [[ -n "$PHASE_REFS" ]]; then
    echo "$PHASE_REFS"
    echo "(documentation outside docs/plans/ describes what the software does, not which phase built it: describe the behaviour, link the master plan, or append '<!-- audit-ok: phase-reference -->' if the reference is not about an implementation plan)"
else
    echo "(none)"
fi
echo

bold "=== wave 2d: VMM unsafe blocks added (host-side, higher risk) ==="
if scoped; then
    DIFF=$(audit_range_diff -- 'src/vmm/**/*.rs') || unreadable
    VMM_UNSAFE=$(diff_added_lines <<< "$DIFF" \
        | grep -E '\bunsafe\b' \
        || true)
    show_capped 10 "$VMM_UNSAFE"
    if [[ -n "$VMM_UNSAFE" ]]; then
        echo "(VMM unsafe blocks bypass the KVM sandbox; each must have a // SAFETY: comment)"
    fi
fi
echo

bold "=== wave 2d: guest-side unsafe blocks added (sandboxed, lower risk) ==="
if scoped; then
    # src/fuzz is named explicitly: it sits outside the main cargo
    # workspace (which is why make fuzz-build is its own wave 1 step),
    # so it is easy to leave out of a path list and nothing else here
    # would report an unsafe block added under it.
    DIFF=$(audit_range_diff -- \
        'src/core/**/*.rs' \
        'src/operations/**/*.rs' \
        'src/crates/**/*.rs' \
        'src/fuzz/**/*.rs' \
        'src/shared/**/*.rs') || unreadable
    GUEST_UNSAFE=$(diff_added_lines <<< "$DIFF" \
        | grep -E '\bunsafe\b' \
        || true)
    show_capped 10 "$GUEST_UNSAFE"
fi
echo

bold "=== wave 2d: new .unwrap() / .expect() in changed code ==="
if scoped; then
    UNWRAP=$(diff_added_lines <<< "$RS_DIFF" \
        | grep -E '\.(unwrap|expect)\s*\(' \
        || true)
    show_capped 20 "$UNWRAP"
    if [[ -n "$UNWRAP" ]]; then
        echo "(review each: are they panic-safe given the inputs? unwrap in VMM I/O paths is a denial-of-service risk)"
    fi
fi
echo

bold "=== wave 2d: adversarial / CVE fixtures added under src/tests/scripts ==="
if scoped; then
    ADDED=$(audit_range_diff --diff-filter=A --name-only) || unreadable
    BADPLACE=$(sort -u <<< "$ADDED" \
        | grep -E '^(src|tests|scripts)/.*(adversarial|malicious|cve|exploit)' \
        || true)
    if [[ -n "$BADPLACE" ]]; then
        echo "$BADPLACE"
        echo "(these belong in shakenfist/instar-testdata, not the main repo)"
    else
        echo "(none)"
    fi
fi
echo

bold "=== wave 2 mechanical complete ==="
if ! audit_range_summary; then
    echo "FAIL: no commits were audited" >&2
    exit 9
fi
echo
echo "now spawn agents for the judgment-needing parts:"
echo "  2a-judgment: code quality / missed abstractions"
echo "  2b-judgment: test coverage review"
echo "  2c-judgment: doc accuracy vs code intent"
echo "  2d-judgment: security review (VMM input validation, sector bounds, decompression caps, concurrency)"
exit 0
