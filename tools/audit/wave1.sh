#!/usr/bin/env bash
# wave1.sh -- pre-push audit, mechanical wave.
#
# Runs the build, lint, and test verification described in
# PUSH-AUDIT.md wave 1. Single approval, single script,
# structured exit code.
#
# Style conformance is intentionally kept narrow here -- only the
# fully-mechanical checks live in this script. Anything needing
# judgment (call-table boundary discipline, missed abstractions,
# documentation alignment, security analysis) stays as a wave 2
# sub-agent.
#
# Usage: tools/audit/wave1.sh
#
# AUDIT_RANGE says which commits to audit. PUSH-AUDIT.md describes it, and
# lists the exit codes.

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT" || exit 6

red() { printf '\033[31m%s\033[0m\n' "$*"; }
green() { printf '\033[32m%s\033[0m\n' "$*"; }
bold() { printf '\033[1m%s\033[0m\n' "$*"; }

# A failed read leaves nothing to search, which would look like a clean result.
unreadable() {
    red "FAIL: could not read the audited range" >&2
    exit 9
}

if (($#)); then
    red "FAIL: wave1.sh takes no arguments; set AUDIT_RANGE to name the commits" >&2
    exit 9
fi

# shellcheck source=tools/audit/audit-range.sh
source "$SCRIPT_DIR/audit-range.sh"
# shellcheck source=tools/audit/parity-scope.sh
source "$SCRIPT_DIR/parity-scope.sh"
audit_range_resolve || exit 9

# Read the range now, so a lost object fails in seconds and not after the builds.
audit_range_files >/dev/null || unreadable
audit_range_diff --name-only >/dev/null || unreadable

bold "=== wave 1a: pre-commit ==="
if ! pre-commit run --all-files; then
    red "FAIL: pre-commit"
    exit 1
fi
green "PASS: pre-commit"
echo

bold "=== wave 1a: rustfmt + clippy via the rust-lint container ==="
if ! ./scripts/check-rust.sh check; then
    red "FAIL: rustfmt/clippy"
    exit 2
fi
green "PASS: rustfmt + clippy"
echo

bold "=== wave 1a: make instar (full devcontainer build) ==="
if ! make instar; then
    red "FAIL: make instar"
    exit 3
fi
green "PASS: make instar"
echo

bold "=== wave 1a: make check-binary-sizes (384KB cap) ==="
if ! make check-binary-sizes; then
    red "FAIL: guest binary size cap exceeded"
    exit 4
fi
green "PASS: make check-binary-sizes"
echo

bold "=== wave 1a: make test-rust (workspace unit tests) ==="
if ! make test-rust; then
    red "FAIL: make test-rust"
    exit 5
fi
green "PASS: make test-rust"
echo

# make fuzz-build compiles every libFuzzer target (cargo fuzz build
# --bins). The fuzz crate (src/fuzz) is OUTSIDE the main cargo
# workspace, so `make instar` / `make test-rust` / check-rust.sh do
# NOT build it -- a fuzz target can silently drift out of sync with a
# workspace struct change (e.g. a new *Opts/*Config field) and only
# fail in the coverage-fuzz CI job. Building all targets here catches
# that class of drift before push.
bold "=== wave 1a: make fuzz-build (all libFuzzer targets) ==="
if ! make fuzz-build; then
    red "FAIL: make fuzz-build (fuzz crate drifted from a workspace change?)"
    exit 7
fi
green "PASS: make fuzz-build"
echo

# Mermaid fails at render time rather than at commit time, so a broken
# diagram commits cleanly and passes every other check here. The script
# is a wrapper: it finds a shakenfist/actions clone and runs the shared
# checker out of it, in the upstream mermaid-cli container, which is the
# same code the mermaid-lint workflow runs through that repository's
# composite action. Do not pipe it, or the pipeline reports the filter's
# status and every failure turns green.
#
# The message says "see above" rather than naming a cause, because a
# broken diagram is only one of the ways this exits non-zero: a fence
# mmdc cannot read is refused by name, and so is a path outside the
# repository or one the container cannot carry, while a docker daemon
# that is not running surfaces as the run's own status. Each of those
# already prints what it was; asserting "a diagram does not render"
# over the top sends a developer looking for a broken diagram that
# does not exist.
bold "=== wave 1a: tools/mermaid-lint.sh (render every diagram) ==="
if ! ./tools/mermaid-lint.sh; then
    red "FAIL: mermaid-lint (see the output above)"
    exit 8
fi
green "PASS: mermaid-lint"
echo

# The only check here that can say a parser change left `instar info` output
# alone. It costs a second full build, so it runs only when the audited range
# touches what it is for. It reads AUDIT_RANGE itself, to find the tree from
# before the work.
PARITY_SCOPE=$(parity_scope_names) || unreadable
if [[ -n "$PARITY_SCOPE" ]]; then
    bold "=== wave 1a: tools/verify-info-output-parity.sh (vhd/vhdx scope) ==="
    while IFS= read -r scoped; do echo "  $scoped"; done <<< "$PARITY_SCOPE"
    # 1 is a difference in the output. Anything else means that the gate could
    # not run, and must not send someone looking for a difference.
    ./tools/verify-info-output-parity.sh
    PARITY_RC=$?
    if [[ "$PARITY_RC" -eq 1 ]]; then
        red "FAIL: instar info output differs from the base build"
        red "      (if the change means to alter info output, say so and"
        red "       do not claim parity)"
        exit 10
    elif [[ "$PARITY_RC" -ne 0 ]]; then
        red "FAIL: could not run the info-output parity gate (exit"
        red "      $PARITY_RC): it needs an ../instar-testdata checkout"
        red "      holding the differencing fixtures, a buildable tree at"
        red "      both this commit and the base, and a base whose diff to"
        red "      HEAD reaches the build at all. This is not a statement"
        red "      about info output either way."
        exit 11
    fi
    green "PASS: info-output parity"
    echo
fi

bold "=== wave 1b: mechanical style checks ==="

# 1. Long-line check: warn on lines over 120 characters in the Rust files the
#    range changed. Non-fatal.
# Through a file: the status of a process substitution cannot be waited for
# before bash 5.0.
list=$(mktemp) || unreadable
audit_range_files '*.rs' > "$list" || { rm -f "$list"; unreadable; }
mapfile -d '' -t files < "$list"
rm -f "$list"
LONG_LINES=()
for file in "${files[@]}"; do
    content=$(audit_range_show "$file") || unreadable
    while read -r found; do
        LONG_LINES+=("$file:$found")
    done < <(awk 'length > 120 {print NR": "length" chars"}' <<< "$content")
done
if ((${#LONG_LINES[@]})); then
    if ((${#LONG_LINES[@]} > 20)); then
        echo "ADVISORY: lines over 120 chars in changed Rust files (showing first 20 of ${#LONG_LINES[@]}):"
    else
        echo "ADVISORY: lines over 120 chars in changed Rust files (${#LONG_LINES[@]} hit(s)):"
    fi
    printf '%s\n' "${LONG_LINES[@]:0:20}"
fi

# 2. Inline-script check: warn on multi-line `run: |` blocks in
#    GitHub Actions workflow files (CLAUDE.md says scripts >5 lines
#    should live in tools/). The counting rule, the three bugs it has
#    already had, and the one limitation it keeps are documented in
#    the awk program itself, which is separate so that
#    test-inline-script-check.sh can exercise it against fixtures
#    without running the rest of wave 1.
INLINE=$(awk -f "$SCRIPT_DIR/inline-script-check.awk" \
    .github/workflows/*.yml 2>/dev/null || true)
if [[ -n "$INLINE" ]]; then
    INLINE_COUNT=$(echo "$INLINE" | wc -l | tr -d ' ')
    echo "ADVISORY: long inline scripts in CI workflows (move to tools/): $INLINE_COUNT hits"
    echo "$INLINE"
fi

# 3. Adversarial / CVE fixture check: any new test asset committed
#    under src/, tests/, or scripts/ that looks like a malicious
#    image probably belongs in shakenfist/instar-testdata, not here.
ADDED=$(audit_range_diff --diff-filter=A --name-only) || unreadable
BADPLACE=$(sort -u <<< "$ADDED" \
    | grep -E '^(src|tests|scripts)/.*(adversarial|malicious|cve|exploit)' \
    || true)
if [[ -n "$BADPLACE" ]]; then
    echo "ADVISORY: adversarial/CVE assets added under src/tests/scripts:"
    echo "$BADPLACE"
    echo "(consider moving to shakenfist/instar-testdata)"
fi

if ((${#AUDIT_RANGE_MEMBERS[@]})); then
    green "PASS: wave 1b mechanical"
else
    echo "SKIP: the checks of changed files, because no commits are audited"
fi
echo

bold "=== wave 1 complete ==="
if ! audit_range_summary; then
    red "FAIL: no commits were audited"
    exit 9
fi
green "all mechanical checks passed; proceed to wave 2 (judgment agents)"
exit 0
