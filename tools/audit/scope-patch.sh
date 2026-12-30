#!/usr/bin/env bash
#
# Write the resolved audit scope to stdout as one patch.
#
# PUSH-AUDIT.md tells the management session to materialise the scope once
# and hand the same patch to all four judgment agents. Do not do it with `git
# diff <merge>^1 <merge> > scope.patch`: that covers one merge, and run once
# per merge the `>` truncates, so only the last one survives -- an audit
# reading a subset of the work and reporting cleanly on it.
#
# Usage: tools/audit/scope-patch.sh [-- PATHSPEC...] > scope.patch
#
# AUDIT_RANGE says which commits to write: PUSH-AUDIT.md describes it. Each of
# its ranges is preceded by a line beginning "#" that names it, so that a
# reader can tell which landing a hunk came from. The patch is for reading,
# not for applying.
#
# Exit status: 0 with the whole patch on stdout. On any failure nothing is
# written there, because part of a patch looks like all of one:
#   6  could not reach the repository root
#   9  the range is bad, could not be read, or holds no commits, or an
#      argument is not a pathspec after a "--"

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT" || exit 6

if (($#)) && [[ "$1" != "--" ]]; then
    echo "scope-patch.sh takes only pathspecs, after a --; set AUDIT_RANGE to name the commits" >&2
    exit 9
fi

# shellcheck source=tools/audit/audit-range.sh
source "$SCRIPT_DIR/audit-range.sh"
audit_range_resolve || exit 9

# On stderr, because stdout is the patch.
if ! audit_range_summary >&2; then
    echo "refusing to write a patch: no commits were audited" >&2
    exit 9
fi

PATCH="$(mktemp)" || exit 9
trap 'rm -f "$PATCH"' EXIT
for member in "${AUDIT_RANGE_MEMBERS[@]}"; do
    if ! git -c log.showSignature=false -c color.ui=never log -1 --format="# $member %s" "${member#*..}" \
        || ! audit_range_member_diff "$member" "$@"; then
        echo "refusing to write a patch: could not read all of the audited range" >&2
        exit 9
    fi
done > "$PATCH"
cat "$PATCH"
