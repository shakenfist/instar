# shellcheck shell=bash
#
# Which of the audited files the info-output parity gate is for. Sourced by
# wave1.sh after it has resolved the range with audit-range.sh.
#
# It is a file of its own so that test-parity-scope.sh can run the pattern
# over names that git really printed. If the two ever stopped agreeing, on a
# leading ./ for example, nothing would match, and the gate would never run
# while wave 1 stayed green.

# Deliberately narrower than the risk, because the gate costs a second full
# build. PUSH-AUDIT.md says what is left to check by hand.
audit_scope_parity_filter() {
    grep -E '^(src/crates/(vhd|vhdx)/|tools/verify-info-output-parity\.sh$)' || true
}

# Deleted files count: removing part of a parser can change the output too.
# Fails if the range could not be read, which must not look like no match.
audit_scope_parity_names() {
    local names
    names=$(audit_range_diff --name-only) || return
    sort -u <<< "$names" | audit_scope_parity_filter
}
