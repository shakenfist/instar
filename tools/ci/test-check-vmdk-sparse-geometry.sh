#!/usr/bin/env bash
#
# Tests for tools/ci/check-vmdk-sparse-geometry.py.
#
# The guard passes on the tree as committed, so a guard that checked nothing
# would look exactly like agreeing literals. These cases are what show it can
# fail: each points --source at a copy of the Rust file, or --pin at a copy of
# the pin, with one deliberate change.
#
# The three failures worth keeping honest are a literal that disagrees with
# the pin, a pinned geometry no literal asserts any more, and a pin whose own
# header fields no longer match the layout derived from its capacity and
# grain. The first two are what the guard exists for; the third is what stops
# it comparing the Rust literals against a derivation qemu has stopped
# agreeing with.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CHECK="${REPO_ROOT}/tools/ci/check-vmdk-sparse-geometry.py"
SOURCE="${REPO_ROOT}/src/crates/vmdk/src/geometry/tests.rs"
PIN="${REPO_ROOT}/tests/golden/qemu-create-pins.json"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

# Failures are recorded in a file rather than a variable, because `mutate`
# below is called inside a command substitution and a subshell's assignment
# never reaches the parent: a shell variable counted there is incremented in
# the subshell, discarded with it, and the script says all cases passed
# having printed a FAIL line. A file survives any depth of subshell, so the
# verdict is a function of every `fail` that ran rather than of where it ran.
FAILURE_LOG="${WORK}/failures"
: > "${FAILURE_LOG}"

start() { echo "--- $1"; }
ok() { echo "    ok: $1"; }
fail() { echo "    FAIL: $1" >&2; echo "$1" >> "${FAILURE_LOG}"; }

# mutate NAME FILE SUFFIX SED_EXPR -- a copy of FILE with SED_EXPR applied.
# Fails when the expression changed nothing, which would otherwise make the
# case below pass against an unmutated file. The caller skips that case, so
# the recorded failure is the only thing left saying the case did not run.
mutate() {
    local out="${WORK}/$1.$3"
    sed "$4" "$2" > "${out}"
    if cmp -s "$2" "${out}"; then
        fail "$1: the mutation changed nothing; the pattern no longer matches the file"
        return 1
    fi
    echo "${out}"
}

# expect NAME WANTED_RC NEEDLE -- runs the guard with the remaining arguments.
expect() {
    local name="$1" wanted="$2" needle="$3"; shift 3
    local rc=0
    python3 -I "${CHECK}" "$@" > "${WORK}/out" 2> "${WORK}/err" || rc=$?
    if [ "${rc}" -ne "${wanted}" ]; then
        fail "${name}: expected exit ${wanted}, got ${rc}; stderr: $(head -c 300 "${WORK}/err")"
        return
    fi
    if [ -n "${needle}" ] && ! grep -q -- "${needle}" "${WORK}/out" "${WORK}/err"; then
        fail "${name}: output does not mention '${needle}'"
        return
    fi
    ok "${name}"
}

start 'the tree as committed passes'
expect 'clean' 0 'distinct geometries'

start 'a literal that disagrees with the pin is caught'
if MUT="$(mutate offset "${SOURCE}" rs 's/gd_offset_sectors: 278,/gd_offset_sectors: 279,/')"; then
    expect 'primary directory offset drift' 1 'disagrees with the pinned geometry' --source "${MUT}"
fi
if MUT="$(mutate overhead "${SOURCE}" rs 's/overhead_sectors: 640,/overhead_sectors: 768,/')"; then
    expect 'overhead drift' 1 'the pin says 640' --source "${MUT}"
fi
if MUT="$(mutate tables "${SOURCE}" rs 's/grain_table_count: 64,/grain_table_count: 63,/')"; then
    expect 'table count drift' 1 'disagrees with the pinned geometry' --source "${MUT}"
fi

start 'a pinned geometry no literal asserts any more is caught'
if MUT="$(mutate recapacity "${SOURCE}" rs 's/capacity_sectors: 2048,/capacity_sectors: 2049,/')"; then
    expect 'the 1 MiB geometry goes unasserted' 1 'no Rust literal' --source "${MUT}"
fi

# The case above rewrites every literal of that geometry at once, so what it
# proves is that an unasserted pinned geometry is caught. One literal of three
# drifting is the narrower path: the geometry is still asserted by the other
# two, so nothing above fires and the drifted literal silently joins the
# instar-only set the pin cannot check. Only the stated literal counts see it.
start 'one literal of a geometry drifting off the pin is caught'
# Both stated counts move, and each is asserted on its own: one literal left
# the checked set and one joined the unchecked set, and either count alone
# would catch this drift while leaving the other free to go wrong unnoticed.
if MUT="$(mutate keydrift "${SOURCE}" rs '0,/capacity_sectors: 2048,/s//capacity_sectors: 2049,/')"; then
    expect 'a single drifted literal, checked count' 1 'literals the pin covers, not' --source "${MUT}"
    expect 'a single drifted literal, unchecked count' 1 'the pin covers nothing of, not' \
        --source "${MUT}"
fi

start 'a literal that no longer says which geometry it is about is caught'
if MUT="$(mutate unkeyed "${SOURCE}" rs 's/^            capacity_sectors: /            capacity_sectrs: /')"; then
    expect 'a literal with no capacity' 1 'cannot be told' --source "${MUT}"
fi

# The literals carry comments, and the brace matcher that finds a literal's
# end must not count a comment's braces: one unbalanced brace in a comment
# would end the literal early, and a literal truncated before its grain size
# states no key and is reported as unkeyed rather than read. This case asserts
# the comment is blanked before the braces are counted, which is why the
# guard goes on passing with one in the first literal.
start 'a brace inside a comment in a literal does not end the literal'
if MUT="$(mutate braced "${SOURCE}" rs \
    '0,/capacity_sectors: 2048,/s||capacity_sectors: 2048, // a closing brace } in a comment|')"; then
    expect 'a comment holding a brace' 0 'distinct geometries' --source "${MUT}"
fi

start 'a pin that no longer matches the derived layout is caught'
if MUT="$(mutate pin "${PIN}" json 's/"overhead_sectors": 384/"overhead_sectors": 385/')"; then
    expect 'pinned overhead drift' 1 'qemu no longer writes the layout' --pin "${MUT}"
fi

start 'an absent Rust source exits 2'
expect 'missing source' 2 'the Rust source is absent' --source "${WORK}/nope.rs"

start 'an absent pin exits 2'
expect 'missing pin' 2 'the qemu pin cannot be read' --pin "${WORK}/nope.json"

echo ""
FAILURES="$(wc -l < "${FAILURE_LOG}")"
if [ "${FAILURES}" -eq 0 ]; then
    echo 'test-check-vmdk-sparse-geometry: all cases passed.'
else
    echo "test-check-vmdk-sparse-geometry: ${FAILURES} case(s) failed." >&2
    exit 1
fi
