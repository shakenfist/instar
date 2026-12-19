#!/usr/bin/env bash
#
# Tests for tools/ci/check-run-guest.py.
#
# The guard's whole value is that it fails, so each property it claims to
# enforce is broken here on a copy of the real VMM source and the guard
# is required to notice. Reading the guard cannot distinguish "this
# holds" from "this cannot fail": only mutation can, and nothing else in
# the pull-request gate starts a guest to find out.
#
# Eight cases: the tree as it stands must pass, and each of seven ways
# the rule can be lost must be caught:
#   - a run loop going back to vcpu.run()
#   - that loop commenting the run_guest call out beside it
#   - run_guest no longer entering the guest
#   - run_guest no longer consulting the recorded failure
#   - the run loops leaving the file
#   - run_guest disappearing
#   - a loop whose vCPU is bound to a name the receiver pattern does
#     not recognise
# A mutation whose literal no longer matches the
# source is one reported failure, not an abort of the cases after it.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CHECK="${REPO_ROOT}/tools/ci/check-run-guest.py"
SOURCE="${REPO_ROOT}/src/vmm/src/main.rs"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

FAILURES=0

start() { echo "--- $1"; }
ok() { echo "    ok: $1"; }
fail() { echo "    FAIL: $1" >&2; FAILURES=$((FAILURES + 1)); }

# The tree as it stands.
start 'the current source passes'
if python3 -I "${CHECK}" --source "${SOURCE}" >/dev/null; then
    ok 'guard accepts the tree'
else
    fail 'guard rejects the tree it is supposed to describe'
fi

# One run loop goes back to entering the guest itself. Only the first of
# the seventeen is changed, so the guard has to report the one rather
# than merely notice that run_guest is called somewhere.
start 'one run loop entering the guest itself is caught'
if ! python3 -I - "${SOURCE}" "${WORK}/one-loop-direct.rs" <<'PYEOF'
import sys
src = open(sys.argv[1], encoding='utf-8').read()
needle = '        match run_guest(&mut vcpu, &io_thread)? {\n'
assert needle in src, 'the run loops no longer spell the call this way'
direct = '        match vcpu.run()? {\n'
open(sys.argv[2], 'w', encoding='utf-8').write(src.replace(needle, direct, 1))
PYEOF
then
    fail 'the mutation did not apply: its literal has drifted from the source'
else
    if OUTPUT="$(python3 -I "${CHECK}" --source "${WORK}/one-loop-direct.rs" 2>&1)"; then
        fail 'guard passed a run loop calling vcpu.run() itself'
    elif [ "$(printf '%s\n' "${OUTPUT}" | grep -c 'rather than run_guest')" = '1' ]; then
        ok 'guard caught the direct entry, and only it'
    else
        fail "guard rejected for other reasons: ${OUTPUT}"
    fi
fi

# The same, with the run_guest call left behind as a comment. A guard
# that matched text rather than code would see run_guest on the line and
# be satisfied.
start 'a commented-out run_guest beside a direct entry is caught'
if ! python3 -I - "${SOURCE}" "${WORK}/one-loop-commented.rs" <<'PYEOF'
import sys
src = open(sys.argv[1], encoding='utf-8').read()
needle = '        match run_guest(&mut vcpu, &io_thread)? {\n'
assert needle in src, 'the run loops no longer spell the call this way'
commented = ('        // match run_guest(&mut vcpu, &io_thread)? {\n'
             '        match vcpu.run()? {\n')
open(sys.argv[2], 'w', encoding='utf-8').write(src.replace(needle, commented, 1))
PYEOF
then
    fail 'the mutation did not apply: its literal has drifted from the source'
else
    if OUTPUT="$(python3 -I "${CHECK}" --source "${WORK}/one-loop-commented.rs" 2>&1)"; then
        fail 'guard counted a commented-out run_guest as the call'
    elif [ "$(printf '%s\n' "${OUTPUT}" | grep -c 'rather than run_guest')" = '1' ]; then
        ok 'guard read the code, not the comment'
    else
        fail "guard rejected for other reasons: ${OUTPUT}"
    fi
fi

# run_guest keeps its name and its callers and stops entering the guest.
start 'a run_guest that no longer enters the guest is caught'
if ! python3 -I - "${SOURCE}" "${WORK}/helper-no-entry.rs" <<'PYEOF'
import re
import sys
src = open(sys.argv[1], encoding='utf-8').read()
body = re.search(r'fn run_guest<.*?\n\}\n', src, re.S)
assert body, 'run_guest is not defined as expected'
hollow = (
    "fn run_guest<'vcpu>(\n"
    "    vcpu: &'vcpu mut VcpuFd,\n"
    '    io_thread: &Option<io_thread::IoThread>,\n'
    ") -> Result<VcpuExit<'vcpu>, Box<dyn std::error::Error>> {\n"
    '    if let Some(failure) = io_thread.as_ref().and_then(|t| t.fatal_error()) {\n'
    '        return Err(failure.into());\n'
    '    }\n'
    '    unreachable!()\n'
    '}\n'
)
open(sys.argv[2], 'w', encoding='utf-8').write(src.replace(body.group(0), hollow))
PYEOF
then
    fail 'the mutation did not apply: its literal has drifted from the source'
else
    if python3 -I "${CHECK}" --source "${WORK}/helper-no-entry.rs" >/dev/null 2>&1; then
        fail 'guard passed a run_guest that never enters the guest'
    else
        ok 'guard caught the helper that stopped entering the guest'
    fi
fi

# The mutation that defeats a guard which only counts call sites:
# run_guest still enters the guest and stops reporting what it was
# written to report, so every run loop is correct and every interrupted
# KVM_RUN is a bare EINTR again.
start 'a run_guest that no longer reports the recorded failure is caught'
if ! python3 -I - "${SOURCE}" "${WORK}/helper-no-report.rs" <<'PYEOF'
import re
import sys
src = open(sys.argv[1], encoding='utf-8').read()
body = re.search(r'fn run_guest<.*?\n\}\n', src, re.S)
assert body, 'run_guest is not defined as expected'
passthrough = (
    "fn run_guest<'vcpu>(\n"
    "    vcpu: &'vcpu mut VcpuFd,\n"
    '    io_thread: &Option<io_thread::IoThread>,\n'
    ") -> Result<VcpuExit<'vcpu>, Box<dyn std::error::Error>> {\n"
    '    let _ = io_thread;\n'
    '    Ok(vcpu.run()?)\n'
    '}\n'
)
open(sys.argv[2], 'w', encoding='utf-8').write(src.replace(body.group(0), passthrough))
PYEOF
then
    fail 'the mutation did not apply: its literal has drifted from the source'
else
    if python3 -I "${CHECK}" --source "${WORK}/helper-no-report.rs" >/dev/null 2>&1; then
        fail 'guard passed a run_guest that reports no recorded failure'
    else
        ok 'guard caught the passthrough'
    fi
fi

# The loops move to another file and run_guest stays: nothing is wrong
# in what is left, and nothing is being guarded either.
start 'a source with no run loops is caught'
if ! python3 -I - "${SOURCE}" "${WORK}/no-loops.rs" <<'PYEOF'
import re
import sys
src = open(sys.argv[1], encoding='utf-8').read()
open(sys.argv[2], 'w', encoding='utf-8').write(re.sub(r'run_guest\(', 'other_fn(', src))
PYEOF
then
    fail 'the mutation did not apply: its literal has drifted from the source'
else
    if python3 -I "${CHECK}" --source "${WORK}/no-loops.rs" >/dev/null 2>&1; then
        fail 'guard passed a source in which it found no run loops'
    else
        ok 'guard caught the absence of run loops'
    fi
fi

# run_guest is gone entirely, body and all. Dropping the signature line
# alone would leave the body's vcpu.run() outside every span, so the
# guard would reject it as a stray call site and the missing-definition
# path would never be reached.
start 'a missing run_guest definition is caught'
if ! python3 -I - "${SOURCE}" "${WORK}/helper-absent.rs" <<'PYEOF'
import re
import sys
src = open(sys.argv[1], encoding='utf-8').read()
body = re.search(r'fn run_guest<.*?\n\}\n', src, re.S)
assert body, 'run_guest is not defined as expected'
open(sys.argv[2], 'w', encoding='utf-8').write(src.replace(body.group(0), ''))
PYEOF
then
    fail 'the mutation did not apply: its literal has drifted from the source'
else
    if OUTPUT="$(python3 -I "${CHECK}" --source "${WORK}/helper-absent.rs" 2>&1)"; then
        fail 'guard passed a source with no run_guest at all'
    elif printf '%s\n' "${OUTPUT}" | grep -q 'run_guest is not defined'; then
        ok 'guard caught the missing helper, and said so'
    else
        fail "guard rejected for another reason: ${OUTPUT}"
    fi
fi

# A run loop whose vCPU has a name the receiver pattern does not match
# enters the guest unseen by property 1; the call-site count catches it.
start 'a run loop on a differently named vCPU is caught'
if ! python3 -I - "${SOURCE}" "${WORK}/renamed.rs" <<'PYEOF'
import sys
src = open(sys.argv[1], encoding='utf-8').read()
needle = '        match run_guest(&mut vcpu, &io_thread)? {\n'
assert needle in src, 'the run loops no longer spell the call this way'
open(sys.argv[2], 'w', encoding='utf-8').write(src.replace(needle, '        match fd.run()? {\n', 1))
PYEOF
then
    fail 'the mutation did not apply: its literal has drifted from the source'
else
    if OUTPUT="$(python3 -I "${CHECK}" --source "${WORK}/renamed.rs" 2>&1)"; then
        fail 'guard passed a run loop that enters the guest under another name'
    elif printf '%s\n' "${OUTPUT}" | grep -q 'enters the guest some other way'; then
        ok 'guard caught the unrecognised receiver'
    else
        fail "guard rejected for another reason: ${OUTPUT}"
    fi
fi

echo
if [ "${FAILURES}" -ne 0 ]; then
    echo "${FAILURES} test(s) failed" >&2
    exit 1
fi
echo 'all tests passed'
