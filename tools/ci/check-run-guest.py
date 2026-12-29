#!/usr/bin/env python3
"""Assert every run loop enters the guest through run_guest.

An interrupted `KVM_RUN` is how the I/O thread reports a virtqueue it
could not read -- the one failure it cannot complete to the guest, which
would otherwise wait for it for ever. `run_guest` renders that recorded
failure in place of the bare `EINTR`. A loop that calls `vcpu.run()`
itself fails such a run with an unexplained `EINTR` instead, and the run
that produced it is the one nobody can diagnose (issue #932).

A loop that went back to `vcpu.run()` works until a virtqueue cannot be
read, so the integration tests, which do start guests, can pass over it.
This guard reads the source instead: it needs no KVM and no build, and it
names the line, exactly as `check-vcpu-cpuid.py` does for the sibling
rule about guest CPUID.

It reads every .rs file in the VMM crate, tests included, and checks:

  1. Every `.run()` on a vCPU -- a receiver whose name mentions one --
     is inside `run_guest`.
  2. A function that calls `create_vcpu` itself calls `run_guest`, at
     least once for each vCPU. This catches a loop that stopped calling
     run_guest however it names its vCPU, which the first rule cannot
     see. Another function's spare call does not make up for it.
  3. `run_guest` is defined exactly once in the crate, still enters the
     guest and still consults the I/O thread's recorded failure. Without
     the last it is a passthrough that satisfies the other rules while
     reporting nothing, which is the state they exist to prevent.
  4. There is at least one vCPU and one run loop, and each vCPU is
     created inside a function this guard can read. Otherwise the second
     rule checks nothing.

All are read from code rather than from text, so a commented-out call
does not count. vmm_source.py says how a call is matched to its function.
"""

import argparse
import re
import sys
from pathlib import Path

# python3 -I leaves the script's own directory off sys.path.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import vmm_source  # noqa: E402

PATTERNS = {
    'create_vcpu': re.compile(r'\bcreate_vcpu\s*\('),
    'run_guest': re.compile(r'(?<!\bfn )\brun_guest\s*\('),
    # A `.run()` whose receiver mentions a vCPU: `vcpu.run()`,
    # `self.vcpu_fd.run()`, `vcpus[0].run()`. A receiver that does not is
    # some other type's run method and not this rule's business.
    'vcpu_run': re.compile(r'\b(\w*vcpu\w*)(?:\s*\[[^\]]*\])?\s*\.\s*run\s*\(\s*\)',
                           re.IGNORECASE),
    'fatal_error': re.compile(r'\bfatal_error\s*\('),
}

REQUIRED = {
    'vcpu_run': 'no longer enters the guest, so whatever the run loops call '
                'it for, it is not this',
    'fatal_error': 'no longer consults the I/O thread\'s recorded failure, so '
                   'an interrupted KVM_RUN reaches the run loop as a bare '
                   'EINTR again',
}


def check_entries(file):
    """Return complaints about a vCPU entered outside run_guest."""
    return [
        f'{file.path}:{call.line}: this run loop enters the guest through '
        f'{call.text} rather than run_guest, so a virtqueue the host cannot '
        f'read fails the run with an unexplained EINTR'
        for call in file.calls
        if call.kind == 'vcpu_run'
        and (call.function is None or call.function.name != 'run_guest')]


def check_vcpus(file):
    """Return complaints about functions that create a vCPU and do not run it.

    Assumes one run loop per vCPU. A function that legitimately retries
    create_vcpu, or runs two vCPUs from one loop, trips this and the guard
    needs amending; adding a run_guest call to quieten it defeats it. So
    does a test that drives a vCPU directly: the guard reads tests too.
    """
    created = {}
    for call in file.calls:
        if call.kind == 'create_vcpu':
            created.setdefault(call.function, []).append(call)

    problems = []
    for function, vcpus in created.items():
        if function is None:
            problems.extend(
                f'{file.path}:{vcpu.line}: this vCPU is created outside any '
                f'function this guard can read, so it cannot tell how the '
                f'guest is entered' for vcpu in vcpus)
            continue
        if function.last is None:
            problems.extend(
                f'{file.path}:{vcpu.line}: {function.name} has no closing '
                f'brace at the indentation of its `fn`, so this guard cannot '
                f'tell how it enters the guest' for vcpu in vcpus)
            continue
        loops = sum(1 for call in file.calls
                    if call.kind == 'run_guest' and call.function == function)
        if loops < len(vcpus):
            problems.append(
                f'{file.path}:{vcpus[0].line}: {function.name} creates '
                f'{len(vcpus)} vCPU(s) but makes {loops} run_guest call(s), so '
                f'it enters the guest some other way')
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', default='src/vmm/src',
                        help='the VMM source to read, a directory or one file '
                             '(default: %(default)s)')
    args = parser.parse_args()

    files = vmm_source.read_crate(args.source, PATTERNS)
    problems = vmm_source.check_helper(files, 'run_guest', REQUIRED)
    for file in files:
        problems.extend(check_entries(file) + check_vcpus(file))

    kinds = [call.kind for file in files for call in file.calls]
    loops = kinds.count('run_guest')
    if loops == 0:
        problems.append(
            'no run loop calls run_guest, so either the loops have left this source '
            'or the call pattern no longer matches them; point --source at where they went')
    if 'create_vcpu' not in kinds:
        problems.append('no vCPU is created here, so either the calls have left this '
                        'source or the pattern no longer matches them')

    if problems:
        print(f'{args.source}: the guest is entered outside run_guest, or '
              f'run_guest no longer reports what it is there to report:',
              file=sys.stderr)
        for problem in problems:
            print(f'  {problem}', file=sys.stderr)
        return 1

    print(f'{args.source}: all {loops} run loop(s) enter the guest through '
          f'run_guest, which still reports the I/O thread\'s failures')
    return 0


if __name__ == '__main__':
    sys.exit(main())
