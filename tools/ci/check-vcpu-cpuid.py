#!/usr/bin/env python3
"""Assert every vCPU is given a guest CPUID before its control registers.

A freshly created KVM vCPU has an empty guest CPUID, which advertises no
long mode. Since Linux 6.12.112 the kernel validates EFER against the
guest's capabilities when userspace calls KVM_SET_SREGS, so the
EFER.LME|EFER.LMA that setup_sregs writes is refused with EINVAL unless
KVM_SET_CPUID2 has already run on that vCPU. Every instar operation
starts a guest, so missing it breaks all of them at once, and the only
symptom is `Error: Error(22)`.

The VMM creates a vCPU in every operation's setup path, so the risk is
not the call sites that exist today but the next one, that forgets. The
integration tests would find it, after a build, on a host with /dev/kvm
and only if they run that operation on such a kernel, and would say no
more than the error above. This guard reads the source instead: it needs
no KVM and no build, and it names the line.

It reads every .rs file in the VMM crate, tests included, and checks:

  1. A function that calls `create_vcpu` itself calls `setup_cpuid` and
     then `set_sregs` on it, before creating another. Another function's
     call does not count, wherever it is.
  2. `setup_cpuid` is defined exactly once in the crate, and calls
     `set_cpuid2`, so the helper cannot be hollowed out into something
     that satisfies the first rule while setting nothing.
  3. There is at least one vCPU, and each is created inside a function
     this guard can read. Otherwise the first rule checks nothing.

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
    'setup_cpuid': re.compile(r'(?<!\bfn )\bsetup_cpuid\s*\('),
    'set_sregs': re.compile(r'\bset_sregs\s*\('),
    'set_cpuid2': re.compile(r'\.\s*set_cpuid2\s*\('),
}

REQUIRED = {
    'set_cpuid2': 'no longer calls set_cpuid2, so its callers are satisfied '
                  'by a helper that sets nothing',
}


def check_vcpu(file, vcpu):
    """Return what is wrong with one create_vcpu call, or None.

    A test that legitimately creates a vCPU without a CPUID means amending
    this guard, not adding a setup_cpuid call to quieten it.
    """
    if vcpu.function is None:
        return ('this vCPU is created outside any function this guard can '
                'read, so it cannot tell whether it is given a CPUID')
    if vcpu.function.last is None:
        return (f'{vcpu.function.name} has no closing brace at the '
                f'indentation of its `fn`, so this guard cannot tell whether '
                f'it gives this vCPU a CPUID')

    following = []
    for call in file.calls:
        if call.function != vcpu.function or call.offset <= vcpu.offset:
            continue
        if call.kind == 'create_vcpu':
            break
        following.append(call.kind)

    if 'set_sregs' not in following:
        prepared = 'setup_cpuid' in following
    else:
        prepared = 'setup_cpuid' in following[:following.index('set_sregs')]
    if not prepared:
        return (f'{vcpu.function.name} takes this vCPU to set_sregs without a '
                f'setup_cpuid call, so KVM_SET_SREGS will fail with EINVAL on '
                f'Linux 6.12.112 and newer')
    if 'set_sregs' not in following:
        return (f'{vcpu.function.name} does not call set_sregs on this vCPU '
                f'itself, so this guard cannot tell whether setup_cpuid ran '
                f'first')
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', default='src/vmm/src',
                        help='the VMM source to read, a directory or one file '
                             '(default: %(default)s)')
    args = parser.parse_args()

    files = vmm_source.read_crate(args.source, PATTERNS)
    problems = vmm_source.check_helper(files, 'setup_cpuid', REQUIRED)
    vcpus = 0
    for file in files:
        for call in file.calls:
            if call.kind != 'create_vcpu':
                continue
            vcpus += 1
            problem = check_vcpu(file, call)
            if problem:
                problems.append(f'{file.path}:{call.line}: {problem}')

    if vcpus == 0:
        problems.append('no vCPU is created here, so either the calls have left this '
                        'source or the pattern no longer matches them')

    if problems:
        print(f'{args.source}: guest CPUID setup is missing or incomplete:',
              file=sys.stderr)
        for problem in problems:
            print(f'  {problem}', file=sys.stderr)
        return 1

    print(f'{args.source}: all {vcpus} vCPU(s) are given a guest CPUID '
          f'before their control registers')
    return 0


if __name__ == '__main__':
    sys.exit(main())
