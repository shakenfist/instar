#!/usr/bin/env python3
"""Assert every run loop enters the guest through run_guest.

An interrupted `KVM_RUN` is how the I/O thread reports a virtqueue it
could not read -- the one failure it cannot complete to the guest, which
would otherwise wait for it for ever. `run_guest` renders that recorded
failure in place of the bare `EINTR`. A loop that calls `vcpu.run()`
itself fails such a run with an unexplained `EINTR` instead, and the run
that produced it is the one nobody can diagnose (issue #932).

AGENTS.md has recorded the rule since the fix landed, and nothing
enforced it. No pull-request job starts a guest, so a loop that went
back to `vcpu.run()` would pass every check this repository runs and
only show up as a hang in someone's hands. This guard reads the source
instead: it needs no /dev/kvm, so it runs on a lightweight runner beside
the other CI tooling guards, exactly as `check-vcpu-cpuid.py` does for
the sibling rule about guest CPUID.

Three properties are checked:

  1. Every `.run()` on a vCPU -- a receiver whose name mentions one --
     is inside `run_guest`. The run loops are the callers, so each one
     reaching the guest any other way is reported by line.
  2. `run_guest` itself still enters the guest and still consults the
     I/O thread's recorded failure. Without the second it is a
     passthrough that satisfies property 1 while reporting nothing,
     which is the state this rule exists to prevent.
  3. At least as many `run_guest(` calls as `create_vcpu(` calls, so a
     loop that stopped calling run_guest is caught however it names its
     vCPU, which property 1 cannot see.

All are read from code rather than from text: a commented-out call does
not count, and property 2 looks only inside the function's own braces,
so a `fatal_error` mention in a neighbour cannot vouch for a helper that
no longer makes the call.
"""

import argparse
import re
import sys

# A `.run()` whose receiver mentions a vCPU: `vcpu.run()`,
# `self.vcpu_fd.run()`, `vcpus[0].run()`. A receiver that does not is
# some other type's run method and not this rule's business.
VCPU_RUN = re.compile(r'\b(\w*vcpu\w*)(?:\s*\[[^\]]*\])?\s*\.\s*run\s*\(\s*\)',
                      re.IGNORECASE)
HELPER_DEF = re.compile(r'^\s*(?:pub(?:\([^)]*\))?\s+)?fn run_guest\b')
HELPER_CALL = re.compile(r'\brun_guest\s*\(')
CREATE_VCPU = re.compile(r'\bcreate_vcpu\s*\(')
FATAL_ERROR = re.compile(r'\bfatal_error\s*\(')
LINE_COMMENT = re.compile(r'//.*$')


def code(line):
    """Return the line with any trailing line comment removed.

    Naive on purpose, as in check-vcpu-cpuid.py: it would also truncate
    a string literal containing '//', which none of the lines these
    patterns match contain. What it buys is that commenting a call out
    -- the likeliest way the call is lost while someone is debugging --
    stops counting as a call.
    """
    return LINE_COMMENT.sub('', line)


def helper_span(lines):
    """Return (first, last) line indices of run_guest's own body.

    rustfmt closes a function with a `}` at the same indentation as the
    `fn` that opened it, so that brace ends the body. Returns None when
    run_guest is not defined, and (index, None) when it has no closing
    brace at its own indentation -- source this guard cannot read.
    """
    for index, line in enumerate(lines):
        if not HELPER_DEF.match(line):
            continue
        indent = line[:len(line) - len(line.lstrip())]
        for offset in range(index + 1, len(lines)):
            if lines[offset] == f'{indent}}}':
                return (index, offset)
        return (index, None)
    return None


def check_helper(lines, span):
    """Return complaints about run_guest no longer doing its job."""
    if span is None:
        return ['run_guest is not defined, so no run loop can be entering '
                'the guest through it']
    first, last = span
    if last is None:
        return [f'line {first + 1}: run_guest has no closing brace at its own '
                f'indentation, so this guard cannot tell what its body does']

    body = '\n'.join(code(line) for line in lines[first:last + 1])
    problems = []
    if not VCPU_RUN.search(body):
        problems.append(
            f'line {first + 1}: run_guest no longer enters the guest, so '
            f'whatever the run loops call it for, it is not this')
    if not FATAL_ERROR.search(body):
        problems.append(
            f'line {first + 1}: run_guest no longer consults the I/O '
            f'thread\'s recorded failure, so an interrupted KVM_RUN reaches '
            f'the run loop as a bare EINTR again')
    return problems


def check_call_sites(lines, span):
    """Return complaints about a vCPU entered outside run_guest."""
    inside = range(span[0], span[1] + 1) if span and span[1] is not None else []
    problems = []
    for index, line in enumerate(lines):
        if index in inside:
            continue
        match = VCPU_RUN.search(code(line))
        if match is None:
            continue
        problems.append(
            f'line {index + 1}: this run loop enters the guest through '
            f'{match.group(0)} rather than run_guest, so a virtqueue the '
            f'host cannot read fails the run with an unexplained EINTR')
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', default='src/vmm/src/main.rs',
                        help='the VMM source to read (default: %(default)s)')
    args = parser.parse_args()

    with open(args.source, encoding='utf-8') as source:
        lines = source.read().splitlines()

    span = helper_span(lines)
    problems = check_helper(lines, span) + check_call_sites(lines, span)
    # The definition line carries the lifetime parameter between the
    # name and the parenthesis, so it is not a call; counting it out by
    # subtracting one would be wrong if that ever changed.
    loops = sum(1 for line in lines
                if HELPER_CALL.search(code(line))
                and not HELPER_DEF.match(line))

    if loops == 0:
        problems.append(
            'no run loop calls run_guest, so either the loops have left this file '
            'or the call pattern no longer matches them; point --source at where they went')

    # Assumes one vCPU, hence one run loop, per operation. An operation that
    # legitimately creates more, or retries create_vcpu, trips this and the
    # guard needs amending; adding a run_guest call to quieten it defeats it.
    vcpus = sum(1 for line in lines if CREATE_VCPU.search(code(line)))
    if 0 < loops < vcpus:
        problems.append(
            f'{vcpus} vCPUs are created but only {loops} run_guest call(s) '
            f'exist, so a run loop enters the guest some other way')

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
