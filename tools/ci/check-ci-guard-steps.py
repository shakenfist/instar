#!/usr/bin/env python3
"""Every guard step in the ci-tooling job runs whatever its predecessors did.

The ci-tooling job is a pile of independent guards, and GitHub Actions
stops a job at its first failing step. One drifted mutation literal
therefore left forty guards reported as `skipped` on #997, and each
round trip to a self-hosted runner revealed exactly one more failure.
The fix was to give every step after `id: setup` the condition

    if: ${{ !cancelled() && steps.setup.conclusion == 'success' }}

which makes each guard run on its own merits and still fails the job.

Forty copies of one line is a rule nothing enforces: a step added later
without it silently reinstates stop-at-first-failure for everything
after it -- the behaviour the condition exists to remove, reintroduced
by a change that looks like an addition. This is the enforcement. It is
a text scan rather than a YAML parse because the property is about that
literal line being present on each step, because the repository's CI
helpers carry no YAML dependency, and because an `if:` that differs by
a space is a difference worth reporting.

Usage: tools/ci/check-ci-guard-steps.py [WORKFLOW]
Exits 0 with a one-line summary naming how many steps were checked, 1
naming every step that is missing the condition, and 2 when the shape
it scans for is not there at all -- a renamed job, a renamed setup step
or a restructured file, each of which would otherwise read as "no
offending steps".
"""

import re
import sys
from pathlib import Path

#: The workflow and the job the rule applies to.
DEFAULT_WORKFLOW = Path('.github/workflows/functional-tests.yml')
JOB = 'ci-tooling'

#: The step whose conclusion the guards key off, by its `id:`.
SETUP_ID = 'setup'

#: The condition every guard after the setup step must carry, exactly.
GUARD = "if: ${{ !cancelled() && steps.setup.conclusion == 'success' }}"

#: Indentation, which is what tells a job from a step from a step's keys
#: in a GitHub Actions workflow.
JOB_INDENT = 2
STEPS_INDENT = 4
STEP_INDENT = 6

#: A step's own keys sit two further in, past the `- `. The condition is
#: only recognised at this indent, which is what keeps a line of a
#: `run: |` script from standing in for it: such a line is indented
#: deeper, and this check is a text scan, so without the test any line
#: of the step's text that read like the condition would satisfy it. A
#: step that echoes the condition into a file, or quotes it the way
#: docs/development.md does, is the plausible way that happens.
STEP_KEY_INDENT = STEP_INDENT + 2


class Shape(Exception):
    """The file does not have the shape this check scans for."""


def job_lines(lines, job):
    """The lines of `job`'s block, without the `<job>:` line itself."""
    start = None
    for i, line in enumerate(lines):
        if line == f'{" " * JOB_INDENT}{job}:':
            start = i + 1
            break
    if start is None:
        raise Shape(f'no job named {job!r} at {JOB_INDENT}-space indent')
    for i in range(start, len(lines)):
        stripped = lines[i].strip()
        if not stripped or stripped.startswith('#'):
            continue
        indent = len(lines[i]) - len(lines[i].lstrip())
        if indent <= JOB_INDENT:
            return lines[start:i]
    return lines[start:]


def steps(block):
    """The job block's steps, as (name, [lines]) pairs in file order.

    A step is a `- ` item at `STEP_INDENT`, and the comment lines
    immediately above it belong to it -- which is how the file reads,
    since a comment block in this workflow introduces the step under it
    rather than trailing the one above.

    Bounding a step from its own `- ` marker to the next would do the
    opposite, handing each comment block to the step before it. That is
    worth getting right rather than documenting away: this is a text
    scan, so every line attributed to a step is a line that can answer
    for it.
    """
    for i, line in enumerate(block):
        if line == f'{" " * STEPS_INDENT}steps:':
            start = i + 1
            break
    else:
        raise Shape(f'the {JOB!r} job has no steps: block')

    marker = f'{" " * STEP_INDENT}- '
    bounds = [i for i in range(start, len(block)) if block[i].startswith(marker)]
    if not bounds:
        raise Shape(f'the {JOB!r} job lists no steps')

    def with_leading_comments(marker_at, floor):
        """`marker_at`, moved back over the comment block introducing it."""
        at = marker_at
        while at > floor:
            above = block[at - 1].strip()
            if above.startswith('#') or not above:
                at -= 1
            else:
                break
        return at

    starts = []
    floor = start
    for marker_at in bounds:
        begin = with_leading_comments(marker_at, floor)
        starts.append(begin)
        floor = marker_at
    starts.append(len(block))

    found = []
    for begin, end in zip(starts, starts[1:]):
        lines = block[begin:end]
        name = next((line.split('name:', 1)[1].strip()
                     for line in lines if line.strip().startswith(('- name:', 'name:'))),
                    '<unnamed>')
        found.append((name, lines))
    return found


def carries_guard(lines):
    """Whether the step's own `if:` key is the guard condition, exactly.

    Only a line at `STEP_KEY_INDENT` can answer. Any line of the step's
    text would otherwise do it -- the body of a `run: |` script that
    quotes the condition, most plausibly -- and a step that talks about
    the condition is not a step that carries it.
    """
    return any(len(line) - len(line.lstrip()) == STEP_KEY_INDENT and line.strip() == GUARD
               for line in lines)


def does_work(lines):
    """Whether a step actually runs something, and so can fail the job."""
    return any(line.strip().startswith(('run:', '- run:', 'uses:', '- uses:'))
               for line in lines)


def main(argv):
    path = Path(argv[1]) if len(argv) > 1 else DEFAULT_WORKFLOW
    try:
        lines = path.read_text().split('\n')
    except OSError as e:
        print(f'ERROR: cannot read {path}: {e}', file=sys.stderr)
        return 2

    try:
        found = steps(job_lines(lines, JOB))
    except Shape as e:
        print(f'ERROR: {path}: {e}.', file=sys.stderr)
        print('This check guards the ci-tooling job\'s guard steps; it cannot report', file=sys.stderr)
        print('them clean when it cannot find them. Update the check with the file.', file=sys.stderr)
        return 2

    after_setup = False
    checked = 0
    missing = []
    for name, step in found:
        if after_setup and does_work(step):
            checked += 1
            if not carries_guard(step):
                missing.append(name)
        if any(re.fullmatch(rf'\s*-?\s*id:\s*{SETUP_ID}', line) for line in step):
            after_setup = True

    if not after_setup:
        print(f'ERROR: {path}: no step with `id: {SETUP_ID}` in the {JOB!r} job.', file=sys.stderr)
        return 2
    if not checked:
        print(f'ERROR: {path}: no steps after `id: {SETUP_ID}` in the {JOB!r} job.', file=sys.stderr)
        return 2

    if missing:
        for name in missing:
            print(f'ERROR: {JOB} step "{name}" is missing the guard condition.', file=sys.stderr)
        print('', file=sys.stderr)
        print('Every step after `id: setup` must carry, exactly:', file=sys.stderr)
        print(f'    {GUARD}', file=sys.stderr)
        print('Without it the job stops at the first failing guard and reports every', file=sys.stderr)
        print('later one as skipped, so one failure hides the rest. See the comment', file=sys.stderr)
        print('above the first guard step and "CI tooling guards" in docs/development.md.', file=sys.stderr)
        return 1

    print(f'check-ci-guard-steps: all {checked} guard steps in {JOB} carry the condition.')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
