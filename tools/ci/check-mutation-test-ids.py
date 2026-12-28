#!/usr/bin/env python3
"""Check that every integration test a mutation harness names exists.

A mutation harness breaks one behaviour and requires a named test to
fail. When the name matches no test, unittest fails to load it, which a
harness can score as the mutant being caught, so a renamed or moved test
leaves a case that proves nothing. --check-patterns does not look at
test names, and a full run is too slow for a pull request.

Each harness is run with --list rather than its shell being parsed,
because most targets are assembled from variables. The harnesses are
tools/mutate-differencing.sh and every *.sh in tools/mutate/ except the
libraries named in LIBRARIES. The format is a line for each target:

    CASE-NAME  integration  test_module.TestClass.test_name
    CASE-NAME  rust         package :: filter
    CASE-NAME  check        tools/ci/some-script.py

and then a last line "N cases". Only integration targets are looked up:
the others name nothing that `stestr list` knows about. A target may be
a whole test id, with or without its scenario suffix, or a module or
class whose tests all run. A package is not one: `python3 -m unittest`
loads only its empty `__init__.py`, runs nothing and exits non-zero,
which looks like a caught mutant.

These fail too, because each would let the check pass having checked
less than it seems to: a harness with no --list, a line that is none of
the above, a count that disagrees with the lines, and no integration
target anywhere.

Usage: tools/ci/check-mutation-test-ids.py --test-ids FILE [--root DIR]

FILE holds the output of an unfiltered `stestr list`.
"""

import argparse
import importlib.util
import os
import re
import subprocess
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
# `python3 -I` leaves this directory off sys.path, and the file name has
# hyphens in it, so load by path.
_spec = importlib.util.spec_from_file_location(
    'check_test_partition', os.path.join(_HERE, 'check-test-partition.py'))
_partition = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_partition)

DIFFERENCING = 'tools/mutate-differencing.sh'
MUTATE_DIR = 'tools/mutate'
LIBRARIES = ('backups.sh',)

LIST_TIMEOUT = 60

# An option in a `case` statement, which is how every harness reads one.
LIST_OPTION_RE = re.compile(r'^[^#\n]*--list\)', re.MULTILINE)
TARGET_RE = re.compile(r'^(?P<case>\S+) +(?:integration (?P<test>\S+)|rust \S+ :: \S.*|check \S+)$')
COUNT_RE = re.compile(r'^(\d+) cases$')


class ListError(Exception):
    """A harness did not give a list that can be trusted."""


def find_harnesses(root):
    """Return the harnesses' paths relative to root."""
    names = sorted(os.listdir(os.path.join(root, MUTATE_DIR)))
    return [DIFFERENCING] + [
        f'{MUTATE_DIR}/{name}' for name in names if name.endswith('.sh') and name not in LIBRARIES]


def parse_list(text):
    """Return (number of cases, [(case, integration target)])."""
    lines = text.splitlines()
    count = COUNT_RE.match(lines[-1]) if lines else None
    if not count:
        raise ListError('its --list does not end with a line "N cases"')
    cases = set()
    targets = []
    for line in lines[:-1]:
        match = TARGET_RE.match(line)
        if not match:
            raise ListError(f'its --list printed a line this check cannot read: {line!r}')
        cases.add(match['case'])
        if match['test']:
            targets.append((match['case'], match['test']))
    if len(cases) != int(count[1]):
        raise ListError(f'its --list named {len(cases)} cases but counted {count[1]}')
    return len(cases), targets


def list_harness(root, harness):
    """Run a harness with --list and return what parse_list makes of it."""
    path = os.path.join(root, harness)
    try:
        with open(path, encoding='utf-8') as f:
            source = f.read()
    except FileNotFoundError:
        raise ListError('it does not exist') from None
    # Looked for before running anything: a harness that ignored the
    # option would start mutating source.
    if not LIST_OPTION_RE.search(source):
        raise ListError(f'it has no --list option. Add one, or name the file in LIBRARIES in {__file__} '
                        'if it is only ever sourced')
    try:
        result = subprocess.run([path, '--list'], cwd=root, capture_output=True, text=True,
                                timeout=LIST_TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        raise ListError(f'its --list did not finish in {LIST_TIMEOUT} seconds') from None
    except OSError as exc:
        raise ListError(f'it could not be run: {exc}') from None
    if result.returncode != 0:
        raise ListError(f'its --list exited {result.returncode}: {result.stderr.strip()}')
    return parse_list(result.stdout)


def known_targets(test_ids):
    """Return every name that runs a test: the ids, and their classes and modules."""
    known = set(test_ids)
    for test_id in test_ids:
        # A scenario suffix can hold dots, so it goes before the split.
        parts = re.split(r'[(\[]', test_id, maxsplit=1)[0].split('.')
        known.update('.'.join(parts[:length]) for length in range(len(parts) - 2, len(parts) + 1))
    return known


def check(root, test_ids):
    """Return (problems, summary lines)."""
    known = known_targets(test_ids)
    problems = []
    summary = []
    seen = set()
    for harness in find_harnesses(root):
        try:
            cases, targets = list_harness(root, harness)
        except ListError as exc:
            problems.append(f'{harness}: {exc}')
            continue
        seen.update(target for _case, target in targets)
        summary.append(f'  - {harness}: {cases} cases, {len({target for _case, target in targets})} '
                       'distinct integration targets')
        for case, target in targets:
            if target not in known:
                problems.append(f'{harness}: case {case} names {target}, which runs no test. Update the '
                                'case to the id the test has now, or drop the case if the test is gone')
    if not seen:
        problems.append('no harness listed an integration target, so nothing was checked. The --list format '
                        f'probably changed; update {os.path.basename(__file__)} to match')
    summary.append(f'  {len(seen)} distinct integration targets in all')
    return problems, summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--test-ids', required=True, metavar='FILE',
                        help='output of an unfiltered `stestr list`')
    parser.add_argument('--root', default=os.path.dirname(os.path.dirname(_HERE)),
                        help='repository root (default: this checkout)')
    args = parser.parse_args(argv)

    with open(args.test_ids, encoding='utf-8') as f:
        test_ids = _partition.read_test_ids(f)
    if not test_ids:
        print(f'ERROR: no test ids in {args.test_ids} -- did `stestr list` run?', file=sys.stderr)
        return 2

    problems, summary = check(args.root, test_ids)
    print('=== Mutation harness test id check ===')
    for line in summary:
        print(line)
    if problems:
        print()
        print(f'FAIL: {len(problems)} problem(s) with the tests the mutation harnesses name:')
        for problem in problems:
            print(f'  {problem}.')
        return 1
    print('PASS: every integration test a mutation harness names exists.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
