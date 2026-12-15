#!/usr/bin/env python3
"""Check that the documented list of test modules matches tests/.

docs/testing/harness.md's "Test modules" section names every
`tests/test_*.py` module, one bullet each. A hand-kept list that looks
complete is read as complete, so a module missing from it is taken to
be missing from the suite (issue 933): this reports each module the list
omits, each entry naming a module that does not exist, and each entry
listed twice, and exits 1 if there are any.

Only the top level of tests/ is scanned: the harness runs the modules
there, and tests/helpers/ holds support code that is not a test module.

A bullet counts when it starts a line inside the section as
"- `tests/test_<name>.py`". Other bullets, such as the supporting files
after the list, are ignored.

Usage: tools/ci/check-test-modules.py [--root DIR]
"""

import argparse
import os
import re
import sys

DOC = 'docs/testing/harness.md'
SECTION = '## Test modules'
TESTS_DIR = 'tests'
MODULE_RE = re.compile(r'^test_\w+\.py$')
BULLET_RE = re.compile(r'^- `tests/(test_\w+\.py)`')
FENCE_RE = re.compile(r'^ {0,3}(`{3,}|~{3,})')


def documented(root):
    """Return [(line number, module)] for the bullets in the section, or None."""
    path = os.path.join(root, DOC)
    if not os.path.isfile(path):
        return None
    found = []
    inside = False
    seen_section = False
    fence = None
    with open(path, encoding='utf-8') as f:
        for number, line in enumerate(f, start=1):
            line = line.rstrip('\n')
            match = FENCE_RE.match(line)
            if fence is None and match:
                fence = match.group(1)
                continue
            if fence is not None:
                # Only a bare run of the opener's character, at least as long
                # as the opener, closes it; anything else is content.
                if (match and len(match.group(1)) >= len(fence)
                        and not line.strip().strip(fence[0])):
                    fence = None
                continue
            if line.startswith('#'):
                inside = line.strip() == SECTION
                seen_section = seen_section or inside
                continue
            if inside:
                match = BULLET_RE.match(line)
                if match:
                    found.append((number, match.group(1)))
    return found if seen_section else None


def on_disk(root):
    """Return the test modules in tests/, or None if there is no tests/."""
    path = os.path.join(root, TESTS_DIR)
    if not os.path.isdir(path):
        return None
    return sorted(name for name in os.listdir(path) if MODULE_RE.match(name))


def check(root):
    """Return a list of (line number, message) problems."""
    listed = documented(root)
    if listed is None:
        return [(0, f'no "{SECTION}" section found')]
    problems = []
    seen = {}
    for number, module in listed:
        if module in seen:
            problems.append((number, f'tests/{module} is listed twice '
                             f'(first at line {seen[module]})'))
        else:
            seen[module] = number
    actual = on_disk(root)
    if actual is None:
        return [(0, f'no {TESTS_DIR}/ directory under {root}')]
    for number, module in listed:
        if module not in actual and seen.get(module) == number:
            problems.append((number, f'tests/{module} does not exist: '
                             f'remove its entry'))
    for module in actual:
        if module not in seen:
            problems.append((0, f'tests/{module} is not listed: add a line '
                             f'for it to "{SECTION}"'))
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    default_root = os.path.dirname(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    parser.add_argument('--root', default=default_root,
                        help='repository root (default: this checkout)')
    args = parser.parse_args(argv)

    problems = check(args.root)
    for number, message in problems:
        where = f'{DOC}:{number}' if number else DOC
        print(f'{where}: {message}', file=sys.stderr)
    if problems:
        print(f'\n{len(problems)} test module list problem(s).', file=sys.stderr)
        return 1
    print(f'{DOC} lists every tests/test_*.py module.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
