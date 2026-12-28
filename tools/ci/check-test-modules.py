#!/usr/bin/env python3
"""Check that the documented list of test modules matches tests/.

docs/testing/harness.md's "Test modules" section names every
`tests/test_*.py` and `tests/test_*/test_*.py` module, one bullet each.
A hand-kept list that looks complete is read as complete, so a module
missing from it is taken to be missing from the suite (issue 933): this
reports each module the list omits, each entry naming a module that does
not exist, and each entry listed twice, and exits 1 if there are any.

A directory `tests/test_<name>/` with Python files in it is a package of
test modules, and a badly formed one loses or repeats its tests with
nothing failing, so these are reported too:

  - no `__init__.py`: stestr ignores the whole package;
  - code in `__init__.py`: a test class it imports runs twice;
  - a `tests/test_<name>.py` beside it: the two share a module name, so
    only one of them can be imported;
  - a file not named `test_*.py`: any tests in it are never discovered;
  - Python files in a subdirectory: one level is all this list and the
    CI selectors describe.

Other directories are not scanned: tests/helpers/ holds support code. A
test_* directory without Python files is ignored, because switching
branches leaves a `__pycache__` behind in one.

A bullet counts when it starts a line inside the section as
"- `tests/test_<name>.py`" or "- `tests/test_<name>/test_<part>.py`".
Other bullets, such as the supporting files after the list, are ignored.

Usage: tools/ci/check-test-modules.py [--root DIR]
"""

import argparse
import ast
import os
import re
import sys

DOC = 'docs/testing/harness.md'
SECTION = '## Test modules'
TESTS_DIR = 'tests'
MODULE_RE = re.compile(r'^test_\w+\.py$')
BULLET_RE = re.compile(r'^- `tests/((?:test_\w+/)?test_\w+\.py)`')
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


def holds_python(path):
    """Return whether there is a .py file anywhere under a directory."""
    return any(name.endswith('.py') for _, _, names in os.walk(path) for name in names)


def packages(root):
    """Return the names of the test packages in tests/."""
    tests = os.path.join(root, TESTS_DIR)
    return sorted(name for name in os.listdir(tests)
                  if name.startswith('test_')
                  and os.path.isdir(os.path.join(tests, name))
                  and holds_python(os.path.join(tests, name)))


def on_disk(root):
    """Return the test modules as paths relative to tests/, or None if there is no tests/."""
    tests = os.path.join(root, TESTS_DIR)
    if not os.path.isdir(tests):
        return None
    found = [name for name in os.listdir(tests) if MODULE_RE.match(name)]
    for package in packages(root):
        found.extend(f'{package}/{name}' for name in os.listdir(os.path.join(tests, package))
                     if MODULE_RE.match(name))
    return sorted(found)


def init_problem(path):
    """Return what is wrong with the content of an __init__.py, or None."""
    with open(path, 'rb') as f:
        source = f.read()
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError) as e:
        return f'does not parse ({e}): fix it, or leave the file empty'
    body = tree.body[1:] if ast.get_docstring(tree, clean=False) is not None else tree.body
    if body:
        return (f'holds code at line {body[0].lineno}, and a test class it imports would run twice: '
                f'leave only comments and a docstring, and put shared code in {TESTS_DIR}/helpers/')
    return None


def check_package(root, package):
    """Return a list of (path, message) problems with how a package is laid out."""
    where = f'{TESTS_DIR}/{package}'
    path = os.path.join(root, TESTS_DIR, package)
    problems = []
    if not os.path.isfile(os.path.join(path, '__init__.py')):
        problems.append((f'{where}/', 'has no __init__.py, so stestr ignores every test in it: '
                         'add an empty one'))
    else:
        message = init_problem(os.path.join(path, '__init__.py'))
        if message:
            problems.append((f'{where}/__init__.py', message))
    if os.path.isfile(f'{path}.py'):
        problems.append((f'{where}.py', f'has the same module name as the package {where}/, so only one '
                         f'of them can be imported: move any tests left in it into the package and '
                         f'delete it'))
    for name in sorted(os.listdir(path)):
        entry = os.path.join(path, name)
        if os.path.isdir(entry):
            if holds_python(entry):
                problems.append((f'{where}/{name}/', f'holds Python files inside a test package: move '
                                 f'test modules up into {where}/ and shared code to {TESTS_DIR}/helpers/'))
        elif name.endswith('.py') and name != '__init__.py' and not MODULE_RE.match(name):
            problems.append((f'{where}/{name}', f'is not named test_*.py, so tests in it are never '
                             f'discovered: rename it if it holds tests, or move it to '
                             f'{TESTS_DIR}/helpers/ if it is shared code'))
    return problems


def check_list(listed, actual):
    """Return a list of (line number, message) problems with the documented list."""
    problems = []
    seen = {}
    for number, module in listed:
        if module in seen:
            problems.append((number, f'tests/{module} is listed twice '
                             f'(first at line {seen[module]})'))
        else:
            seen[module] = number
    for number, module in listed:
        if module not in actual and seen.get(module) == number:
            problems.append((number, f'tests/{module} does not exist: '
                             f'remove its entry'))
    for module in actual:
        if module not in seen:
            problems.append((0, f'tests/{module} is not listed: add a line '
                             f'for it to "{SECTION}"'))
    return problems


def check(root):
    """Return a list of (location, message) problems."""
    actual = on_disk(root)
    if actual is None:
        return [(DOC, f'no {TESTS_DIR}/ directory under {root}')]
    problems = []
    for package in packages(root):
        problems.extend(check_package(root, package))
    listed = documented(root)
    if listed is None:
        problems.append((DOC, f'no "{SECTION}" section found: restore it, with a line for each test module'))
        return problems
    for number, message in check_list(listed, actual):
        problems.append((f'{DOC}:{number}' if number else DOC, message))
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    default_root = os.path.dirname(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    parser.add_argument('--root', default=default_root,
                        help='repository root (default: this checkout)')
    args = parser.parse_args(argv)

    problems = check(args.root)
    for where, message in problems:
        print(f'{where}: {message}', file=sys.stderr)
    if problems:
        print(f'\n{len(problems)} test module problem(s).', file=sys.stderr)
        return 1
    print(f'{DOC} lists every test module in {TESTS_DIR}/.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
