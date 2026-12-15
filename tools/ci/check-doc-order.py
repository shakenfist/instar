#!/usr/bin/env python3
"""Check that every docs/ directory's order.yml lists exactly its pages.

shakenfist.com publishes only the pages an order.yml names, and a directory
without one drops out of the navigation, so a new page missing from the list
vanishes from the site with every other check green. This reports each
markdown page its directory's order.yml omits, each entry naming a
file that does not exist, each entry listed twice, and each directory that
holds markdown but has no order.yml, and exits 1 if there are any.

An entry is a line of the form "- name.md: Title", with optional leading
indentation (a subdirectory's order.yml may nest its list under `pages:`).
Reading it with a regular expression keeps the check free of a YAML
dependency.

Phase plans (PLAN-<name>-phase-NN-<slug>.md) are exempt from the omission
check: docs/plans/order.yml lists only master plans, and the phase files are
reached from each master plan's execution table.

Usage: tools/ci/check-doc-order.py [--root DIR]
"""

import argparse
import os
import re
import sys

DOCS = 'docs'
ORDER = 'order.yml'
PHASE_RE = re.compile(r'^PLAN-.+-phase-\d+-.+\.md$')
# Lines an order.yml may hold besides entries.
OTHER_RE = re.compile(r'^\s*(#.*|---|title:.*|pages:\s*)?$')
ENTRY_RE = re.compile(r'^\s*-\s+["\']?([^\s:#"\'][^:"\']*\.md)["\']?\s*:')


def entries(path):
    """Return ([(line number, file name)], [line number]) for an order.yml.

    The second list holds lines that are neither an entry nor one of the
    permitted structural lines, so a mistyped entry is reported where it is
    rather than as a page that is not listed.
    """
    found = []
    malformed = []
    with open(path, encoding='utf-8') as f:
        for number, line in enumerate(f, start=1):
            match = ENTRY_RE.match(line)
            if match:
                found.append((number, match.group(1).strip()))
            elif not OTHER_RE.match(line.rstrip('\n')):
                malformed.append((number, line.strip()))
    return found, malformed


def check(root):
    """Return a list of (path, line number, message) problems."""
    docs = os.path.join(root, DOCS)
    if not os.path.isdir(docs):
        return [(DOCS, 0, f'no {DOCS}/ directory under {root}')]
    problems = []
    for directory, _, files in sorted(os.walk(docs)):
        pages = sorted(name for name in files if name.endswith('.md'))
        rel = os.path.relpath(directory, root)
        order = os.path.join(directory, ORDER)
        if not os.path.isfile(order):
            if pages:
                problems.append((rel, 0, f'holds markdown but has no {ORDER}, '
                                 f'so it drops out of the navigation'))
            continue
        seen = {}
        where = os.path.join(rel, ORDER)
        listed, malformed = entries(order)
        for number, text in malformed:
            problems.append((where, number, f'not a recognised order.yml line: {text!r}'))
        for number, name in listed:
            if name in seen:
                problems.append((where, number, f'{name} is listed twice '
                                 f'(first at line {seen[name]})'))
                continue
            seen[name] = number
            if name not in pages:
                problems.append((where, number, f'{name} does not exist in '
                                 f'{rel}: remove its entry'))
        for name in pages:
            if name not in seen and not PHASE_RE.match(name):
                problems.append((os.path.join(rel, ORDER), 0,
                                 f'{name} is not listed: add an entry for it'))
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    default_root = os.path.dirname(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    parser.add_argument('--root', default=default_root,
                        help='repository root (default: this checkout)')
    args = parser.parse_args(argv)

    problems = check(args.root)
    for path, number, message in problems:
        where = f'{path}:{number}' if number else path
        print(f'{where}: {message}', file=sys.stderr)
    if problems:
        print(f'\n{len(problems)} docs order.yml problem(s).', file=sys.stderr)
        return 1
    print('Every docs/ order.yml lists exactly the pages beside it.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
