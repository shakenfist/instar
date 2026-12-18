#!/usr/bin/env python3
"""Fail when the documented set of write-lock sites is not the code's.

docs/security.md and docs/security-audits.md both say which subcommands
take the advisory write lock (#1006) by naming the host functions that
take it, so the list of subcommands is read off the code rather than
kept in step by hand. That argument only holds while the enumeration of
functions is complete: a sixth site added without touching the documents
would leave both asserting a property of a set that no longer exists,
and an audit record is the one place where being quietly out of date
costs the most.

So the enumeration is checked instead of trusted. Every call of
`image_lock::lock_for_write` or `image_lock::lock_and_truncate` in the
vmm crate is found, the function containing it is named, and both
documents are required to name it and to agree on how many there are.
Adding a site then fails this check until the documents are updated,
which is the only thing that keeps them true.

The containing function is found by scanning back to the nearest `fn`
at a shallower indent, which is enough for this crate: every lock site
sits directly in a function body. A nested closure would be reported as
its enclosing `fn`, which is the name a reader wants anyway.

Usage: tools/ci/check-image-lock-sites.py
Exits 0 with a one-line summary when code and documents agree, 1 naming
every disagreement otherwise.
"""

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

SOURCE_DIR = REPO_ROOT / 'src' / 'vmm' / 'src'
DOCS = [
    REPO_ROOT / 'docs' / 'security.md',
    REPO_ROOT / 'docs' / 'security-audits.md',
]

# The module itself defines the helpers and calls one from the other.
EXEMPT = {Path('image_lock.rs')}

CALL = re.compile(r'\bimage_lock::(lock_for_write|lock_and_truncate)\s*\(')
IMPL = re.compile(r'^(\s*)impl(?:<[^>]*>)?\s+(?:[A-Za-z0-9_:]+\s+for\s+)?([A-Za-z0-9_]+)')
FN = re.compile(r'^(\s*)(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z0-9_]+)')

# The documents spell the count as a word.
NUMBER_WORDS = {
    1: 'one', 2: 'two', 3: 'three', 4: 'four', 5: 'five',
    6: 'six', 7: 'seven', 8: 'eight', 9: 'nine', 10: 'ten',
}


def enclosing_function(lines, index):
    """The name of the `fn` whose body holds `lines[index]`."""
    indent = len(lines[index]) - len(lines[index].lstrip())
    for fn_index in range(index - 1, -1, -1):
        match = FN.match(lines[fn_index])
        if match and len(match.group(1)) < indent:
            return qualified(lines, fn_index, match)
    return None


def qualified(lines, fn_index, fn_match):
    """`Type::name` when the `fn` sits in an `impl Type` block, else `name`.

    The documents write `BackingStore::open`; matching the bare `open` would
    be satisfied by any sentence about files.
    """
    name = fn_match.group(2)
    indent = len(fn_match.group(1))
    for line in reversed(lines[:fn_index]):
        match = IMPL.match(line)
        if match and len(match.group(1)) < indent:
            return f'{match.group(2)}::{name}'
    return name


def lock_sites():
    """Every function in the vmm crate that takes the write lock."""
    sites = {}
    for path in sorted(SOURCE_DIR.rglob('*.rs')):
        if path.relative_to(SOURCE_DIR) in EXEMPT:
            continue
        lines = path.read_text().splitlines()
        in_tests, tests_indent = False, ''
        for index, line in enumerate(lines):
            opened = re.match(r'^(\s*)mod \w+\s*\{', line)
            if (opened and index
                    and lines[index - 1].strip() == '#[cfg(test)]'):
                in_tests, tests_indent = True, opened.group(1)
            elif in_tests and re.match(
                    rf'^{re.escape(tests_indent)}\}}\s*(//.*)?$', line):
                in_tests = False
            if in_tests or not CALL.search(line):
                continue
            name = enclosing_function(lines, index)
            if name is None:
                sys.stderr.write(
                    f'{path}:{index + 1}: a lock call outside any function\n')
                continue
            sites.setdefault(name, []).append(
                f'{path.relative_to(REPO_ROOT)}:{index + 1}')
    return sites


def main():
    sites = lock_sites()
    if not sites:
        sys.stderr.write(
            'no write-lock call sites found at all; the pattern this check '
            'greps for must have changed\n')
        return 1

    problems = []
    for doc in DOCS:
        text = doc.read_text()
        for name in sorted(sites):
            if name not in text:
                problems.append(
                    f'{doc.relative_to(REPO_ROOT)}: does not name '
                    f'`{name}`, which takes the write lock at '
                    f'{", ".join(sites[name])}')
        word = NUMBER_WORDS.get(len(sites))
        if word is None:
            problems.append(
                f'{len(sites)} lock sites is past what this check can spell; '
                'extend NUMBER_WORDS')
        elif not re.search(rf'\b{word}\s+places\b', text):
            problems.append(
                f'{doc.relative_to(REPO_ROOT)}: does not say the lock is '
                f'taken in {word} places, which is how many there are')

    if problems:
        sys.stderr.write(
            'The documented write-lock enumeration is not the code\'s:\n')
        for problem in problems:
            sys.stderr.write(f'  {problem}\n')
        sys.stderr.write(
            '\nUpdate docs/security.md and docs/security-audits.md, or route '
            'the new open through one that is already named.\n')
        return 1

    print(f'image-lock sites: {len(sites)} '
          f'({", ".join(sorted(sites))}), named in every document')
    return 0


if __name__ == '__main__':
    sys.exit(main())
