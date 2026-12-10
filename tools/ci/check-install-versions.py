#!/usr/bin/env python3
"""Check that every install example names the release in src/vmm/Cargo.toml.

The install instructions in README.md and docs/installation.md name a
release (`VERSION=0.3.0`, a `releases/download/v0.3.0/` URL). Nothing
else notices when one falls behind the code: a tagged tree whose README
says 0.2.0 installs 0.2.0 (issue 1061). This reports each example that
names another version, with its file and line and the command that fixes
it, and exits 1 if there are any.

The authoritative version is the first `version = "..."` in
src/vmm/Cargo.toml, the binary's, which is also the version
tools/release-version.sh reads. Other crates may lag it.

INSTALL_EXAMPLE_FILES is the one list of pages that carry examples.
`make set-version` calls this script with --set to rewrite them, and it
fails if a listed page has no example to rewrite. The check also fails
on a page outside the list that looks like an install example, so a new
page cannot add one that set-version would never bump. The pages looked
at are check-doc-links.py's root pages and docs/, plans excluded.

Usage: tools/ci/check-install-versions.py [--root DIR] [--set VERSION]
"""

import argparse
import importlib.util
import os
import re
import sys


def _load_doc_links():
    here = os.path.dirname(os.path.abspath(__file__))
    spec = importlib.util.spec_from_file_location(
        'check_doc_links', os.path.join(here, 'check-doc-links.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


VERSION_FILE = 'src/vmm/Cargo.toml'
INSTALL_EXAMPLE_FILES = ('README.md', 'docs/installation.md')
SCANNED_ROOT_FILES = _load_doc_links().ROOT_FILES
SCANNED_DIR = 'docs'
SKIPPED_DIRS = ('docs/plans',)

VERSION = r'\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?'
VERSION_RE = re.compile(f'^{VERSION}$')
# A shell assignment on its own line, quoted or exported or not, and a
# release download URL. Each has the groups pre, version and post, which
# --set substitutes around.
ASSIGN_RE = re.compile(
    r'^(?P<pre>\s*(?:export\s+)?VERSION=(?P<quote>["\']?))'
    rf'(?P<version>{VERSION})'
    r'(?P<post>(?P=quote)\s*(?:#.*)?)$')
URL_RE = re.compile(
    rf'(?P<pre>releases/download/v)(?P<version>{VERSION})(?P<post>/)')
CARGO_VERSION_RE = re.compile(r'^version = "([^"]+)"', re.MULTILINE)


def read_lines(root, rel):
    with open(os.path.join(root, rel), encoding='utf-8') as f:
        return f.read().split('\n')


def cargo_version(root):
    with open(os.path.join(root, VERSION_FILE), encoding='utf-8') as f:
        match = CARGO_VERSION_RE.search(f.read())
    if not match:
        raise SystemExit(f'{VERSION_FILE}: no version = "..." line found')
    return match.group(1)


def line_versions(line):
    """Return the versions an install example on this line names."""
    found = []
    match = ASSIGN_RE.match(line)
    if match:
        found.append(match.group('version'))
    found.extend(m.group('version') for m in URL_RE.finditer(line))
    return found


def scanned_files(root):
    found = [f for f in SCANNED_ROOT_FILES
             if os.path.isfile(os.path.join(root, f))]
    for dirpath, dirnames, filenames in os.walk(
            os.path.join(root, SCANNED_DIR)):
        rel_dir = os.path.relpath(dirpath, root)
        dirnames[:] = sorted(d for d in dirnames
                             if os.path.join(rel_dir, d) not in SKIPPED_DIRS)
        found.extend(os.path.join(rel_dir, n)
                     for n in sorted(filenames) if n.endswith('.md'))
    return found


def examples(root, rel):
    """Return (line number, version) for each install example in a file."""
    return [(number, version)
            for number, line in enumerate(read_lines(root, rel), start=1)
            for version in line_versions(line)]


def check(root):
    """Return a list of (file, line, message) problems."""
    expected = cargo_version(root)
    fix = f'run `make set-version VERSION={expected}`'
    problems = []
    for rel in scanned_files(root):
        found = examples(root, rel)
        if rel not in INSTALL_EXAMPLE_FILES:
            for number, version in found:
                problems.append((
                    rel, number,
                    f'install example names {version} but {rel} is not in '
                    f'INSTALL_EXAMPLE_FILES in '
                    f'tools/ci/check-install-versions.py, so '
                    f'`make set-version` would never bump it: add it there'))
            continue
        for number, version in found:
            if version != expected:
                problems.append((
                    rel, number,
                    f'install example names {version} but {VERSION_FILE} '
                    f'is {expected}: {fix}'))
    for rel in INSTALL_EXAMPLE_FILES:
        if not os.path.isfile(os.path.join(root, rel)):
            problems.append((rel, 0, 'listed in INSTALL_EXAMPLE_FILES but missing'))
        elif not examples(root, rel):
            problems.append((
                rel, 0,
                'listed in INSTALL_EXAMPLE_FILES but has no install '
                'example; remove it from the list or restore the example'))
    return problems


def set_version(root, new):
    """Rewrite every install example to `new`; return a list of problems."""
    if not VERSION_RE.match(new):
        return [('', 0, f'{new!r} is not a version like 1.2.3')]
    problems = []
    for rel in INSTALL_EXAMPLE_FILES:
        if not os.path.isfile(os.path.join(root, rel)):
            problems.append((rel, 0, 'listed in INSTALL_EXAMPLE_FILES but missing'))
            continue
        lines = read_lines(root, rel)
        out = []
        for line in lines:
            for pattern in (ASSIGN_RE, URL_RE):
                line = pattern.sub(
                    lambda m: m.group('pre') + new + m.group('post'), line)
            out.append(line)
        with open(os.path.join(root, rel), 'w', encoding='utf-8') as f:
            f.write('\n'.join(out))
        print(f'  updated {rel}')
        # Re-read rather than trust the substitution: a pattern that matched
        # nothing leaves the file as it was.
        found = examples(root, rel)
        if not found:
            problems.append((rel, 0, 'no install example found to update'))
        for number, version in found:
            if version != new:
                problems.append((rel, number, f'still names {version} '
                                 f'after set-version to {new}'))
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    default_root = os.path.dirname(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    parser.add_argument('--root', default=default_root,
                        help='repository root (default: this checkout)')
    parser.add_argument('--set', metavar='VERSION',
                        help='rewrite every install example to VERSION')
    args = parser.parse_args(argv)

    problems = set_version(args.root, args.set) if args.set else check(args.root)
    for rel, number, message in problems:
        where = f'{rel}:{number}' if number else rel
        print(f'{where}: {message}', file=sys.stderr)
    if problems:
        print(f'\n{len(problems)} install example problem(s).', file=sys.stderr)
        return 1
    if not args.set:
        print('Every install example names the release in ' + VERSION_FILE + '.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
