#!/usr/bin/env python3
"""Check that every relative link and #anchor in the documentation resolves.

A link whose target file is gone, or whose anchor names a heading that has
since been renamed, still renders: the reader just lands on a 404 or at the
top of the page. Nothing else notices, so this reports each such link with
its file and line, and exits 1 if there are any.

The sources are every markdown page under docs/, plans included, plus the
root pages in ROOT_FILES. A link is checked when it is relative, an
anchor-only `#name`, or an absolute URL into this repository's develop
branch (README links its pages that way), which is resolved against the
working tree. Every other URL is left alone; nothing here touches the
network.

Heading anchors are computed by `slugify`, which is shakenfist/shakenfist's
tools/check-doc-anchors.py copied exactly: shakenfist.com publishes these
pages, and that script's rule is how its mkdocs build names an anchor. That
checker skips imported pages, so this is the only check they get. Unlike that script, this one skips fenced code when
finding both links and headings, since a `# comment` in a shell fence is not
a heading, and skips inline code when finding links.

Usage: tools/ci/check-doc-links.py [--root DIR]
"""

import argparse
import os
import re
import sys
from urllib.parse import unquote

ROOT_FILES = ('README.md', 'AGENTS.md', 'ARCHITECTURE.md')
DOCS_DIR = 'docs'

HEADING_RE = re.compile(r'^ {0,3}(#{1,6})\s+(.*?)(?:\s+#+)?\s*$')
ATTR_ID_RE = re.compile(r'\{#([^}]+)\}')
FENCE_RE = re.compile(r'^ {0,3}(`{3,}|~{3,})')
CODE_SPAN_RE = re.compile(r'(`+)(?:(?!\1).)+?\1')
INLINE_LINK_RE = re.compile(r'\]\(\s*<?([^)\s>]+)>?(?:\s+["\'(][^)]*)?\)')
REFERENCE_DEF_RE = re.compile(r'^ {0,3}\[[^\]]+\]:\s*<?([^\s>]+)>?')
# Scheme-addressed (https:, mailto:) or protocol-relative (//host).
EXTERNAL_RE = re.compile(r'^([a-z][a-z0-9+.-]*:|//)', re.IGNORECASE)
OWN_TREE_RE = re.compile(
    r'^https?://github\.com/shakenfist/instar/(?:blob|tree)/develop(?:/([^#?]*))?(?:\?[^#]*)?(#.*)?$')


def slugify(text):
    """Render a heading the way the mkdocs toc extension does."""
    return re.sub(r'\s+', '-', re.sub(r'[^\w\s-]', '', text.strip().lower()))


def prose_lines(path):
    """Yield (line number, text) for every line outside a fenced code block."""
    fence = None
    with open(path, errors='replace') as f:
        for number, line in enumerate(f, start=1):
            line = line.rstrip('\n')
            opener = FENCE_RE.match(line)
            if fence is not None:
                # Closed only by a bare run of the same character, at least as long.
                if opener and len(opener.group(1)) >= len(fence) and not line.strip().strip(fence[0]):
                    fence = None
                continue
            if opener:
                fence = opener.group(1)
                continue
            yield number, line


def anchors_in(path):
    """The set of anchors a markdown file defines."""
    found = set()
    for _, line in prose_lines(path):
        heading = HEADING_RE.match(line)
        if heading:
            title = heading.group(2)
            explicit = ATTR_ID_RE.search(title)
            if explicit:
                found.add(explicit.group(1))
                title = ATTR_ID_RE.sub('', title)
            found.add(slugify(title))
        for inline in ATTR_ID_RE.finditer(line):
            found.add(inline.group(1))
    return found


def links_in(path):
    """Yield (line number, link target) for every link outside code."""
    for number, line in prose_lines(path):
        line = CODE_SPAN_RE.sub('', line)
        for match in INLINE_LINK_RE.finditer(line):
            yield number, match.group(1)
        definition = REFERENCE_DEF_RE.match(line)
        if definition:
            yield number, definition.group(1)


def source_files(root):
    """Root pages, then every markdown file under docs/, relative to root."""
    for name in ROOT_FILES:
        if os.path.isfile(os.path.join(root, name)):
            yield name
    for dirpath, dirnames, filenames in os.walk(os.path.join(root, DOCS_DIR)):
        dirnames.sort()
        for filename in sorted(filenames):
            if filename.endswith('.md'):
                yield os.path.relpath(os.path.join(dirpath, filename), root)


def split_target(source, link):
    """Map a link to (repository-relative path, anchor), or None to skip it.

    The path is None when it would leave the repository.
    """
    own = OWN_TREE_RE.match(link)
    if own:
        path = own.group(1) or ''
        anchor = (own.group(2) or '#')[1:]
        return os.path.normpath(unquote(path).strip('/') or '.'), anchor
    if EXTERNAL_RE.match(link):
        return None
    path, _, anchor = link.partition('#')
    path = unquote(path.split('?', 1)[0])
    if not path:
        return source, anchor
    if path.startswith('/'):
        joined = path.lstrip('/')
    else:
        joined = os.path.join(os.path.dirname(source), path)
    joined = os.path.normpath(joined)
    if joined == '..' or joined.startswith('..' + os.sep):
        return None, anchor
    return joined, anchor


def check(root):
    """Return a list of (source, line, link, reason) for every broken link."""
    problems = []
    cache = {}
    for source in source_files(root):
        for number, link in links_in(os.path.join(root, source)):
            if link == '#':
                continue
            split = split_target(source, link)
            if split is None:
                continue
            target, anchor = split
            if target is None:
                problems.append((source, number, link, 'points outside the repository'))
                continue
            full = os.path.join(root, target)
            if not os.path.exists(full):
                problems.append((source, number, link, f'no such file {target}'))
                continue
            if not anchor or not target.endswith('.md') or not os.path.isfile(full):
                continue
            if target not in cache:
                cache[target] = anchors_in(full)
            if anchor not in cache[target]:
                problems.append((source, number, link, f'{target} defines no anchor #{anchor}'))
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    default_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    parser.add_argument('--root', default=default_root, help='repository root (default: this checkout)')
    args = parser.parse_args(argv)

    problems = check(args.root)
    for source, number, link, reason in problems:
        print(f'{source}:{number}: {link} -> {reason}')
    if problems:
        print(f'\n{len(problems)} broken documentation link(s).')
        return 1
    print('All documentation links and anchors resolve.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
