#!/usr/bin/env python3
"""Write the README that the .deb and .rpm install, with absolute links.

README.md links into this repository with relative paths, so that a tag's
README on GitHub reaches that tag's pages. Installed as
/usr/share/doc/instar/README there is no repository beside it, so each
relative link would be dead. This rewrites every relative link to
https://github.com/shakenfist/instar/blob/v<version>/<path>, pinned to the
tag of the release being packaged. Anchors, external URLs, code spans and
fenced code are left alone.

The version is src/vmm/Cargo.toml's, read as tools/ci/check-install-versions.py
reads it. Link and fence parsing is tools/ci/check-doc-links.py's.

Usage: tools/package-readme.py [--root DIR] [--output FILE]
       (default output: src/target/release/README, under the build tree)
"""

import argparse
import importlib.util
import os
import posixpath
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(_HERE, 'ci', filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


links = _load('check_doc_links', 'check-doc-links.py')
versions = _load('check_install_versions', 'check-install-versions.py')

BASE = 'https://github.com/shakenfist/instar/blob/v{version}/{path}'
DEFAULT_OUTPUT = 'src/target/release/README'


def absolute(link, version):
    """Return the absolute form of a relative link, or None to leave it."""
    if links.EXTERNAL_RE.match(link):
        return None
    path, hash_, anchor = link.partition('#')
    if not path:
        return None
    path, query, params = path.partition('?')
    normal = posixpath.normpath(path.lstrip('/'))
    if normal == '..' or normal.startswith('../'):
        return None
    return BASE.format(version=version, path=normal) + query + params + hash_ + anchor


def code_masked(line):
    """The line with each inline code span blanked, so offsets still match."""
    return links.CODE_SPAN_RE.sub(lambda m: ' ' * len(m.group(0)), line)


def rewrite_line(line, version):
    masked = code_masked(line)
    spans = [m.span(1) for m in links.INLINE_LINK_RE.finditer(masked)]
    definition = links.REFERENCE_DEF_RE.match(masked)
    if definition:
        spans.append(definition.span(1))
    for start, end in sorted(set(spans), reverse=True):
        replacement = absolute(line[start:end], version)
        if replacement:
            line = line[:start] + replacement + line[end:]
    return line


def rewrite(path, version):
    """Return the file's text with every relative link outside code made absolute."""
    with open(path, encoding='utf-8') as f:
        lines = f.read().split('\n')
    for number, line in links.prose_lines(path):
        lines[number - 1] = rewrite_line(line, version)
    return '\n'.join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--root', default=os.path.dirname(_HERE), help='repository root (default: this checkout)')
    parser.add_argument('--output', help=f'file to write (default: {DEFAULT_OUTPUT} under the root)')
    args = parser.parse_args(argv)

    output = args.output or os.path.join(args.root, DEFAULT_OUTPUT)
    os.makedirs(os.path.dirname(output), exist_ok=True)
    with open(output, 'w', encoding='utf-8') as f:
        f.write(rewrite(os.path.join(args.root, 'README.md'), versions.cargo_version(args.root)))
    print(f'wrote {output}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
