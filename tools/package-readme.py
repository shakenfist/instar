#!/usr/bin/env python3
"""Write the README that the .deb and .rpm install, with absolute links.

README.md links into this repository with relative paths, so that a tag's
README on GitHub reaches that tag's pages. Installed as
/usr/share/doc/instar/README there is no repository beside it, so each
relative link would be dead. This rewrites every relative link to
https://github.com/shakenfist/instar/blob/v<version>/<path> (tree/ for a
directory), pinned to the tag of the release being packaged. A link to
this repository's develop branch is pinned the same way, since it would
otherwise describe code the release does not have. Anchors, other
external URLs, code spans and fenced code are left alone.

The version is src/vmm/Cargo.toml's, read as tools/ci/check-install-versions.py
reads it. Link and fence parsing is tools/ci/check-doc-links.py's.

The .deb, the .rpm and the release tarball all ship this copy.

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
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(_HERE, 'ci', filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


links = _load('check_doc_links', 'check-doc-links.py')
versions = _load('check_install_versions', 'check-install-versions.py')

BASE = 'https://github.com/shakenfist/instar/{kind}/v{version}/{path}'
DEFAULT_OUTPUT = 'src/target/release/README'


def absolute(link, version, root):
    """Return the tag-pinned form of a link, or None to leave it.

    root is the repository the link resolves in, to tell a directory
    (tree/) from a file (blob/).
    """
    if links.OWN_TREE_RE.match(link):
        link = './' + link.split('/develop', 1)[1].lstrip('/')
    elif links.EXTERNAL_RE.match(link):
        return None
    path, hash_, anchor = link.partition('#')
    if not path:
        return None
    path, question, query = path.partition('?')
    normal = posixpath.normpath(path.lstrip('/'))
    if normal == '..' or normal.startswith('../'):
        return None
    kind = 'tree' if os.path.isdir(os.path.join(root, normal)) else 'blob'
    target = BASE.format(kind=kind, version=version,
                         path='' if normal == '.' else normal)
    return target + question + query + hash_ + anchor


def code_masked(line):
    """The line with each inline code span blanked, so offsets still match."""
    return links.CODE_SPAN_RE.sub(lambda m: ' ' * len(m.group(0)), line)


def rewrite_line(line, version, root):
    masked = code_masked(line)
    spans = [m.span(1) for m in links.INLINE_LINK_RE.finditer(masked)]
    definition = links.REFERENCE_DEF_RE.match(masked)
    if definition:
        spans.append(definition.span(1))
    for start, end in sorted(set(spans), reverse=True):
        replacement = absolute(line[start:end], version, root)
        if replacement:
            line = line[:start] + replacement + line[end:]
    return line


def rewrite(path, version):
    """Return the file's text with its links outside code pinned to the tag."""
    root = os.path.dirname(os.path.abspath(path))
    with open(path, encoding='utf-8') as f:
        lines = f.read().split('\n')
    for number, line in links.prose_lines(path):
        lines[number - 1] = rewrite_line(line, version, root)
    return '\n'.join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--root', default=os.path.dirname(_HERE),
                        help='repository root (default: this checkout)')
    parser.add_argument('--output', help=f'file to write (default: '
                        f'{DEFAULT_OUTPUT} under the root)')
    args = parser.parse_args(argv)

    output = args.output or os.path.join(args.root, DEFAULT_OUTPUT)
    os.makedirs(os.path.dirname(os.path.abspath(output)), exist_ok=True)
    text = rewrite(os.path.join(args.root, 'README.md'),
                   versions.cargo_version(args.root))
    with open(output, 'w', encoding='utf-8') as f:
        f.write(text)
    print(f'wrote {output}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
