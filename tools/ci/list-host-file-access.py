#!/usr/bin/env python3
"""List every host-side call that resolves a file name or acts on a descriptor.

Prints one tab-separated line per call, which the rest of this text calls a
site:

    source root, file, line, function, kind, class, ordinal, matched text

A site is identified by its function, its kind and its ordinal among the calls
of that kind in the function, never by file and line, so moving a function to
another module does not change which sites exist. The function is qualified as
`Type::name` inside an `impl` or `trait` block. Ordinals count from 1, and
carry on across functions of one source root that share a qualified name, so no
two sites of a root have the same identity.

The class is what the call does with its operand:

    name         resolves a file name, so what it acts on is whatever the name
                 leads to at that moment
    descriptor   acts on a file that is already open
    either       a method that both a path and an open file (or the metadata
                 of one) have, with a receiver whose text does not say which
    environment  reads a setting or a location from outside the command line

It lists and does not judge: a class is not a statement about safety.

Completeness is checked by namespace. Every call in one of NAMESPACES is either
in ACCESS, which makes it a site, or in NOT_ACCESS, which says why it is not
one. A call in neither is reported as unclassified. So is a `use` that would
let such a call be written without its namespace, and a block declaring foreign
functions. Method calls have no namespace, so METHODS matches them by name: a
`.set_len()` on a `Vec` is listed too, and a method missing from that table is
not noticed.

Known limits:

  - Reading, writing and seeking a stream (`.read()`, `.write_all()`,
    `.flush()`, `.seek()`) is not listed. Sockets, terminals and buffers have
    the same methods, and the file was opened, or its descriptor adopted, at
    a site that is. Positional I/O, which only a file has, is listed.
  - `.open()` on an `OpenOptions`, and `.spawn()` or `.output()` on a
    `Command`, is not listed apart from the `new` that built its receiver. A
    function handed a receiver built elsewhere is therefore not a site.
  - A `type` alias, a macro that pastes a name together, and a dependency
    that opens a file itself are not seen.
  - Nothing here parses Rust. vmm_source.py says what it relies on. Text in a
    block comment or a multi-line string literal is read as code, which lists
    too much rather than too little.
  - A `//` inside a string cuts the line short, unless it is part of a URL, and
    a call after it on that line is missed.

Test code is left out: a file named `*tests.rs`, a module declared or written
inline under `#[cfg(test)]`, and everything below one. A function or an `impl`
that is itself marked `#[cfg(test)]` is not recognised and is listed.

Exits 0 when every call is classified and inside a function, 1 when one is not,
and 2 when a source cannot be read or holds nothing to read.
"""

import argparse
import posixpath
import re
import sys
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import NamedTuple

# python3 -I leaves the script's own directory off sys.path.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import vmm_source  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SOURCES = (
    'src/vmm/src',
    'src/crates/fetch-protocol/src',
    'crates/guest-protocol/src',
    'src/fetch/src',
)

NAME = 'name'
DESCRIPTOR = 'descriptor'
EITHER = 'either'
ENVIRONMENT = 'environment'

# Calls written with their namespace. A raw system call is keyed by its number and
# an `ioctl` by its request, since those decide what the call does. Only calls the
# sources make are here, so that the first use of another one is reported.
ACCESS = {
    'File::open': NAME,
    'File::from': DESCRIPTOR,
    'OpenOptions::new': NAME,

    'fs::canonicalize': NAME,
    'fs::metadata': NAME,
    'fs::read_link': NAME,
    'fs::read_to_string': NAME,
    'fs::remove_file': NAME,
    'fs::symlink_metadata': NAME,
    'fs::write': NAME,

    'libc::faccessat': NAME,
    'libc::statvfs': NAME,
    'libc::syscall SYS_openat2': NAME,
    'libc::close': DESCRIPTOR,
    'libc::dup2': DESCRIPTOR,
    'libc::fallocate': DESCRIPTOR,
    'libc::fcntl': DESCRIPTOR,
    'libc::posix_fallocate': DESCRIPTOR,
    'libc::pwrite': DESCRIPTOR,
    'libc::write': DESCRIPTOR,
    # Hands open files to the process at the other end of a socket.
    'libc::sendmsg': DESCRIPTOR,

    # The program is a name, looked up in PATH when it has no slash.
    'Command::new': NAME,
    # Opens /dev/kvm.
    'Kvm::new': NAME,

    'env::var': ENVIRONMENT,
    'env::var_os': ENVIRONMENT,
    'env::current_dir': ENVIRONMENT,
    'env::current_exe': ENVIRONMENT,
    'env::home_dir': ENVIRONMENT,
    'env::temp_dir': ENVIRONMENT,
    'dirs::home_dir': ENVIRONMENT,
}

# Calls in the same namespaces that are not file access, each with the reason,
# which was read from the calls and not inferred from the name. SYS_ numbers also
# appear in the fetcher's seccomp allowlist, where they are data and not calls.
NOT_ACCESS = {
    'libc::syscall SYS_landlock_create_ruleset': 'asks for the Landlock version, or creates a ruleset with no paths',
    'libc::syscall SYS_landlock_restrict_self': 'applies a Landlock ruleset to the calling process',
    'libc::syscall SYS_seccomp': 'asks whether the kernel has a seccomp action',
    'libc::prctl': 'sets no_new_privs, or installs a seccomp filter',
    'libc::setrlimit': 'lowers a resource limit of the calling process',

    'libc::ioctl KVM_IOEVENTFD': 'ties an eventfd to a guest address, on a VM descriptor',
    'libc::ioctl KVM_CHECK_EXTENSION': 'asks for a KVM capability, on the /dev/kvm descriptor',

    'libc::epoll_create1': 'creates an epoll instance',
    'libc::epoll_ctl': 'watches an eventfd',
    'libc::epoll_wait': 'waits for an eventfd',

    'libc::socketpair': 'creates an unnamed socket pair',
    'libc::getsockopt': 'reads a socket option',
    'libc::setsockopt': 'sets a socket option',
    'libc::send': 'sends on a socket',
    'libc::recv': 'receives from a socket',
    'libc::recvmsg': 'receives from a socket; a descriptor that arrives is a site at its from_raw_fd',
    'libc::CMSG_DATA': 'finds the payload of a control message in memory',
    'libc::CMSG_FIRSTHDR': 'finds the first control message in memory',
    'libc::CMSG_NXTHDR': 'finds the next control message in memory',
    'libc::CMSG_LEN': 'computes a control message length',
    'libc::CMSG_SPACE': 'computes a control message size',

    'libc::kill': 'signals the fetcher by process number',
    'libc::pthread_kill': 'signals the vCPU thread',
    'libc::pthread_self': 'names the calling thread',
    'libc::sigaction': 'installs a signal handler',
    'libc::sigemptyset': 'clears a signal set in memory',

    'libc::localtime_r': 'converts a timestamp for printing',
    'libc::strftime': 'formats a timestamp for printing',

    'process::id': 'the process number, as text for a file name',
    'env::args_os': 'the command line',
}

# Methods, which have no namespace to check. Those in EITHER are `name` when the
# receiver is written as a path; see PATH_RECEIVER.
METHODS = {
    'canonicalize': NAME,
    'read_dir': NAME,
    'read_link': NAME,
    'symlink_metadata': NAME,
    'try_exists': NAME,

    'exists': EITHER,
    'is_dir': EITHER,
    'is_file': EITHER,
    'is_symlink': EITHER,
    'metadata': EITHER,

    'read_at': DESCRIPTOR,
    'read_exact_at': DESCRIPTOR,
    'write_at': DESCRIPTOR,
    'write_all_at': DESCRIPTOR,
    'set_len': DESCRIPTOR,
    'set_modified': DESCRIPTOR,
    'set_permissions': DESCRIPTOR,
    'set_times': DESCRIPTOR,
    'sync_all': DESCRIPTOR,
    'sync_data': DESCRIPTOR,
    'try_clone': DESCRIPTOR,

    'from_raw_fd': DESCRIPTOR,
    'into_raw_fd': DESCRIPTOR,
}

# A receiver whose text says it is a path: `Path::new(..)`, or a variable or
# field called `path` or `something_path`.
PATH_RECEIVER = re.compile(r'(?:\bPath::new\([^()]*\)|\b(?:\w+_)?path(?:\(\))?)\.\w+\($|^Path(?:Buf)?::')

# A function is also used without being called, as in `.map(fs::metadata)`, so
# only `libc` and `process`, whose lower-case names are also types and modules,
# ask for the parenthesis.
GENERICS = r'(?:::<[^;{}()]*>)?'
NAMESPACES = {
    'libc': re.compile(
        r'\blibc::(?:syscall\s*\(\s*(?:\w+::)*\w+|ioctl\s*\([^,;]*,\s*(?:\w+::)*\w+|\w+' + GENERICS + r'\()'),
    'fs': re.compile(r'\bfs::(?:[a-z_]\w*\b(?!::\w)|(?!File\b|OpenOptions\b)[A-Z]\w*::\w+)'),
    'process': re.compile(r'\bprocess::[a-z_]\w*' + GENERICS + r'\('),
    **{name: re.compile(rf'\b{name}::[a-z_]\w*')
       for name in ('File', 'OpenOptions', 'Command', 'env', 'dirs', 'Kvm',
                    # Their addresses are file names.
                    'UnixStream', 'UnixListener', 'UnixDatagram')},
}
KEYED_BY_ARGUMENT = re.compile(r'(libc::(?:syscall|ioctl))\(.*?(\w+)$')
# The receiver, as far as one name or simple call reaches, is matched to be
# printed and to be read by PATH_RECEIVER.
METHOD = 'method'
METHOD_CALL = re.compile(
    r'(?:\b(?:\w+(?:::\w+)*\([^()\n]*\)|[\w.]+))?\s*\.\s*(?:{0})\s*\(|\b[A-Z]\w*::(?:{0})\b'.format('|'.join(METHODS)))
FOREIGN_BLOCK = 'foreign functions'
PATTERNS = {
    **NAMESPACES,
    METHOD: METHOD_CALL,
    FOREIGN_BLOCK: re.compile(r'\bextern\s+(?:"[^"]*"\s*)?\{'),
}

IMPORT = re.compile(r'^[ \t]*(?:pub(?:\([^)]*\))?\s+)?use\s+([\w:{},*#\s]+);', re.M)
NAMESPACE_MODULES = {'libc', 'fs', 'env', 'process', 'dirs'}
NAMESPACE_TYPES = {'File', 'OpenOptions', 'Command', 'Kvm', 'UnixStream', 'UnixListener', 'UnixDatagram'}
# What may be imported from those modules: the types that are namespaces above,
# extension traits, types that open nothing by themselves, and C's integer types.
HARMLESS_IMPORT = re.compile(
    r'(?:\w+Ext|File|OpenOptions|Metadata|Permissions|FileType|DirEntry|ReadDir'
    r'|Command|Child|ExitCode|ExitStatus|Output|Stdio|c_\w+|\w+_t|[A-Z][A-Z0-9_]*)')

CFG_TEST = '#[cfg(test)]'
ATTRIBUTE = re.compile(r'^\s*#\[.*\]$')
PATH_ATTRIBUTE = re.compile(r'^\s*#\[path\s*=\s*"([^"]+)"\]$')
MODULE = re.compile(r'^(\s*)(?:pub(?:\([^)]*\))?\s+)?mod\s+(?:r#)?(\w+)\s*(;|\{)')
IMPL = re.compile(r'^(\s*)(?:pub(?:\([^)]*\))?\s+)?(?:default\s+)?(?:unsafe\s+)?(impl|trait)\b(.*)$')


class Source(NamedTuple):
    """One file with its test code, its imports and its comments taken out.

    `lines` keeps the numbering of the file. `names` gives the qualified name
    of each of `functions`.
    """
    root: str
    path: str
    lines: list
    functions: list
    names: dict
    imports: list


class Site(NamedTuple):
    root: str
    path: str
    line: int
    function: str
    kind: str
    access: str
    ordinal: int
    text: str


class Problem(NamedTuple):
    root: str
    path: str
    line: int
    complaint: str


def strip_comments(lines):
    """Return the lines without line comments.

    `vmm_source.code` cuts a line at the first `//`, which a URL in a string
    holds too, and the rest of that line would go unread. The colon of a URL
    tells the two apart.
    """
    return [vmm_source.code(line.replace('://', ':  ')) for line in lines]


def block_end(lines, first, indent):
    """Return the index of the `}` closing a block opened on line `first`, or None."""
    return next((index for index in range(first + 1, len(lines))
                 if lines[index].rstrip() == indent + '}'), None)


def test_modules(lines):
    """Return (index, indent, name, opener, path attribute) for each `#[cfg(test)]` module."""
    found = []
    for index, line in enumerate(lines):
        match = MODULE.match(line)
        if match is None:
            continue
        attributes = []
        above = index - 1
        while above >= 0 and (not lines[above].strip() or ATTRIBUTE.match(lines[above].rstrip())):
            attributes.append(lines[above].strip())
            above -= 1
        if CFG_TEST not in attributes:
            continue
        paths = [PATH_ATTRIBUTE.match(attribute) for attribute in attributes]
        found.append((index, match.group(1), match.group(2), match.group(3),
                      next((path.group(1) for path in paths if path), None)))
    return found


def test_files(files):
    """Return the paths, among `files`, that hold only test code.

    `files` maps a path to its lines. A file below a test module's directory is
    test code without saying so itself. A module declared inside another is left
    alone, because its file is not where this looks.
    """
    excluded = {path for path in files if path.endswith('tests.rs')}
    for path, lines in files.items():
        here = PurePosixPath(path)
        owner = here.parent if here.name in ('main.rs', 'lib.rs', 'mod.rs') else here.with_suffix('')
        for _, indent, name, opener, attribute in test_modules(lines):
            if indent or opener == '{':
                continue
            if attribute is not None:
                excluded.add(posixpath.normpath(here.parent / attribute))
                continue
            below = (owner / name).as_posix()
            excluded.update(other for other in files
                            if other == below + '.rs' or other.startswith(below + '/'))
    return excluded


def blank_test_modules(lines):
    """Return the lines with inline test modules emptied.

    A module with no closing brace at its own indentation is kept: where it
    ends is unknown, and emptying the rest of the file could hide a site. A
    function starting no deeper than the module says the brace found is some
    other block's.
    """
    lines = list(lines)
    for index, indent, _, opener, _ in test_modules(lines):
        last = block_end(lines, index, indent) if opener == '{' else None
        if last is not None and not any(
                vmm_source.FN.match(line) and len(line) - len(line.lstrip()) <= len(indent)
                for line in lines[index + 1:last]):
            lines[index:last + 1] = [''] * (last + 1 - index)
    return lines


def take_imports(lines):
    """Return the lines with `use` declarations emptied, and the declarations.

    A declaration names functions without calling them. It is matched by the
    characters it can hold, none of which can make a call, so a line of prose
    starting with `use` cannot swallow one.
    """
    text = '\n'.join(lines)
    imports = [(text.count('\n', 0, match.start(1)) + 1, match.group(1)) for match in IMPORT.finditer(text)]
    emptied = IMPORT.sub(lambda match: '\n' * match.group(0).count('\n'), text)
    return emptied.split('\n'), imports


def import_leaves(tree, prefix=()):
    """Yield (path segments, alias or None) for each name a `use` brings in."""
    tree = tree.strip()
    head, brace, rest = tree.partition('{')
    if not brace:
        path, _, alias = (part.strip() for part in tree.partition(' as '))
        segments = [segment.strip() for segment in path.split('::') if segment.strip()]
        if segments == ['self'] and prefix:
            segments.pop()
        if prefix or segments:
            yield (*prefix, *segments), alias or None
        return
    prefix = (*prefix, *(segment.strip() for segment in head.split('::') if segment.strip()))
    depth, start = 0, 0
    inner = rest.rpartition('}')[0]
    for index, character in enumerate(inner + ','):
        if character == ',' and depth == 0:
            yield from import_leaves(inner[start:index], prefix)
            start = index + 1
        depth += {'{': 1, '}': -1}.get(character, 0)


def hides_namespace(segments, alias):
    """Whether an import lets a checked call be written without its namespace."""
    name = segments[-1]
    if alias not in (None, name, '_') and (name in NAMESPACE_MODULES or name in NAMESPACE_TYPES):
        return True
    if len(segments) < 2 or segments[-2] not in NAMESPACE_MODULES:
        return False
    return HARMLESS_IMPORT.fullmatch(name) is None


def implemented_type(header):
    """Return the type an `impl` or `trait` header is about, without its path."""
    depth, plain = 0, []
    for index, character in enumerate(header):
        if character == '<':
            depth += 1
        elif character == '>' and header[index - 1] != '-':
            depth -= 1
        elif depth == 0:
            plain.append(character)
    subject = re.split(r'\bwhere\b|\{', ''.join(plain))[0]
    subject = re.split(r'\bfor\b', subject)[-1]
    # A trait's supertraits follow a colon, which a path doubles.
    names = re.findall(r'\w+', re.split(r'(?<!:):(?!:)', subject)[0])
    return names[-1] if names else None


def qualified_names(lines, functions):
    """Return the name of each function, `Type::name` inside an `impl` or `trait`."""
    blocks = []
    for first, line in enumerate(lines):
        match = IMPL.match(line)
        if match is None:
            continue
        opener = first
        while opener < len(lines) and not lines[opener].rstrip().endswith(('{', '}', ';')):
            opener += 1
        if opener == len(lines) or not lines[opener].rstrip().endswith('{'):
            continue
        header = ' '.join([match.group(3), *lines[first + 1:opener + 1]])
        last = block_end(lines, opener, match.group(1))
        if last is not None:
            blocks.append((first, last, implemented_type(header)))

    names = {}
    for function in functions:
        # Blocks are in source order, so the last to contain it is the innermost.
        owner = next((subject for first, last, subject in reversed(blocks)
                      if first <= function.first <= last), None)
        names[function] = f'{owner}::{function.name}' if owner else function.name
    return names


def read_tree(root, label):
    """Return a Source for each file under `root` that is not test code."""
    files = {path: strip_comments(lines) for path, lines in vmm_source.read_sources(root)}
    excluded = test_files(files)
    sources = []
    for path, lines in files.items():
        if path in excluded:
            continue
        lines, imports = take_imports(blank_test_modules(lines))
        functions = vmm_source.find_functions(lines)
        sources.append(Source(label, path, lines, functions, qualified_names(lines, functions), imports))
    return sources


def classify(call):
    """Return (kind, class) for a site, and (kind, None) for an unclassified call.

    Returns None for a call that is known not to be file access, and for one that
    METHOD_CALL matches as well.
    """
    if call.kind == FOREIGN_BLOCK:
        return FOREIGN_BLOCK, None
    if call.kind == METHOD:
        method = re.findall(r'\w+', call.text)[-1]
        access = METHODS[method]
        if access == EITHER and PATH_RECEIVER.search(call.text):
            access = NAME
        return 'from_raw_fd' if method == 'from_raw_fd' else f'.{method}()', access

    keyed = KEYED_BY_ARGUMENT.match(call.text)
    kind = ' '.join(keyed.groups()) if keyed else re.match(r'\w+(?:::\w+)+', call.text).group(0)
    owner, _, name = kind.rpartition('::')
    if kind in NOT_ACCESS or (owner[:1].isupper() and name in METHODS):
        return None
    return kind, ACCESS.get(kind)


def find_sites(sources):
    """Return the sites in `sources` and the problems met while finding them."""
    sites, problems = [], []
    ordinals = Counter()
    for source in sources:
        for line, tree in source.imports:
            for segments, alias in import_leaves(tree):
                if hides_namespace(segments, alias):
                    problems.append(Problem(
                        source.root, source.path, line,
                        f'unclassified import {"::".join(segments)}{f" as {alias}" if alias else ""}: '
                        f'calls through it would not show their namespace'))
        for call in vmm_source.find_calls(source.lines, source.functions, PATTERNS):
            verdict = classify(call)
            if verdict is None:
                continue
            kind, access = verdict
            function = source.names[call.function] if call.function else ''
            if access is None:
                problems.append(Problem(source.root, source.path, call.line,
                                        f'unclassified call {kind} in {function or "no function"}'))
                continue
            if not function:
                problems.append(Problem(source.root, source.path, call.line, f'{kind} is outside every function'))
            ordinals[source.root, function, kind] += 1
            sites.append(Site(source.root, source.path, call.line, function, kind, access,
                              ordinals[source.root, function, kind], call.text))
    return sites, problems


def print_summary(sites):
    kinds = Counter((site.kind, site.access) for site in sites)
    for (kind, access), count in sorted(kinds.items()):
        print(f'kind\t{kind}\t{access}\t{count}')
    for (root, path), count in sorted(Counter((site.root, site.path) for site in sites).items()):
        print(f'file\t{root}/{path}\t{count}')
    print(f'total\t{len(sites)}')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--source', action='extend', nargs='+', metavar='PATH',
                        help='the directories or files to read '
                             f'(default, relative to the repository: {", ".join(DEFAULT_SOURCES)})')
    parser.add_argument('--summary', action='store_true', help='print counts by kind and by file instead of the sites')
    args = parser.parse_args()

    roots = ([(path, path) for path in args.source] if args.source
             else [(REPO_ROOT / path, path) for path in DEFAULT_SOURCES])
    sources = [source for root, label in roots for source in read_tree(root, label)]
    sites, problems = find_sites(sources)

    if args.summary:
        print_summary(sites)
    else:
        for site in sites:
            print('\t'.join(str(column) for column in site))
    for problem in problems:
        print(f'{problem.root}/{problem.path}:{problem.line}: {problem.complaint}', file=sys.stderr)
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
