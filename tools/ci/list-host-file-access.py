#!/usr/bin/env python3
"""List every host-side call that resolves a file name or acts on a descriptor.

Prints one tab-separated line per call, which the rest of this text calls a
site:

    source root, file, line, function, kind, class, ordinal, matched text

A site is identified by its function, its kind and its ordinal among the calls
of that kind in the function, never by file and line, so moving a function to
another module does not change which sites exist. The function is qualified as
`Type::name` inside an `impl` or `trait` block. Ordinals count from 1, and
carry on across functions of one source root that share a qualified name, in
the order of their files' paths, so no two sites of a root have the same
identity. A site of a shared name (`clear_nonblock` is defined in two files) is
therefore stable only while that file order is: renaming or moving either file
can renumber the other's sites.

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
not noticed. The `lock` family is left out
on purpose: the project locks with `libc::fcntl`, so those names match only
mutexes. `File::lock` is caught by the namespace check, but `.lock()`,
`.try_lock()` and `.unlock()` on a file would go unseen, since METHODS matches
by name and a mutex has the same methods.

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

Test code is left out: a file named `tests.rs` or `*_tests.rs`, a module declared or written
inline under `#[cfg(test)]`, and everything below one. A function or an `impl`
that is itself marked `#[cfg(test)]` is not recognised and is listed.

`--reach` is the one part that depends on where code lives: it finds the
dispatcher as a free `run` in a `main.rs`, so a split that moves `run` or
`main` to another module has to change `find_reach`.

The crates the host links but DEFAULT_SOURCES does not list, `shared` and the
format crates, depend on neither `std` nor `libc` (`no_std` alone would not keep
`libc` out), so neither a `std::fs` nor a `libc` file call can be written there.
A crate that gains either dependency has to be added to DEFAULT_SOURCES.

`--reach` adds two columns to each line, and `--unreached` prints, with the same
columns, only the lines whose first added column is empty:

    entries      the entries whose calls lead to the function, comma-separated
    ambiguous    `ambiguous` when one of those entries gets there only by way of
                 a call that could mean more than one function, else empty

Reach is an over-approximation by name. It exists to sort sites for a reader. It
must never be used to conclude that a site cannot run, or to leave one out of a
review: a function is linked to whatever shares the name of something it calls,
and a call the compiler writes is not linked at all.

The entries are read from the source:

  - Each `run_*` function that `run` in main.rs calls. Whatever else `run` calls,
    and `run` itself, belongs to all of them.
  - `startup`: `main`, and what it calls other than `run`.
  - `<source root>:main` for any other root with a `main`, which is a program of
    its own. The fetcher is one: the host starts it and never calls it, so no
    link is made between its root and another, in either direction. What the
    fetcher runs of a library it shares with the host is therefore not shown as
    reached from the fetcher.

What a call is linked to:

  - `name()`, to every function of that name outside an `impl` or `trait`.
  - `.name()` and `<T as Trait>::name()`, to every method of that name. A method
    of a dependency or of the standard library that shares a name with a single
    one here is linked to it, and is not marked ambiguous.
  - `Type::name()` and `Self::name()`, to that type's function alone. One the
    sources do not define, such as a derived `default`, is linked to nothing. A
    trait defined here is linked to every method of the name when it has no body
    for it.
  - `module::name()`, to the functions in files of that module, or to every
    function of the name when no file has it.
  - A function passed without being called: the last two forms anywhere, and a
    plain name only as a whole argument, as in `.map(name)`, when nothing in the
    function around it looks like a variable of that name.

Not linked: `drop`, operators, formatting and conversions the compiler calls; a
method that only a dependency calls, such as a logger's; a plain function name
stored in a variable or a field; a function named in an attribute; a call in a
macro definition or in a static's initialiser.

Exits 0 when every call is classified and inside a function, 1 when one is not,
and 2 when a source cannot be read or holds nothing to read, or when reach is
asked for and no entries are found. A site that nothing reaches is not an error.
"""

import argparse
import bisect
import posixpath
import re
import sys
from collections import Counter, defaultdict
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

DISPATCHER = 'run'
ENTRY_PREFIX = 'run_'
STARTUP = 'startup'
# A use of a name that could be a function's, with what says how to look it up: a
# `.` or `<..>::` before it, or a path. A range's `..` is not the `.` of a method.
NAME_USE = re.compile(
    r'(?P<before>\bfn\s+|(?<!\.)\.\s*|(?<=>)::|(?<![\w:]))'
    r'(?P<path>(?:\w+(?:::<(?:[^<>;{}]|<(?:[^<>;{}]|<[^<>;{}]*>)*>)*>)?::)*)'
    r'(?P<name>[a-z_]\w*)\b(?P<call>\(|::<)?')
# Modules whose functions are not the project's, whatever they are called.
FOREIGN_MODULES = NAMESPACE_MODULES | {'std', 'core', 'alloc'}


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


class Node(NamedTuple):
    """A function of the call graph. `name` is qualified as in a Site."""
    root: str
    path: str
    function: vmm_source.Function
    name: str


class Link(NamedTuple):
    """A use of `name` in `caller`, and the functions it could mean."""
    caller: Node
    name: str
    targets: list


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
    excluded = {path for path in files
                if PurePosixPath(path).stem == 'tests' or PurePosixPath(path).stem.endswith('_tests')}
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
        # from_raw_fd is an associated function, written File::from_raw_fd(..),
        # so it is not rendered as a method call. The kind is part of a site's
        # printed identity: do not make it uniform.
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


class Definitions:
    """The functions of a set of sources that can call each other, by name."""

    def __init__(self, sources):
        self.free = defaultdict(list)
        self.methods = defaultdict(list)
        self.qualified = defaultdict(list)
        self.traits = {implemented_type(match.group(3)) for source in sources for match in map(IMPL.match, source.lines)
                       if match and match.group(2) == 'trait'}
        for source in sources:
            for function in source.functions:
                node = Node(source.root, source.path, function, source.names[function])
                owner = node.name.rpartition('::')[0]
                around = vmm_source.innermost([other for other in source.functions if other != function],
                                              function.first)
                # One written inside a method is named after the type, and called without it.
                if not owner or (around and source.names[around].rpartition('::')[0] == owner):
                    self.free[function.name].append(node)
                else:
                    self.methods[function.name].append(node)
                    self.qualified[node.name].append(node)

    def __contains__(self, name):
        return name in self.free or name in self.methods

    def lookup(self, caller, before, path, name):
        """Return the functions that `name`, written after `before` and `path`, could mean."""
        if before:
            return self.methods.get(name, [])
        if not path:
            return self.free.get(name, [])
        owner = path[-1]
        if owner == 'Self':
            owner = caller.name.rpartition('::')[0]
        if owner[:1].isupper():
            return self.qualified.get(f'{owner}::{name}') or (
                self.methods.get(name, []) if owner in self.traits else [])
        if FOREIGN_MODULES.intersection(path):
            return []
        named = self.free.get(name, [])
        return [node for node in named if owner in PurePosixPath(node.path).with_suffix('').parts] or named


def looks_like_variable(name, body):
    """Whether `body` seems to bind `name`: a parameter, `let`, `for`, match arm or closure argument."""
    return re.search(
        rf'\b{name}\s*:(?!:)|\b(?:let|for)\b[^=;{{]*\b{name}\b|\b{name}\b[\s\w,)]*=>'
        rf'|\|[^|;{{}}?.=]*\b{name}\b[^|;{{}}?.=]*\|', body) is not None


def find_links(source, definitions):
    """Yield a Link for each use, in a function of `source`, of a name that `definitions` has.

    A call named like an entry is yielded even if nothing defines it.
    """
    text = '\n'.join(source.lines)
    starts = [0]
    for line in source.lines:
        starts.append(starts[-1] + len(line) + 1)
    callers = [None] * len(source.lines)
    for function in source.functions:
        last = len(callers) - 1 if function.last is None else function.last
        callers[function.first:last + 1] = [function] * (last + 1 - function.first)

    for match in NAME_USE.finditer(text):
        name, before, called = match.group('name'), match.group('before').strip(), match.group('call')
        if before == 'fn' or not (name in definitions or (called and name.startswith(ENTRY_PREFIX))):
            continue
        function = callers[bisect.bisect_right(starts, match.start('name')) - 1]
        if function is None:
            continue
        path = re.findall(r'(\w+)(?:::<.*?>)?::(?!<)', match.group('path'))
        if not called:
            after = text[match.end():match.end() + 200].lstrip()
            if before == '.' or after.startswith(('!', '::')):
                continue
            if not before and not path:
                is_argument = (text[max(0, match.start() - 200):match.start()].rstrip().endswith(('(', ','))
                               and after.startswith((',', ')')))
                end = len(text) if function.last is None else starts[function.last + 1]
                if (not is_argument or name not in definitions.free
                        or looks_like_variable(name, text[starts[function.first]:end])):
                    continue
        caller = Node(source.root, source.path, function, source.names[function])
        yield Link(caller, name, definitions.lookup(caller, before, path, name))


def free_functions(source, name):
    return [Node(source.root, source.path, function, name) for function in source.functions
            if source.names[function] == name]


def walk(links, starts):
    """Return the functions reached from `starts`, each with whether it is reached without ambiguity.

    `links` and `starts` map a function to True when the call to it has one meaning.
    """
    reached = {}
    for certain in (True, False):
        pending = [node for node, sure in starts.items() if sure or not certain]
        seen = set()
        while pending:
            node = pending.pop()
            if node in seen:
                continue
            seen.add(node)
            reached.setdefault(node, certain)
            pending.extend(target for target, sure in links.get(node, {}).items() if sure or not certain)
    return reached


def no_entries(message):
    print(message, file=sys.stderr)
    raise SystemExit(2)


def find_reach(sources):
    """Return, for each entry, the functions it reaches as `walk` does."""
    mains = [source for source in sources if source.path == 'main.rs']
    hosts = [source for source in mains if free_functions(source, DISPATCHER)]
    if len(hosts) != 1:
        no_entries(f'{len(hosts)} sources have a main.rs with a function called {DISPATCHER}, and entries are read '
                   f'from exactly one')
    [host] = hosts
    programs = {source.root for source in mains if source is not host and free_functions(source, 'main')}

    links, dispatched = defaultdict(dict), defaultdict(dict)
    dispatchers = free_functions(host, DISPATCHER)
    for members in ([source for source in sources if source.root not in programs],
                    *([source for source in sources if source.root == program] for program in sorted(programs))):
        definitions = Definitions(members)
        for source in members:
            for link in find_links(source, definitions):
                from_dispatcher = link.caller in dispatchers and link.name.startswith(ENTRY_PREFIX)
                if from_dispatcher and not link.targets:
                    no_entries(f'{DISPATCHER} calls {link.name}, which no source defines')
                found = dispatched[link.name] if from_dispatcher else links[link.caller]
                for target in link.targets:
                    found[target] = found.get(target, False) or len(link.targets) == 1
    if not dispatched:
        no_entries(f'{DISPATCHER} in {host.root}/main.rs calls no {ENTRY_PREFIX}* function, so there are no entries')

    before = {node: True for node in dispatchers}
    reach = {name: walk(links, {**before, **targets}) for name, targets in dispatched.items()}
    outside = {caller: {target: sure for target, sure in targets.items() if target not in dispatchers}
               for caller, targets in links.items()}
    reach[STARTUP] = walk(outside, {node: True for node in free_functions(host, 'main')})
    for source in mains:
        if source.root in programs:
            reach[f'{source.root}:main'] = walk(links, {node: True for node in free_functions(source, 'main')})
    return reach


def add_reach(sites, sources, reach):
    """Return (site, sorted entries, whether ambiguous) for each site."""
    by_file = {(source.root, source.path): source for source in sources}
    result = []
    for site in sites:
        functions = by_file[site.root, site.path].functions
        node = Node(site.root, site.path, vmm_source.innermost(functions, site.line - 1), site.function)
        entries = sorted(name for name, reached in reach.items() if node in reached)
        result.append((site, entries, not all(reach[name][node] for name in entries)))
    return result


def print_summary(sites):
    kinds = Counter((site.kind, site.access) for site in sites)
    for (kind, access), count in sorted(kinds.items()):
        print(f'kind\t{kind}\t{access}\t{count}')
    for (root, path), count in sorted(Counter((site.root, site.path) for site in sites).items()):
        print(f'file\t{root}/{path}\t{count}')


def print_reach_summary(rows, reach):
    for name in sorted(reach):
        print(f'entry\t{name}\t{sum(name in entries for _, entries, _ in rows)}')
    print(f'ambiguous\t{sum(ambiguous for _, _, ambiguous in rows)}')
    print(f'unreached\t{sum(not entries for _, entries, _ in rows)}')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--source', action='extend', nargs='+', metavar='PATH',
                        help='the directories or files to read '
                             f'(default, relative to the repository: {", ".join(DEFAULT_SOURCES)})')
    parser.add_argument('--summary', action='store_true', help='print counts by kind and by file instead of the sites')
    parser.add_argument('--reach', action='store_true',
                        help='add the entries whose calls lead to each site, by name; with --summary, count them')
    parser.add_argument('--unreached', action='store_true',
                        help='list only the sites no entry reaches; implies --reach')
    args = parser.parse_args()

    roots = ([(path, path) for path in args.source] if args.source
             else [(REPO_ROOT / path, path) for path in DEFAULT_SOURCES])
    sources = [source for root, label in roots for source in read_tree(root, label)]
    sites, problems = find_sites(sources)
    for problem in problems:
        print(f'{problem.root}/{problem.path}:{problem.line}: {problem.complaint}', file=sys.stderr)
    with_reach = args.reach or args.unreached
    reach = find_reach(sources) if with_reach else {}
    rows = add_reach(sites, sources, reach)
    if args.unreached:
        rows = [row for row in rows if not row[1]]

    if args.summary:
        print_summary([site for site, _, _ in rows])
        if with_reach:
            print_reach_summary(rows, reach)
        print(f'total\t{len(rows)}')
    else:
        for site, entries, ambiguous in rows:
            added = (','.join(entries), 'ambiguous' if ambiguous else '') if with_reach else ()
            print('\t'.join(str(column) for column in (*site, *added)))
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
