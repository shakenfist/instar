"""Reading the VMM crate as text, for the guards that check its vCPU calls.

Used by check-vcpu-cpuid.py and check-run-guest.py. Those rules are about
functions rather than files, so this finds every function in every file and
says which one each call belongs to: the innermost `fn` that contains it. A
closure is not a `fn`, so a call inside one belongs to the function around it.

Nothing here parses Rust. The function finder relies on rustfmt, which the
lint job enforces:

  - `fn` and its qualifiers start a line;
  - the line that opens the body ends with `{`, and the line that ends a
    declaration with no body ends with `;`;
  - the body closes with a `}` alone at the indentation of the `fn`.

Text inside a multi-line string or a block comment is read as if it were
code. A string line that looks like a closing brace ends its function early,
which leaves later calls outside any function: the guards report that rather
than pass it.

This is not vmm_source_guard.py, which is the base class of the guards' tests.
"""

import re
import sys
from pathlib import Path
from typing import NamedTuple

FN = re.compile(
    r'^\s*(?:pub(?:\([^)]*\))?\s+)?'
    r'(?:(?:default|const|async|unsafe|safe|extern(?:\s+"[^"]*")?)\s+)*'
    r'fn\s+(?:r#)?(\w+)')
LINE_COMMENT = re.compile(r'//.*$')


class Function(NamedTuple):
    """A function with a body, by 0-based line index.

    `last` is None when no later line closes a body at the indentation of
    the `fn`, so where it ends is unknown. If another function's brace does,
    the span runs on to it, and that function still owns its own calls.
    """
    name: str
    first: int
    last: int | None

    def contains(self, index):
        return self.first <= index and (self.last is None or index <= self.last)


class Call(NamedTuple):
    """A pattern found in code. `function` is None outside every function."""
    kind: str
    offset: int
    line: int
    text: str
    function: Function | None


class SourceFile(NamedTuple):
    path: str
    functions: list
    calls: list


def _unreadable(message):
    print(message, file=sys.stderr)
    raise SystemExit(2)


def read_sources(source):
    """Return (relative path, lines) for each .rs file, sorted by path.

    `source` is a directory, read recursively, or one file, which is named
    by its basename. If there is nothing to read, says so on stderr and
    exits 2: a guard that read nothing has nothing to complain about, and
    1 is what a guard exits with for a broken rule.
    """
    root = Path(source)
    if root.is_dir():
        found = sorted((path.relative_to(root).as_posix(), path) for path in root.rglob('*.rs'))
    elif root.is_file():
        found = [(root.name, root)]
    else:
        _unreadable(f'{source}: no such file or directory')
    if not found:
        _unreadable(f'{source}: no .rs files to read')
    # Not splitlines(), which also breaks on form feeds and Unicode
    # separators and would report line numbers no editor agrees with.
    return [(name, path.read_text(encoding='utf-8').split('\n')) for name, path in found]


def code(line):
    """Return the line with any trailing line comment removed.

    Deliberately naive: it would also truncate a string literal containing
    '//', which none of the lines the guards' patterns match contain. What
    it buys is that commenting a call out, the likeliest way one is lost
    while someone is debugging, stops counting as a call.
    """
    return LINE_COMMENT.sub('', line)


def find_functions(lines):
    """Return every Function in `lines`, in order, nested ones included."""
    stripped = [code(line).rstrip() for line in lines]
    functions = []
    for first, line in enumerate(stripped):
        match = FN.match(line)
        if match is None:
            continue
        opener = first
        while opener < len(stripped) and not stripped[opener].endswith(('{', '}', ';')):
            opener += 1
        if opener == len(stripped):
            functions.append(Function(match.group(1), first, None))
            continue
        if stripped[opener].endswith(';'):
            continue
        if stripped[opener].endswith('}'):
            functions.append(Function(match.group(1), first, opener))
            continue
        closer = line[:len(line) - len(line.lstrip())] + '}'
        last = next((index for index in range(opener + 1, len(stripped))
                     if stripped[index] == closer), None)
        functions.append(Function(match.group(1), first, last))
    return functions


def innermost(functions, index):
    """Return the function a line belongs to, or None.

    Functions nest, so of those containing the line the last to start is the
    innermost. One with no known end claims everything after it that no later
    function does, so its calls cannot vouch for the function around it.
    """
    owners = [function for function in functions if function.contains(index)]
    return max(owners, key=lambda function: function.first, default=None)


def find_calls(lines, functions, patterns):
    """Return a Call for each match of `patterns`, a dict by kind, in source order.

    The lines are searched as one text, so a pattern that allows whitespace
    also matches a method chain rustfmt has broken over several lines.
    """
    text = '\n'.join(code(line) for line in lines)
    calls = []
    for kind, pattern in patterns.items():
        for match in pattern.finditer(text):
            index = text.count('\n', 0, match.start())
            calls.append(Call(kind, match.start(), index + 1, ''.join(match.group(0).split()),
                              innermost(functions, index)))
    return sorted(calls, key=lambda call: call.offset)


def read_crate(source, patterns):
    """Return a SourceFile for each .rs file under `source`."""
    files = []
    for path, lines in read_sources(source):
        functions = find_functions(lines)
        files.append(SourceFile(path, functions, find_calls(lines, functions, patterns)))
    return files


def check_helper(files, name, required):
    """Return complaints about the helper every vCPU is supposed to go through.

    `required` maps a kind of call to what is wrong with a helper that makes
    none. Two definitions are refused even if both are sound, because a call
    site does not say which of them it uses.
    """
    definitions = [(file, function) for file in files for function in file.functions
                   if function.name == name]
    if not definitions:
        return [f'{name} is not defined, so no vCPU can be going through it']

    problems = []
    if len(definitions) > 1:
        places = ', '.join(f'{file.path}:{function.first + 1}' for file, function in definitions)
        problems.append(f'{places}: {name} is defined {len(definitions)} times, and a call '
                        f'site does not say which one it uses')
    for file, function in definitions:
        where = f'{file.path}:{function.first + 1}'
        if function.last is None:
            problems.append(f'{where}: {name} has no closing brace at its own indentation, '
                            f'so this guard cannot tell what its body does')
            continue
        made = {call.kind for call in file.calls if call.function == function}
        problems.extend(f'{where}: {name} {complaint}'
                        for kind, complaint in required.items() if kind not in made)
    return problems
