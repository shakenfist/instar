#!/usr/bin/env python3
"""Check that a change to tests/ only moves code between files.

Run by hand, through tools/ci/check-moved-tests.sh, on a pull request
that moves tests. It is not a CI step, because it refuses every ordinary
change to a test. Its output is what a reviewer reads instead of the
moved lines.

It compares two directory trees and the `stestr list` of each, and
refuses:

  - a module-level statement, or a comment block between statements,
    that was added, dropped or altered. Text is compared as whole lines,
    so decorators and the comments inside a class are included;
  - a statement whose text is the same but one of whose names now
    reaches a different definition, or none. Names are followed through
    imports within tests/;
  - a name bound twice in a module that was not before, an import of
    something tests/ no longer has, and `import *`;
  - a file that is not Python, such as a golden result, that came, went
    or changed. The timing hints are excepted, because their rows are
    keyed by test id;
  - a test that is missing, new, or listed a different number of times,
    ignoring which module of a package it is in;
  - a CI job or matrix leg that selects different tests, read by
    tools/ci/check-test-partition.py from each tree's own Makefile,
    workflows and runner scripts.

It lists, for the reviewer to read, imports, module docstrings, Python
files that came or went, comments that now sit directly above a
different statement, and what changed in the timing hints.

An exception has to be named with --expect-changed or --expect-dropped.
It is then printed in full, and an option that matches nothing fails.

What it cannot see:

  - attributes reached through a module object, such as the `parse` in
    `vhdx_structure.parse`, so also a dropped `import urllib.error` that
    another `import urllib` stands in for;
  - names inside strings, and module functions that unittest calls by
    name, such as `load_tests` and `setUpModule`;
  - whether a statement that changes something another module defines
    still runs first;
  - the order of statements in a file, except definitions of one name;
  - blank lines;
  - a name whose definition has the same text as before but means
    something else two or more definitions further down. That needs two
    identical copies of the definition in tests/ to begin with;
  - anything outside tests/ except which tests CI selects.

Exit status: 0 only moves, 1 something was refused, 2 the two trees
could not be compared.
"""

import argparse
import ast
import builtins
import collections
import difflib
import functools
import importlib.util
import os
import re
import symtable
import sys
import textwrap
import typing

_HERE = os.path.dirname(os.path.abspath(__file__))
# `python3 -I` leaves this directory off sys.path, and the file name has
# hyphens in it, so load by path.
_spec = importlib.util.spec_from_file_location(
    'check_test_partition', os.path.join(_HERE, 'check-test-partition.py'))
_partition = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_partition)

WORKFLOWS = ('functional-tests.yml', 'nightly-matrix.yml')

TIMING_FILE = 'stestr-timing.txt'

# What git ignores under tests/, which a tree that has been used holds.
IGNORED_DIRS = ('__pycache__', '.stestr', '.venv')

SIMILAR_ENOUGH = 0.6
MAX_LINES_SHOWN = 12


class CompareError(Exception):
    """The trees cannot be compared, so neither verdict would mean anything."""


class Entry:
    """A run of whole lines: a statement, a comment block or blank lines.

    Compared by identity, since two copies of one statement are two
    entries."""

    def __init__(self, path, line, kind, text, labels):
        self.path = path
        self.line = line
        self.kind = kind    # 'statement', 'import', 'docstring', 'comment' or 'blank'
        self.text = text
        self.labels = labels    # what --expect-changed may call it
        self.follower = None    # the statement directly below a comment
        self.wanted = []    # what an import asks for
        self.is_loop = False

    @property
    def where(self):
        return f'tests/{self.path}:{self.line}'

    @property
    def title(self):
        return f'{self.kind} {", ".join(self.labels)}'


class Import(typing.NamedTuple):
    """One name an import statement asks for. `name` is None for a module."""
    level: int
    module: str
    name: str = None

    def __str__(self):
        module = '.' * self.level + self.module
        return f'from {module} import {self.name}' if self.name else f'import {module}'


def _imports(node):
    """Return [(bound name, what it is bound to, what has to exist)]."""
    if isinstance(node, ast.ImportFrom):
        wanted = [(alias, Import(node.level, node.module or '', alias.name)) for alias in node.names]
        return [(alias.asname or alias.name, want, want) for alias, want in wanted]
    out = []
    for alias in node.names:
        whole = Import(0, alias.name)
        top = alias.name.split('.')[0]
        out.append((alias.asname, whole, whole) if alias.asname else (top, Import(0, top), whole))
    return out


@functools.lru_cache(maxsize=None)
def analyse(text):
    """Read what a module-level statement has to do with its module.

    Returns (names it binds there, names it needs from there, names a
    class body both reads and binds, imports nested in it)."""
    top = symtable.symtable(text, '<statement>', 'exec')
    bound = {s.get_name() for s in top.get_symbols() if s.is_assigned() or s.is_imported()}
    needed = {s.get_name() for s in top.get_symbols() if s.is_referenced()}
    unsure = set()
    tables = list(top.get_children())
    while tables:
        table = tables.pop()
        tables.extend(table.get_children())
        for symbol in table.get_symbols():
            if symbol.is_global():
                needed.add(symbol.get_name())
            elif table.get_type() == 'class' and symbol.is_referenced() and symbol.is_local():
                # `SIZE = SIZE` in a class body reads the module's SIZE,
                # though the symbol table calls the name local.
                unsure.add(symbol.get_name())
    nested = set()
    if 'import' in text:
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                nested.update(want for _name, _target, want in _imports(node))
    return frozenset(bound), frozenset(needed - bound), frozenset(unsure - needed - bound), frozenset(nested)


def _labels(node, text):
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return (node.name,)
    if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
        labels = []
        for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
            labels.extend(ast.unparse(e) for e in (target.elts if isinstance(target, ast.Tuple) else [target]))
        return tuple(labels)
    return (text.split('\n', 1)[0].strip(),)


def _is_docstring(index, node):
    return (index == 0 and isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str))


class Module:
    """One Python file, cut into entries that together are all of its lines."""

    def __init__(self, path, source):
        self.path = path
        self.entries = []
        # name -> the entries and imports that bind it, in order.
        self.bindings = {}
        if '\r' in source:
            raise CompareError(f'tests/{path}: has carriage returns, which this script cannot place')
        try:
            nodes = ast.parse(source).body
        except (SyntaxError, ValueError) as exc:
            raise CompareError(f'tests/{path}: does not parse: {exc}') from None

        # Not str.splitlines(), which also splits at a form feed and other
        # characters that do not end a line for Python's own line numbers.
        lines = source.split('\n')
        done = 0
        for index, node in enumerate(nodes):
            start = min([node.lineno] + [d.lineno for d in getattr(node, 'decorator_list', [])])
            if start <= done:
                raise CompareError(f'tests/{path}:{start}: two statements share a line')
            self._add_gap(lines, done, start - 1)
            text = '\n'.join(lines[start - 1:node.end_lineno])
            self._add_statement(index, node, start, text)
            done = node.end_lineno
        self._add_gap(lines, done, len(lines))
        for entry, following in zip(self.entries, self.entries[1:]):
            if entry.kind == 'comment' and following.kind != 'blank':
                entry.follower = following

    def _add_gap(self, lines, start, end):
        """Add lines[start:end], which lie between two statements."""
        previous = None
        for number in range(start, end):
            stripped = lines[number].strip()
            if stripped and not stripped.startswith('#'):
                raise CompareError(f'tests/{self.path}:{number + 1}: cannot tell what this line belongs to: '
                                   f'{lines[number]!r}')
            kind = 'comment' if stripped else 'blank'
            if kind == previous:
                self.entries[-1].text += '\n' + lines[number]
            else:
                self.entries.append(Entry(self.path, number + 1, kind, lines[number], (stripped,)))
            entry = self.entries[-1]
            if not re.search(r'\w', entry.labels[0]):
                # A block that opens with a ruled line is known by what
                # follows it.
                entry.labels = (stripped,)
            previous = kind

    def _add_statement(self, index, node, start, text):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            entry = Entry(self.path, start, 'import', text, (text,))
            if any(alias.name == '*' for alias in node.names):
                raise CompareError(f'{entry.where}: `import *` hides which names it binds')
            for name, target, want in _imports(node):
                self.bindings.setdefault(name, []).append(target)
                entry.wanted.append(want)
        else:
            entry = Entry(self.path, start, 'docstring' if _is_docstring(index, node) else 'statement', text,
                          _labels(node, text))
            for name in analyse(text)[0]:
                self.bindings.setdefault(name, []).append(entry)
            entry.is_loop = isinstance(node, (ast.For, ast.While))
        self.entries.append(entry)

    def rejoin(self):
        return '\n'.join(entry.text for entry in self.entries)


class Tree:
    """The tests/ directory of one revision."""

    def __init__(self, root):
        self.root = root
        self.modules = {}
        self.other_files = {}
        self.known_tops = set()
        errors = []
        top = os.path.join(root, 'tests')

        def fail(exc):
            raise CompareError(f'cannot read {exc.filename}: {exc.strerror}')

        for directory, subdirs, names in os.walk(top, onerror=fail):
            subdirs[:] = sorted(d for d in subdirs if d not in IGNORED_DIRS)
            for name in subdirs + names:
                if os.path.islink(os.path.join(directory, name)):
                    errors.append(f'{os.path.join(directory, name)}: is a symbolic link, which is not followed')
            for name in sorted(names):
                full = os.path.join(directory, name)
                path = os.path.relpath(full, top).replace(os.sep, '/')
                try:
                    with open(full, 'rb') as f:
                        content = f.read()
                    if name.endswith('.py'):
                        self.modules[path] = Module(path, content.decode('utf-8'))
                    else:
                        self.other_files[path] = content
                except (OSError, UnicodeDecodeError) as exc:
                    errors.append(f'tests/{path}: cannot be read: {exc}')
                except CompareError as exc:
                    errors.append(str(exc))
        if errors:
            raise CompareError('\n'.join(errors))
        if not self.modules:
            raise CompareError(f'{top} holds no Python files')
        self.directories = {path[:i] for path in self.modules for i, c in enumerate(path) if c == '/'}
        self.tops = {re.split(r'[/.]', path)[0] for path in self.modules}

    def entries(self, *kinds):
        return [e for path in sorted(self.modules) for e in self.modules[path].entries if e.kind in kinds]

    def resolve(self, path, name, seen=()):
        """Return what a module-level name of a file stands for.

        That is a tuple, because a name can be bound more than once:
        ('def', entry, name), ('module', path), ('outside', dotted name),
        ('builtin', name), ('directory', path) or ('nowhere',)."""
        if name == '__file__':
            return (('directory', os.path.dirname(path)),)
        bindings = self.modules[path].bindings.get(name)
        if not bindings:
            return (('builtin', name) if hasattr(builtins, name) else ('nowhere',),)
        if (path, name) in seen:
            return (('nowhere',),)
        found = []
        for binding in bindings:
            if isinstance(binding, Entry):
                found.append(('def', binding, name))
            else:
                found.extend(self.resolve_import(path, binding, seen + ((path, name),)))
        # Importing the same thing twice rebinds nothing.
        return tuple(dict.fromkeys(found))

    def resolve_import(self, path, wanted, seen=()):
        parts = wanted.module.split('.') if wanted.module else []
        if wanted.level:
            package = path.split('/')[:-1]
            if wanted.level > len(package):
                return (('nowhere',),)
            parts = package[:len(package) - wanted.level + 1] + parts
        elif parts[0] not in self.known_tops:
            return (('outside', '.'.join(parts + ([wanted.name] if wanted.name else []))),)
        file = self._module_file(parts)
        if wanted.name is None:
            return (('module', file) if file else ('nowhere',),)
        if file in self.modules and wanted.name in self.modules[file].bindings:
            return self.resolve(file, wanted.name, seen)
        file = self._module_file(parts + [wanted.name]) if file else None
        return (('module', file) if file else ('nowhere',),)

    def _module_file(self, parts):
        base = '/'.join(parts)
        for path in (f'{base}/__init__.py', f'{base}.py'):
            if path in self.modules:
                return path
        return base if base in self.directories else None

    def references(self, entry):
        """Return {name or nested import: what it resolves to}."""
        _bound, needed, unsure, nested = analyse(entry.text)
        found = {name: self.resolve(entry.path, name) for name in needed | unsure}
        found.update((wanted, self.resolve_import(entry.path, wanted)) for wanted in nested)
        return found


def _same_package(old, new):
    """True if new is a module of the package that replaced the module old."""
    return new.startswith(old.removesuffix('.py') + '/')


def pair_up(old, new, *preferences):
    """Pair entries, trying each preference in turn. Returns (pairs, old left over, new left over)."""
    pairs, old, new = [], list(old), list(new)
    for wanted in preferences:
        for a in list(old):
            b = next((b for b in new if wanted(a, b)), None)
            if b:
                pairs.append((a, b))
                old.remove(a)
                new.remove(b)
    return pairs, old, new


def _near(test):
    """Expand a test on two entries to prefer the same file, then the same package."""
    return (lambda a, b: a.path == b.path and test(a, b),
            lambda a, b: _same_package(a.path, b.path) and test(a, b),
            test)


def _similarity(a, b):
    a, b = a.text, b.text
    if max(len(a), len(b)) > 2000:
        a, b = a.split('\n'), b.split('\n')
    matcher = difflib.SequenceMatcher(None, a, b, autojunk=False)
    # The first two are cheap upper bounds on the third.
    for ratio in (matcher.real_quick_ratio, matcher.quick_ratio, matcher.ratio):
        found = ratio()
        if found < SIMILAR_ENOUGH:
            return 0
    return found


def _pair_similar(old, new):
    """Pair what is left by likeness, so that a renamed or reworded entry prints as a diff."""
    scores = sorted(((_similarity(a, b), i, j) for i, a in enumerate(old) for j, b in enumerate(new)
                     if a.kind == b.kind), reverse=True)
    used_old, used_new, pairs = set(), set(), []
    for score, i, j in scores:
        if score and i not in used_old and j not in used_new:
            pairs.append((old[i], new[j]))
            used_old.add(i)
            used_new.add(j)
    return (pairs, [a for i, a in enumerate(old) if i not in used_old],
            [b for j, b in enumerate(new) if j not in used_new])


def diff(old, new):
    """Return a diff of two entries, either of which may be None."""
    if old and new:
        lines = difflib.unified_diff(old.text.split('\n'), new.text.split('\n'), old.where, new.where,
                                     lineterm='', n=2)
        return list(lines)
    sign, entry = ('-', old) if old else ('+', new)
    lines = entry.text.split('\n')
    shown = [f'{sign}{line}' for line in lines[:MAX_LINES_SHOWN]]
    if len(lines) > MAX_LINES_SHOWN:
        shown.append(f'  ({len(lines) - MAX_LINES_SHOWN} more lines)')
    return shown


def normalise(test_id):
    """Drop the module inside a package from a test id."""
    # A scenario suffix can hold dots, so it is set aside first.
    name, suffix = re.fullmatch(r'([^(\[]*)(.*)', test_id, re.DOTALL).groups()
    parts = name.split('.')
    if len(parts) > 3 and parts[0].startswith('test_'):
        parts[1:-2] = []
    return '.'.join(parts) + suffix


def read_ids(path):
    try:
        with open(path, encoding='utf-8') as f:
            lines = [line.strip() for line in f if line.strip()]
    except (OSError, UnicodeDecodeError) as exc:
        raise CompareError(f'{path}: cannot be read: {exc}') from None
    # Not the partition guard's read_test_ids(), which passes over lines
    # that are not the id of a test in a test_* module. A test class that
    # was moved to tests/helpers/ is listed under a name like that.
    stray = [line for line in lines if not re.match(r'\w+(\.\w+){2,}($|[(\[])', line)]
    if stray or not lines:
        raise CompareError(f'{path}: is not the output of a `stestr list` that worked'
                           + (f': {stray[0]!r}' if stray else ''))
    return lines


def read_selections(root, test_ids):
    """Return {job or matrix leg: Counter of the normalised ids it selects}."""
    def read(*parts):
        try:
            with open(os.path.join(root, *parts), encoding='utf-8') as f:
                return f.read()
        except (OSError, UnicodeDecodeError) as exc:
            raise CompareError(f'cannot read what CI selects: {exc}') from None

    makefile = read('Makefile')
    workflows = [(name, read('.github', 'workflows', name)) for name in WORKFLOWS]
    entry_runner = read('tools', 'ci', 'run-matrix-entry.sh')
    functional_runner = read('tools', 'test-package-functional.sh')
    try:
        jobs = _partition.discover_jobs(makefile, '\n'.join(text for _name, text in workflows))
        legs, errors, _targets = _partition.discover_matrix_jobs(makefile, workflows, entry_runner)
        excluded = re.compile(_partition.parse_runner_exclusions(functional_runner))
    except LookupError as exc:
        raise CompareError(f'cannot follow the CI selectors in {root}: {exc}') from None
    if errors:
        raise CompareError(f'cannot follow the CI selectors in {root}: ' + '; '.join(errors))

    selections = {job.name: collections.Counter(normalise(t) for t in test_ids if job.selects(t)) for job in jobs}
    for leg in legs:
        selections[f'{leg.label} (set={leg.matrix_set})'] = collections.Counter(
            normalise(t) for t in test_ids
            if not excluded.search(t) and (leg.selector is None or leg.selector.selects(t)))
    if not selections:
        raise CompareError(f'no CI job in {root} selects any tests')
    return selections


def _shorten(lines):
    if len(lines) <= MAX_LINES_SHOWN:
        return lines
    return lines[:MAX_LINES_SHOWN] + [f'... and {len(lines) - MAX_LINES_SHOWN} more']


def _wrap(text, indent):
    return textwrap.wrap(text, 100, initial_indent=' ' * indent, subsequent_indent=' ' * indent,
                         break_on_hyphens=False, break_long_words=False)


def _is_subsequence(short, long):
    rest = iter(long)
    return all(item in rest for item in short)


class Comparison:
    """Everything found by comparing two trees, sorted into sections."""

    def __init__(self, base, head, expect_changed=(), expect_dropped=()):
        self.base = base
        self.head = head
        # An import of a file that only one tree has is still an import
        # from within tests/.
        base.known_tops = head.known_tops = base.tops | head.tops
        self.expect_changed = expect_changed
        self.expect_dropped = expect_dropped
        self.used = set()
        self.summary = []
        self.listed = []
        self.expected = []
        self.refused = []
        # Entries that count as the entry they replaced, so that a change
        # to a definition is reported once and not at every use of it.
        self.replaces = {}

    def _report(self, labels, title, body):
        """Refuse something, unless the command line named it."""
        named = [f'--expect-changed {label}' for label in labels if label in self.expect_changed]
        self.used.update(named)
        (self.expected if named else self.refused).append((title, body))

    def compare_entries(self):
        same, missing, added = [], [], []
        groups = {}
        for side, tree in enumerate((self.base, self.head)):
            for entry in tree.entries('statement', 'comment'):
                groups.setdefault((entry.kind, entry.text), ([], []))[side].append(entry)
        for old, new in groups.values():
            pairs, old, new = pair_up(old, new, *_near(lambda a, b: True))
            same.append(pairs)
            missing += old
            added += new

        changed, missing, added = pair_up(
            missing, added, *_near(lambda a, b: a.kind == b.kind and set(a.labels) & set(b.labels)))
        similar, missing, added = _pair_similar(missing, added)
        changed += similar
        self.replaces = {new: old for old, new in changed}

        for old, new in sorted(changed, key=lambda pair: (pair[0].path, pair[0].line)):
            self._report(set(old.labels + new.labels), f'Changed {old.title}: {old.where} -> {new.where}',
                         diff(old, new))
        for old in missing:
            self._report(old.labels, f'Missing {old.title}: was at {old.where}', diff(old, None))
        for new in added:
            if new.kind == 'comment' and os.path.basename(new.path) == '__init__.py':
                self.listed.append((f'New comment in {new.where}', diff(None, new)))
            else:
                self._report(new.labels, f'New {new.title}: at {new.where}', diff(None, new))
        self._compare_references(same, changed, added)
        self._summarise([pair for pairs in same for pair in pairs])

    def _summarise(self, pairs):
        self.summary.append(f'Python files: {len(self.base.modules)} before, {len(self.head.modules)} after')
        moves = {}
        for old, new in pairs:
            moves.setdefault((old.path, new.path), collections.Counter())[new.kind] += 1
        stayed = sum((count for (old, new), count in moves.items() if old == new), collections.Counter())
        self.summary.append(f'Identical and in the same file: {self._count(stayed)}')
        moved = {key: count for key, count in moves.items() if key[0] != key[1]}
        self.summary.append(f'Identical and in another file: '
                            f'{self._count(sum(moved.values(), collections.Counter()))}')
        for (old, new), count in sorted(moved.items()):
            self.summary.append(f'  {old} -> {new}: {self._count(count)}')

    @staticmethod
    def _count(count):
        return f'{count["statement"]} statements, {count["comment"]} comment blocks'

    def _key(self, target):
        """Reduce what a name resolves to, to what has to stay the same."""
        if target[0] != 'def':
            return target
        entry = self.replaces.get(target[1], target[1])
        return ('def', entry.text, target[2])

    def _keys(self, targets):
        return tuple(self._key(target) for target in targets)

    def _compare_references(self, same, changed, added):
        references = {}
        for tree in (self.base, self.head):
            for entry in tree.entries('statement'):
                references[entry] = tree.references(entry)
        shallow = {entry: {name: self._keys(targets) for name, targets in found.items()}
                   for entry, found in references.items()}

        # One text can stand for two things: identical functions that call
        # different helpers. Reaching the other copy is then a change that
        # comparing its text would miss.
        meanings = {}
        for entry in self.base.entries('statement'):
            meanings.setdefault(entry.text, set()).add(frozenset(shallow[entry].items()))
        ambiguous = {text for text, found in meanings.items() if len(found) > 1}

        def meaning(targets):
            return [(key, frozenset(shallow[target[1]].items()) if target[0] == 'def' and key[1] in ambiguous else None)
                    for key, target in zip(self._keys(targets), targets)]

        full = {entry: {name: meaning(targets) for name, targets in found.items()}
                for entry, found in references.items()}

        for pairs in same:
            olds, news = zip(*pairs) if pairs else ((), ())
            if olds and olds[0].kind == 'comment':
                self._compare_followers(olds, news)
                continue
            repaired, _old, _new = pair_up(olds, news, *_near(lambda a, b: full[a] == full[b]),
                                           *_near(lambda a, b: True))
            for old, new in repaired:
                self._report_references(old, new, references, full)
        for old, new in changed:
            if old.kind == 'statement':
                self._report_references(old, new, references, full)
        for new, old in [(new, old) for old, new in changed] + [(new, None) for new in added]:
            if new.kind == 'statement':
                self._report_unresolved(old, new, references)

    def _compare_followers(self, olds, news):
        def below(entry):
            # Which import a comment sits above is not worth reporting.
            return entry.follower and (entry.follower.kind == 'import' or entry.follower.labels)

        pairs, _old, _new = pair_up(olds, news, *_near(lambda a, b: below(a) == below(b)), *_near(lambda a, b: True))
        for old, new in pairs:
            if below(old) != below(new):
                described = [entry.follower.title if entry.follower else 'a blank line' for entry in (old, new)]
                self.listed.append((f'Moved comment above something else: {old.labels[0]}',
                                    [f'was directly above {described[0]}: {old.where}',
                                     f'now directly above {described[1]}: {new.where}']))

    def _report_references(self, old, new, references, full):
        # A name in only one version of a changed statement is in its diff.
        for name in sorted(full[old].keys() & full[new].keys(), key=str):
            if full[old][name] == full[new][name]:
                continue
            before, after = references[old][name], references[new][name]
            body = [f'before: {self._describe(before)}', f'after:  {self._describe(after)}']
            if before[-1][0] == after[-1][0] == 'def' and before[-1][1].text != after[-1][1].text:
                body += diff(before[-1][1], after[-1][1])
            where = f'from {new.title}: {old.where} -> {new.where}'
            if ('nowhere',) in after and name not in analyse(new.text)[2]:
                # Broken code, which no option allows.
                self.refused.append((f'`{name}` reaches nothing {where}', body))
            else:
                self._report(set(old.labels + new.labels), f'`{name}` reaches a different definition {where}', body)

    def _report_unresolved(self, old, new, references):
        """Refuse a name that only the new text has and that reaches nothing."""
        unsure = analyse(new.text)[2]
        for name in sorted(references[new].keys() - unsure - (references[old].keys() if old else set()), key=str):
            if ('nowhere',) in references[new][name]:
                self.refused.append((f'`{name}` reaches nothing from {new.title}: {new.where}', []))

    @staticmethod
    def _describe(targets):
        out = []
        for target in targets:
            if target[0] == 'def':
                out.append(f'{target[2]} at {target[1].where}')
            elif target[0] == 'nowhere':
                out.append('nothing')
            else:
                out.append(' '.join(target))
        return ', then '.join(out)

    def compare_bindings(self):
        """Refuse a name bound more than once, unless one old module bound it so."""
        def bindings(tree, path, name):
            """Return ([every binding], [those whose order decides what the name is])."""
            targets = tree.resolve(path, name)
            # A loop leaves its variables behind, but nothing depends on
            # which of several loops ran last.
            return (self._keys(targets), [self._key(t) for t in targets
                                          if not (t[0] == 'def' and t[1].is_loop)])

        for path, module in sorted(self.head.modules.items()):
            for name, bound in sorted(module.bindings.items()):
                every, ordered = bindings(self.head, path, name)
                if len(bound) < 2 or len(every) < 2:
                    continue
                for old_path, old_module in self.base.modules.items():
                    if name not in old_module.bindings:
                        continue
                    old_every, old_ordered = bindings(self.base, old_path, name)
                    if (not collections.Counter(every) - collections.Counter(old_every)
                            and _is_subsequence(ordered, old_ordered)):
                        break
                else:
                    self._report((name,), f'`{name}` is bound more than once in tests/{path}, and was not before',
                                 [f'by: {self._describe(self.head.resolve(path, name))}'])

    def compare_imports(self):
        """Refuse an import that finds nothing, and list the imports that differ."""
        def broken(tree):
            return [(entry, wanted) for entry in tree.entries('import') for wanted in entry.wanted
                    if ('nowhere',) in tree.resolve_import(entry.path, wanted)]

        already = {str(wanted) for _entry, wanted in broken(self.base)}
        for entry, wanted in broken(self.head):
            if str(wanted) not in already:
                self.refused.append((f'`{wanted}` finds nothing: {entry.where}', diff(None, entry)))

        sides = [collections.Counter((e.text, e.path) for e in tree.entries('import'))
                 for tree in (self.base, self.head)]
        gone, came = sides[0] - sides[1], sides[1] - sides[0]
        # The names an import provides are followed to their definitions, so
        # one repeated word for word in the new files that its users moved
        # to needs no more than a mention.
        known = {text for text, _path in sides[0]}
        carried = {text for text, path in came if text in known and path not in self.base.modules}
        body = []
        for sign, counts in (('-', gone), ('+', came)):
            paths = {}
            for text, path in counts:
                if text not in carried or path in self.base.modules and path in self.head.modules:
                    paths.setdefault(text, []).append(path)
            for text in sorted(paths):
                body.extend(f'{sign}{line}' for line in text.split('\n'))
                body.extend(_wrap('in ' + ', '.join(sorted(paths[text])), indent=5))
        if carried:
            body.append(f'and {len(carried)} import(s) repeated word for word in the new files:')
            body.extend(_wrap('; '.join(sorted(' '.join(text.split()) for text in carried)), indent=5))
        if body:
            self.listed.append(('Imports removed (-) and added (+)', body))

    def compare_files(self):
        old_modules, new_modules = self.base.modules, self.head.modules
        for title, paths, modules in (('New Python files', new_modules.keys() - old_modules.keys(), new_modules),
                                      ('Removed Python files', old_modules.keys() - new_modules.keys(), old_modules)):
            if paths:
                # rejoin() ends with a newline, as the file does.
                self.listed.append((title, [f'{path} ({modules[path].rejoin().count(chr(10))} lines)'
                                            for path in sorted(paths)]))
        old, new = self.base.other_files, self.head.other_files
        for path in sorted(old.keys() | new.keys()):
            if path != TIMING_FILE and old.get(path) != new.get(path):
                what = 'Changed' if path in old and path in new else 'New' if path in new else 'Missing'
                self._report((path,), f'{what} file that is not Python: tests/{path}', [])

        docstrings = [{e.path: e for e in tree.entries('docstring')} for tree in (self.base, self.head)]
        moved = set()
        # New files first, so that a docstring found in one is not also
        # listed as removed from the file it came from.
        for path in sorted(docstrings[0].keys() | docstrings[1].keys(), key=lambda p: (p in old_modules, p)):
            before, after = (side.get(path) for side in docstrings)
            if before and after and before.text == after.text:
                continue
            if after and path not in old_modules:
                source = [p for p in docstrings[0] if p not in new_modules and docstrings[0][p].text == after.text]
                if source:
                    self.listed.append((f'Module docstring moved from tests/{source[0]} to tests/{path}', []))
                    moved.add(source[0])
                    continue
            if before and path in moved:
                continue
            what = 'Changed' if before and after else 'New' if after else 'Removed'
            if before and after:
                body = diff(before, after)
            else:
                body = [f'{"+" if after else "-"}{line}' for line in (after or before).text.split('\n')]
            self.listed.append((f'{what} module docstring in tests/{path}', body))

    def compare_timing(self, base_ids, head_ids):
        """List timing hints that changed, and ones a moved test left behind.

        Neither can change which tests run or what they check."""
        def rows(tree):
            text = tree.other_files.get(TIMING_FILE, b'').decode('utf-8', 'replace')
            return [line.rpartition('\t') for line in text.split('\n') if line]

        before, after = rows(self.base), rows(self.head)
        gone = set(base_ids) - set(head_ids)
        stale = [test_id for test_id, _tab, _seconds in after if test_id in gone]
        if stale:
            self.listed.append((f'{len(stale)} row(s) of tests/{TIMING_FILE} still use an id from before the move, '
                                'so those tests have no timing hint', _shorten(stale)))
        sides = [collections.Counter((normalise(test_id), seconds) for test_id, _tab, seconds in side)
                 for side in (before, after)]
        body = [f'{sign}{test_id}  {seconds}'
                for sign, counts in (('-', sides[0] - sides[1]), ('+', sides[1] - sides[0]))
                for test_id, seconds in sorted(counts.elements())]
        if body:
            self.listed.append((f'Rows of tests/{TIMING_FILE} that changed by more than a moved id', _shorten(body)))

    def compare_ids(self, base_ids, head_ids):
        """Compare the test ids. Returns (Counter before, Counter after) of normalised ids."""
        before, after = (collections.Counter(map(normalise, ids)) for ids in (base_ids, head_ids))
        self.summary.append(f'Tests listed: {len(base_ids)} before, {len(head_ids)} after')
        missing, dropped = [], []
        for test_id, count in sorted((before - after).items()):
            named = [regex for regex in self.expect_dropped if re.search(regex, test_id)]
            self.used.update(f'--expect-dropped {regex}' for regex in named)
            (dropped if named else missing).append(f'{test_id}  (listed {before[test_id]}, now {after[test_id]})')
        if dropped:
            self.expected.append((f'{len(dropped)} test id(s) dropped', dropped))
        if missing:
            self.refused.append((f'{len(missing)} test id(s) missing', _shorten(missing)))
        extra = after - before
        repeated = [f'{test_id}: {", ".join(raw for raw in head_ids if normalise(raw) == test_id)}'
                    for test_id in sorted(extra) if before[test_id]]
        if repeated:
            self.refused.append((f'{len(repeated)} test id(s) listed more often than before. A module that imports a '
                                 'test class runs its tests again', _shorten(repeated)))
        new = sorted(test_id for test_id in extra if not before[test_id])
        if new:
            self.refused.append((f'{len(new)} new test id(s)', _shorten(new)))
        return before, after

    def compare_selections(self, base, head, before, after):
        """Compare what each job selects of the tests that both trees have.

        A test only one tree has is compare_ids' to report."""
        for job in sorted(base.keys() ^ head.keys()):
            self.refused.append((f'CI job {job} exists only in the {"base" if job in base else "head"}', []))
        shared = sorted(before.keys() & after.keys())
        lines = []
        for job in sorted(base.keys() & head.keys()):
            lost, gained = [], []
            for test_id in shared:
                old, new = base[job][test_id], head[job][test_id]
                if before[test_id] != after[test_id]:
                    old, new = bool(old), bool(new)
                if old != new:
                    (lost if new < old else gained).append(test_id)
            for what, ids in (('no longer selects', lost), ('now also selects', gained)):
                if ids:
                    self.refused.append((f'CI job {job} {what} {len(ids)} test(s)', _shorten(ids)))
            lines.append(f'  {job}: {base[job].total()} before, {head[job].total()} after'
                         + (' (DIFFERENT)' if lost or gained else ''))
        self.summary.append('Tests selected by each CI job:')
        self.summary.extend(lines)

    def check_expectations(self):
        asked = ([f'--expect-changed {name}' for name in self.expect_changed]
                 + [f'--expect-dropped {regex}' for regex in self.expect_dropped])
        for option in asked:
            if option not in self.used:
                self.refused.append((f'{option} matched nothing, so remove it', []))

    def print(self):
        print('=== Moved test check ===')
        for line in self.summary:
            print(line)
        for heading, section in (('FOR THE REVIEWER, not refused', self.listed),
                                 ('EXPECTED, named on the command line', self.expected),
                                 ('REFUSED', self.refused)):
            if not section:
                continue
            print(f'\n--- {heading}: {len(section)} ---')
            for title, body in section:
                print(f'\n{title}')
                for line in body:
                    print(f'    {line}'.rstrip())
        print()
        if self.refused:
            print(f'FAIL: {len(self.refused)} thing(s) other than a move. Undo each one, or name it with '
                  '--expect-changed or --expect-dropped and say why in the pull request.')
        else:
            print('PASS: apart from what is printed above, tests/ only moved.')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--base-tree', required=True, metavar='DIR', help='export of the revision before the move')
    parser.add_argument('--head-tree', required=True, metavar='DIR', help='export of the revision after it')
    parser.add_argument('--base-ids', required=True, metavar='FILE', help='unfiltered `stestr list` of the base')
    parser.add_argument('--head-ids', required=True, metavar='FILE', help='unfiltered `stestr list` of the head')
    parser.add_argument('--expect-changed', action='append', default=[], metavar='NAME',
                        help='allow a change to the statement that defines NAME. A statement that defines nothing '
                             'goes by its first line, a comment block by its first line with words, and a file '
                             'that is not Python by its path under tests/. Repeatable')
    parser.add_argument('--expect-dropped', action='append', default=[], metavar='REGEX',
                        help='allow missing test ids that match, written without the module inside a package. '
                             'Repeatable')
    args = parser.parse_args(argv)
    for regex in args.expect_dropped:
        try:
            re.compile(regex)
        except re.error as exc:
            parser.error(f'--expect-dropped {regex}: {exc}')

    try:
        comparison = Comparison(Tree(args.base_tree), Tree(args.head_tree), args.expect_changed, args.expect_dropped)
        base_ids, head_ids = read_ids(args.base_ids), read_ids(args.head_ids)
        base_selections = read_selections(args.base_tree, base_ids)
        head_selections = read_selections(args.head_tree, head_ids)
    except CompareError as exc:
        print(f'ERROR: nothing was compared:\n{exc}', file=sys.stderr)
        return 2
    comparison.compare_files()
    comparison.compare_imports()
    comparison.compare_entries()
    comparison.compare_bindings()
    comparison.compare_timing(base_ids, head_ids)
    comparison.compare_selections(base_selections, head_selections, *comparison.compare_ids(base_ids, head_ids))
    comparison.check_expectations()
    comparison.print()
    return 1 if comparison.refused else 0


if __name__ == '__main__':
    sys.exit(main())
