#!/usr/bin/env python3
"""Check that a change to the VMM crate moved code without altering it.

Run by hand on a pull request that moves items between modules, to stand in
for reading the diff line by line. It reads the crate at two revisions, pairs
up the items, and prints what a reviewer still has to look at.

    check-moved-items.py [--base REV] [--head REV] [--expect-changed NAME]...

`--base` defaults to the merge base with origin/develop and `--head` to the
working tree. Nothing is checked out or written.

An item is compared as tokens, with its attributes, its comments and the
attributes of the modules around it. Whitespace is ignored, and so is the
trailing comma rustfmt adds when it wraps a list. Differences are:

  allowed   `use` and `mod` lines, which are counted, and new `//!` module
            docs and the visibility of an item, field, method or module,
            which are printed for review.
  listed    a path whose `crate::`, `super::`, `self::` or module prefix
            changed and which still reaches the same item. Printed by
            substitution, with every place.
  refused   anything else. Printed, and the exit status is 1.

Nothing here can tell whether an allowed change was a good one, so the report
names each: every item and free-standing comment that moved and where to,
every visibility that changed, and the text of new module docs. A test module
that moved whole is one line. A path that still reaches a moved item through
the module it left, because that module now imports it, is noted.

Because `use` lines may change, the text of an item is not enough: `f()`
calls something else once the import of `f` is swapped. So every path and
word in an item is also looked up in its module, before and after, through
definitions, imports and globs. It must reach the same item, or the same path
in another crate. A changed path to a name defined more than once in the
crate is refused even if it does.

`--expect-changed NAME` accepts one deliberate change: an item edited, added
or removed. NAME is a name, or as much of its full path as it takes to pick
out one, such as `tests::helper` or `crate::size::parse`. The change is
printed for review. A NAME that matches no change is an error, and so is one
that matches changes to items with different full paths. Items that share a
full path, such as two under opposite `cfg`s, are covered together and
counted.

What it cannot see:

  - Which method a `.name()` call reaches. If two traits supply the name,
    an import can decide, and only the import shows it.
  - A new glob import that brings in a different trait. An explicit import
    of a trait whose name the crate defines twice is refused.
  - A name that comes from a glob of another crate. A new glob of one is
    refused.
  - A name written inside a string, such as `#[serde(default = "f")]`,
    except the `{name}` of a format string.
  - A lone lower-case word that is neither called nor followed by `::`, if
    it has a meaning on one side only. It is taken for a local variable.
  - Where a macro_rules! is in scope, which depends on its position in the
    file. One that moves is noted.
  - The attributes of a `use` line, except its `cfg` where two imports or a
    glob could supply the name.
  - Names a macro defines, and items declared inside a function.
  - The order of items, and so whether a comment that stands alone still
    stands beside what it describes. One that changed module is listed, and
    one that only changed place is not.
  - An item reached through the module it left by a bare name that a glob
    brings in, where that is a module in the same file or a test module's
    own parent. That is how tests are written, so it is not noted. Neither
    is a `$crate::` path in a macro.
  - Anything outside the crate's source directory, Cargo.toml included.

Exits 0 when nothing is refused, 1 when something is, and 2 when a revision
cannot be read, which includes any construct this does not know. A new
construct anywhere in the crate can therefore fail ci-tooling, whose tests
run this over the live source: teach moved_items_rust.py the construct. The
tool is deleted when the main.rs split is finished.
"""

import argparse
import collections
import difflib
import os
import subprocess
import sys
import textwrap
from pathlib import Path

# python3 -I leaves the script's own directory off sys.path.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from moved_items_rust import PLACE_MACROS, Crate, Unreadable  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CRATE = 'src/vmm/src'

# A refusal only has to show what is wrong. An expected change is never cut,
# because this output is the only place it is reviewed.
REFUSED_DIFF_LINES = 40
NAMES_SHOWN = 6
WIDTH = 100


# Reading the two revisions.

def git(repo, *arguments):
    environment = {name: value for name, value in os.environ.items() if not name.startswith('GIT_')}
    result = subprocess.run(['git', '-C', str(repo), *arguments], capture_output=True, env=environment)
    if result.returncode:
        raise Unreadable(f'git {" ".join(arguments)}: {result.stderr.decode(errors="replace").strip()}')
    return result.stdout


def commit(repo, revision):
    return git(repo, 'rev-parse', '--verify', '--quiet', '--end-of-options', f'{revision}^{{commit}}').decode().strip()


def decode(path, content):
    try:
        return content.decode('utf-8')
    except UnicodeDecodeError as error:
        raise Unreadable(f'{path}: {error}') from None


def read_revision(repo, crate, revision):
    files = {}
    for record in git(repo, 'ls-tree', '-r', '-z', '--full-tree', revision, '--', crate + '/').decode().split('\0'):
        if not record.endswith('.rs'):
            continue
        description, path = record.split('\t', 1)
        mode, _, blob = description.split()
        if mode not in ('100644', '100755'):
            raise Unreadable(f'{path}: not a regular file')
        name = path[len(crate) + 1:]
        files[name] = decode(path, git(repo, 'show', '--no-textconv', blob))
    return files


def read_working_tree(repo, crate):
    root = Path(repo) / crate
    files = {}
    for path in sorted(root.rglob('*.rs')):
        if path.is_symlink() or not path.is_file():
            raise Unreadable(f'{path}: not a regular file')
        files[path.relative_to(root).as_posix()] = decode(path, path.read_bytes())
    return files


# Comparing them.

class Change:
    """Something to refuse, unless it was expected."""

    def __init__(self, kind, before, after, reasons, names=None):
        self.kind = kind            # changed, added, removed, context, meaning, place or import
        self.before = before
        self.after = after
        self.reasons = reasons
        self.names = names or {entry.full_name for entry in (before, after) if entry}

    def matching(self, wanted):
        return {name for name in self.names if name == wanted or name.endswith('::' + wanted)}


def describe(targets):
    """Say in words what a path reaches."""
    words = []
    for target in targets:
        if target[0] == 'item':
            words.append('::'.join((target[1].full_name,) + target[2]))
        elif target[0] == 'module':
            words.append('::'.join(('crate',) + target[1]))
        elif target[0] == 'nowhere':
            words.append(f'nothing at {target[1]}')
        elif '::' in target[1]:
            words.append(f'{target[1]}, outside the crate')
        else:
            words.append('no item or import')
    return ' or '.join(sorted(words))


def texts(units):
    return tuple(unit.text for unit in units)


class Comparison:
    def __init__(self, base, head):
        self.base = base
        self.head = head
        self.partner = {}       # base Entry -> head Entry, where the text is the same
        self.replaced = {}      # base Entry -> head Entry, where it is not
        self.references = {}    # Entry -> every reference it makes
        self.assumed = set()
        self.changes = []
        self.listed = {}        # (file, offset, before text, after text) -> line
        self.visibility = []    # (before text, after text, file, line, whose)
        left, right = self.pair()
        self.leftovers(left, right)
        for before, after in self.partner.items():
            self.check_pair(before, after)
        self.compare_visibility()
        self.check_imports()

    @staticmethod
    def items(crate):
        return [entry for entry in crate.entries if entry.kind != 'use']

    # Pairing.

    def pair(self):
        left, right = self.items(self.base), self.items(self.head)
        left, right = self.match(left, right, self.exact_key, self.exact_key)
        return self.match(left, right, lambda entry: self.loose_key(self.base, entry),
                          lambda entry: self.loose_key(self.head, entry))

    @staticmethod
    def exact_key(entry):
        return (entry.context, texts(entry.raw.header), texts(entry.raw.units))

    def loose_key(self, crate, entry):
        return (entry.context, self.canonical(crate, entry, entry.raw.header),
                self.canonical(crate, entry, entry.raw.units))

    def canonical(self, crate, entry, units):
        """Return the units' text with the module prefix taken off each path."""
        if entry.kind == 'macro':
            # Its paths are read where it is used, which is not known here.
            return texts(units)
        return tuple(self.unprefixed(crate, entry, unit) if unit.reference and len(unit.reference.path) > 1
                     else unit.text for unit in units)

    @staticmethod
    def unprefixed(crate, entry, unit):
        path, found = unit.reference.path, set()
        for target in crate.meaning(entry.module, unit.reference):
            if target[0] == 'module':
                found.add(path[-1:])
            elif target[0] == 'item':
                tail = (target[1].raw.name,) + target[2]
                found.add(tail if path[-len(tail):] == tail else path)
            else:
                found.add(path)
        return '::'.join(found.pop()) if len(found) == 1 else unit.text

    def match(self, left, right, left_key, right_key):
        """Pair entries whose keys are equal, and return the rest of each side."""
        groups = collections.defaultdict(lambda: ([], []))
        for entry in left:
            groups[left_key(entry)][0].append(entry)
        for entry in right:
            groups[right_key(entry)][1].append(entry)
        for befores, afters in groups.values():
            self.partner.update(self.assign(befores, afters))
        taken = set(self.partner.values())
        return ([entry for entry in left if entry not in self.partner],
                [entry for entry in right if entry not in taken])

    def assign(self, befores, afters):
        """Pair interchangeable entries, nearest first."""
        if len(befores) == 1 and len(afters) == 1:
            return {befores[0]: afters[0]}
        scored = []
        for i, before in enumerate(befores):
            for j, after in enumerate(afters):
                score = (self.reaches_same(before, after), before.module == after.module,
                         before.module[-1:] == after.module[-1:], before.path == after.path)
                scored.append((tuple(not part for part in score), abs(i - j), i, j))
        pairs, used = {}, set()
        for _, _, i, j in sorted(scored):
            if befores[i] not in pairs and j not in used:
                pairs[befores[i]] = afters[j]
                used.add(j)
        return pairs

    # Whether names still mean what they did.

    def same_item(self, before, after):
        name = before.raw.name
        if name != after.raw.name:
            return False
        if len(self.base.by_name[name]) == 1 and len(self.head.by_name[name]) == 1:
            return True
        if self.partner.get(before) is after or self.replaced.get(before) is after:
            return True
        # Two functions with one text are interchangeable if everything they
        # reach is, and assuming so while checking is what ends the recursion.
        # Two statics are not, and two types may differ in their impls.
        if before.kind not in ('fn', 'const', 'type'):
            return False
        if self.loose_key(self.base, before) != self.loose_key(self.head, after):
            return False
        if (before, after) in self.assumed:
            return True
        self.assumed.add((before, after))
        try:
            return self.reaches_same(before, after)
        finally:
            self.assumed.discard((before, after))

    def reaches_same(self, before, after):
        return not any(True for _ in self.moved_meanings(before, after))

    def same_target(self, before, after):
        if before[0] != after[0]:
            return False
        if before[0] == 'item':
            return before[2] == after[2] and self.same_item(before[1], after[1])
        if before[0] == 'module' and before[1] and after[1]:
            name = before[1][-1]
            return before[1] == after[1] or (
                name == after[1][-1]
                and len(self.base.module_names[name]) == 1 and len(self.head.module_names[name]) == 1)
        return before[1] == after[1]

    def same_targets(self, before, after):
        return (all(any(self.same_target(one, other) for other in after) for one in before)
                and all(any(self.same_target(one, other) for one in before) for other in after))

    def moved_meanings(self, before, after):
        """Yield (path, old targets, new targets) for each path in both that now differs."""
        if before.kind == 'macro':
            return
        for reference in sorted(self.all_references(self.base, before) & self.all_references(self.head, after)):
            old = self.base.meaning(before.module, reference)
            new = self.head.meaning(after.module, reference)
            if self.same_targets(old, new):
                continue
            if reference.use == 'loose' and any(targets == {('outside', reference.path[0])} for targets in (old, new)):
                continue
            yield '::'.join(reference.path), old, new

    def all_references(self, crate, entry):
        """An entry's references, and those in the body of each macro it calls.

        A macro's words are looked up where it is called, so they belong to
        the caller.
        """
        if entry not in self.references:
            found, queue = set(), list(entry.raw.references | entry.raw.header_references)
            while queue:
                reference = queue.pop()
                if reference in found:
                    continue
                found.add(reference)
                if reference.use == 'macro':
                    queue += [inner for target in crate.meaning(entry.module, reference)
                              if target[0] == 'item' for inner in target[1].raw.references]
            self.references[entry] = found
        return self.references[entry]

    # What to say about each pair.

    def check_pair(self, before, after):
        for reasons, kind in ((self.meaning_reasons(before, after), 'meaning'),
                              (self.path_reasons(before, after), 'changed'),
                              (self.place_reasons(before, after), 'place')):
            if reasons:
                self.changes.append(Change(kind, before, after, reasons))

    def meaning_reasons(self, before, after):
        return [f'`{path}` now means {describe(new)}, and meant {describe(old)}'
                for path, old, new in self.moved_meanings(before, after)]

    def path_reasons(self, before, after):
        """List each changed path, and return a reason for each that is not the same item."""
        reasons = []
        for old, new in zip(before.raw.header + before.raw.units, after.raw.header + after.raw.units):
            if old.text == new.text:
                continue
            change = f'`{old.text}` became `{new.text}`'
            olds = self.base.meaning(before.module, old.reference)
            news = self.head.meaning(after.module, new.reference)
            if not all(target[0] in ('item', 'module') for target in olds | news) or not self.same_targets(olds, news):
                reasons.append(f'{change}, which is {describe(news)} and was {describe(olds)}')
                continue
            count = max(self.times_defined(target) for target in olds | news)
            if count > 1:
                reasons.append(f'{change}, and the crate defines that name {count} times')
                continue
            # Every member of an impl carries its header, which is one place.
            self.listed[(after.path, new.start, old.text, new.text)] = after.line_at(new.start)
        return reasons

    def times_defined(self, target):
        if target[0] == 'module':
            names = [crate.module_names.get(target[1][-1], []) if target[1] else [] for crate in (self.base, self.head)]
        else:
            names = [crate.by_name.get(target[1].raw.name, []) for crate in (self.base, self.head)]
        return max(len(found) for found in names)

    def place_reasons(self, before, after):
        if (before.path, before.module) == (after.path, after.module):
            return []
        used = {reference.path[-1] for reference in self.all_references(self.head, after) if reference.use == 'macro'}
        reasons = [f'`{name}!` depends on the file it is in, and this moved from {before.path} to {after.path}'
                   for name in sorted(used & PLACE_MACROS)]
        if before.kind == 'macro' and self.times_defined(('item', after, ())) > 1:
            reasons.append(f'this moved from {before.path} to {after.path}, and the crate defines that name '
                           f'{self.times_defined(("item", after, ()))} times, so which one a call reaches may differ')
        return reasons

    def compare_visibility(self):
        """Name everything whose visibility changed.

        The places in an item whose text changed do not line up, so only its
        own visibility is compared. Its fields are in its diff.
        """
        for before, after in [*self.partner.items(), *self.replaced.items()]:
            old, new = before.raw.visibility, after.raw.visibility
            if before in self.replaced:
                old, new = ({0: found for found in side.values() if not found.name} for side in (old, new))
            for place in sorted(old.keys() | new.keys()):
                was, now = (side[place].text if place in side else '' for side in (old, new))
                if was == now:
                    continue
                name = (new.get(place) or old[place]).name
                whose = f'{after.kind} {after.label}'
                if name:
                    whose = f'{name} in {after.label}' if ' ' in name else f'field {after.label}.{name}'
                at = after.raw.units[place].start if before not in self.replaced else (
                    new[place].start if place in new else after.raw.first)
                self.visibility.append((was, now, after.path, after.line_at(at), whose))
        for module in self.base.module_lines.keys() & self.head.module_lines.keys():
            old, (new, path, line) = self.base.module_lines[module][0], self.head.module_lines[module]
            if old != new:
                self.visibility.append((old, new, path, line, f'mod {module[-1]}'))

    def moves(self):
        """Return {(old module, new module): [(before, after)]} for everything that changed module."""
        moves = collections.defaultdict(list)
        for before, after in self.partner.items():
            if before.module != after.module:
                moves[(before.module, after.module)].append((before, after))
        return moves

    def is_whole_test_module(self, old, new):
        """True if everything in a test module moved to one place and is still for tests."""
        entries = [entry for entry in self.items(self.base) if entry.module == old]
        return all(entry in self.partner and self.partner[entry].module == new and '#[cfg(test)]' in entry.context
                   for entry in entries)

    def detours(self):
        """Find paths that reach a moved item through the module it left.

        Returns {(that module, item): [(file, line)]}.
        """
        origin = {after: before for before, after in [*self.partner.items(), *self.replaced.items()]}
        found = collections.defaultdict(set)
        for entry in self.head.entries:
            if entry.kind == 'use':
                paths = [(leaf.path, 'any', leaf.start) for leaf in entry.raw.leaves]
            else:
                paths = [(unit.reference.path, self.head.space_of(unit.reference), unit.start)
                         for unit in entry.raw.header + entry.raw.units if unit.reference]
            for path, space, start in paths:
                if entry.kind == 'macro' and path[0] != 'crate':
                    continue
                for module, item, by_glob in self.head.suppliers(entry.module, path, space):
                    if item not in origin or origin[item].module != module:
                        continue
                    files = self.head.module_files
                    if by_glob and (files[entry.module] == files[module]
                                    or entry.module[:-1] == module and '#[cfg(test)]' in entry.context):
                        continue
                    found[(module, item)].add((entry.path, entry.line_at(start), start))
        return {key: [place[:2] for place in sorted(places)] for key, places in found.items()}

    # What found no pair.

    def leftovers(self, left, right):
        """Pair what is left by name, to show a change rather than a loss and a gain."""
        def same_text(crate, entry):
            return (entry.kind, self.canonical(crate, entry, entry.raw.units))

        def same_name(entry):
            return (entry.kind, entry.full_name if entry.kind == 'module docs' else entry.label)

        kinds = {}
        for kind, left_key, right_key in (
                ('context', lambda entry: same_text(self.base, entry), lambda entry: same_text(self.head, entry)),
                ('changed', same_name, same_name)):
            for before, after in self.nearest(left, right, left_key, right_key).items():
                left.remove(before)
                right.remove(after)
                self.replaced[before] = after
                kinds[before] = kind
        for before, after in self.replaced.items():
            reasons = self.context_reasons(before, after) + self.meaning_reasons(before, after)
            reasons += self.place_reasons(before, after)
            self.changes.append(Change(kinds[before], before, after, reasons))
        self.changes += [Change('removed', entry, None, []) for entry in left]
        self.new_docs = [entry for entry in right if entry.kind == 'module docs']
        self.changes += [Change('added', None, entry, []) for entry in right if entry.kind != 'module docs']

    @staticmethod
    def nearest(left, right, left_key, right_key):
        """Pair entries by key: in the same module first, then the most alike."""
        groups = collections.defaultdict(lambda: ([], []))
        for entry in left:
            groups[left_key(entry)][0].append(entry)
        for entry in right:
            groups[right_key(entry)][1].append(entry)
        pairs = {}
        for befores, afters in groups.values():
            scored = []
            for i, before in enumerate(befores):
                for j, after in enumerate(afters):
                    alike = 1.0
                    if len(befores) * len(afters) > 1:
                        alike = difflib.SequenceMatcher(None, texts(before.raw.units), texts(after.raw.units)).ratio()
                    scored.append((before.full_name != after.full_name, before.module != after.module, -alike, i, j))
            used = set()
            for _, _, _, i, j in sorted(scored):
                if befores[i] not in pairs and j not in used:
                    pairs[befores[i]] = afters[j]
                    used.add(j)
        return pairs

    def context_reasons(self, before, after):
        reasons = []
        lost = [text for text in before.context if text not in after.context]
        gained = [text for text in after.context if text not in before.context]
        for verb, attributes in (('lost', lost), ('gained', gained)):
            if attributes:
                reasons.append(f'{verb} {", ".join(attributes)} from the modules around it')
        old, new = before.raw.header, after.raw.header
        if self.canonical(self.base, before, old) != self.canonical(self.head, after, new):
            reasons.append(f'the impl around it was `{" ".join(texts(old)) or "absent"}` '
                           f'and is `{" ".join(texts(new)) or "absent"}`')
        return reasons

    # Imports.

    def check_imports(self):
        """Refuse what an import can change that no item's text shows."""
        reported = {(change.after.module, path.split('::')[0])
                    for change in self.changes if change.before and change.after
                    for path, _, _ in self.moved_meanings(change.before, change.after)}
        for module, scope in self.head.scopes.items():
            where = '::'.join(('crate',) + module)
            old_scope = self.base.scopes.get(module)
            for name, leaves in sorted(scope.imports.items()):
                new = self.targets(self.head, module, leaves)
                old_leaves = old_scope.imports.get(name) if old_scope else None
                old = self.targets(self.base, module, old_leaves or [])
                if name != '_' and old and not self.same_targets(old, new):
                    if (module, name) not in reported:
                        self.changes.append(Change('import', None, None, [
                            f'{self.head_file(module)}: `use` of `{name}` now brings in {describe(new)}, '
                            f'and brought in {describe(old)}'], {f'{where}::{name}'}))
                    continue
                for target in new:
                    if (not old and target[0] == 'item' and target[1].kind == 'trait'
                            and self.times_defined(target) > 1):
                        self.changes.append(Change('import', None, None, [
                            f'{self.head_file(module)}: a new `use` of the trait `{name}`, a name the crate defines '
                            f'{self.times_defined(target)} times, and no text shows which methods it supplies'],
                            {f'{where}::{name}'}))
            old_globs = self.outside_globs(self.base, module) if old_scope else set()
            for path in sorted(self.outside_globs(self.head, module) - old_globs):
                self.changes.append(Change('import', None, None, [
                    f'{self.head_file(module)}: a new `use {path}::*` of another crate, whose names this '
                    f'cannot see'], {f'{where}::{path}::*'}))

    @staticmethod
    def targets(crate, module, leaves):
        return {target for leaf in leaves for target in crate.follow(module, leaf.path, 'any', frozenset())}

    @staticmethod
    def outside_globs(crate, module):
        return {'::'.join(leaf.path) for leaf in crate.scopes[module].globs
                if any(target[0] in ('outside', 'nowhere')
                       for target in crate.follow(module, leaf.path, 'types', frozenset()))}

    def head_file(self, module):
        return self.head.module_files[module]


# Reporting.

def plural(count, noun):
    return f'{count} {noun}' + ('' if count == 1 else 's')


def dedented(entry):
    lines = entry.lines
    first = entry.text.split('\n')[entry.line - 1]
    indent = first[:len(first) - len(first.lstrip())]
    return [(number, text[len(indent):] if text.startswith(indent) else text) for number, text in lines]


def comparable(entry, lines):
    """The lines as diff() compares them: without the item's own visibility, which is reported by name."""
    own = next((found for found in entry.raw.visibility.values() if not found.name), None) if entry else None
    if own is None:
        return [text for _, text in lines]
    spelled = entry.text[own.start:own.end]
    line = entry.line_at(own.start)
    return [text.replace(spelled, '', 1) if number == line else text for number, text in lines]


def diff(before, after):
    """Return the lines that differ, with their line numbers on both sides."""
    old = dedented(before) if before else []
    new = dedented(after) if after else []
    if before and after:
        sides = comparable(before, old), comparable(after, new)
    else:
        sides = [text for _, text in old], [text for _, text in new]
    matcher = difflib.SequenceMatcher(None, *sides, autojunk=False)
    lines = []
    for group in matcher.get_grouped_opcodes(1):
        places = [f'{entry.path}:{side[min(start, len(side) - 1)][0]}'
                  for entry, side, start in ((before, old, group[0][1]), (after, new, group[0][3])) if entry]
        lines.append(f'@@ {" -> ".join(places)}')
        for tag, i, stop_i, j, stop_j in group:
            if tag == 'equal':
                lines += [f'  {text}'.rstrip() for _, text in old[i:stop_i]]
                continue
            lines += [f'- {text}'.rstrip() for _, text in old[i:stop_i]]
            lines += [f'+ {text}'.rstrip() for _, text in new[j:stop_j]]
    return lines


def places(change):
    return ' -> '.join(f'{entry.path}:{entry.line}' for entry in (change.before, change.after) if entry)


def show(change, whole):
    """Print one change. `whole` prints all of an item that has no partner."""
    if change.kind == 'import':
        print(f'  {change.reasons[0]}')
        return
    entry = change.after or change.before
    verb = change.kind if change.kind in ('added', 'removed') else 'changed'
    print(f'  {verb} {entry.kind} {entry.full_name}  ({places(change)})')
    for reason in change.reasons:
        print(f'    {reason}')
    if change.kind in ('changed', 'context') or whole or entry.kind in ('comment', 'module docs'):
        lines = diff(change.before, change.after)
        hidden = 0 if whole else max(0, len(lines) - REFUSED_DIFF_LINES)
        for line in lines[:len(lines) - hidden]:
            print(f'    {line}'.rstrip())
        if hidden:
            print(f'    ... and {plural(hidden, "more line")}')


def show_refused(changes):
    """Print refusals, giving a reason many items share only once."""
    shared = collections.defaultdict(list)
    for change in changes:
        if change.kind in ('context', 'meaning', 'place') and change.reasons:
            shared[tuple(change.reasons)].append(change)
        else:
            show(change, whole=False)
    for reasons, group in shared.items():
        if len(group) == 1:
            show(group[0], whole=False)
            continue
        print(f'  changed {plural(len(group), "item")} alike:')
        for reason in reasons:
            print(f'    {reason}')
        for change in group[:NAMES_SHOWN]:
            print(f'      {(change.after or change.before).full_name}  ({places(change)})')
        if len(group) > NAMES_SHOWN:
            print(f'      ... and {len(group) - NAMES_SHOWN} more')


def sort_expected(changes, wanted):
    """Split changes into those a NAME covers and the rest, with complaints about the NAMEs."""
    expected, problems, covered = [], [], set()
    for name in wanted:
        matches = [(change, change.matching(name)) for change in changes if change.matching(name)]
        if not matches:
            problems.append(f'--expect-changed {name}: nothing of that name changed')
            continue
        # One change can have two full paths, if the item also moved.
        common = set.intersection(*(names for _, names in matches))
        if len(matches) > 1 and not common:
            full = sorted(set.union(*(names for _, names in matches)))
            problems.append(f'--expect-changed {name}: matches different items, so name one of them in full: '
                            f'{", ".join(full)}')
            continue
        expected.append((name, [change for change, _ in matches]))
        covered.update(id(change) for change, _ in matches)
    return expected, [change for change in changes if id(change) not in covered], problems


def count_lines(before, after):
    old, new = collections.Counter(list(before)), collections.Counter(list(after))
    return f'{(new - old).total()} added, {(old - new).total()} removed'


def imports(crate):
    return [(entry.module, leaf.path, leaf.name) for entry in crate.entries if entry.kind == 'use'
            for leaf in entry.raw.leaves]


def tally(entries):
    comments = sum(entry.kind in ('comment', 'module docs') for entry in entries)
    items = plural(len(entries) - comments, 'item')
    return f'{items} and {plural(comments, "free comment")}' if comments else items


def spell(module):
    return '::'.join(('crate',) + module)


def title_of(entry):
    if entry.kind in ('comment', 'module docs'):
        return entry.raw.name if entry.kind == 'comment' else 'module docs'
    return f'{entry.kind} {entry.label}'


def print_places(places, indent):
    """Print (file, line) pairs, one file to a line and wrapped."""
    by_file = collections.defaultdict(collections.Counter)
    for path, line in places:
        by_file[path][line] += 1
    for path, lines in sorted(by_file.items()):
        numbers = ', '.join(f'{line}' + (f' (x{count})' if count > 1 else '') for line, count in sorted(lines.items()))
        print(textwrap.fill(f'{path}:{numbers}', WIDTH, initial_indent=indent, subsequent_indent=indent + '    ',
                            break_long_words=False, break_on_hyphens=False))


def report_counts(comparison, expected, refused):
    base, head = comparison.base, comparison.head
    visibility = collections.Counter('added' if not old else 'lost' if not new else 'altered'
                                     for old, new, *_ in comparison.visibility)
    print(f'  before      {tally(comparison.items(base))}, in {len(base.files)} files')
    print(f'  after       {tally(comparison.items(head))}, in {len(head.files)} files')
    print(f'  moved       {sum(len(pairs) for pairs in comparison.moves().values())}')
    print(f'  visibility  {visibility["added"]} added, {visibility["altered"]} altered, {visibility["lost"]} lost')
    print(f'  imports     {count_lines(imports(base), imports(head))}')
    print(f'  mod lines   {count_lines(base.module_lines, head.module_lines)}')
    print(f'  module docs {len(comparison.new_docs)} added')
    print(f'  paths       {len(comparison.listed)} changed')
    print(f'  expected    {plural(expected, "change")}')
    print(f'  refused     {refused}')


def reexports(crate):
    """Return {(module, path as written): the modules and items it passes on}."""
    found = {}
    for entry in crate.entries:
        for leaf in entry.raw.leaves:
            if leaf.public:
                path = '::'.join(leaf.path) + ('::*' if leaf.name == '*' else '')
                targets = crate.follow(entry.module, leaf.path, 'any', frozenset())
                found.setdefault((entry.module, path), set()).update(target[1] for target in targets)
    return found


def report_notes(comparison):
    base, head = comparison.base, comparison.head
    notes = [(f'macro {before.raw.name}! moved from {before.path} to {after.path}, and is in scope only '
              f'after its definition unless imported by path', ())
             for before, after in comparison.partner.items()
             if before.kind == 'macro' and (before.path, before.module) != (after.path, after.module)]
    notes += [(f'#[macro_use] was {verb} on module {"::".join(module)}', ())
              for verb, modules in (('added', head.macro_use - base.macro_use),
                                    ('removed', base.macro_use - head.macro_use))
              for module in sorted(modules)]
    detours = comparison.detours()
    old_exports = reexports(base)
    for (module, path), passed_on in sorted(reexports(head).items(), key=lambda export: export[0]):
        if (module, path) in old_exports:
            continue
        # Whatever is reached through a re-export is said here and not again.
        through = [key for key in detours if key[0] == module and (key[1] in passed_on or key[1].module in passed_on)]
        places = sorted(place for key in through for place in detours.pop(key))
        used = f', through which what moved is reached from {plural(len(places), "place")}:' if places else ''
        notes.append((f'{spell(module)} now re-exports {path}{used}', places))
    for (module, item), places in sorted(detours.items(), key=lambda detour: (detour[0][0], detour[0][1].full_name)):
        notes.append((f'{item.full_name} left {spell(module)}, and is still reached through there from '
                      f'{plural(len(places), "place")}:', places))
    if notes:
        print('\nTo note:')
        for note, places in notes:
            print(f'  {note}')
            print_places(places, '    ')


def report_moves(comparison):
    """Name what moved, and return the entries a whole test module accounts for."""
    whole = set()
    moves = comparison.moves()
    if moves:
        print('\nMoved:')
    for (old, new), pairs in sorted(moves.items()):
        entries = sorted((after for _, after in pairs), key=lambda entry: (entry.path, entry.raw.first))
        if comparison.is_whole_test_module(old, new):
            whole.update(entries)
            print(f'  {spell(old)} -> {spell(new)}:')
            print(f'    {entries[0].path}:{entries[0].line} the whole test module, all {tally(entries)}')
            continue
        print(f'  {spell(old)} -> {spell(new)}, {tally(entries)}:')
        for entry in entries:
            print(f'    {entry.path}:{entry.line} {title_of(entry)}')
    return whole


def report_visibility(comparison):
    if not comparison.visibility:
        return
    print('\nVisibility:')
    groups = collections.defaultdict(list)
    for old, new, path, line, whose in comparison.visibility:
        groups[(old or 'private', new or 'private')].append((path, line, whose))
    for (old, new), places in sorted(groups.items()):
        print(f'  {old} -> {new}, {len(places)}:')
        for path, line, whose in sorted(places):
            print(f'    {path}:{line} {whose}')


def report_docs(comparison, whole):
    """Print module docs that are new to their module, which may no longer be true."""
    moved = [after for pairs in comparison.moves().values() for _, after in pairs
             if after.kind == 'module docs' and after not in whole]
    docs = sorted(comparison.new_docs + moved, key=lambda entry: (entry.path, entry.raw.first))
    if docs:
        print('\nModule docs, to review here:')
    for entry in docs:
        print(f'  {entry.path}:{entry.line} {spell(entry.module)}')
        for _, text in dedented(entry):
            print(f'    {text}'.rstrip())


def report_paths(comparison):
    if not comparison.listed:
        return
    print('\nPaths that changed and still reach the same item:')
    groups = collections.defaultdict(list)
    for (path, _, old, new), line in comparison.listed.items():
        groups[(old, new)].append((path, line))
    for (old, new), places in sorted(groups.items()):
        print(f'  {old} -> {new}, {plural(len(places), "place")}:')
        print_places(places, '    ')


def report(comparison, wanted, title):
    """Print everything, with what is refused last so that no list can hide it."""
    expected, refused, problems = sort_expected(comparison.changes, wanted)
    count = len(refused) + len(problems)
    print(title)
    report_counts(comparison, sum(len(changes) for _, changes in expected), count)
    report_notes(comparison)
    whole = report_moves(comparison)
    report_visibility(comparison)
    report_docs(comparison, whole)
    report_paths(comparison)

    if expected:
        print('\nExpected changes, to review here:')
        for name, changes in expected:
            print(f'  --expect-changed {name} covers {plural(len(changes), "change")}')
            for change in changes:
                show(change, whole=True)

    if count:
        print('\nRefused:')
        show_refused(refused)
        for problem in problems:
            print(f'  {problem}')
        print(f'\nREFUSED: {plural(count, "problem")}, under "Refused" above.')
        return 1
    print('\nOK: nothing else changed.')
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--base', metavar='REV', help='default: the merge base with origin/develop')
    parser.add_argument('--head', metavar='REV', help='default: the working tree')
    parser.add_argument('--expect-changed', metavar='NAME', action='append', default=[])
    parser.add_argument('--repo', default=REPO_ROOT, help='the repository to read')
    parser.add_argument('--crate', default=CRATE, help='the directory holding main.rs, from the top of the repository')
    arguments = parser.parse_args(argv)
    repo, crate = arguments.repo, arguments.crate.rstrip('/')
    try:
        head = commit(repo, arguments.head) if arguments.head else None
        if arguments.base:
            base = commit(repo, arguments.base)
        else:
            base = git(repo, 'merge-base', 'origin/develop', head or 'HEAD').decode().strip()
        crates = []
        for name, files in ((base[:12], read_revision(repo, crate, base)),
                            (head[:12] if head else 'the working tree',
                             read_revision(repo, crate, head) if head else read_working_tree(repo, crate))):
            try:
                crates.append(Crate(files))
            except Unreadable as error:
                raise Unreadable(f'in {name}: {error}') from None
        title = f'{crate} from {base[:12]} to {head[:12] if head else "the working tree"}'
        return report(Comparison(*crates), arguments.expect_changed, title)
    except Unreadable as error:
        print(f'check-moved-items: {error}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
