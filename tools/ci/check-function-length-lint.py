#!/usr/bin/env python3
"""Check the two parts of the function length lint that clippy cannot check itself.

`clippy::too_many_lines` is enabled in `src/Cargo.toml`'s
`[workspace.lints.clippy]`, and the threshold it fires at lives in
`clippy.toml`. Clippy reads the `clippy.toml` of the directory it runs
in, walking up to the filesystem root from `CARGO_MANIFEST_DIR`, so a
workspace that is not under `src/` cannot share `src/clippy.toml` and
has to carry its own copy of the number. Thirteen files hold it today:
`src/clippy.toml`, the eleven prototype workspaces and
`crates/guest-protocol`. Nothing in clippy notices when one of those
copies drifts -- each run reads exactly one of them and is perfectly
happy with whatever it says -- so a hand-edit that lowers one
prototype's threshold, or a copy made from a stale original, lands
green and the lint quietly means something different in that tree.
This is what notices.

The second half is the `#[expect]` rule. An exemption is written
`#[expect(clippy::too_many_lines, reason = "...")]` and never
`#[allow]`: an `expect` is a lint level the compiler checks, so once
the function is shortened under the threshold rustc reports the
attribute as unfulfilled and it is removed, where an `allow` stays for
ever and silently becomes a licence for the function to grow back. The
rust-function-length-lint consistency audit in shakenfist/development
scans for a *bare* `allow` and accepts one that gives a reason, which
is the floor for a repository whose toolchain predates `expect`. This
repository's rule is stricter -- no `allow` at all, reason or not --
and an empty or missing `reason` on an `expect` is a defect the audit
does not look for either, because it does not scan `expect` at all.
Both halves of the stricter rule were prose in AGENTS.md until this
guard; see "Function length" in docs/development/conventions.md.

Attributes are found by matching brackets rather than line by line,
because rustfmt wraps a long one: every one of the eleven
`#[expect(clippy::too_many_lines, ...)]` attributes in this repository
is spread over four lines, so a line search for
`expect(clippy::too_many_lines` finds none of them, and a line search
for `allow(clippy::too_many_lines` would miss the wrapped `allow` this
guard exists to catch.

Usage: tools/ci/check-function-length-lint.py
Exits 0 with a one-line summary when the tree is clean, 1 naming every
problem by file and line otherwise, and 2 when the tree cannot be read
-- git failing, or a tracked file that has gone missing -- each of
which would otherwise read as "nothing to report".
"""

import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

#: The setting every clippy.toml must carry, and must agree on.
SETTING = 'too-many-lines-threshold'

#: `too-many-lines-threshold = 320`, with the value captured. A line
#: commented out does not count, which is the same reading the audit
#: criterion takes of the lint level itself. A trailing comment is
#: allowed and is not part of the value.
SETTING_RE = re.compile(
    r'^\s*' + re.escape(SETTING) + r'\s*=\s*([^#\s]+)')

#: The lint, as it is named in an attribute. `too_many_lines` without
#: the tool prefix is also how an attribute may name it.
LINT_RE = re.compile(r'\b(?:clippy::)?too_many_lines\b')

#: An `ident(` opening a group inside an attribute: allow, expect,
#: warn, deny or cfg_attr.
GROUP_RE = re.compile(r'(\w+)\s*\(')

#: `reason = "..."`, with the string captured. Rust string escapes do
#: not matter here: the test is whether there is any non-space text in
#: it, and an escape is text.
REASON_RE = re.compile(r'\breason\s*=\s*"([^"]*)"')


class Unreadable(Exception):
    """The tree could not be read, which is not the same as clean."""


def tracked(pattern):
    """The tracked files matching a git pathspec, as repo-relative strings."""
    try:
        out = subprocess.run(
            ['git', 'ls-files', '-z', '--', pattern],
            cwd=REPO_ROOT, check=True, capture_output=True, text=True).stdout
    except (subprocess.CalledProcessError, OSError) as exc:
        raise Unreadable(f'git ls-files {pattern} failed: {exc}') from exc
    return [name for name in out.split('\0') if name]


def read(name):
    """A tracked file's text. A tracked file that cannot be read is an error."""
    try:
        return (REPO_ROOT / name).read_text(encoding='utf-8', errors='replace')
    except OSError as exc:
        raise Unreadable(f'cannot read tracked file {name}: {exc}') from exc


def attributes(text):
    """Every `#[...]` in `text`, as (line number, attribute text) pairs.

    The brackets are matched, so a wrapped attribute comes back whole.
    Rust string literals are respected, because a `]` inside a `reason`
    would otherwise close the attribute early. A `#[` whose brackets
    never balance is not an attribute -- a file that does not parse is
    rustc's to complain about -- and the attributes after it are still
    read, which is why the scan resumes at the opening rather than
    giving up on the file.
    """
    found = []
    i = 0
    while True:
        start = text.find('#[', i)
        if start < 0:
            return found
        i = start + 2
        depth = 0
        j = start + 1
        in_string = False
        while j < len(text):
            c = text[j]
            if in_string:
                if c == '\\':
                    j += 2
                    continue
                if c == '"':
                    in_string = False
            elif c == '"':
                in_string = True
            elif c == '[':
                depth += 1
            elif c == ']':
                depth -= 1
                if depth == 0:
                    found.append((text.count('\n', 0, start) + 1, text[start:j + 1]))
                    i = j + 1
                    break
            j += 1


def enclosing_group(attr, at):
    """The name of the innermost `ident(...)` group in `attr` containing `at`.

    `#[cfg_attr(test, allow(clippy::too_many_lines))]` has to report
    `allow` rather than `cfg_attr`, and a reason written for a sibling
    group -- `allow(clippy::too_many_lines), expect(dead_code, reason =
    "...")` -- must not be read as this group's, so the group's own
    span is returned with it.
    """
    best = None
    for match in GROUP_RE.finditer(attr):
        if match.end() > at:
            break
        depth = 0
        k = match.end() - 1
        in_string = False
        while k < len(attr):
            c = attr[k]
            if in_string:
                if c == '\\':
                    k += 2
                    continue
                if c == '"':
                    in_string = False
            elif c == '"':
                in_string = True
            elif c == '(':
                depth += 1
            elif c == ')':
                depth -= 1
                if depth == 0:
                    break
            k += 1
        if match.end() <= at < k:
            best = (match.group(1), match.end(), k)
    return best


def check_thresholds(problems):
    """Every tracked clippy.toml carries the setting, and they all agree.

    Returns the files read, so the summary can say how many agreed:
    a guard that read one file would otherwise look exactly like a
    guard that found thirteen in agreement.
    """
    files = tracked('*clippy.toml')
    if not files:
        raise Unreadable('no tracked clippy.toml found; wrong directory?')

    values = {}
    for name in files:
        value = None
        for number, line in enumerate(read(name).splitlines(), start=1):
            match = SETTING_RE.match(line)
            if match:
                value = (match.group(1), number)
                break
        if value is None:
            problems.append(f'{name}: no {SETTING}')
        elif not re.fullmatch(r'\d+', value[0]):
            # Clippy refuses a clippy.toml it cannot parse, but only
            # where it runs, and nothing runs clippy in
            # crates/guest-protocol.
            problems.append(
                f'{name}:{value[1]}: {SETTING} is not a number: {value[0]}')
        else:
            values[name] = value

    distinct = {value for value, _ in values.values()}
    if len(distinct) > 1:
        problems.append(
            f'{SETTING} disagrees across {len(values)} files: '
            + ', '.join(sorted(distinct)))
        for name, (value, number) in sorted(values.items()):
            problems.append(f'{name}:{number}: {SETTING} = {value}')
    return files


def check_reachable(problems, threshold_files):
    """Every manifest declaring the lint itself can reach a clippy.toml.

    A crate that inherits with `[lints] workspace = true` takes the
    workspace root's configuration and is not asked. A crate that
    declares `too_many_lines` in its own manifest is asked, because
    clippy's configuration lookup starts at that crate's directory and
    walks up: if the walk finds no clippy.toml the level is still
    `warn`, but the threshold is clippy's default of 100 rather than
    this repository's. That is how `crates/guest-protocol` came to
    declare the lint and mean something else by it, and the next
    standalone crate added the same way would do the same silently --
    doubly so while nothing lints it, since the only symptom is a
    number nobody reads.
    """
    roots = {str(Path(name).parent) for name in threshold_files}
    for name in tracked('*Cargo.toml'):
        if not LINT_RE.search(read(name)):
            continue
        parents = [str(parent) for parent in Path(name).parents]
        if not roots.intersection(parents):
            problems.append(
                f'{name}: declares too_many_lines with no clippy.toml in '
                f'{Path(name).parent} or any directory above it, so the '
                "threshold would be clippy's default of 100")


def check_exemptions(problems):
    """No `#[allow]` of the lint, and every `#[expect]` of it gives a reason."""
    files = tracked('*.rs')
    if not files:
        raise Unreadable('no tracked .rs files found; wrong directory?')

    for name in files:
        text = read(name)
        if not LINT_RE.search(text):
            continue
        for line, attr in attributes(text):
            for hit in LINT_RE.finditer(attr):
                group = enclosing_group(attr, hit.start())
                if group is None:
                    continue
                ident, open_at, close_at = group
                if ident == 'allow':
                    problems.append(
                        f'{name}:{line}: #[allow] of too_many_lines; '
                        'use #[expect(clippy::too_many_lines, reason = "...")]')
                elif ident == 'expect':
                    reason = REASON_RE.search(attr, open_at, close_at)
                    if reason is None:
                        problems.append(
                            f'{name}:{line}: #[expect] of too_many_lines with no reason')
                    elif not reason.group(1).strip():
                        problems.append(
                            f'{name}:{line}: #[expect] of too_many_lines with an empty reason')
    return files


def main():
    problems = []
    try:
        thresholds = check_thresholds(problems)
        check_reachable(problems, thresholds)
        sources = check_exemptions(problems)
    except Unreadable as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 2

    if problems:
        for problem in problems:
            print(f'ERROR: {problem}', file=sys.stderr)
        print(f'check-function-length-lint: {len(problems)} problem(s) found.',
              file=sys.stderr)
        print('See "Function length" in docs/development/conventions.md.', file=sys.stderr)
        return 1

    print(f'check-function-length-lint: {len(thresholds)} clippy.toml files agree on '
          f'{SETTING}, every manifest declaring the lint can reach one, and every '
          f'too_many_lines exemption in {len(sources)} Rust files is an #[expect] '
          'with a reason.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
