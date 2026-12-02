#!/usr/bin/env python3
"""Fail if the Makefile's feature-gated Rust test invocations and the CI
script's copy of them disagree.

`cargo test --release --workspace` with no `--features` compiles no
feature-gated test, so a crate's tests behind a feature run only where
something names that feature. The Makefile's `test-rust` target names
them for a local run; `tools/ci/rust-feature-tests.sh` names them again
for GitHub Actions, whose own cargo step runs the workspace with default
features. The script's header has always said it "mirrors the
feature-gated tail of the Makefile's test-rust target exactly", and the
two lists were hand-mirrored, so nothing made that true.

It was not true. The script's qcow2 line was short by `vhd-input` and
`vhdx-input`, so 19 tests behind the first feature and 42 behind the
second -- 61 covering the qcow2 chain reader's VHD and VHDX arms, which
is guest code -- had never run in GitHub Actions at all (#940). That is
the exact failure class the script was written to close, reappearing
inside the script because the coupling it rests on was a comment.

So the lists are compared rather than mirrored. Each invocation is read
as a crate plus the set of features named for it, and the two sides must
describe the same set of invocations. Feature order and quoting do not
matter: `--features create` and `--features "create"` are one thing, and
a reordered list is not a difference, because cargo does not care and a
guard that reported it would be noise anyone would learn to ignore.

Only the feature-gated invocations are compared. The Makefile's
`--workspace` run is excluded, because the workflow runs that separately
and the script deliberately does not repeat it, and so is the
`test-rust-one` target's `-p "$(RUST_TEST_CRATE)"`, whose crate is an
argument rather than a name.

Pure text parsing: no docker, no cargo, no testdata, so it runs in
pre-commit as well as in the `ci-tooling` job.
"""

import argparse
import re
import shlex
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

MAKEFILE = Path('Makefile')
CI_SCRIPT = Path('tools/ci/rust-feature-tests.sh')

# The Makefile target whose recipe is the authority. Only its recipe is
# read, so another target's cargo invocation cannot be mistaken for one
# of these -- `test-rust-one` has one, parameterised by a variable.
MAKE_TARGET = 'test-rust'

# A cargo test invocation, as either file spells it. The recipe wraps
# with trailing backslashes and joins with `&&`, and both are removed
# before matching, so an invocation split across lines is read whole.
CARGO_RE = re.compile(r'cargo\s+test\b[^&\']*')


def strip_continuations(text):
    """Join backslash-continued lines, so one invocation is one string."""
    return re.sub(r'\\\n\s*', ' ', text)


def makefile_recipe(text, target):
    """The recipe lines of one Makefile target, with continuations joined.

    A recipe is the tab-indented block after `target:`; the first line
    that is neither tab-indented nor blank ends it.
    """
    lines = text.split('\n')
    start = None
    for index, line in enumerate(lines):
        if re.match(rf'^{re.escape(target)}\s*:', line):
            start = index + 1
            break
    if start is None:
        raise SystemExit(
            f'error: no `{target}:` target in {MAKEFILE}, so this guard '
            f'has nothing to read. It is comparing the wrong file or the '
            f'target was renamed; either way do not treat it as a pass.'
        )
    recipe = []
    for line in lines[start:]:
        if line.startswith('\t'):
            recipe.append(line[1:])
        elif line.strip() == '':
            continue
        else:
            break
    return strip_continuations('\n'.join(recipe))


def parse_invocations(text):
    """Every feature-gated `cargo test` invocation in text, normalised.

    Returns a set of `(crate, frozenset(features))`. An invocation with
    no `-p` is a workspace run and is left out, as is one whose crate is
    a make variable rather than a name.
    """
    found = set()
    for match in CARGO_RE.finditer(text):
        try:
            words = shlex.split(match.group(0))
        except ValueError:
            # An unbalanced quote means the match ran past the end of
            # the invocation; the recipe this reads has none.
            continue
        crate = None
        features = set()
        index = 0
        while index < len(words):
            word = words[index]
            if word in ('-p', '--package') and index + 1 < len(words):
                crate = words[index + 1]
                index += 2
                continue
            if word == '--features' and index + 1 < len(words):
                features.update(
                    part for part in words[index + 1].split(',') if part
                )
                index += 2
                continue
            if word.startswith('--features='):
                features.update(
                    part for part in word.split('=', 1)[1].split(',') if part
                )
                index += 1
                continue
            index += 1
        if crate is None or '$' in crate:
            continue
        found.add((crate, frozenset(features)))
    return found


def describe(invocation):
    crate, features = invocation
    if not features:
        return f'-p {crate} (no features)'
    return f'-p {crate} --features {",".join(sorted(features))}'


def compare(make_text, script_text):
    """Report the differences between the two sides, as a list of lines."""
    make_side = parse_invocations(makefile_recipe(make_text, MAKE_TARGET))
    script_side = parse_invocations(script_text)

    problems = []
    for invocation in sorted(make_side - script_side, key=describe):
        crate, features = invocation
        lines = [
            f'  {MAKEFILE} runs {describe(invocation)}, '
            f'{CI_SCRIPT} does not'
        ]
        # The closest invocation for the same crate, by how few features
        # separate it. Reporting every invocation of that crate buries
        # the one difference that matters: qcow2 is run twice, so the
        # #940 defect came with a "nearest" line naming seven features
        # beside the one naming the two that were missing.
        near = sorted(
            (other for other in script_side if other[0] == crate),
            key=lambda other: (len(features ^ other[1]), describe(other)),
        )
        if near:
            other = near[0]
            missing = sorted(features - other[1])
            extra = sorted(other[1] - features)
            if missing or extra:
                lines.append(
                    f'    nearest is {describe(other)}'
                    + (f'; missing {",".join(missing)}' if missing else '')
                    + (f'; extra {",".join(extra)}' if extra else '')
                )
        problems.append('\n'.join(lines))
    for invocation in sorted(script_side - make_side, key=describe):
        crate = invocation[0]
        if any(other[0] == crate for other in make_side):
            # Already reported from the Makefile side, where the nearest
            # match names the feature difference.
            continue
        problems.append(
            f'  {CI_SCRIPT} runs {describe(invocation)}, '
            f'{MAKEFILE} does not'
        )
    return problems, make_side, script_side


def run_check():
    make_path = REPO_ROOT / MAKEFILE
    script_path = REPO_ROOT / CI_SCRIPT
    for path in (make_path, script_path):
        if not path.is_file():
            print(f'error: {path} does not exist', file=sys.stderr)
            return 1

    problems, make_side, _ = compare(
        make_path.read_text(), script_path.read_text()
    )
    if problems:
        print(
            'The feature-gated Rust test invocations disagree between\n'
            f'{MAKEFILE} (the `{MAKE_TARGET}` recipe) and {CI_SCRIPT}:',
            file=sys.stderr,
        )
        print('\n'.join(problems), file=sys.stderr)
        print(
            '\nA feature named in only one of them runs its crate\'s '
            'feature-gated\ntests in only one place. The script exists '
            'because GitHub Actions runs\nthe workspace with default '
            'features, so a feature missing from the\nscript is a test '
            'that never runs in CI at all (#940).',
            file=sys.stderr,
        )
        return 1

    print(
        f'check-rust-feature-tests: {len(make_side)} feature-gated '
        f'invocations agree between {MAKEFILE} and {CI_SCRIPT}.'
    )
    return 0


# Each case is (expected_problem_count, description, makefile, script).
# The makefile text carries a recipe so that the target parse is
# exercised too, with a leading tab on every recipe line.
SELF_TEST_CASES = (
    (
        0,
        'identical lists agree',
        'test-rust: dep\n'
        '\tdocker run \\\n'
        '\t\tbash -c \'cargo test --release -p luks --features "a,b" && \\\n'
        '\t\tcargo test --release -p qcow2 --features create\'\n',
        'cargo test --release -p luks --features "a,b" && \\\n'
        '  cargo test --release -p qcow2 --features create\n',
    ),
    (
        1,
        'the real #940 defect: the script is short two features',
        'test-rust: dep\n'
        '\tbash -c \'cargo test --release -p qcow2 '
        '--features "create,vhd-input,vhdx-input"\'\n',
        'cargo test --release -p qcow2 --features "create"\n',
    ),
    (
        0,
        'feature order is not a difference',
        'test-rust: dep\n'
        '\tbash -c \'cargo test --release -p qcow2 --features "b,a"\'\n',
        'cargo test --release -p qcow2 --features "a,b"\n',
    ),
    (
        0,
        'quoting a single feature is not a difference',
        'test-rust: dep\n'
        '\tbash -c \'cargo test --release -p create --features "x"\'\n',
        'cargo test --release -p create --features=x\n',
    ),
    (
        1,
        'an invocation the script omits entirely',
        'test-rust: dep\n'
        '\tbash -c \'cargo test --release -p luks --features a && \\\n'
        '\t\tcargo test --release -p create\'\n',
        'cargo test --release -p luks --features a\n',
    ),
    (
        1,
        'an invocation only the script has',
        'test-rust: dep\n'
        '\tbash -c \'cargo test --release -p luks --features a\'\n',
        'cargo test --release -p luks --features a && \\\n'
        '  cargo test --release -p gone --features a\n',
    ),
    (
        0,
        'the workspace run is not compared',
        'test-rust: dep\n'
        '\tbash -c \'cargo test --release --workspace --exclude core && \\\n'
        '\t\tcargo test --release -p luks --features a\'\n',
        'cargo test --release -p luks --features a\n',
    ),
    (
        0,
        'another target\'s invocation is not read',
        'test-rust: dep\n'
        '\tbash -c \'cargo test --release -p luks --features a\'\n'
        '\n'
        'test-rust-one: dep\n'
        '\tcargo test --release -p "$(RUST_TEST_CRATE)" --features z\n',
        'cargo test --release -p luks --features a\n',
    ),
    (
        0,
        'a concrete crate in another target is not read',
        'test-rust: dep\n'
        '\tbash -c \'cargo test --release -p luks --features a\'\n'
        '\n'
        'test-coverage: dep\n'
        '\tcargo test --release -p coverage-only --features z\n',
        'cargo test --release -p luks --features a\n',
    ),
    (
        0,
        'a variable crate name in the compared recipe is skipped',
        'test-rust: dep\n'
        '\tbash -c \'cargo test --release -p "$(RUST_TEST_CRATE)" && \\\n'
        '\t\tcargo test --release -p luks --features a\'\n',
        'cargo test --release -p luks --features a\n',
    ),
)


def run_self_test():
    """Check the comparison against hand-built pairs.

    A guard that has only ever been run against a tree it passes has
    not been shown to catch anything, and the case that matters most is
    the one this was written for: a feature list short by two entries.
    """
    bad = 0
    for expected, description, make_text, script_text in SELF_TEST_CASES:
        problems, _, _ = compare(make_text, script_text)
        if len(problems) == expected:
            print(f'  ok: {description}')
        else:
            bad += 1
            print(
                f'  FAIL: {description}: expected {expected} problem(s), '
                f'got {len(problems)}: {problems}',
                file=sys.stderr,
            )
    checks = len(SELF_TEST_CASES)
    if bad:
        print(f'{bad} of {checks} self-test checks failed', file=sys.stderr)
        return 1
    print(f'{checks} self-test checks pass')
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--self-test', action='store_true',
        help='check the comparison against hand-built pairs and exit',
    )
    args = parser.parse_args()
    if args.self_test:
        return run_self_test()
    return run_check()


if __name__ == '__main__':
    sys.exit(main())
