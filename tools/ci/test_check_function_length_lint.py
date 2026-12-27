#!/usr/bin/env python3
"""Unit tests for the function length lint guard.

Runs with plain `python3 -m unittest` (stdlib only, no venv), and is
discovered by the ci-tooling job's "Test the tools/ci Python helpers"
step.

The guard passes on the tree as committed, so a guard that read nothing
would look exactly like agreeing thresholds and
well-formed exemptions. Every case here breaks a fixture in one way and
demands the exit status and the message that names it.

Two groups are the ones worth keeping honest. The wrapped-attribute
cases are the reason this guard matches brackets rather than lines:
rustfmt spreads every real exemption in this repository over four
lines, so a line-based guard would pass a wrapped `#[allow]` -- the
exact thing it exists to refuse -- while still passing its own
single-line test. And the exit-2 cases cover the ways "no problems" can
mean "nothing was looked at": git failing, and a tree with no
clippy.toml or no Rust source in it at all.

Each fixture is a real git repository with the guard copied in, because
the guard enumerates its inputs with `git ls-files` and resolves its
repository root from `__file__`.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHECK = HERE / 'check-function-length-lint.py'
REPO_ROOT = HERE.parent.parent

#: A well-formed exemption, wrapped the way rustfmt wraps every one of
#: the real ones.
WRAPPED_EXPECT = '''#[expect(
    clippy::too_many_lines,
    reason = "one flat arm per input format, each gated by its own build feature"
)]
pub fn read_chain(call_table: &CallTable) -> Result<(), Error> {
    Ok(())
}
'''


class Fixture:
    """A git repository holding the guard, some clippy.toml files and some Rust."""

    #: Both maps are path -> the file's whole text, so a case can write
    #: a commented-out setting or a file that does not carry one at all.
    DEFAULT_THRESHOLDS = {'src/clippy.toml': 'too-many-lines-threshold = 320\n'}
    DEFAULT_SOURCES = {'src/lib.rs': 'fn main() {}\n'}

    def __init__(self, thresholds=None, sources=None, commit=True):
        self.dir = Path(tempfile.mkdtemp())
        (self.dir / 'tools' / 'ci').mkdir(parents=True)
        shutil.copy(CHECK, self.dir / 'tools' / 'ci' / CHECK.name)
        if thresholds is None:
            thresholds = self.DEFAULT_THRESHOLDS
        if sources is None:
            sources = self.DEFAULT_SOURCES
        for name, text in thresholds.items():
            self.write(name, text)
        for name, text in sources.items():
            self.write(name, text)
        if commit:
            self.commit()

    def write(self, name, text):
        path = self.dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def commit(self):
        git = ['git', '-c', 'user.email=test@example.com', '-c', 'user.name=Test']
        subprocess.run(['git', 'init', '-q'], cwd=self.dir, check=True)
        subprocess.run(git + ['add', '-A'], cwd=self.dir, check=True,
                       capture_output=True)
        subprocess.run(git + ['commit', '-q', '-m', 'fixture'], cwd=self.dir,
                       check=True, capture_output=True)

    def run(self):
        env = dict(os.environ, GIT_CEILING_DIRECTORIES=str(self.dir.parent))
        return subprocess.run(
            [sys.executable, '-I', str(self.dir / 'tools' / 'ci' / CHECK.name)],
            cwd=self.dir, capture_output=True, text=True, env=env)

    def cleanup(self):
        shutil.rmtree(self.dir, ignore_errors=True)


class GuardTestCase(unittest.TestCase):

    def check(self, **kwargs):
        fixture = Fixture(**kwargs)
        self.addCleanup(fixture.cleanup)
        return fixture.run()

    def assertClean(self, result):
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('agree on too-many-lines-threshold', result.stdout)

    def assertRefused(self, result, *needles):
        self.assertEqual(1, result.returncode,
                         f'stdout: {result.stdout}\nstderr: {result.stderr}')
        for needle in needles:
            self.assertIn(needle, result.stderr)


class TestTheRealTree(GuardTestCase):
    """The guard passes on this repository, and says what it read."""

    def test_the_committed_tree_is_clean(self):
        result = subprocess.run([sys.executable, '-I', str(CHECK)],
                                cwd=REPO_ROOT, capture_output=True, text=True)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('clippy.toml files agree', result.stdout)

    def test_the_summary_counts_what_it_read(self):
        """A count in the summary is what distinguishes reading from not reading."""
        result = subprocess.run([sys.executable, '-I', str(CHECK)],
                                cwd=REPO_ROOT, capture_output=True, text=True)
        tracked = subprocess.run(['git', 'ls-files', '--', '*clippy.toml'],
                                 cwd=REPO_ROOT, capture_output=True, text=True,
                                 check=True).stdout.split()
        self.assertIn(f'{len(tracked)} clippy.toml files agree', result.stdout)


class TestThresholdAgreement(GuardTestCase):

    def test_agreeing_copies_pass(self):
        self.assertClean(self.check(thresholds={
            'src/clippy.toml': 'allow-unwrap-in-tests = true\n'
                               'too-many-lines-threshold = 320\n',
            'crates/standalone/clippy.toml': 'too-many-lines-threshold = 320\n',
            'crates/guest-protocol/clippy.toml': 'too-many-lines-threshold = 320\n',
        }))

    def test_one_drifted_copy_is_refused_naming_both_values(self):
        result = self.check(thresholds={
            'src/clippy.toml': 'too-many-lines-threshold = 320\n',
            'crates/standalone/clippy.toml': 'too-many-lines-threshold = 300\n',
        })
        self.assertRefused(result, 'disagrees across 2 files',
                           'crates/standalone/clippy.toml:1:', '300',
                           'src/clippy.toml:1:', '320')

    def test_a_copy_missing_the_setting_is_refused(self):
        self.assertRefused(
            self.check(thresholds={
                'src/clippy.toml': 'too-many-lines-threshold = 320\n',
                'crates/standalone/clippy.toml': 'allow-unwrap-in-tests = true\n'}),
            'crates/standalone/clippy.toml: no too-many-lines-threshold')

    def test_a_commented_out_setting_does_not_count(self):
        self.assertRefused(
            self.check(thresholds={
                'src/clippy.toml': 'too-many-lines-threshold = 320\n',
                'crates/standalone/clippy.toml': '# too-many-lines-threshold = 320\n'}),
            'crates/standalone/clippy.toml: no too-many-lines-threshold')

    def test_a_comment_after_the_setting_does_not_change_the_value(self):
        self.assertClean(self.check(thresholds={
            'src/clippy.toml': 'too-many-lines-threshold = 320\n',
            'crates/standalone/clippy.toml': 'too-many-lines-threshold = 320  # from src\n'}))

    def test_a_value_that_is_not_a_number_is_refused(self):
        """Nothing runs clippy in crates/guest-protocol, so nothing else would error."""
        self.assertRefused(
            self.check(thresholds={
                'src/clippy.toml': 'too-many-lines-threshold = 320\n',
                'crates/standalone/clippy.toml': 'too-many-lines-threshold = "320"\n'}),
            'crates/standalone/clippy.toml:1: too-many-lines-threshold is not a number')

    def test_an_untracked_copy_is_not_read(self):
        """git ls-files is the input, so a vendored clippy.toml cannot fail the build."""
        fixture = Fixture()
        self.addCleanup(fixture.cleanup)
        fixture.write('.cargo-cache/registry/src/errno-0.3.15/clippy.toml',
                      'too-many-lines-threshold = 100\n')
        self.assertClean(fixture.run())


class TestReachability(GuardTestCase):
    """A manifest declaring the lint must be able to reach a threshold."""

    #: What a crate outside any workspace with a clippy.toml looks like.
    STANDALONE = ('[package]\nname = "guest-protocol"\n\n'
                  '[lints.clippy]\ntoo_many_lines = "warn"\n')

    def test_a_standalone_crate_with_no_reachable_clippy_toml_is_refused(self):
        """The shape crates/guest-protocol had: a declaration meaning 100, not 320."""
        self.assertRefused(
            self.check(thresholds={'src/clippy.toml': 'too-many-lines-threshold = 320\n'},
                       sources={'crates/guest-protocol/Cargo.toml': self.STANDALONE,
                                'crates/guest-protocol/src/lib.rs': 'fn a() {}\n'}),
            'crates/guest-protocol/Cargo.toml: declares too_many_lines with no '
            'clippy.toml in crates/guest-protocol or any directory above it',
            "clippy's default of 100")

    def test_its_own_clippy_toml_satisfies_it(self):
        self.assertClean(self.check(
            thresholds={'src/clippy.toml': 'too-many-lines-threshold = 320\n',
                        'crates/guest-protocol/clippy.toml':
                            'too-many-lines-threshold = 320\n'},
            sources={'crates/guest-protocol/Cargo.toml': self.STANDALONE,
                     'crates/guest-protocol/src/lib.rs': 'fn a() {}\n'}))

    def test_a_clippy_toml_above_it_satisfies_it(self):
        """Clippy walks up, so a member crate is covered by its workspace root."""
        self.assertClean(self.check(
            thresholds={'crates/standalone/clippy.toml': 'too-many-lines-threshold = 320\n'},
            sources={'crates/standalone/vmm/Cargo.toml':
                         '[lints.clippy]\ntoo_many_lines = "warn"\n',
                     'crates/standalone/vmm/src/main.rs': 'fn main() {}\n'}))

    def test_a_manifest_that_inherits_is_not_asked(self):
        self.assertClean(self.check(
            thresholds={'src/clippy.toml': 'too-many-lines-threshold = 320\n'},
            sources={'elsewhere/Cargo.toml': '[lints]\nworkspace = true\n',
                     'elsewhere/src/lib.rs': 'fn a() {}\n'}))


class TestExemptions(GuardTestCase):

    def test_a_wrapped_expect_with_a_reason_passes(self):
        self.assertClean(self.check(sources={'src/crates/qcow2/src/lib.rs':
                                             WRAPPED_EXPECT}))

    def test_a_wrapped_allow_is_refused(self):
        """The case a line-based guard would miss."""
        source = WRAPPED_EXPECT.replace('#[expect(', '#[allow(')
        self.assertRefused(self.check(sources={'src/vmm/src/main.rs': source}),
                           'src/vmm/src/main.rs:1: #[allow] of too_many_lines',
                           'use #[expect(clippy::too_many_lines, reason = "...")]')

    def test_a_single_line_allow_is_refused(self):
        self.assertRefused(
            self.check(sources={'src/vmm/src/main.rs':
                                'fn a() {}\n#[allow(clippy::too_many_lines)]\nfn b() {}\n'}),
            'src/vmm/src/main.rs:2: #[allow] of too_many_lines')

    def test_an_allow_with_a_reason_is_still_refused(self):
        """Stricter than the audit criterion, which accepts an explained allow."""
        self.assertRefused(
            self.check(sources={'src/vmm/src/main.rs':
                                '#[allow(clippy::too_many_lines, reason = "linear")]\n'
                                'fn a() {}\n'}),
            '#[allow] of too_many_lines')

    def test_an_allow_nested_in_cfg_attr_is_refused(self):
        self.assertRefused(
            self.check(sources={'src/vmm/src/main.rs':
                                '#[cfg_attr(test, allow(clippy::too_many_lines))]\n'
                                'fn a() {}\n'}),
            '#[allow] of too_many_lines')

    def test_an_expect_with_no_reason_is_refused(self):
        self.assertRefused(
            self.check(sources={'src/vmm/src/main.rs':
                                '#[expect(clippy::too_many_lines)]\nfn a() {}\n'}),
            'src/vmm/src/main.rs:1: #[expect] of too_many_lines with no reason')

    def test_an_expect_with_an_empty_reason_is_refused(self):
        self.assertRefused(
            self.check(sources={'src/vmm/src/main.rs':
                                '#[expect(clippy::too_many_lines, reason = "   ")]\n'
                                'fn a() {}\n'}),
            'with an empty reason')

    def test_a_reason_belonging_to_a_sibling_group_does_not_count(self):
        """The reason is read from the group that names the lint, not the attribute."""
        self.assertRefused(
            self.check(sources={'src/vmm/src/main.rs':
                                '#[cfg_attr(test, expect(clippy::too_many_lines), '
                                'expect(dead_code, reason = "not this one"))]\n'
                                'fn a() {}\n'}),
            '#[expect] of too_many_lines with no reason')

    def test_an_expect_of_another_lint_is_not_read_as_this_one(self):
        self.assertClean(self.check(sources={
            'src/vmm/src/main.rs':
                '#[expect(clippy::unwrap_used, reason = "the assertion")]\nfn a() {}\n'}))

    def test_a_reason_containing_a_bracket_does_not_end_the_attribute(self):
        """A `]` inside the reason string would close the attribute early."""
        self.assertClean(self.check(sources={
            'src/vmm/src/main.rs':
                '#[expect(\n    clippy::too_many_lines,\n'
                '    reason = "one arm per field of qemu-img info[0], in output order"\n'
                ')]\nfn a() {}\n'}))

    def test_every_problem_is_reported_with_a_count(self):
        result = self.check(sources={
            'src/vmm/src/main.rs':
                '#[allow(clippy::too_many_lines)]\nfn a() {}\n'
                '#[expect(clippy::too_many_lines)]\nfn b() {}\n'})
        self.assertRefused(result, 'src/vmm/src/main.rs:1:', 'src/vmm/src/main.rs:3:',
                           '2 problem(s) found')

    def test_both_halves_run_even_when_the_first_fails(self):
        """A threshold problem must not hide an exemption problem, or vice versa."""
        result = self.check(
            thresholds={'src/clippy.toml': 'too-many-lines-threshold = 320\n',
                        'crates/standalone/clippy.toml': 'too-many-lines-threshold = 300\n'},
            sources={'src/vmm/src/main.rs': '#[allow(clippy::too_many_lines)]\nfn a() {}\n'})
        self.assertRefused(result, 'disagrees across 2 files',
                           '#[allow] of too_many_lines')


class TestUnreadableTrees(GuardTestCase):
    """"No problems" must not be reachable without reading anything."""

    def test_outside_a_git_checkout_exits_2(self):
        fixture = Fixture(commit=False)
        self.addCleanup(fixture.cleanup)
        result = fixture.run()
        self.assertEqual(2, result.returncode, result.stdout)
        self.assertIn('git ls-files', result.stderr)

    def test_a_tree_with_no_clippy_toml_exits_2(self):
        fixture = Fixture(thresholds={}, commit=False)
        self.addCleanup(fixture.cleanup)
        fixture.commit()
        result = fixture.run()
        self.assertEqual(2, result.returncode, result.stdout)
        self.assertIn('no tracked clippy.toml', result.stderr)

    def test_a_tree_with_no_rust_source_exits_2(self):
        fixture = Fixture(sources={}, commit=False)
        self.addCleanup(fixture.cleanup)
        fixture.commit()
        result = fixture.run()
        self.assertEqual(2, result.returncode, result.stdout)
        self.assertIn('no tracked .rs files', result.stderr)

    def test_a_tracked_file_that_has_gone_missing_exits_2(self):
        fixture = Fixture()
        self.addCleanup(fixture.cleanup)
        (fixture.dir / 'src' / 'clippy.toml').unlink()
        result = fixture.run()
        self.assertEqual(2, result.returncode, result.stdout)
        self.assertIn('cannot read tracked file src/clippy.toml', result.stderr)


if __name__ == '__main__':
    unittest.main()
