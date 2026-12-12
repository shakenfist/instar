#!/usr/bin/env python3
"""Unit tests for the install example version checker.

Each test builds a small repository in a temporary directory and runs the
checker over it, so a test that expects a failure proves the checker can
fail, not just that today's tree is clean.
"""

# audit-ok: plan-reference-file -- every PLAN-*.md path in this file is
# fixture content, written into a temporary tree that the checker is then
# run over. `docs/plans/PLAN-x.md` is the plan the synthetic repository
# has, and it must not resolve against this repository: a test that
# builds its own tree proves the checker can fail, which a test reading
# today's docs/plans/ cannot. There are no pointers here to rot.

import contextlib
import importlib.util
import io
import os
import shutil
import tempfile
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    'check_install_versions', os.path.join(_HERE, 'check-install-versions.py'))
checker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checker)

REPO_ROOT = os.path.dirname(os.path.dirname(_HERE))

URL = ('curl -sLO "https://github.com/shakenfist/instar/releases/download/'
       'v${VERSION}/instar.deb"\n')


def example(version):
    return f'```bash\nVERSION={version}\n{URL}```\n'


def good_tree(version='0.3.0'):
    return {
        'src/vmm/Cargo.toml': (f'[package]\nname = "instar"\nversion = "{version}"\n\n'
                               '[dependencies]\nx = { version = "9.9.9" }\n'),
        'README.md': f'# instar\n\n{example(version)}',
        'docs/installation.md': f'# Installing\n\n{example(version)}\n{example(version)}',
        'docs/development.md': '# Dev\n\nRun `make propose-release VERSION=0.2.0` and VERSION=x.y.z.\n',
        'docs/plans/PLAN-x.md': '# Plan\n\nVERSION=0.1.0\n',
    }


class CheckerTestCase(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        self.write_tree(good_tree())

    def write_tree(self, tree):
        for name, content in tree.items():
            self.write(name, content)

    def write(self, name, content):
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8') as f:
            f.write(content)

    def read(self, name):
        with open(os.path.join(self.root, name), encoding='utf-8') as f:
            return f.read()

    def run_main(self, *args):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = checker.main(['--root', self.root, *args])
        return rc, out.getvalue() + err.getvalue()


class CheckTest(CheckerTestCase):
    def test_consistent_tree_passes(self):
        rc, out = self.run_main()
        self.assertEqual(0, rc, out)

    def test_stale_example_names_file_line_and_fix(self):
        self.write('docs/installation.md', f'# Installing\n\n{example("0.3.0")}\n{example("0.2.0")}')
        rc, out = self.run_main()
        self.assertEqual(1, rc)
        self.assertIn('docs/installation.md:9:', out)
        self.assertIn('names 0.2.0', out)
        self.assertIn('make set-version VERSION=0.3.0', out)

    def test_stale_example_in_readme(self):
        self.write('README.md', f'# instar\n\n{example("0.2.0")}')
        rc, out = self.run_main()
        self.assertEqual(1, rc)
        self.assertIn('README.md:4:', out)

    def test_stale_download_url_alone_is_caught(self):
        self.write('README.md', '# instar\n\nSee releases/download/v0.2.0/instar.deb\n')
        rc, out = self.run_main()
        self.assertEqual(1, rc)
        self.assertIn('README.md:3:', out)

    def test_newer_example_than_cargo_is_also_wrong(self):
        self.write('src/vmm/Cargo.toml', '[package]\nversion = "0.3.0"\n')
        self.write('README.md', f'# instar\n\n{example("0.4.0")}')
        rc, _ = self.run_main()
        self.assertEqual(1, rc)

    def test_authoritative_version_is_the_vmm_package_version(self):
        self.write('src/vmm/Cargo.toml', '[package]\nversion = "0.4.0"\n')
        rc, out = self.run_main()
        self.assertEqual(1, rc)
        self.assertIn('make set-version VERSION=0.4.0', out)

    def test_dependency_version_does_not_count(self):
        self.write('src/vmm/Cargo.toml', '[package]\nversion = "0.3.0"\n[dependencies]\nversion = "9.9.9"\n')
        rc, out = self.run_main()
        self.assertEqual(0, rc, out)

    def test_prose_and_command_examples_are_not_install_examples(self):
        self.write('docs/development.md', '# Dev\n\nmake propose-release VERSION=0.2.0 and v0.2.0\n')
        rc, out = self.run_main()
        self.assertEqual(0, rc, out)

    def test_plans_are_not_scanned(self):
        self.write('docs/plans/PLAN-x.md', '# Plan\n\nVERSION=0.1.0\n')
        rc, out = self.run_main()
        self.assertEqual(0, rc, out)

    def test_unlisted_page_with_an_example_fails(self):
        self.write('docs/quickstart.md', f'# Quick\n\n{example("0.3.0")}')
        rc, out = self.run_main()
        self.assertEqual(1, rc)
        self.assertIn('docs/quickstart.md:4:', out)
        self.assertIn('INSTALL_EXAMPLE_FILES', out)

    def test_listed_page_without_an_example_fails(self):
        self.write('docs/installation.md', '# Installing\n\nNothing here.\n')
        rc, out = self.run_main()
        self.assertEqual(1, rc)
        self.assertIn('docs/installation.md: listed in INSTALL_EXAMPLE_FILES but has no install example', out)

    def test_listed_page_missing_fails(self):
        os.remove(os.path.join(self.root, 'README.md'))
        rc, out = self.run_main()
        self.assertEqual(1, rc)
        self.assertIn('README.md', out)

    def test_every_stale_example_is_reported(self):
        self.write('README.md', f'# instar\n\n{example("0.2.0")}')
        self.write('docs/installation.md', f'# I\n\n{example("0.2.0")}\n{example("0.1.0")}')
        rc, out = self.run_main()
        self.assertEqual(1, rc)
        self.assertIn('3 install example problem(s)', out)

    def test_quoted_exported_and_commented_spellings_are_examples(self):
        for spelling in ('VERSION="0.2.0"', "VERSION='0.2.0'",
                         'export VERSION=0.2.0', '  VERSION=0.2.0  # deb'):
            self.write('README.md', f'# instar\n\n{spelling}\n')
            rc, out = self.run_main()
            self.assertEqual(1, rc, spelling)
            self.assertIn('README.md:3: install example names 0.2.0', out)

    def test_mismatched_quotes_are_not_an_example(self):
        self.assertEqual([], checker.line_versions('VERSION="0.2.0\''))

    def test_unlisted_root_page_with_an_example_fails(self):
        self.write('ARCHITECTURE.md', f'# Arch\n\n{example("0.3.0")}')
        rc, out = self.run_main()
        self.assertEqual(1, rc)
        self.assertIn('ARCHITECTURE.md:4:', out)
        self.assertIn('INSTALL_EXAMPLE_FILES', out)

    def test_prerelease_version_is_compared_whole(self):
        self.write('src/vmm/Cargo.toml', '[package]\nversion = "0.4.0-rc1"\n')
        rc, out = self.run_main()
        self.assertEqual(1, rc)
        self.assertIn('VERSION=0.4.0-rc1', out)


class SetVersionTest(CheckerTestCase):
    def test_rewrites_every_example_and_check_then_passes(self):
        self.write('src/vmm/Cargo.toml', '[package]\nversion = "9.9.9"\n')
        rc, out = self.run_main('--set', '9.9.9')
        self.assertEqual(0, rc, out)
        for name in ('README.md', 'docs/installation.md'):
            self.assertNotIn('0.3.0', self.read(name))
        self.assertEqual(2, self.read('docs/installation.md').count('VERSION=9.9.9'))
        rc, out = self.run_main()
        self.assertEqual(0, rc, out)

    def test_rewrites_download_urls(self):
        self.write('README.md', '# instar\n\nreleases/download/v0.2.0/instar.deb\n')
        rc, out = self.run_main('--set', '1.0.0')
        self.assertEqual(0, rc, out)
        self.assertIn('releases/download/v1.0.0/instar.deb', self.read('README.md'))

    def test_keeps_quoting_export_and_comment(self):
        self.write('README.md', '# instar\n\nexport VERSION="0.3.0"  # deb\n'
                   "VERSION='0.3.0'\n")
        rc, out = self.run_main('--set', '1.0.0')
        self.assertEqual(0, rc, out)
        self.assertEqual('# instar\n\nexport VERSION="1.0.0"  # deb\n'
                         "VERSION='1.0.0'\n", self.read('README.md'))

    def test_leaves_other_files_and_text_alone(self):
        before = {name: self.read(name) for name in ('docs/development.md', 'docs/plans/PLAN-x.md')}
        self.run_main('--set', '1.0.0')
        for name, text in before.items():
            self.assertEqual(text, self.read(name))
        self.assertIn('# instar\n\n', self.read('README.md'))
        self.assertTrue(self.read('README.md').endswith('```\n'))

    def test_fails_when_a_substitution_did_not_take(self):
        class NoRewrite:
            """Matches as the real pattern does, but rewrites nothing."""
            def __init__(self, real):
                self.match = real.match
                self.finditer = real.finditer

            def sub(self, repl, line):
                return line

        real = checker.ASSIGN_RE
        checker.ASSIGN_RE = NoRewrite(real)
        self.addCleanup(setattr, checker, 'ASSIGN_RE', real)
        rc, out = self.run_main('--set', '1.0.0')
        self.assertEqual(1, rc)
        self.assertIn('README.md:4: still names 0.3.0 after set-version to 1.0.0', out)

    def test_fails_when_a_listed_file_has_no_example(self):
        self.write('docs/installation.md', '# Installing\n\nNothing here.\n')
        rc, out = self.run_main('--set', '1.0.0')
        self.assertEqual(1, rc)
        self.assertIn('docs/installation.md: no install example found to update', out)

    def test_fails_when_a_listed_file_is_missing(self):
        os.remove(os.path.join(self.root, 'docs/installation.md'))
        rc, out = self.run_main('--set', '1.0.0')
        self.assertEqual(1, rc)
        self.assertIn('missing', out)

    def test_rejects_a_malformed_version(self):
        for bad in ('1.0', 'v1.0.0', '1.0.0; rm -rf /'):
            rc, out = self.run_main('--set', bad)
            self.assertEqual(1, rc, bad)
            self.assertIn('is not a version', out)
        self.assertIn('VERSION=0.3.0', self.read('README.md'))


class MakefileWiringTest(unittest.TestCase):
    def target(self):
        with open(os.path.join(REPO_ROOT, 'Makefile'), encoding='utf-8') as f:
            makefile = f.read()
        return makefile.split('\nset-version:', 1)[1].split('\n\n', 1)[0]

    def test_set_version_target_calls_the_script(self):
        self.assertIn('tools/ci/check-install-versions.py --set "$(VERSION)"',
                      self.target())

    def test_script_validates_version_before_any_cargo_toml_changes(self):
        target = self.target()
        self.assertLess(target.index('check-install-versions.py --set'),
                        target.index('sed -i'))

    def test_this_checkout_is_consistent(self):
        rc = checker.main(['--root', REPO_ROOT])
        self.assertEqual(0, rc)


if __name__ == '__main__':
    unittest.main()
