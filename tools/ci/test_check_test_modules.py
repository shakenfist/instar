#!/usr/bin/env python3
"""Unit tests for the documented test module list checker.

Each test builds a small repository in a temporary directory and runs the
checker over it, so a test that expects a failure proves the checker can
fail, not just that today's tree is clean.
"""

import contextlib
import importlib.util
import io
import os
import shutil
import tempfile
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    'check_test_modules', os.path.join(_HERE, 'check-test-modules.py'))
checker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checker)

REPO_ROOT = os.path.dirname(os.path.dirname(_HERE))

DOC = """# Harness

## Test modules

- `tests/test_alpha.py` - The first module
- `tests/test_beta.py` - The second module, whose description
  wraps onto a second line

Supporting files:

- `tests/manifest.json` - Not a module

## Later section

- `tests/test_gamma.py` - Outside the section, so not counted
"""


class CheckerTestCase(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        os.makedirs(os.path.join(self.root, 'tests', 'helpers'))
        os.makedirs(os.path.join(self.root, 'docs', 'testing'))
        for name in ('test_alpha.py', 'test_beta.py', 'base.py',
                     'strace_injection.py', 'helpers/test_inner.py'):
            self.write(f'tests/{name}', '')
        self.write('docs/testing/harness.md', DOC)

    def write(self, name, content):
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8') as f:
            f.write(content)

    def write_package(self):
        """Add a well-formed, documented package, for a test to break in one way."""
        self.write('tests/test_pack/__init__.py', '')
        self.write('tests/test_pack/test_one.py', '')
        self.write('docs/testing/harness.md', DOC.replace(
            'Supporting files:', '- `tests/test_pack/test_one.py` - A packaged module\n\nSupporting files:'))

    def assert_only_problem(self, *expected):
        """Assert the checker fails with one problem, whose line holds each string."""
        code, err = self.run_checker()
        self.assertEqual(1, code)
        self.assertIn('\n1 test module problem(s).', err)
        for text in expected:
            self.assertIn(text, err.splitlines()[0])

    def run_checker(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), \
                contextlib.redirect_stdout(io.StringIO()):
            code = checker.main(['--root', self.root])
        return code, err.getvalue()

    def test_matching_list_passes(self):
        self.assertEqual(self.run_checker(), (0, ''))

    def test_unlisted_module_fails(self):
        self.write('tests/test_delta.py', '')
        code, err = self.run_checker()
        self.assertEqual(code, 1)
        self.assertIn('tests/test_delta.py is not listed', err)

    def test_missing_tests_directory_is_a_problem_not_a_traceback(self):
        shutil.rmtree(os.path.join(self.root, 'tests'))
        code, err = self.run_checker()
        self.assertEqual(1, code)
        self.assertIn('no tests/ directory', err)

    def test_module_in_a_subdirectory_is_not_scanned(self):
        # tests/helpers/test_inner.py exists in the fixture and is unlisted.
        code, _ = self.run_checker()
        self.assertEqual(0, code)

    def test_listed_module_that_does_not_exist_fails(self):
        os.remove(os.path.join(self.root, 'tests', 'test_beta.py'))
        code, err = self.run_checker()
        self.assertEqual(code, 1)
        self.assertIn('docs/testing/harness.md:6: tests/test_beta.py does not exist', err)

    def test_module_listed_only_outside_the_section_fails(self):
        self.write('tests/test_gamma.py', '')
        code, err = self.run_checker()
        self.assertEqual(code, 1)
        self.assertIn('tests/test_gamma.py is not listed', err)

    def test_duplicate_entry_fails(self):
        self.write('docs/testing/harness.md', DOC.replace(
            '- `tests/test_beta.py` - The second',
            '- `tests/test_alpha.py` - Again\n- `tests/test_beta.py` - The second'))
        code, err = self.run_checker()
        self.assertEqual(code, 1)
        self.assertIn('tests/test_alpha.py is listed twice', err)

    def test_missing_section_fails(self):
        self.write('docs/testing/harness.md', '# Harness\n\nNothing here.\n')
        code, err = self.run_checker()
        self.assertEqual(code, 1)
        self.assertIn('no "## Test modules" section found', err)

    def test_heading_inside_a_fence_does_not_end_the_section(self):
        self.write('docs/testing/harness.md', DOC.replace(
            '- `tests/test_beta.py`',
            '```bash\n# a comment, not a heading\n```\n\n- `tests/test_beta.py`'))
        self.assertEqual(self.run_checker(), (0, ''))

    def test_nested_fence_does_not_leak_its_content_into_the_list(self):
        self.write('docs/testing/harness.md', DOC.replace(
            '- `tests/test_beta.py`',
            '````markdown\n```\n- `tests/test_gamma.py` - quoted, not listed\n'
            '```\n````\n\n- `tests/test_beta.py`'))
        self.assertEqual(self.run_checker(), (0, ''))

    def test_tilde_fence_is_not_closed_by_backticks(self):
        self.write('docs/testing/harness.md', DOC.replace(
            '- `tests/test_beta.py`',
            '~~~\n```\n- `tests/test_gamma.py` - quoted, not listed\n~~~\n\n'
            '- `tests/test_beta.py`'))
        self.assertEqual(self.run_checker(), (0, ''))

    def test_backtick_fence_is_not_closed_by_tildes(self):
        self.write('docs/testing/harness.md', DOC.replace(
            '- `tests/test_beta.py`',
            '```\n~~~~\n- `tests/test_gamma.py` - quoted, not listed\n```\n\n'
            '- `tests/test_beta.py`'))
        self.assertEqual(self.run_checker(), (0, ''))

    def test_fence_with_an_info_string_does_not_close_a_fence(self):
        self.write('docs/testing/harness.md', DOC.replace(
            '- `tests/test_beta.py`',
            '```\n```bash\n- `tests/test_gamma.py` - quoted, not listed\n```\n\n'
            '- `tests/test_beta.py`'))
        self.assertEqual(self.run_checker(), (0, ''))

    def test_documented_package_passes(self):
        self.write_package()
        self.assertEqual(self.run_checker(), (0, ''))

    def test_unlisted_module_in_a_package_fails(self):
        self.write_package()
        self.write('tests/test_pack/test_two.py', '')
        self.assert_only_problem('tests/test_pack/test_two.py is not listed: add a line')

    def test_listed_packaged_module_that_does_not_exist_fails(self):
        self.write_package()
        self.write('tests/test_pack/test_two.py', '')
        os.remove(os.path.join(self.root, 'tests/test_pack/test_one.py'))
        code, err = self.run_checker()
        self.assertEqual(1, code)
        self.assertIn('tests/test_pack/test_one.py does not exist: remove its entry', err)

    def test_bullet_for_a_package_that_does_not_exist_fails(self):
        self.write_package()
        shutil.rmtree(os.path.join(self.root, 'tests/test_pack'))
        self.assert_only_problem('tests/test_pack/test_one.py does not exist: remove its entry')

    def test_package_without_init_fails(self):
        self.write_package()
        os.remove(os.path.join(self.root, 'tests/test_pack/__init__.py'))
        self.assert_only_problem('tests/test_pack/: has no __init__.py', 'add an empty one')

    def test_init_with_comments_and_a_docstring_passes(self):
        self.write_package()
        self.write('tests/test_pack/__init__.py',
                   '# A comment.\n"""A docstring.\n\nfrom x import y\n"""\n# More.\n')
        self.assertEqual(self.run_checker(), (0, ''))

    def test_init_holding_code_fails(self):
        for source in ('from .test_one import TestOne\n', '"""Doc."""\nX = 1\n',
                       '"""Doc."""\n"""Not a docstring."""\n'):
            with self.subTest(source=source):
                self.write_package()
                self.write('tests/test_pack/__init__.py', source)
                self.assert_only_problem('tests/test_pack/__init__.py: holds code at line',
                                         'leave only comments and a docstring')

    def test_init_that_does_not_parse_fails(self):
        for source in ('def (\n', 'x = "\0"\n'):
            with self.subTest(source=source):
                self.write_package()
                self.write('tests/test_pack/__init__.py', source)
                self.assert_only_problem('tests/test_pack/__init__.py: does not parse', 'fix it')

    def test_flat_module_beside_a_package_of_the_same_name_fails(self):
        self.write_package()
        self.write('tests/test_alpha/__init__.py', '')
        self.assert_only_problem('tests/test_alpha.py: has the same module name as the package tests/test_alpha/',
                                 'delete it')

    def test_other_python_file_in_a_package_fails(self):
        self.write_package()
        self.write('tests/test_pack/vhd.py', '')
        self.assert_only_problem('tests/test_pack/vhd.py: is not named test_*.py', 'tests/helpers/')

    def test_data_in_a_package_passes(self):
        self.write_package()
        self.write('tests/test_pack/data.json', '{}')
        self.write('tests/test_pack/data/more.json', '{}')
        self.assertEqual(self.run_checker(), (0, ''))

    def test_package_inside_a_package_fails(self):
        self.write_package()
        self.write('tests/test_pack/test_sub/test_deep.py', '')
        self.assert_only_problem('tests/test_pack/test_sub/: holds Python files inside a test package',
                                 'move test modules up into tests/test_pack/')

    def test_directory_whose_only_python_is_nested_fails(self):
        self.write('tests/test_pack/sub/test_deep.py', '')
        code, err = self.run_checker()
        self.assertEqual(1, code)
        self.assertIn('tests/test_pack/: has no __init__.py', err)
        self.assertIn('tests/test_pack/sub/: holds Python files', err)

    def test_directory_holding_only_pycache_is_ignored(self):
        self.write('tests/test_pack/__pycache__/test_one.cpython-313.pyc', '')
        self.write('tests/test_alpha/__pycache__/test_one.cpython-313.pyc', '')
        self.assertEqual(self.run_checker(), (0, ''))

    def test_package_problems_are_reported_without_the_section(self):
        self.write_package()
        os.remove(os.path.join(self.root, 'tests/test_pack/__init__.py'))
        self.write('docs/testing/harness.md', '# Harness\n')
        code, err = self.run_checker()
        self.assertEqual(1, code)
        self.assertIn('has no __init__.py', err)
        self.assertIn('no "## Test modules" section found', err)

    def test_this_repository_passes(self):
        self.root = REPO_ROOT
        code, err = self.run_checker()
        self.assertEqual(code, 0, err)


if __name__ == '__main__':
    unittest.main()
