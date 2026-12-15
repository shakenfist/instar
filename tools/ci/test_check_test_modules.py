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
        with open(os.path.join(self.root, name), 'w', encoding='utf-8') as f:
            f.write(content)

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

    def test_this_repository_passes(self):
        self.root = REPO_ROOT
        code, err = self.run_checker()
        self.assertEqual(code, 0, err)


if __name__ == '__main__':
    unittest.main()
