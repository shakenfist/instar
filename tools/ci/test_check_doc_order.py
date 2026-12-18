#!/usr/bin/env python3
"""Unit tests for the docs order.yml completeness checker.

Each test builds a small docs/ tree in a temporary directory and runs the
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
    'check_doc_order', os.path.join(_HERE, 'check-doc-order.py'))
checker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checker)

REPO_ROOT = os.path.dirname(os.path.dirname(_HERE))


class CheckerTestCase(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        self.write('docs/index.md', '')
        self.write('docs/other.md', '')
        self.write('docs/order.yml', '# comment\n- index.md: Intro\n- other.md: Other\n')
        self.write('docs/sub/page.md', '')
        self.write('docs/sub/order.yml', 'title: Sub\npages:\n  - page.md: Page\n')

    def write(self, name, content):
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8') as f:
            f.write(content)

    def run_checker(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), \
                contextlib.redirect_stdout(io.StringIO()):
            code = checker.main(['--root', self.root])
        return code, err.getvalue()

    def test_matching_tree_passes(self):
        self.assertEqual(self.run_checker(), (0, ''))

    def test_quoted_entry_names_are_read(self):
        self.write('docs/order.yml', '- "index.md": A\n- \'other.md\': B\n')
        self.assertEqual(self.run_checker(), (0, ''))

    def test_malformed_entry_names_the_line(self):
        self.write('docs/order.yml', '- index.md: Intro\n- other.md - Other\n')
        code, err = self.run_checker()
        self.assertEqual(code, 1)
        self.assertIn('order.yml:2: not a recognised order.yml line', err)

    def test_unlisted_page_fails(self):
        self.write('docs/new.md', '')
        code, err = self.run_checker()
        self.assertEqual(code, 1)
        self.assertIn('new.md is not listed', err)

    def test_unlisted_page_in_nested_list_fails(self):
        self.write('docs/sub/new.md', '')
        code, err = self.run_checker()
        self.assertEqual(code, 1)
        self.assertIn('docs/sub/order.yml: new.md is not listed', err)

    def test_entry_for_missing_file_fails(self):
        self.write('docs/order.yml', '- index.md: A\n- other.md: B\n- gone.md: C\n')
        code, err = self.run_checker()
        self.assertEqual(code, 1)
        self.assertIn('docs/order.yml:3: gone.md does not exist', err)

    def test_duplicate_entry_fails(self):
        self.write('docs/order.yml', '- index.md: A\n- other.md: B\n- index.md: C\n')
        code, err = self.run_checker()
        self.assertEqual(code, 1)
        self.assertIn('index.md is listed twice (first at line 1)', err)

    def test_directory_without_order_yml_fails(self):
        self.write('docs/orphan/page.md', '')
        code, err = self.run_checker()
        self.assertEqual(code, 1)
        self.assertIn('docs/orphan: holds markdown but has no order.yml', err)

    def test_phase_plan_need_not_be_listed_but_a_master_plan_must_be(self):
        # The PLAN- names below are fixture content written into the
        # temporary tree, not pointers: the checker recognises a plan by
        # that prefix, so a fixture exercising it cannot be named anything
        # else, and no plan of these names exists here to point at.
        self.write('docs/sub/PLAN-x-phase-01-pin.md', '')  # audit-ok: plan-reference
        self.assertEqual(self.run_checker(), (0, ''))
        self.write('docs/sub/PLAN-x.md', '')  # audit-ok: plan-reference
        code, err = self.run_checker()
        self.assertEqual(code, 1)
        self.assertIn('PLAN-x.md is not listed', err)  # audit-ok: plan-reference

    def test_directory_without_markdown_needs_no_order_yml(self):
        self.write('docs/assets/pic.png', '')
        self.assertEqual(self.run_checker(), (0, ''))

    def test_missing_docs_directory_is_a_problem_not_a_traceback(self):
        shutil.rmtree(os.path.join(self.root, 'docs'))
        code, err = self.run_checker()
        self.assertEqual(code, 1)
        self.assertIn('no docs/ directory', err)

    def test_this_repository_passes(self):
        self.root = REPO_ROOT
        code, err = self.run_checker()
        self.assertEqual(code, 0, err)


if __name__ == '__main__':
    unittest.main()
