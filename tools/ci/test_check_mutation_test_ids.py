#!/usr/bin/env python3
"""Unit tests for the mutation harness test id checker.

Each test builds a tree of small fake harnesses in a temporary directory
and runs the checker over it, so a test that expects a failure proves
the checker can fail. One test lists the real harnesses, because the
format they print is the thing the fakes assume.
"""

import contextlib
import importlib.util
import io
import os
import shutil
import tempfile
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    'check_mutation_test_ids', os.path.join(_HERE, 'check-mutation-test-ids.py'))
checker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checker)

REPO_ROOT = os.path.dirname(os.path.dirname(_HERE))

TEST_IDS = """test_alpha.TestA.test_one
test_alpha.TestA.test_two
test_alpha.TestScenario.test_three(qcow2 v1.1)
test_alpha.TestScenario.test_three(raw)
test_beta.test_part.TestB.test_four
"""

HARNESS = """#!/usr/bin/env bash
case "$1" in
    --list) ;;
    *) touch mutated; exit 0 ;;
esac
cat <<'END'
{listing}
END
"""


class CheckerTestCase(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        os.makedirs(os.path.join(self.root, 'tools', 'mutate'))
        self.write('ids', TEST_IDS)
        # A library: no --list, and never run.
        self.write('tools/mutate/backups.sh', 'touch sourced\n')
        self.harness('tools/mutate-differencing.sh',
                     'padded          integration test_alpha.TestA.test_one',
                     'one-space integration test_alpha.TestA.test_two',
                     'in-rust         rust create :: some_test (survivor)',
                     '3 cases')
        self.harness('tools/mutate/other.sh',
                     'two-tests       rust instar :: module::tests',
                     'two-tests       integration test_beta.test_part.TestB.test_four',
                     'by-script       check tools/ci/some-check.py',
                     '2 cases')

    def write(self, name, content):
        path = os.path.join(self.root, name)
        with open(path, 'w', encoding='utf-8') as f:
            f.write(content)
        os.chmod(path, 0o755)

    def harness(self, name, *listing):
        self.write(name, HARNESS.format(listing='\n'.join(listing)))

    def run_checker(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            status = checker.main(['--root', self.root, '--test-ids', os.path.join(self.root, 'ids')])
        return status, out.getvalue()

    def assert_passes(self):
        status, out = self.run_checker()
        self.assertEqual(0, status, out)
        return out

    def assert_fails(self, *expected):
        status, out = self.run_checker()
        self.assertEqual(1, status, out)
        for text in expected:
            self.assertIn(text, out)
        return out


class TestTargets(CheckerTestCase):
    def target(self, target):
        self.harness('tools/mutate/other.sh', f'a-case integration {target}', '1 cases')

    def test_existing_targets_pass(self):
        out = self.assert_passes()
        self.assertIn('tools/mutate-differencing.sh: 3 cases, 2 distinct integration targets', out)
        self.assertIn('  3 distinct integration targets in all', out)

    def test_a_missing_test_names_harness_case_and_id(self):
        self.target('test_alpha.TestA.test_gone')
        self.assert_fails('tools/mutate/other.sh: case a-case names test_alpha.TestA.test_gone, which runs no test')

    def test_every_missing_test_is_reported(self):
        self.harness('tools/mutate-differencing.sh', 'first integration test_alpha.TestA.test_gone', '1 cases')
        self.target('test_gone.TestA.test_one')
        self.assert_fails('2 problem(s)', 'case first names', 'case a-case names')

    def test_a_package_is_not_a_target(self):
        self.target('test_beta')
        self.assert_fails('names test_beta, which runs no test')

    def test_a_module_and_a_class_are_targets(self):
        for target in ('test_alpha', 'test_beta.test_part', 'test_alpha.TestA', 'test_beta.test_part.TestB'):
            with self.subTest(target=target):
                self.target(target)
                self.assert_passes()

    def test_a_prefix_must_end_at_a_dot(self):
        for target in ('test_alph', 'test_alpha.Test', 'test_alpha.TestA.test_o', 'test_alpha.'):
            with self.subTest(target=target):
                self.target(target)
                self.assert_fails(f'names {target}, which runs no test')

    def test_a_scenario_test_without_its_suffix_exists(self):
        self.target('test_alpha.TestScenario.test_three')
        self.assert_passes()

    def test_a_scenario_test_with_its_suffix_exists(self):
        self.target('test_alpha.TestScenario.test_three(raw)')
        self.assert_passes()

    def test_an_unknown_scenario_is_missing(self):
        self.target('test_alpha.TestScenario.test_three(vmdk)')
        self.assert_fails('test_three(vmdk), which runs no test')


class TestHarnesses(CheckerTestCase):
    def test_a_harness_without_list_fails_and_is_not_run(self):
        self.write('tools/mutate/new.sh', '#!/bin/sh\n# There is no --list) here.\ntouch mutated\n')
        self.assert_fails('tools/mutate/new.sh: it has no --list option')
        self.assertFalse(os.path.exists(os.path.join(self.root, 'mutated')))

    def test_a_library_is_not_a_harness(self):
        self.assert_passes()
        self.assertFalse(os.path.exists(os.path.join(self.root, 'sourced')))

    def test_a_missing_differencing_harness_fails(self):
        os.unlink(os.path.join(self.root, 'tools/mutate-differencing.sh'))
        self.assert_fails('tools/mutate-differencing.sh: it does not exist')

    def test_a_failing_list_shows_its_error(self):
        self.write('tools/mutate/other.sh', '#!/bin/sh\n# case\n: "\n--list)"\necho broken >&2\nexit 3\n')
        self.assert_fails('tools/mutate/other.sh: its --list exited 3: broken')

    def test_a_harness_that_cannot_be_run_fails(self):
        os.chmod(os.path.join(self.root, 'tools/mutate/other.sh'), 0o644)
        self.assert_fails('tools/mutate/other.sh: it could not be run')

    def test_a_list_that_hangs_fails(self):
        self.write('tools/mutate/other.sh', '#!/bin/sh\n: "\n--list)"\nexec sleep 30\n')
        with mock.patch.object(checker, 'LIST_TIMEOUT', 0.2):
            self.assert_fails('tools/mutate/other.sh: its --list did not finish')

    def test_one_bad_harness_does_not_hide_another(self):
        self.write('tools/mutate/bad.sh', '#!/bin/sh\n')
        self.harness('tools/mutate/other.sh', 'a-case integration test_gone', '1 cases')
        self.assert_fails('tools/mutate/bad.sh: it has no --list', 'case a-case names test_gone')


class TestFormat(CheckerTestCase):
    def test_an_unreadable_line_fails(self):
        for line in ('a-case python test_alpha.TestA.test_one', 'a-case', '',
                     'a-case integration test_alpha.TestA.test_one test_alpha.TestA.test_two',
                     'a-case rust some_test'):
            with self.subTest(line=line):
                self.harness('tools/mutate/other.sh', line, '1 cases')
                self.assert_fails('tools/mutate/other.sh: its --list printed a line this check cannot read')

    def test_a_missing_count_fails(self):
        self.harness('tools/mutate/other.sh', 'a-case integration test_alpha.TestA.test_one')
        self.assert_fails('tools/mutate/other.sh: its --list does not end with a line "N cases"')

    def test_an_empty_list_fails(self):
        self.write('tools/mutate/other.sh', '#!/bin/sh\n: "\n--list)"\n')
        self.assert_fails('tools/mutate/other.sh: its --list does not end with a line "N cases"')

    def test_a_wrong_count_fails(self):
        self.harness('tools/mutate/other.sh', 'a-case integration test_alpha.TestA.test_one', '2 cases')
        self.assert_fails('tools/mutate/other.sh: its --list named 1 cases but counted 2')

    def test_no_integration_target_anywhere_fails(self):
        for name in ('tools/mutate-differencing.sh', 'tools/mutate/other.sh'):
            self.harness(name, 'a-case rust create :: some_test', '1 cases')
        self.assert_fails('no harness listed an integration target')

    def test_no_test_ids_is_an_error(self):
        self.write('ids', 'not a test id\n')
        status, out = self.run_checker()
        self.assertEqual(2, status, out)
        self.assertIn('no test ids', out)


class TestRealHarnesses(unittest.TestCase):
    def test_every_real_harness_lists_its_cases(self):
        targets = set()
        for harness in checker.find_harnesses(REPO_ROOT):
            with self.subTest(harness=harness):
                cases, found = checker.list_harness(REPO_ROOT, harness)
                self.assertGreater(cases, 0)
                targets.update(target for _case, target in found)
        self.assertIn('test_image_lock', targets)


if __name__ == '__main__':
    unittest.main()
