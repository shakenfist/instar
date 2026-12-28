#!/usr/bin/env python3
"""Unit tests for the checker that says whether tests only moved.

Each test starts from a small tree, moves or edits it, and runs the
checker over the two. A move has to pass, and everything that is not a
move has to be refused by the message meant for it, because the checker
is read in place of the moved lines. The last tests read this
repository's own tests/, which need neither git nor stestr.
"""

import ast
import contextlib
import importlib.util
import io
import os
import pathlib
import shutil
import tempfile
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    'check_moved_tests', os.path.join(_HERE, 'check-moved-tests.py'))
checker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checker)

REPO_ROOT = os.path.dirname(os.path.dirname(_HERE))

HEADER = """import os

from base import InstarTestBase, slow
"""

LIMIT = """

# What the format allows.
LIMIT = 10
"""

ALPHA = """

class TestAlpha(InstarTestBase):
    \"\"\"Alpha.\"\"\"

    # Ten is the documented limit.
    def test_one(self):
        self.assertEqual(LIMIT, 10)

    @slow
    def test_two(self):
        self.assertTrue(os.sep)
"""

BANNER = """

# ---------------------
# Generated tests.
# ---------------------
"""

VHD = """
CASES = ('a', 'b')


def _make(case):
    def test(self):
        self.assertIn(case, CASES)
    return test


@slow
class TestVhd(InstarTestBase):
    def test_three(self):
        self.assertTrue(_make)


for _case in CASES:
    setattr(TestVhd, f'test_{_case}', _make(_case))
"""

BASE = {
    'tests/base.py': """import unittest


def slow(thing):
    return thing


class InstarTestBase(unittest.TestCase):
    pass
""",
    'tests/helpers/__init__.py': '',
    'tests/helpers/sizes.py': '"""Sizes."""\n\nKIB = 1024\n',
    'tests/test_big.py': '"""Big tests."""\n\n' + HEADER + LIMIT + ALPHA + BANNER + VHD,
    'tests/test_other.py': """from base import InstarTestBase
from helpers.sizes import KIB

LIMIT = 99


class TestOther(InstarTestBase):
    def test_four(self):
        self.assertEqual(LIMIT, 99)

    def test_five(self):
        self.assertTrue(KIB)
""",
    'tests/golden/pins.json': '{}\n',
    'Makefile': """test-container-core: instar
\tbash -c '\\
\t\tstestr run \\
\t\t\t--exclude-regex "TestVhd" \\
\t'

test-container-vhd: instar
\tbash -c '\\
\t\tstestr run \\
\t\t\t"test_big\\..*TestVhd" \\
\t'

test-matrix-queue: instar
\tbash -c '\\
\t\tstestr run \\
\t\t\t--exclude-regex "test_four$$" \\
\t'

test-matrix-nightly: instar
\tbash -c '\\
\t\tstestr run \\
\t\t\t"test_four$$" \\
\t'
""",
    '.github/workflows/functional-tests.yml': """jobs:
  core:
    steps:
      - run: make test-container-core
  vhd:
    steps:
      - run: make test-container-vhd
  matrix:
    steps:
      - run: tools/ci/run-matrix-entry.sh
""",
    '.github/workflows/nightly-matrix.yml': """jobs:
  nightly:
    env:
      MATRIX_SET: nightly
    steps:
      - run: tools/ci/run-matrix-entry.sh
  measure:
    env:
      MATRIX_SET: all
    steps:
      - run: tools/ci/run-matrix-entry.sh
""",
    'tools/ci/run-matrix-entry.sh': """case "${MATRIX_SET:-queue}" in
  queue) SELECT_TARGET='test-matrix-queue' ;;
  nightly) SELECT_TARGET='test-matrix-nightly' ;;
  all) SELECT_TARGET='' ;;
esac
""",
    'tools/test-package-functional.sh': "EXCLUDE_RE='test_info_malicious'\n",
}

GENERATED = ('test_a', 'test_b')


def list_tests(files):
    """Return the ids stestr would list, if no module imports a test class."""
    ids = []
    for path, text in files.items():
        module = path.removeprefix('tests/').removesuffix('.py').replace('/', '.')
        if not path.endswith('.py') or not module.startswith('test_') or module.endswith('__init__'):
            continue
        for node in ast.parse(text).body:
            if isinstance(node, ast.ClassDef):
                names = [n.name for n in node.body if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')]
                names += GENERATED if node.name == 'TestVhd' else ()
                ids.extend(f'{module}.{node.name}.{name}' for name in names)
    return ids


class CheckerTestCase(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        self.base = dict(BASE)
        self.head = self.split()

    def split(self):
        """Return the tree with test_big.py made a package of two modules."""
        head = dict(BASE)
        del head['tests/test_big.py']
        head['tests/test_big/__init__.py'] = ''
        head['tests/test_big/test_alpha.py'] = '"""Alpha tests."""\n\n' + HEADER + LIMIT + ALPHA
        head['tests/test_big/test_vhd.py'] = (
            '"""VHD tests."""\n\nfrom base import InstarTestBase, slow\n' + BANNER + VHD)
        return head

    def edit(self, path, old, new, files=None):
        files = self.head if files is None else files
        self.assertEqual(1, files[path].count(old), f'{old!r} in {path}')
        files[path] = files[path].replace(old, new)

    def run_checker(self, *options, base_ids=None, head_ids=None):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root)
        arguments = list(options)
        for side, files, ids in (('base', self.base, base_ids), ('head', self.head, head_ids)):
            tree = os.path.join(root, side)
            for path, text in files.items():
                full = os.path.join(tree, path)
                os.makedirs(os.path.dirname(full), exist_ok=True)
                if isinstance(text, pathlib.Path):
                    os.symlink(text, full)
                    continue
                with open(full, 'wb') as f:
                    f.write(text if isinstance(text, bytes) else text.encode('utf-8'))
            with open(f'{tree}-ids', 'w', encoding='utf-8') as f:
                f.writelines(f'{test_id}\n' for test_id in (list_tests(files) if ids is None else ids))
            arguments += [f'--{side}-tree', tree, f'--{side}-ids', f'{tree}-ids']
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            status = checker.main(arguments)
        return status, out.getvalue()

    def assert_passes(self, *wanted, options=(), **kwargs):
        status, out = self.run_checker(*options, **kwargs)
        self.assertEqual(0, status, out)
        self.assertNotIn('REFUSED', out)
        for text in wanted:
            self.assertIn(text, out)
        return out

    def assert_refused(self, *wanted, count=1, options=(), **kwargs):
        """Expect exactly `count` refusals, so that one mistake is reported once."""
        status, out = self.run_checker(*options, **kwargs)
        self.assertEqual(1, status, out)
        self.assertIn(f'--- REFUSED: {count} ---', out)
        refusals = out.split('--- REFUSED')[1]
        for text in wanted:
            self.assertIn(text, refusals)
        return out

    def assert_error(self, *wanted, **kwargs):
        status, out = self.run_checker(**kwargs)
        self.assertEqual(2, status, out)
        self.assertIn('nothing was compared', out)
        for text in wanted:
            self.assertIn(text, out)


class AcceptedTest(CheckerTestCase):
    def test_nothing_changed(self):
        self.head = dict(BASE)
        out = self.assert_passes()
        self.assertNotIn('FOR THE REVIEWER', out)

    def test_module_split_into_a_package(self):
        out = self.assert_passes(
            'test_big.py -> test_big/test_alpha.py: 2 statements, 1 comment blocks',
            'test_big.py -> test_big/test_vhd.py: 4 statements, 1 comment blocks',
            'Tests listed: 7 before, 7 after',
            'test-container-vhd: 3 before, 3 after',
            'nightly-matrix.yml:nightly (set=nightly): 1 before, 1 after',
            'test_big/test_vhd.py (')
        self.assertNotIn('Moved comment', out)
        self.assertIn('2 import(s) repeated word for word in the new files:\n'
                      '         from base import InstarTestBase, slow; import os\n', out)

    def test_constant_moved_to_helpers(self):
        self.head = dict(BASE)
        self.edit('tests/test_big.py', LIMIT, '\nfrom helpers.limits import LIMIT\n')
        self.head['tests/helpers/limits.py'] = '"""Limits."""\n' + LIMIT
        self.assert_passes('test_big.py -> helpers/limits.py: 1 statements, 1 comment blocks',
                           '+from helpers.limits import LIMIT', '+"""Limits."""')

    def test_import_that_goes_through_another_module(self):
        self.edit('tests/test_big/test_alpha.py', LIMIT, '\nfrom test_big.test_vhd import LIMIT\n')
        self.edit('tests/test_big/test_vhd.py', BANNER, '\nfrom helpers.limits import LIMIT  # noqa: F401\n' + BANNER)
        self.head['tests/helpers/limits.py'] = LIMIT.lstrip('\n')
        self.assert_passes()

    def test_relative_import(self):
        self.edit('tests/test_big/test_alpha.py', LIMIT, '\nfrom ..helpers.limits import LIMIT\n')
        self.head['tests/helpers/limits.py'] = LIMIT.lstrip('\n')
        self.assert_refused('`from ..helpers.limits import LIMIT` finds nothing', '`LIMIT` reaches nothing', count=2)
        self.edit('tests/test_big/test_alpha.py', '..helpers.limits', '.limits')
        del self.head['tests/helpers/limits.py']
        self.head['tests/test_big/limits.py'] = LIMIT.lstrip('\n')
        self.assert_passes()

    def test_class_that_gains_only_imports(self):
        self.head = dict(BASE)
        self.edit('tests/test_other.py', 'from helpers', 'import json\nfrom helpers')
        self.edit('tests/helpers/sizes.py', 'KIB', 'import os\n\nKIB')
        self.assert_passes('+import json\n         in test_other.py', '+import os\n         in helpers/sizes.py')

    def test_comment_in_a_new_init(self):
        self.head['tests/test_big/__init__.py'] = '# Tests of big things.\n'
        self.assert_passes('+# Tests of big things.')

    def test_name_unresolved_before_and_after(self):
        for files in (self.base, self.head):
            self.edit('tests/test_other.py', 'assertTrue(KIB)', 'assertTrue(KIB, nonesuch)', files)
        self.assert_passes()

    def test_scenario_suffix_holding_dots(self):
        self.assertEqual('test_a.TestX.test_y(v1.1, a.b.c)',
                         checker.normalise('test_a.test_b.TestX.test_y(v1.1, a.b.c)'))
        self.assertEqual('test_a.TestX.test_y(v1.1)', checker.normalise('test_a.TestX.test_y(v1.1)'))
        self.assertEqual('helpers.a.TestX.test_y', checker.normalise('helpers.a.TestX.test_y'))

    def test_loop_variable_reused_by_a_loop_that_moved_along(self):
        loop = '\nfor _case in CASES:\n    assert _case\n'
        for files, path in ((self.base, 'tests/test_big.py'), (self.head, 'tests/test_big/test_vhd.py')):
            files[path] += loop
        self.assert_passes()

    def test_loops_that_swap(self):
        loops = ['for item in range(2):\n    print(item)\n', 'for item in range(3):\n    print(item)\n']
        self.base['tests/helpers/loops.py'] = '\n'.join(loops)
        self.head['tests/helpers/loops.py'] = '\n'.join(reversed(loops))
        self.assert_passes()


class ListedTest(CheckerTestCase):
    def test_changed_module_docstring(self):
        self.head = dict(BASE)
        self.edit('tests/test_big.py', 'Big tests.', 'Large tests.')
        self.assert_passes('Changed module docstring in tests/test_big.py', '-"""Big tests."""', '+"""Large tests."""')

    def test_changed_import(self):
        self.head = dict(BASE)
        self.edit('tests/test_big.py', 'import os\n', 'import os\nimport sys\n')
        self.assert_passes('+import sys', 'in test_big.py')

    def test_docstring_that_moved_whole(self):
        self.edit('tests/test_big/test_alpha.py', 'Alpha tests.', 'Big tests.')
        out = self.assert_passes('Module docstring moved from tests/test_big.py to tests/test_big/test_alpha.py')
        self.assertNotIn('Removed module docstring', out)

    def test_timing_hints_that_moved_with_their_tests(self):
        self.base['tests/stestr-timing.txt'] = 'test_big.TestVhd.test_a\t1.5\n'
        self.head['tests/stestr-timing.txt'] = 'test_big.test_vhd.TestVhd.test_a\t1.5\n'
        self.assertNotIn('stestr-timing.txt', self.assert_passes())

    def test_timing_hints_left_behind(self):
        self.base['tests/stestr-timing.txt'] = self.head['tests/stestr-timing.txt'] = (
            'test_big.TestVhd.test_a\t1.5\ntest_gone.TestGone.test_x\t1.0\n')
        out = self.assert_passes('1 row(s) of tests/stestr-timing.txt still use an id from before the move',
                                 '    test_big.TestVhd.test_a\n')
        self.assertNotIn('TestGone', out)

    def test_timing_hint_with_a_different_duration(self):
        self.base['tests/stestr-timing.txt'] = 'test_big.TestVhd.test_a\t1.5\n'
        self.head['tests/stestr-timing.txt'] = 'test_big.test_vhd.TestVhd.test_a\t2.5\n'
        self.assert_passes('-test_big.TestVhd.test_a  1.5', '+test_big.TestVhd.test_a  2.5')

    def test_comment_now_above_another_statement(self):
        self.head = dict(BASE)
        self.edit('tests/test_other.py', 'LIMIT = 99\n', '# Shared.\nLIMIT = 99\nMORE = 1\n')
        self.base = dict(self.head)
        self.edit('tests/test_other.py', '# Shared.\nLIMIT = 99\n', 'LIMIT = 99\n# Shared.\n')
        self.assert_passes('Moved comment above something else: # Shared.', 'was directly above statement LIMIT',
                           'now directly above statement MORE')


class RefusedTextTest(CheckerTestCase):
    ALPHA_PATH = 'tests/test_big/test_alpha.py'
    VHD_PATH = 'tests/test_big/test_vhd.py'

    def test_changed_literal(self):
        self.edit(self.ALPHA_PATH, 'LIMIT, 10)', 'LIMIT, 11)')
        self.assert_refused('Changed statement TestAlpha: tests/test_big.py:12 -> tests/test_big/test_alpha.py:12',
                            '-        self.assertEqual(LIMIT, 10)', '+        self.assertEqual(LIMIT, 11)')

    def test_changed_constant_is_reported_once(self):
        self.edit(self.ALPHA_PATH, 'LIMIT = 10', 'LIMIT = 11')
        self.assert_refused('Changed statement LIMIT', '-LIMIT = 10', '+LIMIT = 11')

    def test_edited_comment_inside_a_class(self):
        self.edit(self.ALPHA_PATH, 'documented', 'usual')
        self.assert_refused('Changed statement TestAlpha', '-    # Ten is the documented limit.')

    def test_dropped_comment_inside_a_class(self):
        self.edit(self.ALPHA_PATH, '    # Ten is the documented limit.\n', '')
        self.assert_refused('Changed statement TestAlpha', '-    # Ten is the documented limit.')

    def test_edited_comment_between_classes(self):
        self.edit(self.VHD_PATH, 'Generated tests.', 'Made tests.')
        self.assert_refused('Changed comment # Generated tests.', '+# Made tests.')

    def test_dropped_comment_between_classes(self):
        self.edit(self.VHD_PATH, BANNER, '\n')
        self.assert_refused('Missing comment # Generated tests.: was at tests/test_big.py:24')

    def test_dropped_decorator(self):
        self.edit(self.VHD_PATH, '@slow\nclass', 'class')
        self.assert_refused('Changed statement TestVhd', '-@slow')

    def test_dropped_decorator_inside_a_class(self):
        self.edit(self.ALPHA_PATH, '    @slow\n', '')
        self.assert_refused('Changed statement TestAlpha', '-    @slow')

    def test_changed_setattr_loop(self):
        self.edit(self.VHD_PATH, 'for _case in CASES:', 'for _case in CASES[:1]:')
        self.assert_refused('Changed statement for _case in CASES:', '+for _case in CASES[:1]:')

    def test_missing_statement(self):
        self.edit('tests/test_other.py', 'LIMIT = 99\n', '')
        self.edit('tests/test_other.py', 'from helpers.sizes import KIB',
                  'from helpers.sizes import KIB\nfrom test_big.test_alpha import LIMIT')
        self.assert_refused('Missing statement LIMIT: was at tests/test_other.py:4',
                            '`LIMIT` reaches a different definition from statement TestOther', count=2)

    def test_added_statement(self):
        self.head['tests/helpers/sizes.py'] += 'MIB = 1024 * 1024\n'
        self.assert_refused('New statement MIB: at tests/helpers/sizes.py:4', '+MIB = 1024 * 1024')

    def test_added_copy_of_a_statement(self):
        self.edit(self.VHD_PATH, BANNER, LIMIT + BANNER)
        self.assert_refused('New comment # What the format allows.', 'New statement LIMIT', count=2)

    def test_renamed_class_prints_as_a_diff(self):
        self.edit(self.ALPHA_PATH, 'class TestAlpha', 'class TestAleph')
        self.assert_refused('Changed statement TestAlpha', '+class TestAleph(InstarTestBase):',
                            '2 test id(s) missing', '2 new test id(s)', count=3)


class RefusedFileTest(CheckerTestCase):
    PINS = 'tests/golden/pins.json'

    def test_changed_file(self):
        self.head[self.PINS] = '[]\n'
        self.assert_refused('Changed file that is not Python: tests/golden/pins.json')
        self.assert_passes('EXPECTED', 'tests/golden/pins.json', options=['--expect-changed', 'golden/pins.json'])

    def test_missing_and_new_file(self):
        self.head['tests/golden/moved.json'] = self.head.pop(self.PINS)
        self.assert_refused('Missing file that is not Python: tests/golden/pins.json',
                            'New file that is not Python: tests/golden/moved.json', count=2)


class RefusedNameTest(CheckerTestCase):
    ALPHA_PATH = 'tests/test_big/test_alpha.py'

    def test_name_that_reaches_a_different_definition(self):
        self.edit(self.ALPHA_PATH, LIMIT, '\nfrom test_other import LIMIT\n')
        self.edit('tests/test_big/test_vhd.py', BANNER, LIMIT + BANNER)
        self.assert_refused('`LIMIT` reaches a different definition from statement TestAlpha: '
                            'tests/test_big.py:12 -> tests/test_big/test_alpha.py:10',
                            'before: LIMIT at tests/test_big.py:9', 'after:  LIMIT at tests/test_other.py:4',
                            '-LIMIT = 10', '+LIMIT = 99')

    def test_import_from_outside_that_changed(self):
        self.edit(self.ALPHA_PATH, 'import os\n', 'import posix as os\n')
        self.assert_refused('`os` reaches a different definition', 'before: outside os', 'after:  outside posix')

    def test_name_that_reaches_nothing(self):
        self.edit(self.ALPHA_PATH, 'import os\n', '')
        self.assert_refused('`os` reaches nothing from statement TestAlpha', 'before: outside os')

    def test_builtin_that_becomes_a_definition(self):
        self.edit('tests/test_other.py', 'KIB)', 'len)')
        self.base = {**self.base, 'tests/test_other.py': self.head['tests/test_other.py']}
        self.edit('tests/test_other.py', 'import KIB', 'import KIB as len')
        self.assert_refused('`len` reaches a different definition', 'before: builtin len',
                            'after:  KIB at tests/helpers/sizes.py:3')

    def test_import_inside_a_function(self):
        for files, path in ((self.base, 'tests/test_big.py'), (self.head, self.ALPHA_PATH)):
            self.edit(path, 'self.assertTrue(os.sep)', 'from helpers.sizes import KIB\n        assert KIB, os', files)
        self.assert_passes()
        self.head['tests/helpers/units.py'] = self.head.pop('tests/helpers/sizes.py')
        self.edit('tests/test_other.py', 'helpers.sizes', 'helpers.units')
        self.assert_refused('`from helpers.sizes import KIB` reaches nothing from statement TestAlpha')

    def test_import_that_finds_nothing(self):
        self.edit('tests/test_other.py', 'import KIB', 'import KIB, MIB')
        self.assert_refused('`from helpers.sizes import MIB` finds nothing: tests/test_other.py:2')

    def test_import_of_a_module_that_was_split(self):
        for files in (self.base, self.head):
            files['tests/test_user.py'] = 'import test_big.nothing\nfrom test_big import LIMIT  # noqa: F401\n'
        self.edit('tests/test_user.py', 'import test_big.nothing\n', '')
        self.edit('tests/test_user.py', 'import test_big.nothing\n', '', self.base)
        self.assert_refused('`from test_big import LIMIT` finds nothing')

    def test_import_of_a_module_that_is_gone(self):
        for files in (self.base, self.head):
            files['tests/test_user.py'] = 'from units import MIB  # noqa: F401\n'
        self.base['tests/units.py'] = self.head['tests/helpers/units.py'] = 'MIB = 1048576\n'
        self.assert_refused('`from units import MIB` finds nothing')

    def test_definition_newly_hidden_by_a_loop_variable(self):
        loop = 'for KIB in range(2):\n    pass\n'
        self.base['tests/helpers/loops.py'] = loop
        self.head['tests/helpers/sizes.py'] += loop
        self.edit('tests/test_other.py', 'assertTrue(KIB)', 'assertTrue(True)')
        self.base = {**self.base, 'tests/test_other.py': self.head['tests/test_other.py']}
        self.assert_refused('`KIB` is bound more than once in tests/helpers/sizes.py, and was not before')

    def test_name_newly_bound_twice(self):
        self.edit(self.ALPHA_PATH, 'import os\n', 'import os\nfrom test_other import LIMIT\n')
        self.assert_refused('`LIMIT` is bound more than once in tests/test_big/test_alpha.py, and was not before',
                            'by: LIMIT at tests/test_other.py:4, then LIMIT at tests/test_big/test_alpha.py:10',
                            '`LIMIT` reaches a different definition', count=2)

    def test_name_newly_bound_twice_that_nothing_uses(self):
        self.edit(self.ALPHA_PATH, 'import os\n', 'import os\nfrom helpers.sizes import KIB\n'
                                                  'from test_other import LIMIT as KIB\n')
        self.assert_refused('`KIB` is bound more than once')

    def test_two_definitions_of_a_name_that_swap(self):
        for files, bodies in ((self.base, 'ab'), (self.head, 'ba')):
            files['tests/helpers/twice.py'] = ''.join(f'def f():\n    return "{body}"\n' for body in bodies)
        self.assert_refused('`f` is bound more than once in tests/helpers/twice.py, and was not before')

    def test_dunder_file_in_another_directory(self):
        for files, path in ((self.base, 'tests/test_big.py'), (self.head, self.ALPHA_PATH)):
            self.edit(path, 'self.assertTrue(os.sep)', 'self.assertTrue(os.path.dirname(__file__))', files)
        self.assert_refused('`__file__` reaches a different definition from statement TestAlpha',
                            'after:  directory test_big')

    def test_identical_functions_that_call_different_helpers(self):
        target = 'def _target():\n    return {}\n\n\n'
        make = 'def _build():\n    return _target()\n'
        user = '\n\ndef use():\n    return _build()\n'
        for files in (self.base, self.head):
            files['tests/helpers/one.py'] = target.format(1) + make
            files['tests/helpers/two.py'] = target.format(2) + make
        self.base['tests/helpers/one.py'] += user
        self.head['tests/helpers/two.py'] += user
        self.assert_refused('`_build` reaches a different definition from statement use',
                            'before: _build at tests/helpers/one.py:5', 'after:  _build at tests/helpers/two.py:5')

    def test_class_body_that_reads_the_name_it_binds(self):
        for files, path in ((self.base, 'tests/test_big.py'), (self.head, self.ALPHA_PATH)):
            self.edit(path, '    # Ten is', '    LIMIT = LIMIT\n\n    # Ten is', files)
            self.edit(path, 'assertEqual(LIMIT, 10)', 'assertEqual(self.LIMIT, 10)', files)
        self.assert_passes()
        self.edit(self.ALPHA_PATH, 'import os\n', 'import os\nfrom test_other import LIMIT\n')
        self.assert_refused('`LIMIT` reaches a different definition', count=2)

    def test_new_code_that_uses_an_unknown_name(self):
        self.edit(self.ALPHA_PATH, 'LIMIT, 10)', 'LIMIT, TEN)')
        self.assert_refused('`TEN` reaches nothing from statement TestAlpha', options=['--expect-changed', 'TestAlpha'])


class RefusedSelectionTest(CheckerTestCase):
    def test_missing_test(self):
        ids = [test_id for test_id in list_tests(self.head) if not test_id.endswith('test_b')]
        self.assert_refused('1 test id(s) missing', 'test_big.TestVhd.test_b  (listed 1, now 0)', head_ids=ids)

    def test_test_collected_twice(self):
        ids = list_tests(self.head)
        ids.append('test_big.test_alpha.TestAlpha.test_one')
        self.assert_refused('1 test id(s) listed more often than before', 'imports a test class',
                            'test_big.TestAlpha.test_one: test_big.test_alpha.TestAlpha.test_one, '
                            'test_big.test_alpha.TestAlpha.test_one', head_ids=ids)

    def test_new_test(self):
        self.assert_refused('1 new test id(s)', 'helpers.sizes.TestNew.test_six',
                            head_ids=list_tests(self.head) + ['helpers.sizes.TestNew.test_six'])

    def test_selector_that_swaps_one_test_for_another(self):
        self.edit('Makefile', '\t\t\t"test_four$$"', '\t\t\t"test_five$$"')
        out = self.assert_refused('(set=nightly) no longer selects 1 test(s)\n    test_other.TestOther.test_four',
                                  '(set=nightly) now also selects 1 test(s)\n    test_other.TestOther.test_five',
                                  count=2)
        self.assertIn('(set=nightly): 1 before, 1 after (DIFFERENT)', out)

    def test_pull_request_job_that_loses_its_tests(self):
        self.edit('Makefile', 'test_big\\..*TestVhd', 'test_big\\.TestVhd')
        self.assert_refused('CI job test-container-vhd no longer selects 3 test(s)', 'test_big.TestVhd.test_a')

    def test_exclusion_of_the_functional_runner(self):
        self.edit('tools/test-package-functional.sh', 'test_info_malicious', 'test_info_malicious|test_five')
        self.assert_refused('(set=queue) no longer selects 1 test(s)', '(set=all) no longer selects 1 test(s)', count=2)

    def test_job_in_one_revision_only(self):
        self.edit('.github/workflows/functional-tests.yml', '      - run: make test-container-vhd\n', '')
        self.assert_refused('CI job test-container-vhd exists only in the base')
        self.base, self.head = self.head, self.base
        self.assert_refused('CI job test-container-vhd exists only in the head')


class ExpectationTest(CheckerTestCase):
    def test_expected_change_is_printed(self):
        self.edit('tests/test_big/test_alpha.py', 'LIMIT, 10)', 'LIMIT, 11)')
        self.assert_passes('EXPECTED, named on the command line: 1', '+        self.assertEqual(LIMIT, 11)',
                           options=['--expect-changed', 'TestAlpha'])

    def test_expected_change_covers_only_what_it_names(self):
        self.edit('tests/test_big/test_alpha.py', 'LIMIT, 10)', 'LIMIT, 11)')
        self.edit('tests/test_other.py', 'LIMIT, 99)', 'LIMIT, 98)')
        self.assert_refused('Changed statement TestOther', options=['--expect-changed', 'TestAlpha'])

    def test_expected_comment(self):
        self.edit('tests/test_big/test_vhd.py', 'Generated tests.', 'Made tests.')
        self.assert_passes('+# Made tests.', options=['--expect-changed', '# Generated tests.'])

    def test_expected_drop(self):
        self.edit('tests/test_big/test_vhd.py', 'test_three', 'check_three')
        ids = list_tests(self.head)
        options = ['--expect-changed', 'TestVhd', '--expect-dropped', r'TestVhd\.test_three$']
        self.assert_passes('1 test id(s) dropped', 'test_big.TestVhd.test_three', options=options, head_ids=ids)
        self.assert_refused('1 test id(s) missing', 'test_big.TestVhd.test_a', options=options,
                            head_ids=[test_id for test_id in ids if not test_id.endswith('test_a')])

    def test_unused_expect_changed(self):
        self.assert_refused('--expect-changed TestAlpha matched nothing', options=['--expect-changed', 'TestAlpha'])

    def test_unused_expect_dropped(self):
        self.assert_refused('--expect-dropped TestVhd matched nothing', options=['--expect-dropped', 'TestVhd'])


class ErrorTest(CheckerTestCase):
    def test_file_that_does_not_parse(self):
        self.head['tests/base.py'] += 'def\n'
        self.assert_error('tests/base.py: does not parse')

    def test_file_that_is_not_utf8(self):
        self.head['tests/test_other.py'] = b'# \xff\n'
        self.assert_error('tests/test_other.py: cannot be read')

    def test_two_statements_on_one_line(self):
        self.edit('tests/test_other.py', 'LIMIT = 99', 'LIMIT = 99; MORE = 1')
        self.assert_error('tests/test_other.py:4: two statements share a line')

    def test_line_that_belongs_to_nothing(self):
        self.edit('tests/test_other.py', 'LIMIT = 99', '\\\nLIMIT = 99')
        self.assert_error('tests/test_other.py:4: cannot tell what this line belongs to')

    def test_carriage_return(self):
        self.edit('tests/test_other.py', 'LIMIT = 99\n', 'LIMIT = 99\r\n')
        self.assert_error('tests/test_other.py: has carriage returns')

    def test_import_star(self):
        self.edit('tests/test_other.py', 'import KIB', 'import *')
        self.assert_error('tests/test_other.py:2: `import *` hides which names it binds')

    def test_symbolic_link(self):
        self.head['tests/link.py'] = pathlib.Path('base.py')
        self.assert_error('link.py: is a symbolic link')

    def test_list_that_is_a_traceback(self):
        self.assert_error("is not the output of a `stestr list` that worked: 'Traceback", head_ids=['Traceback (most'])

    def test_empty_list(self):
        self.assert_error('is not the output of a `stestr list` that worked', base_ids=[])

    def test_selector_that_cannot_be_followed(self):
        self.edit('Makefile', 'test-container-vhd:', 'test-container-vhdx:')
        self.assert_error('cannot follow the CI selectors', 'test-container-vhd')

    def test_matrix_set_that_does_not_exist(self):
        self.edit('.github/workflows/nightly-matrix.yml', 'MATRIX_SET: all', 'MATRIX_SET: everything')
        self.assert_error('cannot follow the CI selectors', 'MATRIX_SET=everything')

    def test_missing_workflow(self):
        del self.head['.github/workflows/nightly-matrix.yml']
        self.assert_error('cannot read what CI selects')


class RealTreeTest(unittest.TestCase):
    def test_comparing_the_tree_with_itself_is_clean(self):
        # The timing file is a list of real test ids that needs no stestr.
        with open(os.path.join(REPO_ROOT, 'tests', 'stestr-timing.txt'), encoding='utf-8') as f:
            ids = [line.rsplit('\t', 1)[0] for line in f if line.strip()]
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, 'ids')
            with open(path, 'w', encoding='utf-8') as f:
                f.writelines(f'{test_id}\n' for test_id in ids)
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                status = checker.main(['--base-tree', REPO_ROOT, '--head-tree', REPO_ROOT,
                                       '--base-ids', path, '--head-ids', path])
        self.assertEqual(0, status, out.getvalue())
        self.assertNotIn('---', out.getvalue())
        self.assertIn(f'Tests listed: {len(ids)} before, {len(ids)} after', out.getvalue())

    def test_entries_rejoin_into_the_file(self):
        tests = os.path.join(REPO_ROOT, 'tests')
        modules = checker.Tree(REPO_ROOT).modules
        for path, module in modules.items():
            with open(os.path.join(tests, path), encoding='utf-8', newline='') as f:
                self.assertEqual(f.read(), module.rejoin(), path)
        # As a file or as the package that replaced it.
        for name in ('test_convert', 'test_differencing', 'test_create', 'test_resize', 'test_check_formats'):
            self.assertTrue([path for path in modules if path.startswith((f'{name}.py', f'{name}/'))], name)


if __name__ == '__main__':
    unittest.main()
