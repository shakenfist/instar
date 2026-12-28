#!/usr/bin/env python3
'''Unit tests for the CI test-partition guard.

Runs with plain `python3 -m unittest` (stdlib only, no venv). These
tests prove the guard is not a tautology: it must PASS a complete
partition and FAIL when a test is orphaned, including the specific
drift scenario it exists to catch (a catch-all job refactored into an
include-list that drops a module).

The same standard applies to the merge-queue / nightly split of the
distro matrix: every assertion about it has a test that breaks the
fixtures in one way and demands a non-zero exit naming the specific
thing that broke. An assertion with only a passing test is worth
nothing here, because the failure these guard against -- a test, a
module or a distro quietly leaving the merge gate -- has no symptom of
its own. Nothing goes red; CI just gets faster.

It applies to the selectors too: one that selects nothing, or names a
test that no longer exists, has to fail even where a catch-all job has
absorbed the tests and every total still adds up.

This file lives under tools/ci/ (outside tests/), so stestr -- whose
test_path is the tests/ directory -- never discovers it, and it is not
itself part of the partition it checks.
'''

import io
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout

import importlib.util

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(os.path.dirname(_HERE))
_spec = importlib.util.spec_from_file_location(
    'check_test_partition', os.path.join(_HERE, 'check-test-partition.py'))
guard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guard)


# A Makefile fragment mirroring the real test-container-* targets.
MAKEFILE = '''\
test-container-core: instar-devcontainer instar
\tdocker run --rm "$(INSTAR_IMAGE)" bash -c '\\
\t\tcd tests && \\
\t\tstestr run \\
\t\t\t--exclude-regex "(test_convert\\.|test_compare\\.|test_info_malicious)" \\
\t\t\t--concurrency 4 \\
\t'

test-container-convert-qcow2: instar-devcontainer instar
\tdocker run --rm "$(INSTAR_IMAGE)" bash -c '\\
\t\tcd tests && \\
\t\tstestr run \\
\t\t\t--exclude-regex "Vhd" \\
\t\t\t--concurrency 4 \\
\t\t\t"(test_convert\\.|test_compare\\.)" \\
\t'

test-container-convert-vhd: instar-devcontainer instar
\tdocker run --rm "$(INSTAR_IMAGE)" bash -c '\\
\t\tcd tests && \\
\t\tstestr run \\
\t\t\t--concurrency 4 \\
\t\t\t"test_convert\\.TestConvert.*Vhd" \\
\t'

test-container-matrix-queue: instar-devcontainer instar
\tdocker run --rm "$(INSTAR_IMAGE)" bash -c '\\
\t\tcd tests && \\
\t\tstestr run \\
\t\t\t--exclude-regex "(test_info_malicious|test_bench)" \\
\t\t\t--concurrency 4 \\
\t\t\t"^(?!(?:%s)$$)" \\
\t'

test-container-matrix-nightly: instar-devcontainer instar
\tdocker run --rm "$(INSTAR_IMAGE)" bash -c '\\
\t\tcd tests && \\
\t\tstestr run \\
\t\t\t--concurrency 4 \\
\t\t\t"^(?:%s)$$" \\
\t'

some-other-target:
\techo unrelated
'''

# The two tests the fixture moves off the merge gate. Two rather than the
# real six: the arithmetic the guard does is the same, and a shorter list
# keeps the mutations in the failure tests readable.
MOVED = ('test_convert\\.TestConvertVhdToRaw\\.test_convert_virtualpc_vhd'
         '|test_convert\\.TestConvertVhdCompare\\.test_compare_virtualpc_vhd_vs_raw')

MAKEFILE = MAKEFILE % (MOVED, MOVED)

# The same two as test ids. Any list that is meant to pass needs them: the
# selectors above name both, and the nightly half selects nothing else.
MOVED_IDS = [tid.replace('\\.', '.') for tid in MOVED.split('|')]

# A distro list in the shape of the real ones, comments and all -- those
# comments are the reason the two lists are copies rather than a shared
# file, and so the reason the guard compares them.
DISTROS = '''\
    strategy:
      matrix:
        distro:
          # Debian 12 is a supported target, not a build platform.
          - name: 'Debian 12'
            # audit-ok: eol-distro -- supported target, see the note above
            image: 'debian:12'
            pkg_kind: 'deb'
            allow_failure: false
          - name: 'Ubuntu 22.04'
            image: 'ubuntu:22.04'
            pkg_kind: 'deb'
            allow_failure: false
          - name: 'Rocky 10'
            image: 'rockylinux/rockylinux:10'
            pkg_kind: 'rpm'
            allow_failure: false
'''

# What every variant of the list below must parse to. Written once so a
# reformat that loses an entry cannot be made to agree with a reformatted
# expectation.
DISTROS_PARSED = [
    ('Debian 12', 'debian:12', 'deb'),
    ('Ubuntu 22.04', 'ubuntu:22.04', 'deb'),
    ('Rocky 10', 'rockylinux/rockylinux:10', 'rpm'),
]

# The same three distros with one entry's keys in a different order.
# YAML-equivalent, and the shape a reformat most plausibly takes: the
# audit marker still sits between two keys of that entry, so this is
# both halves of the brittleness at once.
DISTROS_ONE_REORDERED = '''\
    strategy:
      matrix:
        distro:
          # Debian 12 is a supported target, not a build platform.
          - image: 'debian:12'
            # audit-ok: eol-distro -- supported target, see the note above
            pkg_kind: 'deb'
            name: 'Debian 12'
            allow_failure: false
          - name: 'Ubuntu 22.04'
            image: 'ubuntu:22.04'
            pkg_kind: 'deb'
            allow_failure: false
          - name: 'Rocky 10'
            image: 'rockylinux/rockylinux:10'
            pkg_kind: 'rpm'
            allow_failure: false
'''

# Every entry reordered, each differently, with `name:` last in one of
# them and a comment between two keys of another.
DISTROS_ALL_REORDERED = '''\
    strategy:
      matrix:
        distro:
          # Debian 12 is a supported target, not a build platform.
          - allow_failure: false
            image: 'debian:12'
            # audit-ok: eol-distro -- supported target, see the note above
            pkg_kind: 'deb'
            name: 'Debian 12'
          - pkg_kind: 'deb'
            name: 'Ubuntu 22.04'
            allow_failure: false
            image: 'ubuntu:22.04'
          - image: 'rockylinux/rockylinux:10'
            allow_failure: false
            name: 'Rocky 10'
            pkg_kind: 'rpm'
'''

# A comment between two keys of a normally-ordered entry, which the
# parser has always handled. Kept as its own case so the key-order work
# cannot quietly break it.
DISTROS_COMMENTED_BETWEEN_KEYS = '''\
    strategy:
      matrix:
        distro:
          - name: 'Debian 12'
            # audit-ok: eol-distro -- supported target, see the note above
            image: 'debian:12'
            pkg_kind: 'deb'
            allow_failure: false
          - name: 'Ubuntu 22.04'
            # A comment here too, because one entry carrying one is how
            # the brittle version of this parser passed by luck.
            image: 'ubuntu:22.04'
            pkg_kind: 'deb'
            allow_failure: false
          - name: 'Rocky 10'
            image: 'rockylinux/rockylinux:10'
            # Trailing comment inside the last entry.
            pkg_kind: 'rpm'
            allow_failure: false
'''

# The axis key with nothing readable under it. An emptied list and a list
# this parser cannot read are the same thing from here, which is why
# either is a failure rather than a leg left out of the comparison.
DISTROS_EMPTY_AXIS = '''\
    strategy:
      matrix:
        distro:
          # The entries used to be here.
'''

WORKFLOW = '''\
jobs:
  integration-core:
    steps:
      - run: make test-container-core
  integration-convert-qcow2:
    steps:
      - run: make test-container-convert-qcow2
  integration-convert-vhd:
    steps:
      - run: make test-container-convert-vhd
  oslo-crossval-master:
    steps:
      - run: |
          /build/test-venv/bin/stestr run test_oslo_crossval
  # A prose comment of the kind the real workflow carries, mentioning a
  # committed timing file loaded before "stestr run", so that the
  # comment-stripping in discovery is exercised rather than assumed. An
  # unquoted stestr run guard is the form only that stripping rejects.
  package-matrix:
%s    steps:
      # No MATRIX_SET here: the merge queue takes the entry runner's
      # own default, which is the half of the split that gates.
      - name: Run the suite
        env:
          PACKAGE_DIR: packages
        run: tools/ci/run-matrix-entry.sh "Debian 13" "debian:13" "deb"
''' % DISTROS

NIGHTLY_WORKFLOW = '''\
jobs:
  package-build:
    steps:
      - run: make package
  nightly-legs:
%s    steps:
      - name: Run the nightly selection
        env:
          MATRIX_SET: nightly
        run: tools/ci/run-matrix-entry.sh "Debian 13" "debian:13" "deb"
  measure:
    steps:
      # MATRIX_SET: queue would be wrong here, and a comment saying so
      # must not be read as the setting.
      - name: Run the whole suite and measure it
        env:
          MATRIX_SET: all
        run: tools/ci/run-matrix-entry.sh "Debian 13 (full suite)" "debian:13" "deb"
''' % DISTROS

# The MATRIX_SET indirection, in the shape run-matrix-entry.sh writes it.
ENTRY_RUNNER = '''\
#!/bin/bash
case "${MATRIX_SET:-queue}" in
    queue) SELECT_TARGET=test-container-matrix-queue ;;
    nightly) SELECT_TARGET=test-container-matrix-nightly ;;
    all) SELECT_TARGET='' ;;
    *)
        echo "Error: MATRIX_SET must be 'queue', 'nightly' or 'all'." >&2
        exit 2
        ;;
esac
'''

FUNCTIONAL_RUNNER = '''\
#!/bin/bash
EXCLUDE_RE='(test_info_malicious|test_bench)'
SELECT_RE=''
'''

# The least that gives every job and every matrix leg of the fixtures a
# test to run, so that a test adding one bad id to it can fail for that id
# and for nothing else.
MINIMAL_IDS = [
    'test_info_safe.TestInfo.test_a',          # -> core
    'test_compare.TestCompare.test_e',         # -> qcow2
    'test_oslo_crossval.TestOslo.test_f',      # -> core + oslo (overlap)
] + MOVED_IDS                                  # -> vhd, and the nightly half

# Covers the fixture partition end to end: two tests on the nightly half,
# one same-class sibling and four unrelated modules on the queue half,
# and two ids the functional runner excludes from every matrix run.
MATRIX_IDS = [
    'test_info_safe.TestInfo.test_a',
    'test_dd.TestDd.test_window',
    'test_convert.TestConvertQcow.test_c',
    'test_convert.TestConvertVhdToRaw.test_convert_virtualpc_vhd',
    'test_convert.TestConvertVhdCompare.test_compare_virtualpc_vhd_vs_raw',
    'test_convert.TestConvertVhdToRaw.test_convert_vhd_fixed',
    'test_compare.TestCompare.test_e',
    'test_oslo_crossval.TestOslo.test_f',
    'test_info_malicious.TestMal.test_bomb',
    'test_bench.TestBench.test_speed',
]


def run_guard(test_ids, makefile=None, workflow=None, nightly=None,
              entry_runner=None, functional_runner=None, with_nightly=True,
              required_env=()):
    '''Invoke the guard's main() with synthetic inputs; return (rc, out).

    Every input is overridable so a test can break exactly one link in
    the workflow -> MATRIX_SET -> Makefile chain and prove the guard
    notices. `with_nightly=False` drops the nightly workflow from the
    invocation altogether.

    `required_env` is the ENV_REQUIRED_BY this synthetic repository
    declares, and is empty by default: the real tuple names a class of
    this repository's suite, which the fixtures below do not have, and
    a pairing that matches no discovered id is a failure by design --
    that is what stops the entry surviving a rename. The cases for the
    pairing check pass their own.'''
    with tempfile.TemporaryDirectory() as d:
        paths = {}
        for name, text in (('Makefile', makefile if makefile is not None else MAKEFILE),
                           ('functional-tests.yml', workflow if workflow is not None else WORKFLOW),
                           ('nightly-matrix.yml', nightly if nightly is not None else NIGHTLY_WORKFLOW),
                           ('run-matrix-entry.sh',
                            entry_runner if entry_runner is not None else ENTRY_RUNNER),
                           ('test-package-functional.sh',
                            functional_runner if functional_runner is not None else FUNCTIONAL_RUNNER)):
            paths[name] = os.path.join(d, name)
            with open(paths[name], 'w') as f:
                f.write(text)
        ids = os.path.join(d, 'ids.txt')
        with open(ids, 'w') as f:
            f.write('\n'.join(test_ids) + '\n')
        argv = ['--makefile', paths['Makefile'], '--workflow', paths['functional-tests.yml']]
        if with_nightly:
            argv += ['--workflow', paths['nightly-matrix.yml']]
        argv += ['--entry-runner', paths['run-matrix-entry.sh'],
                 '--functional-runner', paths['test-package-functional.sh'],
                 '--test-ids', ids]
        buf = io.StringIO()
        was = guard.ENV_REQUIRED_BY
        guard.ENV_REQUIRED_BY = required_env
        try:
            with redirect_stdout(buf):
                rc = guard.main(argv)
        finally:
            guard.ENV_REQUIRED_BY = was
        return rc, buf.getvalue()


class TestMakefileParsing(unittest.TestCase):
    def test_core_is_exclude_only(self):
        inc, exc = guard.parse_makefile_target(MAKEFILE, 'test-container-core')
        self.assertEqual(inc, [])
        self.assertEqual(exc, ['(test_convert\\.|test_compare\\.|test_info_malicious)'])

    def test_qcow2_has_include_and_exclude(self):
        inc, exc = guard.parse_makefile_target(MAKEFILE, 'test-container-convert-qcow2')
        self.assertEqual(inc, ['(test_convert\\.|test_compare\\.)'])
        self.assertEqual(exc, ['Vhd'])

    def test_vhd_is_include_only(self):
        inc, exc = guard.parse_makefile_target(MAKEFILE, 'test-container-convert-vhd')
        self.assertEqual(inc, ['test_convert\\.TestConvert.*Vhd'])
        self.assertEqual(exc, [])

    def test_missing_target_raises(self):
        with self.assertRaises(LookupError):
            guard.parse_makefile_target(MAKEFILE, 'test-container-nope')


class TestJobDiscovery(unittest.TestCase):
    def test_discovers_make_targets_and_inline(self):
        jobs = guard.discover_jobs(MAKEFILE, WORKFLOW)
        names = {j.name for j in jobs}
        self.assertIn('test-container-core', names)
        self.assertIn('test-container-convert-qcow2', names)
        self.assertIn('test-container-convert-vhd', names)
        # The oslo inline stestr run is discovered too.
        self.assertTrue(any('oslo' in n for n in names))


class TestPartition(unittest.TestCase):
    def test_complete_partition_passes(self):
        ids = [
            'test_info_safe.TestInfo.test_a',          # -> core
            'test_create.TestCreate.test_b',           # -> core
            'test_convert.TestConvertQcow.test_c',     # -> qcow2
            'test_convert.TestConvertVhd.test_d',      # -> vhd
            'test_compare.TestCompare.test_e',         # -> qcow2
            'test_oslo_crossval.TestOslo.test_f',      # -> core + oslo (overlap)
        ] + MOVED_IDS                                  # -> vhd, and the nightly half
        rc, out = run_guard(ids)
        self.assertEqual(rc, 0, out)
        self.assertIn('PASS', out)

    def test_orphan_module_fails(self):
        # A brand-new module that no selector mentions. The catch-all
        # core would normally grab it -- but see the refactor test below
        # for when it cannot. Here we simulate a module that core's
        # exclude wrongly swallows is not possible; instead test a module
        # excluded by every job by construction.
        ids = MINIMAL_IDS + [
            # This one matches the core exclude (looks convert-ish) but is
            # NOT a real convert/compare test, so qcow2/vhd ignore it too:
            'test_convert.TestVhdFooter.test_parse',   # has 'Vhd' but not
            # 'TestConvert.*Vhd' -> excluded by qcow2 (Vhd) AND not matched
            # by vhd selector -> ORPHAN. This is the real convert-split gap.
        ]
        rc, out = run_guard(ids)
        self.assertEqual(rc, 1, out)
        self.assertIn('FAIL', out)
        self.assertIn('test_convert.TestVhdFooter.test_parse', out)

    def test_allowlisted_malicious_is_not_orphan(self):
        ids = MINIMAL_IDS + [
            'test_info_malicious.TestMal.test_bomb',   # excluded everywhere
        ]
        rc, out = run_guard(ids)
        self.assertEqual(rc, 0, out)
        self.assertIn('allowlisted', out)

    def test_catchall_refactored_to_include_drops_module(self):
        # The key drift scenario: someone turns core's exclude-list into
        # an include-list that forgets a module (here: test_dd). The guard
        # must catch the dropped module.
        broken_makefile = MAKEFILE.replace(
            '--exclude-regex "(test_convert\\.|test_compare\\.|test_info_malicious)" \\\n',
            '"(test_info_safe\\.|test_create\\.)" \\\n')
        ids = MINIMAL_IDS + [                          # still included
            'test_dd.TestDd.test_window',              # DROPPED by refactor
        ]
        rc, out = run_guard(ids, makefile=broken_makefile)
        self.assertEqual(rc, 1, out)
        self.assertIn('test_dd.TestDd.test_window', out)

    def test_empty_input_is_error(self):
        rc, out = run_guard([])
        # read_test_ids filters everything -> rc 2 (no ids).
        self.assertEqual(rc, 2)


class TestMatrixDiscovery(unittest.TestCase):
    '''The workflow -> MATRIX_SET -> Makefile indirection.'''

    def test_set_mapping_and_default_come_from_the_entry_runner(self):
        default, targets = guard.parse_matrix_sets(ENTRY_RUNNER)
        self.assertEqual(default, 'queue')
        self.assertEqual(targets, {'queue': 'test-container-matrix-queue',
                                   'nightly': 'test-container-matrix-nightly',
                                   'all': ''})

    def test_legs_resolve_through_both_workflow_files(self):
        jobs, errors, _targets = guard.discover_matrix_jobs(
            MAKEFILE, [('functional-tests.yml', WORKFLOW),
                       ('nightly-matrix.yml', NIGHTLY_WORKFLOW)], ENTRY_RUNNER)
        self.assertEqual(errors, [])
        resolved = {job.label: (job.matrix_set, job.target) for job in jobs}
        self.assertEqual(resolved, {
            # No MATRIX_SET in the queue's job: the default is followed.
            'functional-tests.yml:package-matrix': ('queue', 'test-container-matrix-queue'),
            'nightly-matrix.yml:nightly-legs': ('nightly', 'test-container-matrix-nightly'),
            # The measurement leg selects nothing, so it has no target.
            'nightly-matrix.yml:measure': ('all', ''),
        })

    def test_dollar_doubling_is_undone(self):
        # A recipe writes "$$" for a literal "$". If the guard kept the
        # doubling it would be checking a regex no run ever uses.
        inc, _exc = guard.parse_makefile_target(MAKEFILE, 'test-container-matrix-nightly')
        self.assertTrue(inc[0].endswith(')$'), inc[0])
        self.assertNotIn('$$', inc[0])

    def test_distro_axis_is_read_with_its_comments(self):
        jobs, _errors, _targets = guard.discover_matrix_jobs(
            MAKEFILE, [('nightly-matrix.yml', NIGHTLY_WORKFLOW)], ENTRY_RUNNER)
        legs = {job.label: job.distros for job in jobs}
        self.assertEqual(legs['nightly-matrix.yml:nightly-legs'], [
            ('Debian 12', 'debian:12', 'deb'),
            ('Ubuntu 22.04', 'ubuntu:22.04', 'deb'),
            ('Rocky 10', 'rockylinux/rockylinux:10', 'rpm'),
        ])
        # The measurement leg runs one distro inline and has no axis at
        # all, which must read as "nothing to compare" and not as "no
        # distros", or every run would report a mismatch.
        self.assertIsNone(legs['nightly-matrix.yml:measure'])

    def test_prose_about_stestr_run_is_not_a_job(self):
        # The workflow's own comments mention `stestr run` while
        # explaining the timing file. One of them was being discovered as
        # a job whose selector was the bare word `so`, which matches much
        # of the suite and would mask a real orphan.
        jobs = guard.discover_jobs(MAKEFILE, WORKFLOW)
        self.assertEqual([j.name for j in jobs if j.include_src == ['so']], [])
        self.assertEqual([j.name for j in jobs if j.name.startswith('workflow-inline:')],
                         ['workflow-inline:test_oslo_crossval'])
        self.assertTrue(any('oslo' in j.name for j in jobs))

    def _job_names_with_step(self, step):
        workflow = WORKFLOW.replace('  oslo-crossval-master:\n    steps:\n',
                                    '  oslo-crossval-master:\n    steps:\n' + step)
        self.assertNotEqual(workflow, WORKFLOW)
        return [j.name for j in guard.discover_jobs(MAKEFILE, workflow)]

    def test_a_step_title_is_not_a_job(self):
        # Two titles, because either rule alone would pass one of them:
        # the first is only a title, and the second would be a command if
        # it were anywhere else.
        expected = [j.name for j in guard.discover_jobs(MAKEFILE, WORKFLOW)]
        self.assertIn('workflow-inline:test_oslo_crossval', expected)
        for title in ('Test the stestr run-integrity guard', 'Repeat stestr run guard'):
            for step in ('      - name: %s\n        run: true\n' % title,
                         '      - run: true\n        name: %s\n' % title):
                with self.subTest(step=step):
                    self.assertEqual(self._job_names_with_step(step), expected)

    def test_run_has_to_be_a_whole_word(self):
        # In a command rather than a title, so that only the word boundary
        # can reject it.
        expected = [j.name for j in guard.discover_jobs(MAKEFILE, WORKFLOW)]
        self.assertEqual(
            self._job_names_with_step('      - run: echo stestr run-integrity guard\n'), expected)

    def test_a_step_title_does_not_run_a_make_target(self):
        # A target only a title mentions is run by nothing, so its tests
        # are orphans.
        workflow = WORKFLOW.replace('- run: make test-container-convert-vhd',
                                    '- name: Skip make test-container-convert-vhd')
        self.assertNotEqual(workflow, WORKFLOW)
        rc, out = run_guard(MATRIX_IDS, workflow=workflow)
        self.assertEqual(rc, 1, out)
        self.assertIn('are run by NO pull-request job', out)


class TestMatrixPartition(unittest.TestCase):
    '''The merge-queue / nightly split. Every assertion here has a test
    that breaks the fixtures and demands the guard say what broke.'''

    def test_complete_split_passes(self):
        rc, out = run_guard(MATRIX_IDS)
        self.assertEqual(rc, 0, out)
        self.assertIn('PASS: the matrix halves cover the baseline exactly', out)
        self.assertIn('agree on 3 distros', out)

    def test_baseline_excludes_what_the_functional_runner_excludes(self):
        rc, out = run_guard(MATRIX_IDS)
        self.assertEqual(rc, 0, out)
        # Ten ids, less the malicious and benchmark ones no matrix entry
        # runs: the two halves are compared against eight, not ten.
        self.assertIn('baseline (what an unselected matrix entry runs): 8 of 10 test ids', out)

    def test_test_claimed_by_neither_half_fails(self):
        # The realistic mistake: a seventh test is taken off the gate and
        # nobody adds it to the nightly. Nothing goes red without this.
        dropped = 'test_convert\\.TestConvertVhdToRaw\\.test_convert_vhd_fixed'
        broken = MAKEFILE.replace('"^(?!(?:%s)$$)"' % MOVED,
                                  '"^(?!(?:%s|%s)$$)"' % (MOVED, dropped))
        self.assertNotEqual(broken, MAKEFILE)
        rc, out = run_guard(MATRIX_IDS, makefile=broken)
        self.assertEqual(rc, 1, out)
        self.assertIn('claimed by NO half of it', out)
        self.assertIn('test_convert.TestConvertVhdToRaw.test_convert_vhd_fixed', out)

    def test_matrix_selector_dropping_a_whole_module_fails(self):
        # The same gap at module scale: a module added to the queue's
        # exclude-regex, which is how a whole module leaves the gate.
        broken = MAKEFILE.replace('--exclude-regex "(test_info_malicious|test_bench)"',
                                  '--exclude-regex "(test_info_malicious|test_bench|test_dd\\.)"')
        self.assertNotEqual(broken, MAKEFILE)
        rc, out = run_guard(MATRIX_IDS, makefile=broken)
        self.assertEqual(rc, 1, out)
        self.assertIn('claimed by NO half of it', out)
        self.assertIn('test_dd  (1)', out)
        self.assertIn('test_dd.TestDd.test_window', out)

    def test_nightly_overlapping_the_queue_fails(self):
        # An overlap is silent in the other direction: the nightly says it
        # took a test off the gate while the gate still runs it.
        broken = MAKEFILE.replace('"^(?:%s)$$"' % MOVED,
                                  '"^(?:%s|test_dd\\.TestDd\\.test_window)$$"' % MOVED)
        self.assertNotEqual(broken, MAKEFILE)
        rc, out = run_guard(MATRIX_IDS, makefile=broken)
        self.assertEqual(rc, 1, out)
        self.assertIn('claimed by more than one half of the split', out)
        self.assertIn('nightly and queue', out)
        self.assertIn('test_dd.TestDd.test_window', out)

    def test_selector_reaching_past_the_runner_exclusions_fails(self):
        # A half that claims a test no matrix entry can run: the split
        # stops describing what CI does, and the arithmetic above it
        # stops meaning anything.
        broken = MAKEFILE.replace('"^(?:%s)$$"' % MOVED,
                                  '"^(?:%s|test_info_malicious\\.TestMal\\.test_bomb)$$"' % MOVED)
        self.assertNotEqual(broken, MAKEFILE)
        rc, out = run_guard(MATRIX_IDS, makefile=broken)
        self.assertEqual(rc, 1, out)
        self.assertIn('excluded from every matrix run by the functional runner', out)
        self.assertIn('test_info_malicious.TestMal.test_bomb', out)

    def test_distro_dropped_from_one_list_fails(self):
        # The failure mode with no symptom at all: the nightly quietly
        # stops covering a distro the merge queue covers.
        broken = NIGHTLY_WORKFLOW.replace('''\
          - name: 'Rocky 10'
            image: 'rockylinux/rockylinux:10'
            pkg_kind: 'rpm'
            allow_failure: false
''', '', 1)
        self.assertNotEqual(broken, NIGHTLY_WORKFLOW)
        rc, out = run_guard(MATRIX_IDS, nightly=broken)
        self.assertEqual(rc, 1, out)
        self.assertIn('distro lists of', out)
        self.assertIn('only in functional-tests.yml:package-matrix: Rocky 10', out)

    def test_distro_image_drifting_between_lists_fails(self):
        # Same list length, one image changed: the nightly would test a
        # distro the queue does not, and report it under the other's name.
        broken = NIGHTLY_WORKFLOW.replace("image: 'ubuntu:22.04'", "image: 'ubuntu:22.10'")
        self.assertNotEqual(broken, NIGHTLY_WORKFLOW)
        rc, out = run_guard(MATRIX_IDS, nightly=broken)
        self.assertEqual(rc, 1, out)
        self.assertIn('ubuntu:22.04', out)
        self.assertIn('ubuntu:22.10', out)

    def test_half_defined_but_never_run_fails(self):
        # Dropping the nightly workflow from the invocation, or renaming
        # the job that runs it, must fail rather than leave the
        # assertions above comparing the queue half against itself.
        rc, out = run_guard(MATRIX_IDS, with_nightly=False)
        self.assertEqual(rc, 1, out)
        self.assertIn('no workflow job runs the matrix with MATRIX_SET=nightly', out)

    def test_unknown_matrix_set_fails(self):
        # A typo'd MATRIX_SET makes run-matrix-entry.sh exit 2 at
        # runtime; the guard says so at pull-request time instead.
        broken = NIGHTLY_WORKFLOW.replace('MATRIX_SET: nightly', 'MATRIX_SET: nighlty')
        self.assertNotEqual(broken, NIGHTLY_WORKFLOW)
        rc, out = run_guard(MATRIX_IDS, nightly=broken)
        self.assertEqual(rc, 1, out)
        self.assertIn('MATRIX_SET=nighlty', out)
        self.assertIn('does not implement', out)

    def test_unfollowable_indirection_is_a_parse_error(self):
        # The chain must break loudly. A renamed Makefile target, or a
        # rewritten case statement, is rc 2 and a message pointing at the
        # chain -- never a quietly smaller selection.
        broken = ENTRY_RUNNER.replace('test-container-matrix-queue',
                                      'test-container-matrix-gate')
        rc, out = run_guard(MATRIX_IDS, entry_runner=broken)
        self.assertEqual(rc, 2, out)
        self.assertIn('ERROR following the matrix selectors', out)
        self.assertIn('test-container-matrix-gate', out)

    def test_missing_runner_exclusions_is_a_parse_error(self):
        broken = FUNCTIONAL_RUNNER.replace("EXCLUDE_RE='(test_info_malicious|test_bench)'",
                                           'EXCLUDE_PATTERNS=()')
        rc, out = run_guard(MATRIX_IDS, functional_runner=broken)
        self.assertEqual(rc, 2, out)
        self.assertIn('no EXCLUDE_RE assignment found', out)

    def test_pull_request_and_matrix_verdicts_are_both_reported(self):
        # One run reports every gap. A pull-request orphan must not stop
        # the matrix check from running, or fixing one failure would
        # reveal the next only on the following push.
        ids = MATRIX_IDS + ['test_convert.TestVhdFooter.test_parse']
        broken = MAKEFILE.replace('--exclude-regex "(test_info_malicious|test_bench)"',
                                  '--exclude-regex "(test_info_malicious|test_bench|test_dd\\.)"')
        rc, out = run_guard(ids, makefile=broken)
        self.assertEqual(rc, 1, out)
        self.assertIn('are run by NO pull-request job', out)
        self.assertIn('claimed by NO half of it', out)


class TestEmptySelections(unittest.TestCase):
    '''A job or a leg that selects nothing exits 0 having run nothing,
    and its tests are usually being run by a catch-all instead, so no
    total is wrong anywhere.'''

    def test_the_minimal_ids_pass(self):
        # MINIMAL_IDS is what other tests rely on to fail for one reason,
        # so it has to pass by itself.
        rc, out = run_guard(MINIMAL_IDS)
        self.assertEqual(rc, 0, out)
        self.assertIn('PASS: every pull-request job selects at least one test', out)

    def test_a_make_target_that_selects_nothing_fails(self):
        broken = MAKEFILE.replace('"test_convert\\.TestConvert.*Vhd"', '"test_convert\\.TestNope"')
        broken = broken.replace('--exclude-regex "Vhd"', '--exclude-regex "Vhdx"')
        self.assertNotEqual(broken, MAKEFILE)
        rc, out = run_guard(MATRIX_IDS, makefile=broken)
        self.assertEqual(rc, 1, out)
        # Nothing is orphaned: the neighbouring job absorbed the tests.
        self.assertIn('PASS: every discovered test is claimed', out)
        self.assertIn('FAIL: 1 pull-request job(s) select no tests at all:\n'
                      '  test-container-convert-vhd ', out)
        self.assertIn('Fix: the tests this selector was written for', out)

    def test_an_inline_job_that_selects_nothing_fails(self):
        ids = [tid for tid in MATRIX_IDS if 'oslo' not in tid]
        rc, out = run_guard(ids)
        self.assertEqual(rc, 1, out)
        self.assertIn('FAIL: 1 pull-request job(s) select no tests at all:\n'
                      '  workflow-inline:test_oslo_crossval ', out)

    def test_a_matrix_leg_that_selects_nothing_fails(self):
        # Both halves written with a wildcard class, so no id is spelled
        # out for the stale-id check to report, and still complements.
        broken = MAKEFILE.replace(MOVED, 'test_convert\\.TestGone.*')
        self.assertNotEqual(broken, MAKEFILE)
        rc, out = run_guard(MATRIX_IDS, makefile=broken)
        self.assertEqual(rc, 1, out)
        self.assertIn('PASS: every test id written out in a selector exists', out)
        self.assertNotIn('claimed by NO half of it', out)
        self.assertIn('FAIL: 1 matrix leg(s) select no tests at all:\n'
                      '  nightly-matrix.yml:nightly-legs (set=nightly) ', out)
        self.assertIn('Fix: a leg that selects nothing', out)

    def test_a_leg_with_no_selector_and_an_empty_baseline_fails(self):
        # The functional runner excluding everything leaves the
        # measurement leg nothing to run, though it selects nothing out.
        broken = FUNCTIONAL_RUNNER.replace('(test_info_malicious|test_bench)', 'test_')
        self.assertNotEqual(broken, FUNCTIONAL_RUNNER)
        rc, out = run_guard(MATRIX_IDS, functional_runner=broken)
        self.assertEqual(rc, 1, out)
        self.assertIn('FAIL: 3 matrix leg(s) select no tests at all', out)
        self.assertIn('  nightly-matrix.yml:measure (set=all) ', out)


class TestLiteralIds(unittest.TestCase):
    '''An id spelled out in a selector goes stale without failing when its
    test is renamed, and in an exclusion it lets the test back in.'''

    def test_ids_are_read_out_of_the_real_shapes(self):
        for src in ('^(?:%s)$' % MOVED, '^(?!(?:%s)$)' % MOVED, MOVED,
                    '\\b%s\\b' % MOVED, MOVED.replace('\\.', '.')):
            with self.subTest(src=src):
                self.assertEqual(guard.literal_test_ids(src), MOVED_IDS)

    def test_an_id_in_a_package_is_read_whole(self):
        self.assertEqual(guard.literal_test_ids('^test_convert\\.test_vhd\\.TestA\\.test_x$'),
                         ['test_convert.test_vhd.TestA.test_x'])

    def test_patterns_are_not_ids(self):
        for src in ('(test_convert\\.|test_compare\\.)', 'test_convert\\.TestConvert.*Vhd', 'Vhd',
                    'test_convert\\.TestA\\.', 'test_convert\\.TestA\\.test_x.*',
                    'test_convert\\.TestA\\.test_x(_a|_b)', 'test_convert\\.TestA\\.test_x[ab]',
                    'test_convert\\.TestA\\.test_x?', 'test_convert\\.(?:TestA|TestB)\\.test_x'):
            with self.subTest(src=src):
                self.assertEqual(guard.literal_test_ids(src), [])

    def test_a_stale_id_in_both_halves_fails(self):
        # One of the two tests is renamed. Both halves still select
        # something and still cover the baseline, with the renamed test
        # back on the gate.
        ids = [tid.replace('TestConvertVhdCompare', 'TestConvertVhdMatch') for tid in MATRIX_IDS]
        rc, out = run_guard(ids)
        self.assertEqual(rc, 1, out)
        self.assertIn('PASS: the matrix halves cover the baseline exactly', out)
        self.assertIn('FAIL: 1 test id(s) written out in a selector do not exist:\n'
                      '  test_convert.TestConvertVhdCompare.test_compare_virtualpc_vhd_vs_raw  '
                      '(in test-container-matrix-nightly, test-container-matrix-queue)', out)
        self.assertIn('Fix: if the test was renamed or moved', out)

    def test_a_stale_id_in_a_pull_request_exclusion_fails(self):
        broken = MAKEFILE.replace('--exclude-regex "Vhd"',
                                  '--exclude-regex "(Vhd|test_convert\\.TestGone\\.test_slow)"')
        self.assertNotEqual(broken, MAKEFILE)
        rc, out = run_guard(MATRIX_IDS, makefile=broken)
        self.assertEqual(rc, 1, out)
        self.assertIn('  test_convert.TestGone.test_slow  (in test-container-convert-qcow2)', out)

    def test_a_matrix_chain_that_does_not_parse_does_not_stop_the_check(self):
        broken = ENTRY_RUNNER.replace('test-container-matrix-queue', 'test-container-matrix-gate')
        makefile = MAKEFILE.replace('--exclude-regex "Vhd"',
                                    '--exclude-regex "(Vhd|test_convert\\.TestGone\\.test_slow)"')
        rc, out = run_guard(MATRIX_IDS, makefile=makefile, entry_runner=broken)
        self.assertEqual(rc, 2, out)
        self.assertIn('  test_convert.TestGone.test_slow  (in test-container-convert-qcow2)', out)
        self.assertIn('ERROR following the matrix selectors', out)


class TestRepeatedIds(unittest.TestCase):
    def test_a_repeated_id_fails(self):
        rc, out = run_guard(MATRIX_IDS + ['test_dd.TestDd.test_window'])
        self.assertEqual(rc, 1, out)
        self.assertIn('FAIL: 1 test id(s) are listed more than once', out)
        self.assertIn('    test_dd.TestDd.test_window\n', out)
        self.assertIn('a test class was probably imported by another module', out)
        # A repeat is one test in one job, not a test two jobs share.
        self.assertNotIn('test_dd.TestDd.test_window  ->', out)

    def test_the_other_checks_still_report(self):
        rc, out = run_guard(MATRIX_IDS + ['test_dd.TestDd.test_window',
                                          'test_convert.TestVhdFooter.test_parse'])
        self.assertEqual(rc, 1, out)
        self.assertIn('are listed more than once', out)
        self.assertIn('are run by NO pull-request job', out)


class TestRenamedModule(unittest.TestCase):
    '''Splitting the VHD conversion classes out of test_convert, under
    either name the new module could have, without touching a selector.'''

    def _run_renamed(self, new_module):
        ids = [re.sub(r'^test_convert\.(?=TestConvertVhd)', new_module, tid) for tid in MATRIX_IDS]
        self.assertNotEqual(ids, MATRIX_IDS)
        rc, out = run_guard(ids)
        self.assertEqual(rc, 1, out)
        self.assertIn('  test-container-convert-vhd   [', out)
        self.assertIn('  nightly-matrix.yml:nightly-legs (set=nightly) ', out)
        self.assertIn('FAIL: 2 test id(s) written out in a selector do not exist', out)
        # The arithmetic on the halves is satisfied, so it cannot be what
        # reports this.
        self.assertNotIn('claimed by NO half of it', out)
        return out

    def test_a_flat_module_fails(self):
        out = self._run_renamed('test_convert_vhd.')
        # The catch-all absorbed them, so there is no orphan to find.
        self.assertIn('PASS: every discovered test is claimed', out)

    def test_a_packaged_module_fails(self):
        out = self._run_renamed('test_convert.test_vhd.')
        self.assertIn('are run by NO pull-request job', out)


class TestDistroAxisParsing(unittest.TestCase):
    '''The distro lists are compared with each other, so anything that
    makes one of them parse short makes that comparison smaller without
    making it fail. parse_distro_matrix is a text scan over indentation
    rather than a YAML parse, so the reformats a YAML author is free to
    make are exactly the drift it has to survive.'''

    def test_the_plain_list_parses(self):
        self.assertEqual(guard.parse_distro_matrix(DISTROS), DISTROS_PARSED)

    def test_one_entry_with_reordered_keys_parses(self):
        self.assertEqual(guard.parse_distro_matrix(DISTROS_ONE_REORDERED), DISTROS_PARSED)

    def test_every_entry_reordered_parses(self):
        self.assertEqual(guard.parse_distro_matrix(DISTROS_ALL_REORDERED), DISTROS_PARSED)

    def test_comments_between_keys_parse(self):
        self.assertEqual(guard.parse_distro_matrix(DISTROS_COMMENTED_BETWEEN_KEYS),
                         DISTROS_PARSED)

    def test_an_axis_with_no_readable_entries_is_empty_not_absent(self):
        # Empty and absent must not be the same value: the measurement
        # leg has no axis at all and is fine, while an axis that reads as
        # nothing is a failure.
        self.assertEqual(guard.parse_distro_matrix(DISTROS_EMPTY_AXIS), [])
        self.assertIsNone(guard.parse_distro_matrix('  measure:\n    steps:\n'))

    def test_reordered_keys_are_still_compared_end_to_end(self):
        # The whole point: a reformatted nightly list must still be
        # compared against the queue's, not dropped from the comparison.
        broken = NIGHTLY_WORKFLOW.replace(DISTROS, DISTROS_ALL_REORDERED)
        self.assertNotEqual(broken, NIGHTLY_WORKFLOW)
        rc, out = run_guard(MATRIX_IDS, nightly=broken)
        self.assertEqual(rc, 0, out)
        self.assertIn('agree on 3 distros', out)

    def test_a_distro_dropped_from_a_reordered_list_is_still_reported(self):
        # Both failure modes at once: the list is reformatted and a
        # distro is gone from it. The reformat must not be what hides the
        # missing distro.
        broken = NIGHTLY_WORKFLOW.replace(DISTROS, DISTROS_ALL_REORDERED).replace('''\
          - image: 'rockylinux/rockylinux:10'
            allow_failure: false
            name: 'Rocky 10'
            pkg_kind: 'rpm'
''', '', 1)
        self.assertNotIn('Rocky 10', broken)
        rc, out = run_guard(MATRIX_IDS, nightly=broken)
        self.assertEqual(rc, 1, out)
        self.assertIn('only in functional-tests.yml:package-matrix: Rocky 10', out)


class TestDistroComparisonCannotGoQuiet(unittest.TestCase):
    '''A distro dropped during a change is the failure mode with no
    symptom, so the comparison that exists to catch it must not be able
    to compare nothing and still pass.'''

    def test_axis_that_reads_as_no_distros_fails(self):
        broken = NIGHTLY_WORKFLOW.replace(DISTROS, DISTROS_EMPTY_AXIS)
        self.assertNotEqual(broken, NIGHTLY_WORKFLOW)
        rc, out = run_guard(MATRIX_IDS, nightly=broken)
        self.assertEqual(rc, 1, out)
        self.assertIn('distro axis that reads as no distros', out)
        self.assertIn('nightly-matrix.yml:nightly-legs', out)

    def test_selecting_leg_with_no_distro_list_fails(self):
        # The axis removed outright rather than emptied: one list is left
        # and two legs select tests, so nothing would be compared.
        broken = NIGHTLY_WORKFLOW.replace(DISTROS, '')
        self.assertNotEqual(broken, NIGHTLY_WORKFLOW)
        rc, out = run_guard(MATRIX_IDS, nightly=broken)
        self.assertEqual(rc, 1, out)
        self.assertIn('only 1 distro list could be read', out)
        self.assertIn('nightly-matrix.yml:nightly-legs', out)

    def test_measurement_leg_removed_fails(self):
        # Deleting the measurement job costs no coverage, so every other
        # assertion here stays green while tests/stestr-timing.txt stops
        # being refreshed.
        broken = NIGHTLY_WORKFLOW[:NIGHTLY_WORKFLOW.index('  measure:')]
        self.assertNotIn('MATRIX_SET: all', broken)
        rc, out = run_guard(MATRIX_IDS, nightly=broken)
        self.assertEqual(rc, 1, out)
        self.assertIn('no workflow job runs the matrix with MATRIX_SET=all', out)
        self.assertIn('stestr-timing.txt', out)


def _shell_makefile_selector(target, repo_root):
    '''Run run-matrix-entry.sh's own makefile_selector against a tree.

    The function is lifted out of the real script and evaluated, so this
    exercises the awk CI actually runs rather than a copy of it. Returns
    (returncode, stdout).'''
    runner = os.path.join(_REPO_ROOT, 'tools', 'ci', 'run-matrix-entry.sh')
    with open(runner, encoding='utf-8') as f:
        text = f.read()
    m = re.search(r'^makefile_selector\(\)\s*\{\n.*?^\}$', text, re.DOTALL | re.MULTILINE)
    if not m:
        raise AssertionError('makefile_selector() not found in %s -- if it was renamed or '
                             'reshaped, this test has to follow it' % runner)
    script = 'set -uo pipefail\nREPO_ROOT=%s\n%s\nmakefile_selector %s\n' % (
        repo_root, m.group(0), target)
    proc = subprocess.run([shutil.which('bash') or '/bin/bash', '-c', script],
                          capture_output=True, text=True)
    return proc.returncode, proc.stdout.strip()


class TestSelectorExtractorsAgree(unittest.TestCase):
    '''Two independent parsers read the same Makefile recipe.

    tools/ci/run-matrix-entry.sh lifts the selector with awk, taking the
    first recipe line that begins with a double quote. This guard lifts
    it with _quoted_tokens, taking the first quoted token not preceded by
    --exclude-regex. They agree on today's recipes by construction, not
    by rule, so the agreement is asserted: if they ever diverged, the
    entry runner would select one regex while the guard proved another
    one correct, and both would look fine.'''

    def _targets(self, makefile_text):
        targets = re.findall(r'^(test-container-[a-z0-9-]+):', makefile_text, re.MULTILINE)
        self.assertTrue(targets, 'no test-container-* targets found')
        return targets

    def _assert_agree(self, target, makefile_text, repo_root):
        includes, _excludes = guard.parse_makefile_target(makefile_text, target)
        rc, shell_selector = _shell_makefile_selector(target, repo_root)
        if not includes:
            # No positional selector (the exclude-only catch-all). The
            # shell must refuse rather than lift something else.
            self.assertNotEqual(rc, 0,
                                '%s has no positional selector for the guard but the shell '
                                'found %r' % (target, shell_selector))
            return
        self.assertEqual(len(includes), 1,
                         '%s has %d positional selectors; the shell can only lift one'
                         % (target, len(includes)))
        self.assertEqual(rc, 0, '%s: the shell refused a target the guard read as %r'
                         % (target, includes[0]))
        self.assertEqual(shell_selector, includes[0],
                         '%s: the entry runner would select %r while the guard validated %r'
                         % (target, shell_selector, includes[0]))

    def test_every_real_target_agrees(self):
        with open(os.path.join(_REPO_ROOT, 'Makefile'), encoding='utf-8') as f:
            makefile_text = f.read()
        for target in self._targets(makefile_text):
            with self.subTest(target=target):
                self._assert_agree(target, makefile_text, _REPO_ROOT)

    def test_the_comparison_is_not_vacuous(self):
        # The drift this guards against, made real: --exclude-regex moved
        # onto its own line. The shell's rule then lifts the exclusion as
        # the selection while the guard still reads the right one, so the
        # check above must fail on such a recipe or it proves nothing.
        reformatted = MAKEFILE.replace(
            '\t\t\t--exclude-regex "(test_info_malicious|test_bench)" \\\n',
            '\t\t\t--exclude-regex \\\n\t\t\t"(test_info_malicious|test_bench)" \\\n')
        self.assertNotEqual(reformatted, MAKEFILE)
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, 'Makefile'), 'w') as f:
                f.write(reformatted)
            with self.assertRaises(AssertionError):
                self._assert_agree('test-container-matrix-queue', reformatted, d)


# A recipe that lists its own selection so the run has a discovery count
# to check its length against. The selector is written twice, which is
# the drift this guard exists to catch.
LISTING_MAKEFILE = '''\
test-container-listed: instar-devcontainer instar
\tdocker run --rm "$(INSTAR_IMAGE)" bash -c '\\
\t\tcd tests && \\
\t\tstestr list \\
\t\t\t--exclude-regex "%s" \\
\t\t\t"%s" \\
\t\t\t> /tmp/stestr-list.txt && \\
\t\techo "selection contains $$(grep -c . /tmp/stestr-list.txt) tests" && \\
\t\tstestr run \\
\t\t\t--exclude-regex "%s" \\
\t\t\t--concurrency 4 \\
\t\t\t"%s" \\
\t'
'''


class TestListMatchesRun(unittest.TestCase):
    '''The run-length floor comes from the recipe\'s own `stestr list`,
    so the selector is written twice in the same recipe. The dangerous
    drift is silent: a list narrower than the run yields a floor lower
    than the selection, which passes while checking less than it says.
    These assert the second copy cannot rot unnoticed.'''

    def _makefile(self, list_exclude, list_include, run_exclude,
                  run_include):
        return LISTING_MAKEFILE % (list_exclude, list_include, run_exclude,
                                   run_include)

    def test_a_matching_pair_is_accepted(self):
        text = self._makefile('Vhd', 'test_convert\\.', 'Vhd',
                              'test_convert\\.')
        self.assertEqual(
            guard.check_list_matches_run(text, ['test-container-listed']), [])

    def test_a_narrower_list_is_reported(self):
        # The silent direction: listing fewer tests than the run runs
        # leaves a floor the run clears without being complete.
        text = self._makefile('(Vhd|test_bench)', 'test_convert\\.', 'Vhd',
                              'test_convert\\.')
        problems = guard.check_list_matches_run(text,
                                                ['test-container-listed'])
        self.assertEqual(len(problems), 1)
        self.assertEqual(problems[0][0], 'test-container-listed')

    def test_a_different_positional_selector_is_reported(self):
        text = self._makefile('Vhd', 'test_compare\\.', 'Vhd',
                              'test_convert\\.')
        problems = guard.check_list_matches_run(text,
                                                ['test-container-listed'])
        self.assertEqual(len(problems), 1)

    def test_a_recipe_that_does_not_list_is_not_a_problem(self):
        # Only a recipe that claims a floor is held to it; the matrix
        # targets are read for their selectors and run through
        # tools/test-package-functional.sh, which counts its own
        # selection.
        self.assertIsNone(
            guard.parse_makefile_list(MAKEFILE, 'test-container-matrix-queue'))
        self.assertEqual(
            guard.check_list_matches_run(
                MAKEFILE, ['test-container-core',
                           'test-container-matrix-queue']), [])

    def test_the_real_targets_agree(self):
        with open(os.path.join(_REPO_ROOT, 'Makefile'), encoding='utf-8') as f:
            makefile_text = f.read()
        targets = sorted(re.findall(r'^(test-container-[a-z0-9-]+):',
                                    makefile_text, re.MULTILINE))
        self.assertEqual(guard.check_list_matches_run(makefile_text, targets),
                         [])

    def test_the_real_comparison_is_not_vacuous(self):
        # A guard over an empty set passes. These three targets are the
        # ones whose CI job calls check-stestr-run.sh with "in-output",
        # so if one stops listing its selection the floor it reports is
        # gone and this is what says so.
        with open(os.path.join(_REPO_ROOT, 'Makefile'), encoding='utf-8') as f:
            makefile_text = f.read()
        for target in ('test-container-core', 'test-container-convert-qcow2',
                       'test-container-convert-vhd'):
            self.assertIsNotNone(
                guard.parse_makefile_list(makefile_text, target),
                '%s no longer lists its selection, so the CI job that '
                'passes "in-output" has no floor' % target)


class TestEnvFollowsClaim(unittest.TestCase):
    """A test whose teeth depend on a variable, and the job that claims it.

    The failure being guarded against has no symptom: an unset
    INSTAR_REQUIRE_ZSTD turns the two ZSTD tests back into skips, which
    read as passes. So each assertion here has a case that breaks one
    half of the pairing and demands it be reported.
    """

    MAKEFILE = (
        'test-container-core: instar-devcontainer instar\n'
        '\tdocker run --rm \\\n'
        '\t\t-e INSTAR_REQUIRE_ZSTD \\\n'
        '\t\t"$(INSTAR_IMAGE)" bash -c \'\\\n'
        '\t\tcd tests && \\\n'
        '\t\tstestr run --concurrency 4 \\\n'
        '\t\'\n'
        '\n'
    )
    WORKFLOW = (
        'jobs:\n'
        '  integration-core:\n'
        '    env:\n'
        "      INSTAR_REQUIRE_ZSTD: '1'\n"
        '    steps:\n'
        '      - run: make test-container-core\n'
    )
    IDS = ['test_check_formats.TestZstdBackingChain.test_convert_zstd']
    PAIRS = (('TestZstdBackingChain', 'INSTAR_REQUIRE_ZSTD'),)

    def _problems(self, makefile=None, workflow=None, ids=None, pairs=None):
        makefile = self.MAKEFILE if makefile is None else makefile
        workflow = self.WORKFLOW if workflow is None else workflow
        ids = self.IDS if ids is None else ids
        jobs = guard.discover_jobs(makefile, workflow)
        return guard.check_env_follows_claim(
            makefile, [('functional-tests.yml', workflow)], jobs, ids,
            required=self.PAIRS if pairs is None else pairs)

    def test_a_job_that_sets_the_variable_is_accepted(self):
        self.assertEqual(self._problems(), [])

    def test_a_claiming_job_that_does_not_set_it_is_reported(self):
        workflow = self.WORKFLOW.replace(
            "    env:\n      INSTAR_REQUIRE_ZSTD: '1'\n", '')
        problems = self._problems(workflow=workflow)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn('does not set INSTAR_REQUIRE_ZSTD', problems[0][2])
        self.assertIn('integration-core', problems[0][2])

    def test_a_target_that_does_not_pass_it_into_the_container_is_reported(self):
        # The other half: the job sets it and the recipe drops it, so
        # the container never sees it and the tests skip anyway.
        makefile = self.MAKEFILE.replace(
            '\t\t-e INSTAR_REQUIRE_ZSTD \\\n', '')
        problems = self._problems(makefile=makefile)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn('does not pass -e INSTAR_REQUIRE_ZSTD', problems[0][2])

    def test_a_pairing_whose_test_no_longer_exists_is_reported(self):
        # A pairing that matches nothing checks nothing, which must not
        # read as a pass: that is how the entry would survive a rename.
        problems = self._problems(ids=['test_check_formats.TestSomethingElse.test_x'])
        self.assertEqual(len(problems), 1, problems)
        self.assertIn('checking nothing', problems[0][2])

    def test_a_test_claimed_by_no_job_is_left_to_the_orphan_check(self):
        # Reporting it here as well would make one defect look like two,
        # and the orphan check's message is the useful one.
        workflow = self.WORKFLOW.replace(
            '      - run: make test-container-core\n', '      - run: true\n')
        self.assertEqual(self._problems(workflow=workflow), [])

    def test_main_fails_on_a_pairing_that_does_not_travel(self):
        # End to end, because the cases above call the check directly
        # and a check nothing calls reports nothing.
        rc, out = run_guard(
            ['test_info_safe.TestInfo.test_a',
             'test_create.TestCreate.test_b',
             'test_convert.TestConvertQcow.test_c',
             'test_convert.TestConvertVhd.test_d',
             'test_compare.TestCompare.test_e',
             'test_oslo_crossval.TestOslo.test_f'] + MOVED_IDS,
            required_env=(('TestInfo', 'INSTAR_REQUIRE_SOMETHING'),))
        self.assertEqual(rc, 1, out)
        self.assertIn('do not travel together', out)
        self.assertIn('INSTAR_REQUIRE_SOMETHING', out)

    def test_main_passes_when_it_does(self):
        # The same world with the variable plumbed through both halves,
        # so the failing case above is not failing for some other
        # reason the fixtures carry.
        makefile = MAKEFILE.replace(
            'test-container-core: instar-devcontainer instar\n'
            '\tdocker run --rm ',
            'test-container-core: instar-devcontainer instar\n'
            '\tdocker run --rm -e INSTAR_REQUIRE_SOMETHING ')
        workflow = WORKFLOW.replace(
            '  integration-core:\n    steps:\n',
            '  integration-core:\n'
            '    env:\n'
            "      INSTAR_REQUIRE_SOMETHING: '1'\n"
            '    steps:\n')
        rc, out = run_guard(
            ['test_info_safe.TestInfo.test_a',
             'test_create.TestCreate.test_b',
             'test_convert.TestConvertQcow.test_c',
             'test_convert.TestConvertVhd.test_d',
             'test_compare.TestCompare.test_e',
             'test_oslo_crossval.TestOslo.test_f'] + MOVED_IDS,
            makefile=makefile, workflow=workflow,
            required_env=(('TestInfo', 'INSTAR_REQUIRE_SOMETHING'),))
        self.assertEqual(rc, 0, out)
        self.assertIn('claimed by a job that sets it', out)

    def test_the_real_pairings_are_not_vacuous(self):
        # The real tree, the real ENV_REQUIRED_BY: an entry naming a
        # class the suite no longer has would pass every case above and
        # check nothing in anger.
        with open(os.path.join(_REPO_ROOT, 'Makefile'), encoding='utf-8') as f:
            makefile_text = f.read()
        workflow_path = os.path.join(_REPO_ROOT, '.github', 'workflows',
                                     'functional-tests.yml')
        with open(workflow_path, encoding='utf-8') as f:
            workflow_text = f.read()
        jobs = guard.discover_jobs(makefile_text, workflow_text)
        for needle, var in guard.ENV_REQUIRED_BY:
            ids = [tid for tid in _real_test_ids() if needle in tid]
            self.assertTrue(
                ids, '%s matches no test in tests/, so the pairing with %s '
                     'is checking nothing' % (needle, var))
            claimants = [job.name for job in jobs
                         for tid in ids if job.selects(tid)]
            self.assertTrue(
                claimants, '%s is claimed by no pull-request job, so %s '
                           'reaches it nowhere' % (needle, var))
            self.assertEqual(
                guard.check_env_follows_claim(
                    makefile_text, [('functional-tests.yml', workflow_text)],
                    jobs, ids, required=((needle, var),)),
                [])


def _real_test_ids(tests_dir=os.path.join(_REPO_ROOT, 'tests')):
    """Test ids as stestr would list them, read from the test files.

    Discovery needs a venv; the class and method names are in the
    source, and a pairing only needs to know whether a class still
    exists under a name some selector can match. A directory without an
    __init__.py is skipped, as stestr skips it.
    """
    paths = []
    for name in sorted(os.listdir(tests_dir)):
        path = os.path.join(tests_dir, name)
        if os.path.isfile(os.path.join(path, '__init__.py')):
            paths.extend('%s/%s' % (name, inner) for inner in sorted(os.listdir(path)))
        else:
            paths.append(name)

    ids = []
    for path in paths:
        if not re.match(r'^(test_\w+/)?test_\w+\.py$', path):
            continue
        with open(os.path.join(tests_dir, path), encoding='utf-8') as f:
            module = path[:-3].replace('/', '.')
            current = None
            for line in f:
                klass = re.match(r'^class ([A-Za-z0-9_]+)\(', line)
                if klass:
                    current = klass.group(1)
                    continue
                method = re.match(r'^    def (test_[A-Za-z0-9_]+)\(', line)
                if method and current:
                    ids.append('%s.%s.%s' % (module, current, method.group(1)))
    return ids


class RealTestIdsTest(unittest.TestCase):
    """The reader the environment-pairing tests depend on finds packaged tests."""

    SOURCE = 'class TestX(Base):\n    def test_y(self):\n        pass\n'

    def _ids(self, *names):
        with tempfile.TemporaryDirectory() as tests_dir:
            for name in names:
                path = os.path.join(tests_dir, name)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, 'w', encoding='utf-8') as f:
                    f.write('' if name.endswith('__init__.py') else self.SOURCE)
            return _real_test_ids(tests_dir)

    def test_reads_flat_and_packaged_modules(self):
        self.assertEqual(
            ['test_convert.test_vhd.TestX.test_y', 'test_info.TestX.test_y'],
            self._ids('test_info.py', 'test_convert/__init__.py', 'test_convert/test_vhd.py',
                      'base.py', 'helpers/__init__.py', 'helpers/test_inner.py'))

    def test_skips_a_package_without_an_init(self):
        self.assertEqual([], self._ids('test_convert/test_vhd.py'))


if __name__ == '__main__':
    unittest.main()
