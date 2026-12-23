"""Unit tests for the testdata runner-label check.

Runs with plain `python3 -m unittest`; needs PyYAML, which the check
needs too.

What the check guards has no symptom. A consumer without the label
clones 7.46 GiB and passes; a labelled job that consumes nothing passes
while holding a scarce runner; only the `claude-code` case fails a
build, and it does so 24 hours later as a cancellation. So every case
here breaks a fixture in one way and demands the exit status and the
sentence that names it -- a check with only a passing case would read
exactly like a correspondence that still holds.

The two exit-2 cases are the ones that matter most: every rule is
written against a set of consumers and a set of labelled jobs, and both
of those sets go empty the moment the script or the label is renamed,
which would otherwise report a clean pass over a tree it understood
nothing about.
"""

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHECK = HERE / 'check-runner-labels.py'
REPO_ROOT = HERE.parent.parent

CONSUMER_RUN = '"${GITHUB_WORKSPACE}/tools/ci/prepare-testdata.sh"'


def job(name, labels, run=CONSUMER_RUN, step_env=None, job_env=None,
        runs_on=None):
    """One job's YAML: its labels, and one step running `run`."""
    lines = ['  %s:' % name,
             '    runs-on: %s' % (runs_on or '[%s]' % ', '.join(labels))]
    if job_env:
        lines.append('    env:')
        lines.extend("      %s: '%s'" % pair for pair in job_env.items())
    lines.append('    steps:')
    lines.append('      - name: Prepare testdata')
    if step_env:
        lines.append('        env:')
        lines.extend("          %s: '%s'" % pair for pair in step_env.items())
    lines.append('        run: %s' % run)
    return lines


def workflow(*jobs, env=None):
    """A workflow file holding `jobs`, with top-level `env` if given."""
    lines = ['name: Fixture', 'on: [pull_request]']
    if env:
        lines.append('env:')
        lines.extend("  %s: '%s'" % pair for pair in env.items())
    lines.append('jobs:')
    for one in jobs:
        lines.extend(one)
    return '\n'.join(lines) + '\n'


@unittest.skipUnless(importlib.util.find_spec('yaml'), 'needs PyYAML')
class CheckRunnerLabels(unittest.TestCase):
    def run_check(self, text):
        """Run the check over a workflow holding `text`."""
        with tempfile.TemporaryDirectory() as workdir:
            path = Path(workdir) / 'fixture.yml'
            path.write_text(text)
            return subprocess.run(
                [sys.executable, str(CHECK), str(path)],
                capture_output=True, text=True, check=False)

    # A consumer that asks for everything it should: the shape every
    # case below departs from, so that a failure elsewhere is the
    # departure and not the fixture.
    def good(self, name='integration', labels=('self-hosted', 'debian-13',
                                               'xl', 'instar')):
        return job(name, labels,
                   step_env={'TESTDATA_REQUIRE_CACHE': '1'})

    def test_a_correct_pair_passes(self):
        done = self.run_check(workflow(self.good()))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn('1 testdata consumer(s)', done.stdout)

    def test_a_consumer_without_the_label_fails(self):
        done = self.run_check(workflow(
            job('integration', ('self-hosted', 'debian-13', 'xl'),
                step_env={'TESTDATA_REQUIRE_CACHE': '1'}),
            self.good('other')))
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn('without the instar label', done.stderr)

    def test_a_labelled_job_that_consumes_nothing_fails(self):
        done = self.run_check(workflow(
            job('idle', ('self-hosted', 'debian-13', 'xl', 'instar'),
                run='echo nothing to do'),
            self.good('other')))
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn('runs no prepare-testdata.sh', done.stderr)

    def test_the_static_fleet_may_not_ask_for_the_disk(self):
        done = self.run_check(workflow(
            job('fixer', ('self-hosted', 'claude-code', 'instar'),
                step_env={'TESTDATA_REQUIRE_CACHE': '1'}),
            self.good('other')))
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn('queue for 24 hours', done.stderr)

    def test_a_consumer_on_the_static_fleet_is_allowed(self):
        # test-and-fix in test-drift-fix.yml: it consumes testdata and
        # deliberately carries neither label, because the fleet it runs
        # on has no disk to ask for.
        done = self.run_check(workflow(
            job('test-and-fix', ('self-hosted', 'claude-code')),
            self.good('other')))
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_consumer_without_the_distro_label_fails(self):
        done = self.run_check(workflow(
            job('integration', ('self-hosted', 'xl', 'instar'),
                step_env={'TESTDATA_REQUIRE_CACHE': '1'})))
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn('without the debian-13 label', done.stderr)

    def test_a_consumer_that_does_not_require_the_cache_fails(self):
        done = self.run_check(workflow(
            job('integration', ('self-hosted', 'debian-13', 'xl', 'instar'))))
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn('TESTDATA_REQUIRE_CACHE', done.stderr)

    def test_the_requirement_may_be_set_on_the_job(self):
        done = self.run_check(workflow(
            job('integration', ('self-hosted', 'debian-13', 'xl', 'instar'),
                job_env={'TESTDATA_REQUIRE_CACHE': '1'})))
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_commented_mention_is_not_a_consumer(self):
        # A step whose shell comment cites the consumer's path without
        # running it. Counted as a consumer it would make the label
        # mandatory for a job that uses no testdata.
        done = self.run_check(workflow(
            job('talker', ('self-hosted', 'debian-13', 'xl'),
                run='|\n          # tools/ci/prepare-testdata.sh ran in an\n'
                    '          # earlier job\n          echo nothing'),
            self.good('other')))
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_trailing_comment_is_not_a_consumer(self):
        done = self.run_check(workflow(
            job('talker', ('self-hosted', 'debian-13', 'xl'),
                run='|\n          make integration  # tools/ci/prepare-testdata.sh'),
            self.good('other')))
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_quoted_hash_does_not_hide_a_consumer(self):
        done = self.run_check(workflow(
            job('integration', ('self-hosted', 'debian-13', 'xl', 'instar'),
                run="|\n          echo 'a # note'; tools/ci/prepare-testdata.sh",
                step_env={'TESTDATA_REQUIRE_CACHE': '1'}),
            self.good('other')))
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_hash_inside_a_word_does_not_hide_a_consumer(self):
        done = self.run_check(workflow(
            job('integration', ('self-hosted', 'debian-13', 'xl', 'instar'),
                run='|\n          x=${GITHUB_WORKSPACE#*/}; tools/ci/prepare-testdata.sh',
                step_env={'TESTDATA_REQUIRE_CACHE': '1'}),
            self.good('other')))
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_step_value_overrides_the_workflow_value(self):
        done = self.run_check(workflow(
            job('integration', ('self-hosted', 'debian-13', 'xl', 'instar'),
                step_env={'TESTDATA_REQUIRE_CACHE': '0'}),
            env={'TESTDATA_REQUIRE_CACHE': '1'}))
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn('TESTDATA_REQUIRE_CACHE', done.stderr)

    def test_a_value_other_than_one_does_not_demand_the_cache(self):
        done = self.run_check(workflow(
            job('integration', ('self-hosted', 'debian-13', 'xl', 'instar'),
                step_env={'TESTDATA_REQUIRE_CACHE': 'true'})))
        self.assertEqual(done.returncode, 1, done.stdout)

    def test_the_requirement_may_be_set_on_the_workflow(self):
        done = self.run_check(workflow(
            job('integration', ('self-hosted', 'debian-13', 'xl', 'instar')),
            env={'TESTDATA_REQUIRE_CACHE': '1'}))
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_runs_on_as_a_string_is_read(self):
        done = self.run_check(workflow(
            job('integration', (), runs_on='instar',
                step_env={'TESTDATA_REQUIRE_CACHE': '1'}),
            self.good('other')))
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn('without the debian-13 label', done.stderr)

    def test_runs_on_as_a_labels_mapping_is_read(self):
        done = self.run_check(workflow(
            job('integration', (), runs_on='{labels: [self-hosted, debian-13, instar]}',
                step_env={'TESTDATA_REQUIRE_CACHE': '1'})))
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_testing_the_consumer_script_is_not_consuming(self):
        # The ci-tooling trap: this step's own name contains the
        # consumer's, and the job it belongs to has no disk.
        done = self.run_check(workflow(
            job('ci-tooling', ('self-hosted', 'debian-13', 's'),
                run='tools/ci/test-prepare-testdata.sh'),
            self.good('other')))
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_no_consumer_at_all_is_not_a_pass(self):
        done = self.run_check(workflow(
            job('idle', ('self-hosted', 'debian-13', 's'),
                run='echo nothing')))
        self.assertEqual(done.returncode, 2, done.stdout)
        self.assertIn('rather than a pass', done.stderr)

    def test_no_labelled_job_at_all_is_not_a_pass(self):
        done = self.run_check(workflow(
            job('integration', ('self-hosted', 'debian-13', 'xl'),
                step_env={'TESTDATA_REQUIRE_CACHE': '1'})))
        self.assertEqual(done.returncode, 2, done.stdout)
        self.assertIn('rather than a pass', done.stderr)

    def test_a_missing_workflow_is_not_a_pass(self):
        done = subprocess.run(
            [sys.executable, str(CHECK), 'no/such/workflow.yml'],
            capture_output=True, text=True, check=False)
        self.assertEqual(done.returncode, 2, done.stdout)
        self.assertIn('no such workflow', done.stderr)

    def test_a_workflow_that_is_not_one_exits_two_without_a_traceback(self):
        for text in ('jobs: [a, b]\n', 'jobs: "x"\n', 'a: [unclosed\n'):
            done = self.run_check(text)
            self.assertEqual(done.returncode, 2, text)
            self.assertIn('not a workflow this check can read', done.stderr)
            self.assertNotIn('Traceback', done.stderr)

    def test_a_runs_on_expression_is_unreadable_not_a_label(self):
        done = self.run_check(workflow(
            job('matrixed', ('"${{ matrix.runner }}"',),
                step_env={'TESTDATA_REQUIRE_CACHE': '1'}),
            self.good('other')))
        self.assertEqual(done.returncode, 2, done.stdout)
        self.assertIn('runs-on expression', done.stderr)

    def test_a_vacuous_tree_still_prints_the_problems_found(self):
        done = self.run_check(workflow(
            job('idle', ('self-hosted', 'debian-13', 'xl', 'instar'),
                run='echo nothing to do')))
        self.assertEqual(done.returncode, 2, done.stdout)
        self.assertIn('runs no prepare-testdata.sh', done.stderr)

    def test_the_tree_it_ships_with_agrees(self):
        done = subprocess.run([sys.executable, str(CHECK)],
                              capture_output=True, text=True, check=False,
                              cwd=REPO_ROOT)
        self.assertEqual(done.returncode, 0, done.stderr)


if __name__ == '__main__':
    unittest.main()
