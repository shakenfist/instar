#!/usr/bin/env python3
"""Unit tests for the ci-tooling guard-step check.

Runs with plain `python3 -m unittest` (stdlib only, no venv).

The check's job is to notice an omission, and an omission has no
symptom: a step added without the guard condition makes the job stop at
the first failing guard again, which looks like a job that failed.
Every case here therefore breaks a fixture in one way and demands the
exit status and the message that name it -- a guard with only a passing
test would be worth nothing, since a check that could never fail reads
exactly like a clean workflow.

The three exit-2 cases are the ones that matter most: this check scans
for a shape (a job named ci-tooling, a step with `id: setup`, steps
after it), and every way that shape can stop being there is a way for
"nothing to report" to mean "nothing was looked at".
"""

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHECK = HERE / 'check-ci-guard-steps.py'
REPO_ROOT = HERE.parent.parent
WORKFLOW = REPO_ROOT / '.github/workflows/functional-tests.yml'

GUARD = "if: ${{ !cancelled() && steps.setup.conclusion == 'success' }}"

# The check is a script with a hyphen in its name, so the two cases that
# examine its step bounding directly load it by path, as
# tools/ci/test_check_test_partition.py does for its own subject.
_spec = importlib.util.spec_from_file_location('check_ci_guard_steps', CHECK)
guard_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guard_module)


def workflow(*steps, job='ci-tooling', setup_id='setup', before=()):
    """A minimal workflow whose ci-tooling job has `steps`.

    Each step is a (name, body-lines) pair; the setup step is written
    after `before` and before `steps`, with the id the guards key off.
    `before` is for the cases about where the guards *begin*, which can
    only be shown by a step that precedes the real setup step.

    A step whose name is None is written without a `name:` key, its
    first body line going behind the `- ` instead. That is the only way
    to build a step whose first key is something else, which is what the
    `if:`-first case needs.
    """
    lines = [
        'name: Functional tests',
        'on: [pull_request]',
        'jobs:',
        '  check_paths:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - name: Nothing',
        '        run: "true"',
        f'  {job}:',
        '    name: "CI tooling guards"',
        '    runs-on: ubuntu-latest',
        '    steps:',
    ]

    def emit(name, body):
        if name is None:
            lines.append(f'      - {body[0]}')
            lines.extend(f'        {line}' for line in body[1:])
        else:
            lines.append(f'      - name: {name}')
            lines.extend(f'        {line}' for line in body)

    for name, body in before:
        emit(name, body)
    lines.append('      - name: Ensure jq is available')
    if setup_id is not None:
        lines.append(f'        id: {setup_id}')
    lines.append('        run: command -v jq')
    for name, body in steps:
        emit(name, body)
    lines.append('  build-and-test:')
    lines.append('    runs-on: ubuntu-latest')
    lines.append('    steps:')
    lines.append('      - name: Unguarded, and in another job')
    lines.append('        run: "true"')
    return '\n'.join(lines) + '\n'


class CiGuardStepsTestCase(unittest.TestCase):
    def run_check(self, text=None):
        """Run the check over `text`, or over the real workflow."""
        if text is None:
            argv = [sys.executable, str(CHECK), str(WORKFLOW)]
            return subprocess.run(argv, capture_output=True, text=True, timeout=120)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'functional-tests.yml'
            path.write_text(text)
            argv = [sys.executable, str(CHECK), str(path)]
            return subprocess.run(argv, capture_output=True, text=True, timeout=120)

    def test_the_real_workflow_passes(self):
        """The workflow in the tree carries the condition on every guard."""
        r = self.run_check()
        self.assertEqual(0, r.returncode, r.stdout + r.stderr)
        self.assertIn('carry the condition', r.stdout)

    def test_a_guarded_step_passes(self):
        r = self.run_check(workflow(
            ('Check something', [GUARD, 'run: tools/ci/check-something.sh'])))
        self.assertEqual(0, r.returncode, r.stdout + r.stderr)

    def test_an_unguarded_step_after_setup_fails_and_is_named(self):
        """The failure the check exists for: a step added without the line."""
        r = self.run_check(workflow(
            ('Check something', [GUARD, 'run: tools/ci/check-something.sh']),
            ('Check the new thing', ['run: tools/ci/check-new.sh'])))
        self.assertEqual(1, r.returncode, r.stdout + r.stderr)
        self.assertIn('Check the new thing', r.stderr)
        self.assertNotIn('Check something"', r.stderr)

    def test_every_unguarded_step_is_named(self):
        r = self.run_check(workflow(
            ('First omission', ['run: tools/ci/a.sh']),
            ('Guarded', [GUARD, 'run: tools/ci/b.sh']),
            ('Second omission', ['uses: actions/checkout@v7'])))
        self.assertEqual(1, r.returncode, r.stdout + r.stderr)
        self.assertIn('First omission', r.stderr)
        self.assertIn('Second omission', r.stderr)

    def test_a_nearly_right_condition_fails(self):
        """The condition has to be the one the other guards use, not a near miss."""
        r = self.run_check(workflow(
            ('Check something',
             ["if: ${{ !cancelled() && steps.setup.conclusion == \"success\" }}",
              'run: tools/ci/check-something.sh'])))
        self.assertEqual(1, r.returncode, r.stdout + r.stderr)
        self.assertIn('Check something', r.stderr)

    def test_a_uses_step_needs_the_guard_too(self):
        """An action, not just a `run:`, can fail and stop the job."""
        r = self.run_check(workflow(('Upload something', ['uses: actions/upload-artifact@v4'])))
        self.assertEqual(1, r.returncode, r.stdout + r.stderr)

    def test_the_setup_steps_themselves_are_not_required_to_carry_it(self):
        """Only the steps after `id: setup` are guards; it cannot guard itself."""
        r = self.run_check(workflow())
        self.assertEqual(2, r.returncode, r.stdout + r.stderr)
        self.assertIn('no steps after', r.stderr)

    def test_a_renamed_job_is_an_error_not_a_clean_pass(self):
        r = self.run_check(workflow(
            ('Check something', [GUARD, 'run: tools/ci/check-something.sh']),
            job='ci-guards'))
        self.assertEqual(2, r.returncode, r.stdout + r.stderr)
        self.assertIn('no job named', r.stderr)

    def test_a_missing_setup_id_is_an_error_not_a_clean_pass(self):
        r = self.run_check(workflow(
            ('Check something', ['run: tools/ci/check-something.sh']),
            setup_id=None))
        self.assertEqual(2, r.returncode, r.stdout + r.stderr)
        self.assertIn('id: setup', r.stderr)

    def test_a_missing_file_is_an_error(self):
        argv = [sys.executable, str(CHECK), str(REPO_ROOT / 'no-such-workflow.yml')]
        r = subprocess.run(argv, capture_output=True, text=True, timeout=120)
        self.assertEqual(2, r.returncode, r.stdout + r.stderr)
        self.assertIn('cannot read', r.stderr)

    def test_another_jobs_unguarded_steps_are_not_reported(self):
        """The rule is ci-tooling's; build-and-test stops at its first failure by design."""
        r = self.run_check(workflow(
            ('Check something', [GUARD, 'run: tools/ci/check-something.sh'])))
        self.assertEqual(0, r.returncode, r.stdout + r.stderr)
        self.assertNotIn('another job', r.stderr)

    def test_a_script_line_quoting_the_condition_does_not_satisfy_it(self):
        """A step that talks about the condition is not a step that carries it.

        The check is a text scan, so before the condition was recognised
        only as the step's own key, any line of the step answered for
        it. A guard step that writes the condition into a file, or
        quotes it the way docs/development.md does, would have reported
        itself guarded while GitHub Actions still stopped the job at it.
        """
        r = self.run_check(workflow(
            ('Check something', [GUARD, 'run: tools/ci/check-something.sh']),
            ('Explain the condition', ['run: |',
                                       '  cat <<EOF',
                                       f'  {GUARD}',
                                       '  EOF'])))
        self.assertEqual(1, r.returncode, r.stdout + r.stderr)
        self.assertIn('Explain the condition', r.stderr)

    def test_a_script_line_quoting_the_setup_id_does_not_move_the_guards(self):
        """Where the guards begin is read from a step's own `id:`, not its text.

        `id: setup` was matched at any indent while the condition was
        not, so a step whose script mentioned the id flipped the check
        into guard-checking early: every step from there to the real
        setup step -- the setup step itself included, since it runs
        something and cannot carry the condition it defines -- was
        reported as missing the guard. A documentation step explaining
        the setup id is exactly as plausible as the one explaining the
        condition, which already has a test.
        """
        r = self.run_check(workflow(
            ('Check something', [GUARD, 'run: tools/ci/check-something.sh']),
            before=[('Explain what the guards key off',
                     ['run: |',
                      '  cat <<EOF',
                      '  id: setup',
                      '  EOF'])]))
        self.assertEqual(0, r.returncode, r.stdout + r.stderr)
        self.assertNotIn('Ensure jq is available', r.stderr)

    def test_a_step_whose_first_key_is_the_condition_carries_it(self):
        """YAML lets the `- ` open any key, and `- if:` is still the condition.

        The comparison was against the whole stripped line, which for a
        step written with the condition first is `- if: ${{ ... }}` --
        so a step that does carry the condition was reported as missing
        it. The job's convention is `- name:` first, so this cannot fire
        against the workflow in the tree; what it would block is a
        legitimate edit, reported as the omission the check exists to
        find.
        """
        r = self.run_check(workflow(
            (None, [GUARD, 'name: Check something',
                    'run: tools/ci/check-something.sh'])))
        self.assertEqual(0, r.returncode, r.stdout + r.stderr)
        self.assertIn('carry the condition', r.stdout)

    def test_a_marker_opened_condition_is_still_compared_exactly(self):
        """Taking the `- ` off does not make the rest of the line approximate.

        The marker is removed and nothing else is, so a condition that
        differs from the guard by a space is still a difference whether
        the `- ` opens it or not. Without this, the obvious way to
        accept the case above -- rebuilding the line from `step_key`'s
        parsed value -- would quietly also accept every respacing of it.
        """
        r = self.run_check(workflow(
            (None, [GUARD.replace('if: ', 'if:  '), 'name: Check something',
                    'run: tools/ci/check-something.sh'])))
        self.assertEqual(1, r.returncode, r.stdout + r.stderr)
        self.assertIn('Check something', r.stderr)

    def test_the_steps_shape_errors_name_the_job_they_were_given(self):
        """`steps()` reports the job it was passed, not the module default.

        `job_lines` is parameterised and `steps` was not, so a caller
        asking about another job was told the default job's name in both
        shape errors -- a message that sends the reader to the wrong
        job. Asserted on the exception directly: the check's own `main`
        only ever passes the default, so an exit status cannot tell the
        two apart.
        """
        with self.assertRaises(guard_module.Shape) as caught:
            guard_module.steps(['    name: "Some job"'], 'ci-guards')
        self.assertIn("'ci-guards'", str(caught.exception))
        with self.assertRaises(guard_module.Shape) as caught:
            guard_module.steps(['    steps:'], 'ci-guards')
        self.assertIn("'ci-guards'", str(caught.exception))

    def test_a_quoted_setup_id_is_the_same_id(self):
        """`id: "setup"` is YAML for `id: setup`, so it is not a missing setup step."""
        r = self.run_check(workflow(
            ('Check something', [GUARD, 'run: tools/ci/check-something.sh']),
            setup_id='"setup"'))
        self.assertEqual(0, r.returncode, r.stdout + r.stderr)

    def test_a_step_key_is_only_recognised_at_a_steps_own_indent(self):
        """The shared derivation every key is read through.

        Asserted directly because it is what the four predicates now
        agree on: before it, each had its own idea of where a key may
        sit, and only the condition's was right. A new key read out of a
        step inherits this rather than adding a fifth answer.
        """
        key = guard_module.step_key
        # The first line of a step, behind the `- `, and a later key.
        self.assertEqual(('name', 'Check something'), key('      - name: Check something'))
        self.assertEqual(('run', 'tools/ci/x.sh'), key('        run: tools/ci/x.sh'))
        self.assertEqual(('id', 'setup'), key('        id: setup'))
        # A block scalar's introducer is a key; its body is not.
        self.assertEqual(('run', '|'), key('        run: |'))
        self.assertIsNone(key('          id: setup'))
        self.assertIsNone(key('          run: tools/ci/x.sh'))
        self.assertIsNone(key('          uses: actions/checkout@v7'))
        # Not a key at all, at any indent.
        self.assertIsNone(key('        echo hello'))
        self.assertIsNone(key(''))
        # A job or a `steps:` key is outside a step, and shallower.
        self.assertIsNone(key('  ci-tooling:'))
        self.assertIsNone(key('    steps:'))

    def test_a_comment_block_belongs_to_the_step_below_it(self):
        """Bounding a step at its own marker would hand its comments to the step above.

        Nothing in the check's verdict rests on this now that the
        condition is read only from a step's own key, which is why it is
        asserted on the bounding directly rather than through an exit
        status: the attribution is what decides which lines can answer
        for a step, so a later line-scanning rule inherits it.
        """
        block = [
            '    steps:',
            '      - name: First',
            '        run: "true"',
            '',
            '      # This comment introduces the second step,',
            '      # and is not a trailing note on the first.',
            '      - name: Second',
            '        run: "true"',
        ]
        found = guard_module.steps(block, 'ci-tooling')
        names = [name for name, _ in found]
        self.assertEqual(['First', 'Second'], names)
        first, second = (lines for _, lines in found)
        self.assertNotIn('      # This comment introduces the second step,', first)
        self.assertIn('      # This comment introduces the second step,', second)


if __name__ == '__main__':
    unittest.main()
