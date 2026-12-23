#!/usr/bin/env python3
"""Unit tests for the drift-fix artifact cleanup checker.

Each test writes a small workflow into a temporary file and runs the
checker over it, so a test that expects a failure proves the checker can
fail rather than that today's workflow is clean. The last test runs it
over the real workflow, which is the only one of these that would notice
the repository's own file drifting.
"""

import importlib.util
import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    'check_artifact_cleanup', os.path.join(_HERE, 'check-artifact-cleanup.py'))
checker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checker)

REPO_ROOT = os.path.dirname(os.path.dirname(_HERE))

#: A workflow of the shape the checker scans for. The cleanup clears
#: both uploaded paths plus one it does not upload, which is the gzip
#: input's case.
CLEAN = """\
jobs:
  fix:
    steps:
      - name: Clear stale artifacts from an earlier run
        if: always()
        run: |
          rm -rf \\
                 "${{ github.workspace }}/build-log.txt" \\
                 "${{ github.workspace }}/claude-stream.jsonl" \\
                 "${{ github.workspace }}/claude-stream.jsonl.gz" \\
                 "${{ github.workspace }}/claude-logs"

      - name: Do the work
        run: |
          echo "${{ github.workspace }}/not-an-artifact.txt"

      - name: Upload artifacts
        if: always()
        uses: actions/upload-artifact@v7
        with:
          path: |
            ${{ github.workspace }}/build-log.txt
            ${{ github.workspace }}/claude-stream.jsonl.gz
            ${{ github.workspace }}/claude-logs/
"""


def without(text, fragment):
    """`text` with `fragment` removed, refusing a fragment that is absent.

    A mutation that silently matches nothing leaves the fixture clean and
    reads as the checker passing something it should have caught, which
    is how the first draft of these tests passed.
    """
    if fragment not in text:
        raise AssertionError(f'fixture does not contain {fragment!r}')
    return text.replace(fragment, '', 1)


def swap(text, old, new):
    """`text` with `old` replaced by `new`, refusing an absent `old`."""
    if old not in text:
        raise AssertionError(f'fixture does not contain {old!r}')
    return text.replace(old, new, 1)


def run(text):
    """Run the checker over `text`, returning (status, stdout, stderr)."""
    with tempfile.NamedTemporaryFile('w', suffix='.yml', delete=False) as handle:
        handle.write(text)
        path = handle.name
    try:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = checker.main(['check-artifact-cleanup.py', path])
        return status, out.getvalue(), err.getvalue()
    finally:
        os.unlink(path)


class CheckArtifactCleanupTests(unittest.TestCase):

    def test_a_complete_cleanup_passes(self):
        status, out, _ = run(CLEAN)
        self.assertEqual(status, 0)
        self.assertIn('all 3 uploaded path(s)', out)

    def test_an_uploaded_path_that_is_not_cleared_fails(self):
        broken = without(
            CLEAN,
            '                 "${{ github.workspace }}/claude-stream.jsonl.gz" \\\n')
        status, _, err = run(broken)
        self.assertEqual(status, 1)
        self.assertIn('claude-stream.jsonl.gz', err)

    def test_the_directory_slash_is_not_a_difference(self):
        """`claude-logs/` uploaded and `claude-logs` removed are one path."""
        status, _, _ = run(CLEAN)
        self.assertEqual(status, 0)
        slashed = swap(CLEAN, '"${{ github.workspace }}/claude-logs"',
                       '"${{ github.workspace }}/claude-logs/"')
        self.assertEqual(run(slashed)[0], 0)

    def test_a_path_in_another_step_does_not_count_as_cleared(self):
        """The scan stops at the next step, or any `echo` would satisfy it."""
        moved = without(
            CLEAN, '                 "${{ github.workspace }}/build-log.txt" \\\n')
        moved = swap(moved, 'echo "${{ github.workspace }}/not-an-artifact.txt"',
                     'echo "${{ github.workspace }}/build-log.txt"')
        status, _, err = run(moved)
        self.assertEqual(status, 1)
        self.assertIn('build-log.txt', err)

    def test_a_path_only_in_a_comment_is_not_cleared(self):
        commented = swap(
            CLEAN, '          rm -rf \\\n',
            '          # no longer ${{ github.workspace }}/extra.txt\n'
            '          rm -rf \\\n')
        commented = swap(
            commented, '            ${{ github.workspace }}/claude-logs/\n',
            '            ${{ github.workspace }}/claude-logs/\n'
            '            ${{ github.workspace }}/extra.txt\n')
        status, _, err = run(commented)
        self.assertEqual(status, 1)
        self.assertIn('extra.txt', err)

    def test_a_cleanup_that_is_not_the_first_step_fails(self):
        late = swap(CLEAN, '      - name: Do the work\n',
                    '      - name: Earlier\n        run: true\n\n'
                    '      - name: Do the work\n')
        late = swap(late, 'jobs:\n  fix:\n    steps:\n',
                    'jobs:\n  fix:\n    steps:\n'
                    '      - name: Before everything\n        run: true\n\n')
        status, _, err = run(late)
        self.assertEqual(status, 1)
        self.assertIn('not the first step', err)

    def test_a_cleanup_without_if_always_fails(self):
        gated = swap(CLEAN, '        if: always()\n        run: |\n          rm',
                     '        run: |\n          rm')
        status, _, err = run(gated)
        self.assertEqual(status, 1)
        self.assertIn('if: always()', err)

    def test_a_duplicated_upload_step_is_an_error(self):
        doubled = CLEAN + '\n      - name: Upload artifacts\n        run: true\n'
        status, _, err = run(doubled)
        self.assertEqual(status, 2)
        self.assertIn('2 steps named "Upload artifacts"', err)

    def test_a_renamed_cleanup_step_is_an_error_not_a_pass(self):
        renamed = swap(CLEAN, 'Clear stale artifacts from an earlier run',
                       'Tidy up')
        status, _, err = run(renamed)
        self.assertEqual(status, 2)
        self.assertIn('Clear stale artifacts from an earlier run', err)

    def test_a_renamed_upload_step_is_an_error_not_a_pass(self):
        renamed = swap(CLEAN, '- name: Upload artifacts',
                       '- name: Publish artifacts')
        status, _, err = run(renamed)
        self.assertEqual(status, 2)
        self.assertIn('Upload artifacts', err)

    def test_an_upload_step_naming_no_path_is_an_error(self):
        """Otherwise the guard passes by finding nothing to check."""
        emptied = without(
            CLEAN, '            ${{ github.workspace }}/build-log.txt\n')
        emptied = without(
            emptied, '            ${{ github.workspace }}/claude-stream.jsonl.gz\n')
        emptied = without(
            emptied, '            ${{ github.workspace }}/claude-logs/\n')
        status, _, err = run(emptied)
        self.assertEqual(status, 2)
        self.assertIn('no workspace path', err)

    def test_a_missing_file_is_an_error(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = checker.main(['check-artifact-cleanup.py',
                                   os.path.join(REPO_ROOT, 'no-such-file.yml')])
        self.assertEqual(status, 2)
        self.assertIn('not found', err.getvalue())

    def test_the_repositorys_own_workflow_is_clean(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = checker.main([
                'check-artifact-cleanup.py',
                os.path.join(REPO_ROOT, '.github/workflows/test-drift-fix.yml')])
        self.assertEqual(status, 0, err.getvalue())


if __name__ == '__main__':
    unittest.main()
