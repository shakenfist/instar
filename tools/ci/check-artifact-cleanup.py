#!/usr/bin/env python3
"""Everything test-drift-fix.yml uploads is cleared before the run starts.

A self-hosted runner keeps its workspace between jobs, and
test-drift-fix.yml writes its outputs at the workspace root rather than
inside the checkout, so actions/checkout's own clean does not reach
them. `Upload artifacts` runs with `if: always()`, so a run whose
Claude step is skipped uploads whatever the previous run on that runner
left behind, under this run's artifact name -- a real log of the wrong
run, which is worse than no log at all.

The workflow answers that with a first step that removes each of those
paths. Two lists that must agree is a rule nothing enforces: the
original cleanup covered claude-stream.jsonl and claude-stderr.txt, and
when the gzip step arrived the artifact started naming
claude-stream.jsonl.gz, which the cleanup did not remove. The
contaminated path was added by a change that only looked like an
addition. This is the enforcement.

Extra entries in the cleanup are fine and are not reported: a file that
is written but not uploaded, such as the gzip step's input, still has
to go.

It is a text scan rather than a YAML parse because the repository's CI
helpers carry no YAML dependency, and because the property is about
those two literal lists.

Usage: tools/ci/check-artifact-cleanup.py [WORKFLOW]
Exits 0 with a one-line summary naming how many paths were checked, 1
naming every uploaded path the cleanup does not remove, and 2 when the
shape it scans for is not there at all -- a renamed step or a
restructured file, either of which would otherwise read as "nothing
uploaded, so nothing to clear".
"""

import re
import sys
from pathlib import Path

DEFAULT_WORKFLOW = Path('.github/workflows/test-drift-fix.yml')

#: The step that removes last run's files, and the one that uploads this
#: run's, each by the `- name:` that introduces it.
CLEANUP_STEP = 'Clear stale artifacts from an earlier run'
UPLOAD_STEP = 'Upload artifacts'

#: A workspace path in either list. The two spellings of the workspace
#: root are both accepted: the cleanup and the artifact list disagree
#: about it today, and that is cosmetic.
PATH_RE = re.compile(r'\$\{\{\s*github\.workspace\s*\}\}/([A-Za-z0-9._/-]+)'
                     r'|\$\{GITHUB_WORKSPACE\}/([A-Za-z0-9._/-]+)')


def _step_body(lines, name):
    """The lines of the step introduced by `- name: <name>`.

    From the name to the next `- name:` at the same indentation, so a
    path in a later step cannot be read as this one's.
    """
    start = None
    indent = None
    for i, line in enumerate(lines):
        if line.strip() == f'- name: {name}':
            start = i + 1
            indent = len(line) - len(line.lstrip())
            break
    if start is None:
        return None
    for i in range(start, len(lines)):
        stripped = lines[i].strip()
        if stripped.startswith('- name:') and \
                len(lines[i]) - len(lines[i].lstrip()) == indent:
            return lines[start:i]
    return lines[start:]


def _paths(body):
    """Every workspace-relative path named in a step's body.

    A trailing slash is dropped so that `claude-logs/` in the artifact
    list and `claude-logs` in an `rm -rf` are the same path. Comment
    lines are skipped: a path in prose is not a path removed.
    """
    found = []
    for line in body:
        if line.lstrip().startswith('#'):
            continue
        for match in PATH_RE.finditer(line):
            found.append((match.group(1) or match.group(2)).rstrip('/'))
    return found


def main(argv):
    workflow = Path(argv[1]) if len(argv) > 1 else DEFAULT_WORKFLOW
    if not workflow.is_file():
        print(f'{workflow}: not found', file=sys.stderr)
        return 2
    lines = workflow.read_text().splitlines()

    for name in (CLEANUP_STEP, UPLOAD_STEP):
        if _step_body(lines, name) is None:
            print(f'{workflow}: no step named "{name}". Either it was '
                  f'renamed, in which case rename it here too, or the '
                  f'guard is reading the wrong file.', file=sys.stderr)
            return 2

    for name in (CLEANUP_STEP, UPLOAD_STEP):
        count = sum(1 for line in lines if line.strip() == f'- name: {name}')
        if count != 1:
            print(f'{workflow}: {count} steps named "{name}", expected '
                  f'exactly one, so this guard would read only the first.',
                  file=sys.stderr)
            return 2

    # What the cleanup depends on beyond its list: running before every
    # other step, and running whether or not an earlier one failed.
    first = next(line for line in lines if line.strip().startswith('- name:'))
    if first.strip() != f'- name: {CLEANUP_STEP}':
        print(f'{workflow}: "{CLEANUP_STEP}" is not the first step, so a '
              f'step before it can write a file it then clears, or be '
              f'skipped by a gate it runs behind.', file=sys.stderr)
        return 1
    if not any(line.strip() == 'if: always()'
               for line in _step_body(lines, CLEANUP_STEP)):
        print(f'{workflow}: "{CLEANUP_STEP}" has no `if: always()`, so it '
              f'does not run after a failure.', file=sys.stderr)
        return 1

    uploaded = _paths(_step_body(lines, UPLOAD_STEP))
    cleared = set(_paths(_step_body(lines, CLEANUP_STEP)))
    if not uploaded:
        print(f'{workflow}: "{UPLOAD_STEP}" names no workspace path, so '
              f'this guard would pass whatever the cleanup does',
              file=sys.stderr)
        return 2

    missing = [path for path in uploaded if path not in cleared]
    if missing:
        print(f'{workflow}: "{UPLOAD_STEP}" uploads '
              f'{len(missing)} path(s) that "{CLEANUP_STEP}" does not '
              f'remove, so a run that does not write them uploads the '
              f'previous run\'s:', file=sys.stderr)
        for path in missing:
            print(f'  {path}', file=sys.stderr)
        return 1

    print(f'artifact cleanup covers all {len(uploaded)} uploaded path(s)')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
