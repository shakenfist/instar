#!/usr/bin/env python3
"""The `instar` runner label and the testdata consumers are the same set.

Eight jobs ask the fleet for the runner that carries the 7.46 GiB
testdata dependencies disk by adding `instar` to `runs-on`, and set
`TESTDATA_REQUIRE_CACHE` so that a runner without the disk fails the
job instead of cloning. That correspondence was checked in both
directions when the label was introduced and maintained by hand since,
so both directions of drift are silent: a new consumer without the
label clones the lot, and a labelled job that consumes nothing holds a
scarce disk-bearing runner for the length of its run. Neither fails a
build. They surface as a job that merely looks slow, which is the
failure mode the whole arrangement exists to remove.

Worse than either: `instar` on a job that runs on the static
`claude-code` fleet, which never carries the disk. That job waits 24
hours for a runner that cannot exist and is then cancelled by GitHub.

This is a YAML parse rather than a text scan because what it asks is
structural -- which labels a job requests, which of its steps run a
script, what environment those steps carry -- and because the one
invocation it must not count is `test-prepare-testdata.sh`, a step that
tests the consumer script without consuming anything.

It is a CI step and deliberately has no pre-commit hook: PyYAML cannot
be assumed on a developer machine, and a hook that fails for a missing
module teaches people to skip hooks.

Usage: tools/ci/check-runner-labels.py [WORKFLOW ...]
Defaults to every file in .github/workflows, so a workflow added later
is covered without being named here. Exits 0 with a one-line summary,
1 naming every job that breaks a rule, and 2 when the shape it scans
for is not there at all -- no consumer, or no labelled job -- each of
which would otherwise read as "no offending jobs".
"""

import re
import shlex
import sys
from pathlib import Path

try:
    import yaml
except ModuleNotFoundError:  # pragma: no cover - environment, not logic
    print('check-runner-labels: PyYAML is required (apt: python3-yaml)',
          file=sys.stderr)
    sys.exit(2)

#: Where the workflows live when none is named.
DEFAULT_WORKFLOW_DIR = Path(__file__).resolve().parents[2] / '.github/workflows'

#: The label that asks the fleet for a runner carrying the testdata disk.
TESTDATA_LABEL = 'instar'

#: The label every testdata consumer also carries: the disk is only built
#: for that distro, so a consumer asking for another would queue forever.
DISTRO_LABEL = 'debian-13'

#: The static fleet that never carries the disk, whatever else is asked.
STATIC_LABEL = 'claude-code'

#: The variable that turns a runner without the disk into a failed job
#: rather than a 7.46 GiB clone, and the value that does it.
REQUIRE_CACHE = 'TESTDATA_REQUIRE_CACHE'
REQUIRE_CACHE_VALUE = '1'

#: What consuming the testdata disk looks like in a step's `run:`. The
#: pattern is deliberately unanchored, because real invocations are prefixed
#: with `${GITHUB_WORKSPACE}/instar/`. What keeps `tools/ci/test-prepare-
#: testdata.sh` -- the guard's own test, run by a job that consumes nothing
#: -- from matching is the `tools/ci/` directory immediately before the
#: filename. The invocation must be textually in the step's own `run:`: a
#: wrapper script or composite action must keep the path in the step or be
#: added here.
CONSUMER = re.compile(r'tools/ci/prepare-testdata\.sh')


def strip_comments(script):
    """A `run:` block with its shell comments removed.

    A step that cites the script's path in a shell comment -- to say
    that an earlier step ran it, or why this one does not -- consumes
    nothing. Counted, it would demand the label for a job that needs no
    disk, which fails a build for a comment. Each line is tokenised as
    shell, so a `#` inside quotes or a word is text and not a comment. A line the
    tokeniser cannot read (a quote left open for a later line) is kept
    whole: counting a comment as an invocation is the failure that shows.
    """
    kept = []
    for line in script.splitlines():
        # Non-POSIX mode keeps quotes on a token, so a quoted `#` never
        # starts one; a `#` inside a word (`${x#prefix}`) is not a comment
        # either, only a token that begins with it is.
        lexer = shlex.shlex(line, posix=False)
        lexer.whitespace_split = True
        lexer.commenters = ''
        try:
            tokens = list(lexer)
        except ValueError:
            kept.append(line)
            continue
        for index, token in enumerate(tokens):
            if token.startswith('#'):
                tokens = tokens[:index]
                break
        kept.append(' '.join(tokens))
    return '\n'.join(kept)


def job_labels(job):
    """The `runs-on` labels of one job, as a list."""
    asked = job.get('runs-on', [])
    if isinstance(asked, str):
        return [asked]
    if isinstance(asked, dict):
        asked = asked.get('labels', [])
        if isinstance(asked, str):
            return [asked]
    return [str(label) for label in asked]


def reject_expressions(path, name, labels):
    """Refuse a `runs-on` this check would read as literal label text."""
    for label in labels:
        if '${{' in label:
            raise UnreadableWorkflow(
                path, 'job %s has a runs-on expression (%s), whose labels '
                'are not known until the workflow runs; write the labels literally '
                '(one job per matrix leg) or extend this check' % (name, label))


def consuming_steps(job):
    """The steps of one job whose `run:` invokes the consumer script."""
    found = []
    for index, step in enumerate(job.get('steps') or []):
        if not isinstance(step, dict):
            continue
        script = step.get('run')
        if isinstance(script, str) and CONSUMER.search(strip_comments(script)):
            found.append((step.get('name') or 'step %d' % (index + 1), step))
    return found


def requires_cache(job, steps, workflow_env=None):
    """Whether every consuming step resolves the requirement to the demanded value.

    GitHub's precedence applies: a step's own value overrides the job's,
    which overrides the workflow's.
    """
    def resolved(step):
        for env in (step.get('env'), job.get('env'), workflow_env):
            if REQUIRE_CACHE in (env or {}):
                return str(env[REQUIRE_CACHE]) == REQUIRE_CACHE_VALUE
        return False
    return all(resolved(step) for _, step in steps)


class UnreadableWorkflow(Exception):
    """A workflow file this check cannot take the shape of at all."""

    def __init__(self, path, reason):
        super().__init__(
            'check-runner-labels: %s is not a workflow this check can read: '
            '%s' % (path, reason))


def check_workflow(path):
    """Return (problems, consumer_jobs, labelled_jobs) for one workflow."""
    try:
        document = yaml.safe_load(path.read_text()) or {}
        jobs = document.get('jobs') or {}
    except (yaml.YAMLError, AttributeError) as e:
        raise UnreadableWorkflow(path, e)
    if not isinstance(jobs, dict):
        raise UnreadableWorkflow(path, 'jobs: is not a mapping of job names')
    problems = []
    consumers = 0
    labelled = 0
    for name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        where = '%s:%s' % (path.name, name)
        labels = job_labels(job)
        reject_expressions(path, name, labels)
        steps = consuming_steps(job)
        consumes = bool(steps)
        consumers += consumes
        labelled += TESTDATA_LABEL in labels

        if STATIC_LABEL in labels and TESTDATA_LABEL in labels:
            problems.append(
                '%s: runs on the %s fleet and asks for %s, which that fleet '
                'never carries, so it would queue for 24 hours and be '
                'cancelled' % (where, STATIC_LABEL, TESTDATA_LABEL))
            continue

        if consumes and STATIC_LABEL not in labels:
            if TESTDATA_LABEL not in labels:
                problems.append(
                    '%s: runs prepare-testdata.sh without the %s label, so it '
                    'clones the testdata it could have been given'
                    % (where, TESTDATA_LABEL))
            if DISTRO_LABEL not in labels:
                problems.append(
                    '%s: consumes testdata without the %s label; the disk is '
                    'only built for that distro' % (where, DISTRO_LABEL))
            if not requires_cache(job, steps, document.get('env')):
                problems.append(
                    "%s: consumes testdata without %s: '%s', so a runner "
                    'without the disk clones instead of failing'
                    % (where, REQUIRE_CACHE, REQUIRE_CACHE_VALUE))

        if TESTDATA_LABEL in labels and not consumes:
            problems.append(
                '%s: asks for the %s label and runs no prepare-testdata.sh, '
                'so it holds a disk-bearing runner for nothing'
                % (where, TESTDATA_LABEL))

    return problems, consumers, labelled


def main(argv):
    if argv:
        paths = [Path(name) for name in argv]
    else:
        paths = sorted(path for pattern in ('*.yml', '*.yaml')
                       for path in DEFAULT_WORKFLOW_DIR.glob(pattern))
    if not paths:
        print('check-runner-labels: no workflow files to check',
              file=sys.stderr)
        return 2

    problems = []
    consumers = 0
    labelled = 0
    for path in paths:
        if not path.is_file():
            print('check-runner-labels: no such workflow: %s' % path,
                  file=sys.stderr)
            return 2
        try:
            found, consuming, asking = check_workflow(path)
        except UnreadableWorkflow as e:
            print(e, file=sys.stderr)
            return 2
        problems.extend(found)
        consumers += consuming
        labelled += asking

    # A tree where nothing consumes testdata, or nothing asks for the
    # disk, is a tree this check cannot say anything about: every rule
    # above is vacuous and the run reports a clean pass.
    if not consumers or not labelled:
        for problem in problems:
            print(problem, file=sys.stderr)
        print('check-runner-labels: found %d testdata consumer(s) and %d job(s) '
              'carrying the %s label across %d workflow(s); with none of either '
              'there is nothing to check, so this is a renamed script, a '
              'renamed label or a restructured workflow rather than a pass'
              % (consumers, labelled, TESTDATA_LABEL, len(paths)),
              file=sys.stderr)
        return 2

    if problems:
        for problem in problems:
            print(problem, file=sys.stderr)
        return 1

    print('check-runner-labels: %d testdata consumer(s) and %d %s-labelled '
          'job(s) agree across %d workflow(s)'
          % (consumers, labelled, TESTDATA_LABEL, len(paths)))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
