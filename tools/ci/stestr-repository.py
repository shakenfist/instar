#!/usr/bin/env python3
"""Read or create a stestr repository, for the stestr timing tests.

Goes through stestr's own modules rather than the times.dbm format, so the
tests do not depend on how stestr stores its data. Run it with a python3
that has stestr installed. REPO is the directory that HOLDS .stestr/:
stestr appends that suffix itself.

Usage:
  stestr-repository.py duration REPO TEST_ID
      Print the recorded duration, or MISSING.
  stestr-repository.py partition REPO WORKERS TEST_ID...
      Print each worker's index and sorted tests, as the scheduler splits them.
  stestr-repository.py create-empty-times REPO
      Create a times store holding nothing, the state a repository is in
      before any test has run.
"""

import dbm.dumb
import os
import sys

from stestr import scheduler
from stestr.repository import util


def duration(repo, test_id):
    known = util.get_repo_open(repo_url=repo).get_test_times([test_id])['known']
    print(known[test_id] if test_id in known else 'MISSING')


def partition(repo, workers, *test_ids):
    opened = util.get_repo_open(repo_url=repo)
    for index, tests in enumerate(scheduler.partition_tests(list(test_ids), int(workers), opened, None)):
        print(index, sorted(tests))


def create_empty_times(repo):
    directory = os.path.join(repo, '.stestr')
    os.makedirs(directory, exist_ok=True)
    dbm.dumb.open(os.path.join(directory, 'times.dbm'), 'c').close()


COMMANDS = {
    'duration': duration,
    'partition': partition,
    'create-empty-times': create_empty_times,
}


if __name__ == '__main__':
    if len(sys.argv) < 3 or sys.argv[1] not in COMMANDS:
        sys.exit(__doc__)
    COMMANDS[sys.argv[1]](*sys.argv[2:])
