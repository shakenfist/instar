#!/usr/bin/env python3
"""Pull fields out of `gh run` JSON for fetch-previous-stestr-timing.sh.

Python rather than jq because the job that runs that script installs
python3 anyway, and jq only on its failure path.

Usage:
  gh-run-fields.py runs FILE
      FILE is `gh run list --json databaseId,createdAt,url`. Prints one
      run per line as id<TAB>createdAt<TAB>url.
  gh-run-fields.py job-conclusion FILE JOB_NAME
      FILE is `gh run view --json jobs`. Prints the named job's
      conclusion, `unfinished` if it has none yet, or nothing if the run
      has no such job.
"""

import json
import sys


def runs(path):
    with open(path) as fh:
        for run in json.load(fh):
            print(f'{run["databaseId"]}\t{run["createdAt"]}\t{run["url"]}')


def job_conclusion(path, name):
    with open(path) as fh:
        jobs = json.load(fh).get('jobs') or []
    for job in jobs:
        if job.get('name') == name:
            print(job.get('conclusion') or 'unfinished')
            break


def main(argv):
    if argv[1:2] == ['runs'] and len(argv) == 3:
        runs(argv[2])
    elif argv[1:2] == ['job-conclusion'] and len(argv) == 4:
        job_conclusion(argv[2], argv[3])
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
