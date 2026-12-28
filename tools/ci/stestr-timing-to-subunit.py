#!/usr/bin/env python3
"""Convert the committed stestr timings to a subunit v2 stream.

Usage: stestr-timing-to-subunit.py TIMING_FILE SUBUNIT_FILE

Run by tools/ci/seed-stestr-timing.sh with a python3 that has subunit
installed; its comments say why unusable lines are skipped. Exits 1 only
when no line at all was usable.
"""

import datetime
import math
import sys

import subunit.v2

in_path, out_path = sys.argv[1], sys.argv[2]
epoch = datetime.datetime.fromtimestamp(0, tz=datetime.timezone.utc)
loaded = 0
skipped = 0
with open(in_path) as in_fh, open(out_path, 'wb') as out_fh:
    stream = subunit.v2.StreamResultToBytes(out_fh)
    stream.startTestRun()
    offset = 0.0
    for lineno, line in enumerate(in_fh, start=1):
        line = line.rstrip('\n')
        if not line:
            continue
        try:
            test_id, duration_text = line.split('\t')
            duration = float(duration_text)
        except ValueError:
            duration = None
        # A negative, infinite or NaN duration is as unusable as an
        # unparseable one: it would put the synthetic stop timestamp
        # before its start, or fail to build a timedelta at all.
        if duration is None or not math.isfinite(duration) or duration < 0:
            skipped += 1
            if skipped <= 5:
                print(f'warning: {in_path}:{lineno}: not a '
                      f'"<test id><TAB><duration>" line; skipping', file=sys.stderr)
            continue
        start = epoch + datetime.timedelta(seconds=offset)
        stop = epoch + datetime.timedelta(seconds=offset + duration)
        stream.status(test_id=test_id, test_status='inprogress', timestamp=start)
        stream.status(test_id=test_id, test_status='success', timestamp=stop)
        offset += duration
        loaded += 1
    stream.stopTestRun()

if skipped:
    print(f'warning: skipped {skipped} unusable line(s) in {in_path}', file=sys.stderr)
if not loaded:
    print(f'error: {in_path} held no usable "<test id><TAB><duration>" lines',
          file=sys.stderr)
    sys.exit(1)
print(f'converted {loaded} test duration(s) from {in_path}')
