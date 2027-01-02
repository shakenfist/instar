#!/usr/bin/env python3
"""Print the wheel's lib/instar entries as `<name> executable|data`, one per line.

A wheel carries one executable bit per file, not a mode, so this reports that
bit for every entry under `*.data/data/lib/instar/`. tools/build-wheel.sh
compares the output with the modes the packaging manifest gives the same files.

Usage: wheel-entry-modes.py WHEEL
"""

import stat
import sys
import zipfile


def main(wheel):
    with zipfile.ZipFile(wheel) as zf:
        for info in zf.infolist():
            parts = info.filename.split('/')
            if '.data' not in parts[0] or parts[1:4] != ['data', 'lib', 'instar']:
                continue
            mode = info.external_attr >> 16
            executable = bool(mode and stat.S_ISREG(mode) and mode & 0o111)
            print(parts[-1], 'executable' if executable else 'data')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit('usage: wheel-entry-modes.py WHEEL')
    main(sys.argv[1])
