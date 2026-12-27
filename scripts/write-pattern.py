#!/usr/bin/env python3
"""Write a test pattern into a file, for the fixture generators.

Usage: write-pattern.py FILE LENGTH FILL [--offset N] [--file-size N]

FILL is a byte value (0xDD) repeated LENGTH times, or `ramp`, which counts
0x00 to 0xFF over and over. The file is replaced. --file-size sets its size
first, so whatever the pattern does not cover is a hole.
"""

import argparse


def parse_fill(text):
    """The byte sequence a FILL argument repeats."""
    if text == 'ramp':
        return bytes(range(256))
    return bytes([int(text, 0)])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('file')
    parser.add_argument('length', type=int)
    parser.add_argument('fill', type=parse_fill)
    parser.add_argument('--offset', type=int, default=0)
    parser.add_argument('--file-size', type=int)
    args = parser.parse_args()

    repeats = args.length // len(args.fill) + 1
    with open(args.file, 'wb') as f:
        if args.file_size is not None:
            f.truncate(args.file_size)
        f.seek(args.offset)
        f.write((args.fill * repeats)[:args.length])


if __name__ == '__main__':
    main()
