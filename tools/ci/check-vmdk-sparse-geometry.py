#!/usr/bin/env python3
"""Check the sparse VMDK geometry literals in the vmdk crate against the qemu pin.

`src/crates/vmdk/src/geometry/tests.rs` states every expected sparse extent
layout as a `SparseGeometry` literal, because the Rust workspace has no JSON
parser and so cannot read `tests/golden/qemu-create-pins.json`. Nothing in
Rust can check that copy: a geometry and its expectations written from the
same misreading of the pin agree with each other. This reads the pin and the
Rust source as two texts and compares them, so it is the one check a wrong
formula cannot satisfy.

It is a source-level guard rather than a test under `tests/`, because the
suite's tree is relocatable. `tools/test-package-functional.sh` copies
`tests/` alone to `/tmp/instar-tests` and runs it against an installed
package, where `src/crates/vmdk/` does not exist; a test there that read the
Rust source passed every pull request and failed all seven merge queue legs.
`tools/ci/check-vmdk-split-pins.py` is the same check for the split
descriptor literals, and moved out of `tests/` for the same reason.

What it compares. For every sparse extent of every version group of every
`vmdk-multi-sparse-*` case, the whole layout is derived from that extent's
own recorded capacity and grain size, and then checked against the four
layout fields the pin records for it -- `rgd_offset_sectors`,
`gd_offset_sectors`, `overhead_sectors` and the extent's file length -- plus
the header fields the layout's first region depends on, `flags`,
`descriptor_offset_sectors` and `descriptor_size_sectors`. A derivation that
disagreed with any of those would be reported rather than used, so the fields
the pin does not record (the table count, the directory length, each
directory's own table offsets, the metadata end) are only ever expectations
once the recorded ones have corroborated them. The pinned extents collapse to
a handful of distinct geometries, since the subformat caps an extent at 2 GiB,
and each one must have a Rust literal stating exactly its numbers: a pinned
geometry no literal asserts is a failure, and so is a literal that disagrees.

What it cannot compare, stated rather than faked. The pin set holds
`monolithicSparse` structures at 131072 and 10485760 sectors, but they sit
outside `CASE_PREFIX`, so the crate's `monolithicSparse` geometries are not
read against them; there is also no grain but 64 KiB in the pin set at all,
because qemu-img exposes no grain or cluster size option for `vmdk`, and no
pinned 1 TiB capacity. Literals at those capacities and grains are counted
and named as unchecked in the summary rather than quietly passed over.

usage: check-vmdk-sparse-geometry.py [--source PATH] [--pin PATH]
Exits 0 with a one-line summary when the literals agree, 1 naming every
difference otherwise, and 2 when the pin or the Rust source cannot be read.
"""

import argparse
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_TESTS_DIR = REPO_ROOT / 'tests'
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))
from helpers import qemu_pins  # noqa: E402

REPIN_HINT = 're-run tools/sweep-qemu-create.py --write tests/golden/qemu-create-pins.json'

DEFAULT_SOURCE = REPO_ROOT / 'src' / 'crates' / 'vmdk' / 'src' / 'geometry' / 'tests.rs'

# The cases whose extents are sparse. The flat ones have no metadata regions.
CASE_PREFIX = 'vmdk-multi-sparse-'

# What the pin is expected to carry. Each is a count this check states in its
# summary, so that a pin which grew or shrank is a failure here rather than a
# silently smaller check: a case added deliberately needs these raised.
EXPECTED_CASES = 7
EXPECTED_GROUPS = 14
EXPECTED_EXTENTS = 46
EXPECTED_GEOMETRIES = 3

# What the Rust source is expected to carry, for the same reason and in the
# same register as the pin counts above. Without these the literal side of the
# check can shrink silently: a literal whose capacity drifts to a value the pin
# has none of is reclassified as instar-only and goes unchecked, and the
# `no Rust literal asserts` check is still satisfied by the other literals of
# the same geometry, so a drifted literal is not a failure anywhere. Asserting
# both counts makes a literal that left the checked set a failure even when
# another literal still covers its geometry.
EXPECTED_CHECKED = 7
EXPECTED_UNCHECKED = 11

# A VMDK counts in 512-byte sectors whatever the device under it.
VMDK_SECTOR = 512

# The entries in one grain table, `vmdk::DEFAULT_NUM_GTES_PER_GT`, which every
# pinned image is created with. It is not a recorded header field in the pin,
# so it is corroborated the same way the derivation is: a different value puts
# the derived `gd_offset_sectors` somewhere the pin does not record.
NUM_GTES_PER_GT = 512

# A grain directory entry, and a grain table entry: a 32-bit sector offset.
ENTRY_LEN = 4

# The extent header's own sector, then the descriptor region, which the first
# metadata region follows. The pin records both as header fields, and they are
# checked rather than assumed.
HEADER_SECTORS = 1
DESC_SECTORS = 20

# `FLAG_VALID_NEW_LINE | FLAG_USE_RGD`: the redundant grain directory this
# layout's first region is, declared in the header.
EXPECTED_FLAGS = 3

# The fields a Rust `SparseGeometry` literal states, in the order the
# structure declares them. A literal keyed to a pinned geometry must hold
# every one of them.
FIELDS = (
    'capacity_sectors',
    'grain_size_sectors',
    'num_gtes_per_gt',
    'grain_count',
    'grain_table_count',
    'directory_sectors',
    'grain_table_sectors',
    'grain_table_region_sectors',
    'rgd_offset_sectors',
    'rgd_tables_offset_sectors',
    'gd_offset_sectors',
    'gd_tables_offset_sectors',
    'metadata_end_sectors',
    'overhead_sectors',
    'metadata_len_bytes',
)

# The two fields that say which geometry a literal is about.
KEY_FIELDS = ('capacity_sectors', 'grain_size_sectors')

LITERAL_START = 'SparseGeometry {'
FIELD_RE = re.compile(r'(\w+)\s*:\s*([0-9][0-9_]*)\s*,')
LINE_COMMENT_RE = re.compile(r'//.*')


def ceil_div(numerator, denominator):
    return -(-numerator // denominator)


def derive(capacity_sectors, grain_size_sectors):
    """The whole layout of an extent of this capacity at this grain.

    The arithmetic the crate's `sparse_geometry` implements, written out a
    second time here on purpose: two independent statements of it that agree
    with the pin are what make the Rust literals worth trusting. Every value
    it produces that the pin records is compared against the pin before any
    of it is used as an expectation.
    """
    grain_count = ceil_div(capacity_sectors, grain_size_sectors)
    grain_table_count = ceil_div(grain_count, NUM_GTES_PER_GT)
    directory_sectors = ceil_div(grain_table_count * ENTRY_LEN, VMDK_SECTOR)
    grain_table_sectors = NUM_GTES_PER_GT * ENTRY_LEN // VMDK_SECTOR
    region = grain_table_count * grain_table_sectors
    rgd_offset_sectors = HEADER_SECTORS + DESC_SECTORS
    rgd_tables_offset_sectors = rgd_offset_sectors + directory_sectors
    gd_offset_sectors = rgd_tables_offset_sectors + region
    gd_tables_offset_sectors = gd_offset_sectors + directory_sectors
    metadata_end_sectors = gd_tables_offset_sectors + region
    overhead_sectors = ceil_div(metadata_end_sectors, grain_size_sectors) * grain_size_sectors
    return {
        'capacity_sectors': capacity_sectors,
        'grain_size_sectors': grain_size_sectors,
        'num_gtes_per_gt': NUM_GTES_PER_GT,
        'grain_count': grain_count,
        'grain_table_count': grain_table_count,
        'directory_sectors': directory_sectors,
        'grain_table_sectors': grain_table_sectors,
        'grain_table_region_sectors': region,
        'rgd_offset_sectors': rgd_offset_sectors,
        'rgd_tables_offset_sectors': rgd_tables_offset_sectors,
        'gd_offset_sectors': gd_offset_sectors,
        'gd_tables_offset_sectors': gd_tables_offset_sectors,
        'metadata_end_sectors': metadata_end_sectors,
        'overhead_sectors': overhead_sectors,
        'metadata_len_bytes': overhead_sectors * VMDK_SECTOR,
    }


def sparse_extents(pin):
    """Every sparse extent of every version group, with where it came from."""
    found = []
    for case_name, groups in sorted(pin['cases'].items()):
        if not case_name.startswith(CASE_PREFIX):
            continue
        for group in groups:
            versions = group['versions']
            where = f'{case_name} ({versions[0]}-{versions[-1]})'
            for index, extent in enumerate(group['result']['structure']['extents'], start=1):
                if extent['kind'] != 'SPARSE':
                    continue
                found.append((f'{where} extent {index}', extent))
    return found


def check_counts(problems, extents, pin):
    """The pin carries the cases, groups and extents this check was written against."""
    cases = [name for name in pin['cases'] if name.startswith(CASE_PREFIX)]
    groups = sum(len(pin['cases'][name]) for name in cases)
    for found, expected, what in ((len(cases), EXPECTED_CASES, 'sparse multi-extent cases'),
                                  (groups, EXPECTED_GROUPS, 'version groups'),
                                  (len(extents), EXPECTED_EXTENTS, 'sparse extents')):
        if found != expected:
            problems.append(f'the pin has {found} {what}, not {expected}.\nIf that was deliberate, check the '
                            f'Rust literals still cover every geometry and raise the count here; otherwise '
                            f'{REPIN_HINT}.')


def pinned_geometries(problems, extents):
    """The distinct geometries the pinned extents describe, derived and corroborated.

    Keyed by (capacity, grain). An extent whose recorded header fields
    disagree with the layout derived from its own capacity and grain is
    reported and left out, so a disagreement is never carried into the
    comparison against the Rust literals as though it were measured.
    """
    geometries = {}
    for where, extent in extents:
        header = extent['header']
        capacity = header['capacity_sectors']
        grain = header['grain_size_sectors']
        if extent['sectors'] != capacity:
            problems.append(f'{where}: the descriptor says {extent["sectors"]} sectors and the header says '
                            f'{capacity}, so which capacity the geometry is of is not settled; {REPIN_HINT}.')
            continue
        geometry = derive(capacity, grain)
        recorded = (
            ('flags', EXPECTED_FLAGS),
            ('descriptor_offset_sectors', HEADER_SECTORS),
            ('descriptor_size_sectors', DESC_SECTORS),
            ('rgd_offset_sectors', geometry['rgd_offset_sectors']),
            ('gd_offset_sectors', geometry['gd_offset_sectors']),
            ('overhead_sectors', geometry['overhead_sectors']),
        )
        disagreed = [f'{field}: the pin records {header[field]}, the layout derives {want}'
                     for field, want in recorded if header[field] != want]
        if extent['file_length'] != geometry['metadata_len_bytes']:
            disagreed.append(f'file length: the pin records {extent["file_length"]}, the layout derives '
                             f'{geometry["metadata_len_bytes"]}')
        if disagreed:
            detail = '\n'.join(f'  {line}' for line in disagreed)
            problems.append(f'{where}: qemu no longer writes the layout this check derives from an extent\'s '
                            f'capacity and grain, so the Rust literals cannot be checked against it.\n{detail}\n'
                            f'Work out what qemu changed before touching the Rust literals; if the pin was '
                            f'regenerated, {REPIN_HINT}.')
            continue
        key = (capacity, grain)
        if key in geometries and geometries[key][0] != geometry:
            problems.append(f'{where}: two pinned extents of {capacity} sectors at a {grain}-sector grain '
                            f'derive different layouts, which cannot happen; this check is wrong.')
            continue
        geometries.setdefault(key, (geometry, []))[1].append(where)
    return geometries


def literal_blocks(source):
    """Every `SparseGeometry { ... }` literal in `source`, with its line number.

    Brace-matched rather than regex-matched, since a literal spans twenty
    lines and holds comments. Returns (line number, {field: value}) pairs in
    file order; a `//` comment cannot contribute a field.

    Comments are blanked out of the whole source before the braces are
    counted, not out of each extracted body afterwards, because the brace
    matcher must not see a comment's braces: one `{` or `}` in a comment
    inside a literal would unbalance the count, and the literal would then
    either be truncated -- dropped silently as "not a literal", since a
    truncated body states no field -- or swallow the rest of the file. Each
    comment's text is replaced by spaces rather than deleted so that every
    offset, and so every reported line number, is the one in the real file.

    A match that states no field of the structure at all is not a literal: the
    name followed by a brace is also how a function returning one is written,
    and the Rust file read here holds such a signature.
    """
    source = LINE_COMMENT_RE.sub(lambda m: ' ' * len(m.group(0)), source)
    blocks = []
    start = 0
    while True:
        begin = source.find(LITERAL_START, start)
        if begin < 0:
            return blocks
        depth = 0
        end = None
        for index in range(begin + len(LITERAL_START) - 1, len(source)):
            if source[index] == '{':
                depth += 1
            elif source[index] == '}':
                depth -= 1
                if depth == 0:
                    end = index
                    break
        if end is None:
            return blocks
        fields = {name: int(value.replace('_', '')) for name, value in FIELD_RE.findall(source[begin:end])
                  if name in FIELDS}
        if fields:
            blocks.append((source.count('\n', 0, begin) + 1, fields))
        start = end


def check_literals(problems, geometries, blocks, source_name):
    """Every pinned geometry has a Rust literal stating it, and none disagrees."""
    checked = 0
    unchecked = []
    for line, fields in blocks:
        key = tuple(fields.get(name) for name in KEY_FIELDS)
        if None in key:
            problems.append(f'{source_name}:{line}: this literal states {len(fields)} field(s) but not both '
                            f'{" and ".join(KEY_FIELDS)}, so which geometry it is about cannot be told and it '
                            f'is unchecked. State both in every SparseGeometry literal.')
            continue
        if key not in geometries:
            unchecked.append((line, key))
            continue
        checked += 1
        geometry, where = geometries[key]
        missing = [name for name in FIELDS if name not in fields]
        if missing:
            problems.append(f'{source_name}:{line}: the literal for a {key[0]}-sector extent at a '
                            f'{key[1]}-sector grain does not state {", ".join(missing)}, so those fields are '
                            f'unchecked. State every field of SparseGeometry in a literal the pin covers.')
        differences = [f'  {name}: the literal says {fields[name]}, the pin says {geometry[name]}'
                       for name in FIELDS if name in fields and fields[name] != geometry[name]]
        if differences:
            detail = '\n'.join(differences)
            problems.append(f'{source_name}:{line}: the literal disagrees with the pinned geometry of a '
                            f'{key[0]}-sector extent at a {key[1]}-sector grain, measured on '
                            f'{len(where)} pinned extents including {where[0]}.\n{detail}\n'
                            f'Re-copy the numbers from the pin; if qemu is what changed, {REPIN_HINT}.')

    stated = {tuple(fields.get(name) for name in KEY_FIELDS) for _, fields in blocks}
    for key, (geometry, where) in sorted(geometries.items()):
        if key in stated:
            continue
        wanted = '\n'.join(f'  {name}: {geometry[name]}' for name in FIELDS)
        problems.append(f'no Rust literal in {source_name} asserts the pinned geometry of a {key[0]}-sector '
                        f'extent at a {key[1]}-sector grain, measured on {len(where)} pinned extents '
                        f'including {where[0]}. It needs a SparseGeometry literal holding:\n{wanted}')
    return checked, unchecked


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--source', type=Path, default=DEFAULT_SOURCE,
                        help='the Rust file holding the literals (default: %(default)s)')
    parser.add_argument('--pin', type=Path, default=None,
                        help='the qemu pin file (default: tests/golden/qemu-create-pins.json)')
    args = parser.parse_args()

    if not args.source.exists():
        print(f'ERROR: the Rust source is absent: {args.source}', file=sys.stderr)
        return 2
    source = args.source.read_text(encoding='utf-8')
    try:
        pin = qemu_pins.load_pin(args.pin)
    except (OSError, ValueError) as error:
        print(f'ERROR: the qemu pin cannot be read: {error}', file=sys.stderr)
        return 2

    problems = []
    extents = sparse_extents(pin)
    check_counts(problems, extents, pin)
    geometries = pinned_geometries(problems, extents)
    if len(geometries) != EXPECTED_GEOMETRIES:
        problems.append(f'the pinned extents hold {len(geometries)} distinct geometries, not '
                        f'{EXPECTED_GEOMETRIES}: {sorted(geometries)}\nIf that was deliberate, make sure each '
                        f'one has a Rust literal and raise the count here.')
    source_name = args.source.name
    checked, unchecked = check_literals(problems, geometries, literal_blocks(source), source_name)
    if checked != EXPECTED_CHECKED:
        problems.append(f'{source_name} holds {checked} literals the pin covers, not {EXPECTED_CHECKED}.\n'
                        f'A literal that left the checked set is usually one whose capacity or grain drifted '
                        f'to a geometry the pin has none of, which this check cannot see any other way. If '
                        f'literals were added or removed deliberately, raise or lower the count here.')
    if len(unchecked) != EXPECTED_UNCHECKED:
        unseen = ', '.join(f'{source_name}:{line} ({key[0]} sectors at a {key[1]}-sector grain)'
                           for line, key in unchecked)
        problems.append(f'{source_name} holds {len(unchecked)} literals the pin covers nothing of, not '
                        f'{EXPECTED_UNCHECKED}: {unseen}\nEach of these is unchecked here, so their number is '
                        f'stated rather than left to grow. If one was added deliberately, raise the count; if '
                        f'one appeared without being added, its key has drifted off a pinned geometry.')

    if problems:
        for problem in problems:
            print(f'ERROR: {problem}', file=sys.stderr)
        print(f'check-vmdk-sparse-geometry: {len(problems)} problem(s) found.', file=sys.stderr)
        return 1

    print(f'check-vmdk-sparse-geometry: {len(extents)} pinned sparse extents in {EXPECTED_CASES} cases and '
          f'{EXPECTED_GROUPS} version groups hold {len(geometries)} distinct geometries; {checked} Rust '
          f'literals assert them and agree, and {len(unchecked)} more state geometries the pin set has none '
          f'of (a non-default grain, the 1 TiB capacity or a monolithicSparse geometry outside the case '
          f'prefix this check covers), which nothing here can check.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
