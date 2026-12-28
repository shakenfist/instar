"""What `qemu-img` writes for the create and convert commands instar copies.

instar's VHDX, VPC and VMDK writers are meant to produce what `qemu-img`
produces, and `qemu-img info` is too coarse to say whether they do: it
cannot tell a fixed VHDX from a dynamic one, or a BAT of zero-state entries
from one of fully present entries. This module defines the commands whose
output instar copies (`CASES`), runs one of them against a given `qemu-img`
and reduces what it wrote to a JSON-able result (`run_case`), and reads the
committed pin file that records those results for every static `qemu-img`
build in instar-testdata (`load_pin`, `expected`).

The pin is written and re-checked by `tools/sweep-qemu-create.py`, and
checked in CI on a few versions and on the host `qemu-img`. A test that
asks "does instar's fixed VHDX have the structure qemu writes?" compares
against `expected(case_name)['summary']` with
`helpers.vhdx_structure.structural_diff`, rather than running qemu.

The pin file is `{"versions": [...], "cases": {name: [group, ...]}}`, one
group per distinct result, each `{"versions": [...], "result": {...}}`; a
case on which every version agrees has one group. In the file, long BAT
run lists are stored with their periodic structure folded (see
`compact_bat`); `load_pin` unfolds them, so callers only ever see the
lists `summarise` produces.

Stdlib only, and nothing from `tests/base.py`, so that
`scripts/differential-fuzz.py` and the sweep tool can import it with only
`tests/` on `sys.path`.
"""

import contextlib
import copy
import difflib
import itertools
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import List, Optional, Tuple, Union

from helpers.vhdx_structure import VhdxParseError, allocated_bytes, parse_vhdx, structural_diff, summarise
from helpers.vmdk_structure import KIND_SPARSE as VMDK_SPARSE_EXTENT
from helpers.vmdk_structure import EXTENT_LINE, VmdkParseError, descriptor_extents, parse_vmdk
from helpers.vmdk_structure import read_descriptor, resolve_extent_path
from helpers.vmdk_structure import structural_diff as vmdk_structural_diff
from helpers.vmdk_structure import summarise as vmdk_summarise

PIN_PATH = Path(__file__).resolve().parent.parent / 'golden' / 'qemu-create-pins.json'

KIND_VHDX_CREATE = 'vhdx-create'
KIND_VHDX_CONVERT = 'vhdx-convert'
KIND_PREALLOC = 'prealloc'
KIND_VMDK_FLAT = 'vmdk-flat'
KIND_VMDK_MULTI = 'vmdk-multi'
KIND_VMDK_MONOLITHIC = 'vmdk-monolithic'
KIND_VMDK_CONVERT = 'vmdk-convert'

PREALLOC_MODES = ('off', 'falloc', 'full', 'metadata')

# Placeholders for the parts of a result that differ between runs of one
# command. `$DIR` stands for the directory the case ran in, wherever it
# appears in stderr.
DIR_PLACEHOLDER = '$DIR'
CID_PLACEHOLDER = '$CID'
# Extent filenames become `$EXTENT1`, `$EXTENT2`, ... in descriptor order, so
# a descriptor proves the order and the count of its extents and not just
# that each line named some file.
EXTENT_PLACEHOLDER_PREFIX = '$EXTENT'
# An extent file is named after the image, so a recorded extent name has the
# image's stem replaced by this. What is left is the naming scheme itself:
# the separator, the index width and the suffix.
STEM_PLACEHOLDER = '$STEM'

# Where `run_case` puts things inside its per-case directory. `{base}` in a
# case's `args` is replaced by the path of a base image it creates first.
IMAGE_STEM = 'image'
BASE_STEM = 'base'
SOURCE_NAME = 'source.raw'

# A multi-extent case may drop a file where one of the extents is about to
# go. It is made larger than any extent qemu writes for these sizes, so its
# length says what happened to it. A second hard link is kept to it under
# a name no extent has, because the file at the extent's name says only
# what is there afterwards: the kept link still holding `EXISTING_EXTENT_SIZE`
# bytes means qemu unlinked what it found and created its own file, and the
# kept link holding an extent means qemu truncated the file in place.
EXISTING_EXTENT_SIZE = 1024 * 1024
# Recorded as an extent's length when its name does not resolve inside the
# directory holding the descriptor. No qemu build writes such a descriptor,
# so this does not appear in the committed pin; it is there so that one
# appearing is legible rather than reading as a file qemu failed to create.
REFUSED_EXTENT = 'refused'
KEPT_LINK_SUFFIX = '.kept'
# What a finished split VMDK is reduced to, in the order the fields are
# recorded. Named because `split_image_reduction` produces them for an image
# any writer wrote and a convert case's result carries them beside its own
# return code and qemu's verdicts, so the two shapes stay one list.
SPLIT_REDUCTION_FIELDS = ('descriptor', 'extent_names', 'extent_lengths', 'structure', 'grains')

# The convert source: 64 MiB of raw, zero except for three whole 8 MiB
# blocks of a non-zero byte. 8 MiB is qemu's default VHDX block size below
# 1 GiB (qemu 7.0.0 block/vhdx.c:1962-1974), so each data block lands in
# exactly one BAT entry, and the zero blocks between them show whether the
# writer allocates what it was never given.
CONVERT_SOURCE_SIZE = 64 * 1024 * 1024
CONVERT_SOURCE_BLOCK = 8 * 1024 * 1024
CONVERT_SOURCE_DATA_BLOCKS = (1, 3, 6)
CONVERT_SOURCE_FILL = 0x5A

# A split VMDK's extents are capped at 2 GiB (qemu 7.0.0
# block/vmdk.c:2364), so a convert case that is to produce more than one
# extent needs a source larger than that. The source stays mostly holes: one
# data block early in every extent and nothing else, which is enough for each
# extent's grain tables to carry both populated and zero entries while the
# whole source costs a few tens of MiB to write.
SPLIT_EXTENT_BYTES = 2 * 1024 * 1024 * 1024
# A convert case states its source's length the way a create case states its
# size, so the two read alike in the table.
SIZE_MULTIPLIERS = {'M': 1024 * 1024, 'G': 1024 * 1024 * 1024}

# Every qemu-img invocation gets this long before it counts as a hang. The
# largest case writes an 8 MiB BAT; nothing should take more than seconds.
COMMAND_TIMEOUT = 300

# The preallocation comparison makes this many `off` images and masks every
# byte at which they differ. That catches what is random at create (GUIDs,
# CIDs, and checksums over them): one byte position agrees by chance across
# four images about once in 2**24 runs, and with the few dozen random bytes
# an image holds, some byte escapes in roughly one run in 2**19, which the
# single retry in `_run_prealloc` absorbs. It cannot catch a field that
# changes slowly, such as a clock: those are masked by format instead
# (`known_volatile`).
OFF_IMAGE_COUNT = 4
COMPARE_CHUNK = 64 * 1024

# The VHD footer (SPEC(VHD) "Hard Disk Footer Format"; `VHDFooter`, qemu
# 7.0.0 block/vpc.c:64-98). qemu writes one at the end of every image and,
# for a dynamic one, a copy at offset 0 as well (block/vpc.c:836-845 for
# dynamic, :903 for fixed). Three of its fields differ between two runs of
# one command: the creation time in seconds since 2000 (+24,
# block/vpc.c:1056), the random UUID (+68, :1069-1070), and the ones'
# complement checksum over the footer (+64, :1072).
#
# They are masked whole. The timestamp is big-endian, so a sample a second
# or two wide sees only its low byte move; masking what was observed left
# the next byte exposed, and a run that crossed a 256-second boundary
# between the `off` images and a mode image read as a mode changing the
# image's bytes (#939). The checksum's high bytes move as rarely.
VHD_COOKIE = b'conectix'
VHD_FOOTER_SIZE = 512
VHD_DISK_TYPE_OFFSET = 60
VHD_TYPES_WITH_LEADING_FOOTER = (3, 4)
VHD_FOOTER_VOLATILE = ((24, 4), (64, 4), (68, 16))

VMDK4_MAGIC = b'KDMV'
VMDK4_HEADER_READ = 44
SECTOR_SIZE = 512
# A grain directory and a grain table are arrays of 32-bit sector offsets,
# and the header states how many entries one table holds at +44
# (`num_gtes_per_gt`, `VMDK4Header`, qemu 7.0.0 block/vmdk.c:79-94).
GRAIN_ENTRY_BYTES = 4
VMDK4_GTE_PER_GT_OFFSET = 44

# A run of BAT runs is folded into one repeat entry in the pin file only
# when the pattern repeats at least this often; the pattern is at most
# this many runs long.
COMPACT_MIN_REPEATS = 3
COMPACT_MAX_PERIOD = 4


class PinError(Exception):
    """The pin does not hold the answer asked for."""


def _vhdx_create(name, args, size, base=None):
    case = {'name': name, 'kind': KIND_VHDX_CREATE, 'args': ['-f', 'vhdx'] + args, 'size': size}
    if base:
        case['base'] = base
    return case


def _fixed(options, size):
    return _vhdx_create(f'vhdx-fixed-{size}' + _suffix(options), ['-o', ','.join(['subformat=fixed'] + options)], size)


def _dynamic(options, size):
    args = ['-o', ','.join(options)] if options else []
    return _vhdx_create(f'vhdx-dynamic-{size}' + _suffix(options), args, size)


def _suffix(options):
    names = {'block_state_zero=off': 'bsz-off', 'block_size=1M': 'block-1M'}
    return ''.join(f'-{names[option]}' for option in options)


def _prealloc(name, fmt, options, suffix, measure=None):
    case = {'name': name, 'kind': KIND_PREALLOC, 'format': fmt, 'options': options, 'suffix': suffix,
            'size': '64M'}
    if measure:
        case['measure'] = measure
    return case


def _vmdk_multi(subformat: str, size: str, suffix: str = '', existing=None) -> dict:
    short = 'sparse' if subformat.endswith('Sparse') else 'flat'
    case = {'name': f'vmdk-multi-{short}-{size}{suffix}', 'kind': KIND_VMDK_MULTI,
            'args': ['-f', 'vmdk', '-o', f'subformat={subformat}'], 'size': size}
    if existing:
        case['existing'] = existing
    return case


def _vmdk_monolithic(size: str) -> dict:
    return {'name': f'vmdk-monolithic-sparse-{size}', 'kind': KIND_VMDK_MONOLITHIC,
            'args': ['-f', 'vmdk', '-o', 'subformat=monolithicSparse'], 'size': size}


def _vmdk_multi_pair(size: str) -> list:
    """The same size in both split subformats, sparse first."""
    return [_vmdk_multi('twoGbMaxExtentSparse', size), _vmdk_multi('twoGbMaxExtentFlat', size)]


def _size_bytes(size: str) -> int:
    """`64M` or `5G` as a byte count."""
    match = re.fullmatch(r'(\d+)([MG])', size)
    if not match:
        raise PinError(f'{size} is not a size such as 64M or 5G')
    return int(match.group(1)) * SIZE_MULTIPLIERS[match.group(2)]


def _vmdk_convert(subformat: str, size: str) -> dict:
    short = 'sparse' if subformat.endswith('Sparse') else 'flat'
    return {'name': f'vmdk-convert-{short}-{size}', 'kind': KIND_VMDK_CONVERT,
            'options': f'subformat={subformat}', 'source_size': _size_bytes(size)}


def _vmdk_convert_pair(size: str) -> list:
    """The same source size in both split subformats, sparse first."""
    return [_vmdk_convert('twoGbMaxExtentSparse', size), _vmdk_convert('twoGbMaxExtentFlat', size)]


# The commands whose results are pinned. Each is a dict with a unique
# `name`, a `kind` (which decides what `run_case` measures), and the
# arguments: for `vhdx-create`, `vmdk-flat`, `vmdk-monolithic` and
# `vmdk-multi` the argv between `create` and the image path, plus the
# size; for `vhdx-convert`
# the `-o` value; for `vmdk-convert` the `-o` value and the length of the
# source to convert; for `prealloc` the format, its other options and the
# image suffix. A `vmdk-multi` case may also carry `existing`, files to
# create in the image's directory before the command runs. Adding a case is
# a row here and a re-run of tools/sweep-qemu-create.py --write.
CASES = [
    # Fixed VHDX in both BAT modes, on a size that fills its last block and
    # one that does not, and at the smallest block size, where the BAT
    # holds sector bitmap slots between its payload entries.
    _fixed([], '64M'),
    _fixed(['block_state_zero=off'], '64M'),
    _fixed([], '65M'),
    _fixed(['block_state_zero=off'], '65M'),
    # The small sizes the committed fixed fixtures use: two whole blocks and
    # two whole blocks plus a 1 MiB partial one, in both BAT modes.
    _fixed([], '16M'),
    _fixed(['block_state_zero=off'], '16M'),
    _fixed([], '17M'),
    _fixed(['block_state_zero=off'], '17M'),
    _fixed(['block_size=1M'], '64M'),
    _fixed(['block_size=1M', 'block_state_zero=off'], '64M'),
    # 131041 one-MiB payload blocks plus their 31 sector bitmap slots fill
    # a 1 MiB BAT region exactly (SPEC(VHDX) 2.5: 131041 + floor(131040 /
    # 4096) = 131072 entries). The fixed image is a 128 GiB sparse file.
    _fixed(['block_size=1M', 'block_state_zero=off'], '131041M'),
    _dynamic([], '64M'),
    _dynamic(['block_state_zero=off'], '64M'),
    _dynamic(['block_size=1M'], '131041M'),
    # At the default 32 MiB block size (above 100 GiB), 130056 payload
    # blocks and 1016 sector bitmap slots are also exactly 131072 entries.
    _dynamic([], '4161792M'),
    # Each side of every default block size threshold (qemu 7.0.0
    # block/vhdx.c:1962-1974: above 1 GiB, 100 GiB and 32 TiB).
    _dynamic([], '1024M'),
    _dynamic([], '1025M'),
    _dynamic([], '102400M'),
    _dynamic([], '102401M'),
    _dynamic([], '33554432M'),
    _dynamic([], '33554433M'),
    # The size limit, 64 TiB inclusive (qemu 7.0.0 block/vhdx.h:289,
    # block/vhdx.c:1920-1921).
    _dynamic([], '64T'),
    _dynamic([], '65T'),
    # Refusals. A backing file is refused by the generic create path
    # (qemu 7.0.0 block.c:7054-7058), because the vhdx driver's create
    # options have no backing_file (block/vhdx.c:2195-2232); metadata
    # preallocation by the file protocol underneath
    # (block/file-posix.c:2024-2026).
    _vhdx_create('vhdx-fixed-backing', ['-o', 'subformat=fixed', '-b', '{base}', '-F', 'vhdx'], '64M', base='vhdx'),
    _vhdx_create('vhdx-fixed-prealloc-metadata', ['-o', 'subformat=fixed,preallocation=metadata'], '64M'),

    {'name': 'vhdx-convert-fixed', 'kind': KIND_VHDX_CONVERT, 'options': 'subformat=fixed'},
    {'name': 'vhdx-convert-fixed-bsz-off', 'kind': KIND_VHDX_CONVERT,
     'options': 'subformat=fixed,block_state_zero=off'},

    _prealloc('prealloc-vpc', 'vpc', [], 'vhd'),
    _prealloc('prealloc-vmdk', 'vmdk', [], 'vmdk'),
    _prealloc('prealloc-vhdx', 'vhdx', [], 'vhdx'),
    _prealloc('prealloc-vpc-fixed', 'vpc', ['subformat=fixed'], 'vhd'),
    _prealloc('prealloc-vhdx-fixed', 'vhdx', ['subformat=fixed'], 'vhdx'),
    _prealloc('prealloc-vmdk-monolithicFlat', 'vmdk', ['subformat=monolithicFlat'], 'vmdk', measure='flat-extent'),

    {'name': 'vmdk-flat-64M', 'kind': KIND_VMDK_FLAT, 'args': ['-f', 'vmdk', '-o', 'subformat=monolithicFlat'],
     'size': '64M'},
    # qemu 7.0.0 block/vmdk.c:2428-2429: "Flat image can't have backing file".
    {'name': 'vmdk-flat-backing', 'kind': KIND_VMDK_FLAT,
     'args': ['-f', 'vmdk', '-o', 'subformat=monolithicFlat', '-b', '{base}', '-F', 'vmdk'], 'size': '64M',
     'base': 'vmdk'},

    # The split subformats, whose extents are capped at the constant 2 GiB
    # split size (qemu 7.0.0 block/vmdk.c:2364). The sizes bracket it: far
    # below it, exactly on it, one MiB past it, an exact multiple of it, a
    # multiple with a partial last extent, and the largest extent count
    # these cases pin.
    *_vmdk_multi_pair('1M'),
    *_vmdk_multi_pair('2G'),
    *_vmdk_multi_pair('2049M'),
    *_vmdk_multi_pair('4G'),
    *_vmdk_multi_pair('5G'),
    *_vmdk_multi_pair('21G'),
    # What qemu does when a file is already sitting where an extent goes.
    # The second of three extents, so the extents on either side say
    # whether the rest of the image was written as usual.
    # Both subformats, because they take different paths: the flat writer
    # extends each extent to its full declared length where the sparse one
    # writes a header, so what becomes of the file already there is a
    # separate measurement rather than an inference from the other.
    _vmdk_multi('twoGbMaxExtentSparse', '5G', suffix='-existing-extent',
                existing=[f'{IMAGE_STEM}-s002.vmdk']),
    _vmdk_multi('twoGbMaxExtentFlat', '5G', suffix='-existing-extent',
                existing=[f'{IMAGE_STEM}-f002.vmdk']),

    # The single-extent sparse subformat, whose one file holds the header, an
    # embedded descriptor and both grain directories. The small size has a
    # one-sector directory; 5 GiB has 160 grain tables, so its directory
    # spans two sectors and the redundant copy's placement depends on it.
    _vmdk_monolithic('64M'),
    _vmdk_monolithic('5G'),

    # The split subformats as convert targets, where the grain tables carry
    # the data's placement rather than the zeros a create leaves. The source
    # sizes give one extent, two whole extents, and three extents whose last
    # is a 1 GiB remainder.
    *_vmdk_convert_pair('1G'),
    *_vmdk_convert_pair('4G'),
    *_vmdk_convert_pair('5G'),
]

CASES_BY_NAME = {case['name']: case for case in CASES}
if len(CASES_BY_NAME) != len(CASES):
    raise RuntimeError('qemu pin case names are not unique')


# ---------------------------------------------------------------------------
# Versions
# ---------------------------------------------------------------------------

def version_key(version: str) -> tuple:
    """Sort key for a dotted qemu version such as `8.2.10`."""
    return tuple(int(part) for part in version.split('.'))


def qemu_img_builds(root: Path) -> dict:
    """Return {version: qemu-img path} for every executable build under `root`, oldest first.

    `root` is instar-testdata's `qemu-img-binaries/x86_64`. A version
    directory whose `qemu-img` is missing or not executable (an LFS
    checkout can drop the bit) is not a build, for the sweep and the CI
    check alike. A build in a directory not named for a release, such as
    `latest` or `10.2.0-rc1`, raises PinError: the pin is keyed by
    release, so it has nowhere to put one.
    """
    builds = {}
    for entry in root.iterdir():
        binary = entry / 'qemu-img'
        if binary.is_file() and os.access(binary, os.X_OK):
            if not re.fullmatch(r'\d+\.\d+\.\d+', entry.name):
                raise PinError(f'qemu-img build directory {entry} is not named for a qemu release (such as 10.2.0)')
            builds[entry.name] = binary
    return dict(sorted(builds.items(), key=lambda item: version_key(item[0])))


def qemu_img_version(qemu_img) -> str:
    """The `major.minor.patch` a `qemu-img` binary reports.

    Distribution suffixes are dropped: Debian's `10.0.13 (Debian
    1:10.0.13+ds-0+deb13u1)` is `10.0.13`.
    """
    out = subprocess.run([str(qemu_img), '--version'], capture_output=True, text=True, check=True,
                         timeout=COMMAND_TIMEOUT).stdout
    match = re.search(r'version (\d+)\.(\d+)\.(\d+)', out)
    if not match:
        raise PinError(f'cannot find a version in the output of {qemu_img} --version: {out!r}')
    return '.'.join(match.groups())


# ---------------------------------------------------------------------------
# Running a case
# ---------------------------------------------------------------------------

def run_command(argv, workdir: Path) -> subprocess.CompletedProcess:
    """Run `argv` in `workdir` under LC_ALL=C and the command timeout, and return the completed process."""
    env = dict(os.environ, LC_ALL='C')
    try:
        return subprocess.run([str(arg) for arg in argv], capture_output=True, text=True, cwd=workdir, env=env,
                              timeout=COMMAND_TIMEOUT)
    except subprocess.TimeoutExpired as e:
        raise RuntimeError(f'{" ".join(str(arg) for arg in argv)} did not finish in {COMMAND_TIMEOUT} s') from e


def normalise_stderr(stderr: str, workdir) -> str:
    """Replace the case directory in `stderr` with `$DIR`."""
    return stderr.replace(str(workdir), DIR_PLACEHOLDER)


def _create_base(qemu_img, fmt: str, workdir: Path) -> Path:
    base = workdir / f'{BASE_STEM}.{fmt}'
    proc = run_command([qemu_img, 'create', '-f', fmt, base, '64M'], workdir)
    if proc.returncode != 0:
        raise RuntimeError(f'creating the {fmt} base image failed: {proc.stderr.strip()}')
    return base


def _create(qemu_img, case: dict, image: Path, workdir: Path) -> subprocess.CompletedProcess:
    base = _create_base(qemu_img, case['base'], workdir) if case.get('base') else None
    args = [str(base) if arg == '{base}' else arg for arg in case['args']]
    return run_command([qemu_img, 'create'] + args + [image, case['size']], workdir)


def _check_rc(qemu_img, fmt: str, image: Path, workdir: Path) -> int:
    # A test can run a case with instar in place of qemu-img. instar's check
    # detects the format itself and has no -f, which it refuses as an unknown
    # argument (exit 2), so it is not given one; qemu-img is told the format
    # so that it never probes.
    if Path(qemu_img).name == 'instar':
        return run_command([qemu_img, 'check', image], workdir).returncode
    return run_command([qemu_img, 'check', '-f', fmt, image], workdir).returncode


def _vhdx_summary(image: Path) -> dict:
    try:
        return summarise(parse_vhdx(image))
    except VhdxParseError as e:
        # A qemu image this parser cannot read is a result to pin and look
        # at, not a reason to abandon the sweep.
        return {'parse_error': str(e)}


def _run_vhdx_create(qemu_img, case: dict, workdir: Path) -> dict:
    image = workdir / f'{IMAGE_STEM}.vhdx'
    proc = _create(qemu_img, case, image, workdir)
    result = {'rc': proc.returncode, 'stderr': normalise_stderr(proc.stderr, workdir), 'summary': None,
              'check_rc': None}
    if proc.returncode == 0:
        result['summary'] = _vhdx_summary(image)
        result['check_rc'] = _check_rc(qemu_img, 'vhdx', image, workdir)
    return result


def write_convert_source(path: Path, size: int = CONVERT_SOURCE_SIZE, blocks=CONVERT_SOURCE_DATA_BLOCKS) -> None:
    """Write the sparse raw source a convert case reads.

    `size` bytes, zero but for a whole `CONVERT_SOURCE_BLOCK` of
    `CONVERT_SOURCE_FILL` at each index in `blocks`. The defaults are the
    64 MiB source the VHDX cases read, whose pinned results depend on it
    byte for byte.
    """
    fill = bytes([CONVERT_SOURCE_FILL]) * CONVERT_SOURCE_BLOCK
    with open(path, 'wb') as f:
        f.truncate(size)
        for block in blocks:
            f.seek(block * CONVERT_SOURCE_BLOCK)
            f.write(fill)


def write_case_source(case, path: Path) -> None:
    """Write the raw source `case` converts, exactly as its runner writes it.

    A test that compares its own writer's conversion against a pinned one
    has to read the bytes qemu read, and the source is part of the case
    rather than of the result: a second derivation of it in the test is how
    the two come to read different sources while every assertion still
    names the same case. `case` is a `CASES` entry or its name; a case with
    no `source_size` gets the 64 MiB default source.
    """
    if isinstance(case, str):
        case = CASES_BY_NAME[case]
    size = case.get('source_size')
    if size is None:
        write_convert_source(path)
    else:
        write_convert_source(path, size, _split_source_blocks(size))


def _run_vhdx_convert(qemu_img, case: dict, workdir: Path) -> dict:
    source = workdir / SOURCE_NAME
    write_case_source(case, source)
    image = workdir / f'{IMAGE_STEM}.vhdx'
    proc = run_command([qemu_img, 'convert', '-f', 'raw', '-O', 'vhdx', '-o', case['options'], source, image], workdir)
    result = {'rc': proc.returncode, 'stderr': normalise_stderr(proc.stderr, workdir), 'summary': None,
              'check_rc': None, 'compare_rc': None}
    if proc.returncode == 0:
        result['summary'] = _vhdx_summary(image)
        result['check_rc'] = _check_rc(qemu_img, 'vhdx', image, workdir)
        result['compare_rc'] = run_command([qemu_img, 'compare', '-f', 'raw', '-F', 'vhdx', source, image],
                                           workdir).returncode
    return result


def _differing_positions(chunks: List[bytes], base_offset: int) -> set:
    """Offsets at which any two of `chunks` differ, over their common length."""
    length = min(len(chunk) for chunk in chunks)
    first = chunks[0]
    positions = set()
    for other in chunks[1:]:
        if other[:length] == first[:length]:
            continue
        for i in range(length):
            if other[i] != first[i]:
                positions.add(base_offset + i)
    return positions


def volatile_mask(paths: List[Path]) -> set:
    """Every byte offset at which any two of the files at `paths` differ.

    The files are runs of the same command, so what differs between them is
    what the command does not determine: random GUIDs and CIDs, creation
    timestamps, and the checksums over them. Offsets past the shortest
    file are not in the mask; a length difference is reported separately.
    """
    mask = set()
    with contextlib.ExitStack() as stack:
        handles = [stack.enter_context(open(path, 'rb')) for path in paths]
        offset = 0
        while True:
            chunks = [handle.read(COMPARE_CHUNK) for handle in handles]
            if not any(chunks):
                return mask
            if any(chunk != chunks[0] for chunk in chunks[1:]):
                mask |= _differing_positions(chunks, offset)
            if min(len(chunk) for chunk in chunks) < COMPARE_CHUNK:
                return mask
            offset += COMPARE_CHUNK


def text_regions(path: Path) -> List[Tuple[int, int]]:
    """The `(offset, length)` ranges of `path` compared as text, not bytes.

    A monolithicSparse VMDK embeds its descriptor, and the descriptor's CID
    is random and printed in hex without padding (qemu 7.0.0
    block/vmdk.c:2375, :2525-2526), so one run in sixteen writes a CID a
    digit shorter and every byte after it in the descriptor moves. No byte
    mask survives that; the descriptor is compared after
    `normalise_descriptor` instead. The VMDK4 header after the 4-byte
    `KDMV` magic holds the descriptor's offset and size in sectors at +28
    and +36 (`VMDK4Header`, block/vmdk.c:79-94).
    """
    size = os.path.getsize(path)
    with open(path, 'rb') as f:
        header = f.read(VMDK4_HEADER_READ)
    if len(header) < VMDK4_HEADER_READ or header[:4] != VMDK4_MAGIC:
        return []
    desc_offset, desc_size = struct.unpack_from('<QQ', header, 28)
    start = min(desc_offset * SECTOR_SIZE, size)
    return [(start, min(desc_size * SECTOR_SIZE, size - start))]


def _vhd_footer_offsets(path: Path) -> List[int]:
    """The offsets in `path` at which qemu wrote a VHD footer, if it is a VHD.

    The trailing footer is always there. Offset 0 holds a copy only in a
    dynamic or differencing image; in a fixed one it is guest data, which a
    created image leaves zero, so the cookie alone would almost do, but the
    disk type says which it is rather than leaving it to what the data holds.
    """
    size = os.path.getsize(path)
    if size < VHD_FOOTER_SIZE:
        return []
    with open(path, 'rb') as f:
        f.seek(size - VHD_FOOTER_SIZE)
        trailer = f.read(VHD_FOOTER_SIZE)
        if trailer[:len(VHD_COOKIE)] != VHD_COOKIE:
            return []
        offsets = [size - VHD_FOOTER_SIZE]
        disk_type = struct.unpack_from('>I', trailer, VHD_DISK_TYPE_OFFSET)[0]
        if disk_type in VHD_TYPES_WITH_LEADING_FOOTER:
            f.seek(0)
            if f.read(len(VHD_COOKIE)) == VHD_COOKIE:
                offsets.append(0)
    return sorted(offsets)


def known_volatile(path: Path) -> set:
    """The offsets of `path` that its format says differ between two runs.

    That is, two runs of one command. `volatile_mask` infers this by
    observation, which only finds a field that changed within its sample. A
    field that changes more slowly than that -- a timestamp's high bytes, or
    a checksum over one -- is named here from the format instead, so the
    answer does not depend on when the comparison ran. Only VHD writes such
    a field: VHDX and VMDK record no creation time, and their random fields
    change completely on every run.
    """
    return {footer + field + i for footer in _vhd_footer_offsets(path)
            for field, length in VHD_FOOTER_VOLATILE for i in range(length)}


def _region_text(handle, offset: int, length: int) -> str:
    handle.seek(offset)
    return normalise_descriptor(handle.read(length).rstrip(b'\0').decode('utf-8', errors='replace'))


def same_content(a: Path, b: Path, mask: set) -> bool:
    """Whether `a` and `b` are the same file but for volatile content.

    Equal lengths; equal bytes at every offset outside `mask` and outside
    their `text_regions`; and equal normalised text in those regions.
    """
    if os.path.getsize(a) != os.path.getsize(b):
        return False
    regions = text_regions(a)
    if text_regions(b) != regions:
        return False

    def ignored(position):
        return position in mask or any(start <= position < start + length for start, length in regions)

    with open(a, 'rb') as fa, open(b, 'rb') as fb:
        offset = 0
        while True:
            chunk_a = fa.read(COMPARE_CHUNK)
            chunk_b = fb.read(COMPARE_CHUNK)
            if not chunk_a:
                break
            if chunk_a != chunk_b:
                if any(not ignored(position) for position in _differing_positions([chunk_a, chunk_b], offset)):
                    return False
            offset += COMPARE_CHUNK
        return all(_region_text(fa, start, length) == _region_text(fb, start, length) for start, length in regions)


def _prealloc_measured_file(case: dict, image: Path) -> Path:
    if case.get('measure') == 'flat-extent':
        # The data of a monolithicFlat image is in the extent beside the
        # descriptor, named after it (qemu 7.0.0 block/vmdk.c:2337-2340
        # writes the extent's basename into the descriptor).
        return image.with_name(f'{image.stem}-flat{image.suffix}')
    return image


def _prealloc_create(qemu_img, case: dict, mode: str, label: str, workdir: Path):
    # Every image gets the same name, in a directory of its own, because a
    # sparse VMDK records its own filename in its descriptor.
    imagedir = workdir / label
    imagedir.mkdir()
    image = imagedir / f'{IMAGE_STEM}.{case["suffix"]}'
    options = ','.join(case['options'] + [f'preallocation={mode}'])
    proc = run_command([qemu_img, 'create', '-f', case['format'], '-o', options, image, case['size']], imagedir)
    measured = _prealloc_measured_file(case, image)
    if proc.returncode == 0:
        # `st_blocks` of a file with delayed allocation still pending counts
        # reservations that differ between two runs of one command. Allocation
        # is compared, so let the filesystem settle first.
        with open(measured, 'rb') as f:
            os.fsync(f.fileno())
    return proc, normalise_stderr(proc.stderr, imagedir), measured


def _prealloc_measure(qemu_img, case: dict, workdir: Path) -> dict:
    offs = [_prealloc_create(qemu_img, case, 'off', f'off{i}', workdir) for i in range(OFF_IMAGE_COUNT)]
    for proc, stderr, _ in offs:
        if proc.returncode != 0:
            raise RuntimeError(f'{case["name"]}: preallocation=off failed: {stderr.strip()}')
    reference = offs[0][2]
    # The reference's known-volatile offsets serve every image compared with
    # it: `same_content` refuses a length difference first, so a VHD footer
    # that is in the same place in both is the only one it ever compares.
    mask = volatile_mask([path for _, _, path in offs]) | known_volatile(reference)

    modes = {}
    for mode in PREALLOC_MODES:
        if mode == 'off':
            # The second off image stands for the mode: its bytes match the
            # first by construction of the mask, but its allocation need not.
            proc, stderr, path = offs[1]
        else:
            proc, stderr, path = _prealloc_create(qemu_img, case, mode, mode, workdir)
        entry = {'rc': proc.returncode, 'stderr': stderr,
                 'file_length': os.path.getsize(path) if path.exists() else None,
                 'same_bytes_as_off': None, 'same_allocation_as_off': None}
        if proc.returncode == 0:
            entry['same_bytes_as_off'] = same_content(reference, path, mask)
            entry['same_allocation_as_off'] = allocated_bytes(path) == allocated_bytes(reference)
        modes[mode] = entry
    return {'modes': modes}


def _run_prealloc(qemu_img, case: dict, workdir: Path) -> dict:
    result = _prealloc_measure(qemu_img, case, workdir)
    if any(entry[field] is False for entry in result['modes'].values()
           for field in ('same_bytes_as_off', 'same_allocation_as_off')):
        # A mismatch can be a random byte that happened to agree across the
        # four off images (and so escaped the mask) or allocation that the
        # filesystem had not settled; build everything again once and
        # believe the second answer. Neither is a clock: a field that moves
        # with time belongs in `known_volatile`, because a retry only
        # lowers the rate at which a slow field fails, it does not bound it.
        for child in workdir.iterdir():
            shutil.rmtree(child)
        result = _prealloc_measure(qemu_img, case, workdir)
    return result


def normalise_descriptor(text: str) -> str:
    """A VMDK descriptor with its random CID and its extent filenames replaced.

    The CID is random at create (qemu 7.0.0 block/vmdk.c:2525-2526); an
    extent's filename follows the image's name. Each extent line's filename
    becomes `$EXTENT<n>`, numbered from 1 in descriptor order, so a
    descriptor with several extents pins their order and count as well as
    their declared sector counts.

    A descriptor is a NUL-terminated string in a block of its own, so the
    text ends at the first NUL and what follows is padding. Cutting there is
    what makes a converted image's descriptor comparable at all, for two
    separately measured reasons. The descriptor's own length varies: qemu
    formats the CID with `%x` rather than a fixed width, so a CID whose top
    nibble is zero is seven digits and the text is a byte shorter --
    18 descriptors of 300 at 10.0.13. And a convert occasionally leaves a
    stray byte past the terminator, about one in 300 at 10.0.13 and 10.2.0
    and three in 300 at 10.1.3, where a create leaves none in 300. Both are
    the block, not the text. Comparing a descriptor against another writer's
    therefore means comparing the normalised text and never the block or its
    length. Trailing newlines before the terminator are text and are still
    compared.
    """
    text = re.sub(r'^CID=[0-9a-fA-F]+$', f'CID={CID_PLACEHOLDER}', text.split('\0')[0], flags=re.MULTILINE)
    counter = itertools.count(1)
    lines = []
    for line in text.split('\n'):
        # `EXTENT_LINE` is the one definition of the syntax, shared with the
        # parser that produces `extent_names` beside this. A second pattern
        # here could accept a line the parser rejects, and then the
        # `$EXTENT<n>` indices and the `extent_names` indices would be
        # describing different extents inside one pinned result.
        match = EXTENT_LINE.match(line.strip())
        if match is None:
            lines.append(line)
            continue
        index = next(counter)
        if match.group('filename') is None:
            # A ZERO extent carries no filename, and there is nothing here
            # to replace -- but `descriptor_extents` still returns an entry
            # for it, so it has to take a number. Skipping it silently
            # would put `$EXTENT2` on the third extent while
            # `extent_names[1]` held the second.
            lines.append(line)
            continue
        start, end = match.span('filename')
        offset = len(line) - len(line.lstrip())
        placeholder = f'{EXTENT_PLACEHOLDER_PREFIX}{index}'
        lines.append(line[:offset + start] + placeholder + line[offset + end:])
    return '\n'.join(lines)


def _run_vmdk_flat(qemu_img, case: dict, workdir: Path) -> dict:
    image = workdir / f'{IMAGE_STEM}.vmdk'
    proc = _create(qemu_img, case, image, workdir)
    result = {'rc': proc.returncode, 'stderr': normalise_stderr(proc.stderr, workdir), 'descriptor': None,
              'extent_length': None}
    if proc.returncode == 0:
        result['descriptor'] = normalise_descriptor(image.read_text(encoding='utf-8', errors='replace'))
        extent = _prealloc_measured_file({'measure': 'flat-extent'}, image)
        result['extent_length'] = os.path.getsize(extent) if extent.exists() else None
    return result


def _extent_name(filename: str) -> str:
    """`filename` with the image's stem replaced by `$STEM`.

    The stem is a constant, so an extent's real name is the same in every
    run, but recording it as it is would read as a filename rather than as
    a naming scheme. A name not built from the stem -- which is what a
    descriptor pointing somewhere else looks like -- is recorded verbatim.
    """
    if filename.startswith(IMAGE_STEM):
        return STEM_PLACEHOLDER + filename[len(IMAGE_STEM):]
    return filename


def _extent_length(directory: Path, filename: Optional[str]) -> Union[int, str, None]:
    """The length of the file an extent line names, or None if there is no such file.

    `filename` is taken from the descriptor as qemu wrote it and resolved
    against the directory holding the descriptor, so an extent named wrongly
    or never created records a None rather than being looked for under the
    name qemu was expected to use.

    A name that leaves that directory records `REFUSED_EXTENT` instead of
    None. The two are different findings -- one says the writer did not
    create a file it promised, the other says it pointed at a file the
    image does not own -- and a pin that spelled them the same way could
    not tell a reader which had happened.
    """
    if filename is None:
        return None
    try:
        path = Path(resolve_extent_path(filename, directory, 'extent'))
    except VmdkParseError:
        return REFUSED_EXTENT
    return os.path.getsize(path) if path.is_file() else None


def _vmdk_structure(image: Path) -> dict:
    try:
        summary = vmdk_summarise(parse_vmdk(image))
    except VmdkParseError as e:
        # As for VHDX: an image this parser cannot read is a result to pin
        # and look at, not a reason to abandon the sweep.
        return {'parse_error': str(e)}
    # The parser reports a filename as the descriptor spells it. Pinning it
    # that way would record the image stem in a second spelling, so that one
    # field says `image-s001.vmdk` where `extent_names` beside it says
    # `$STEM-s001.vmdk`, and renaming the stem would mean a re-sweep.
    for extent in summary['extents']:
        if extent.get('filename') is not None:
            extent['filename'] = _extent_name(extent['filename'])
    return summary


def _place_existing(workdir: Path, names) -> list:
    """Create each of `names` in `workdir`, and return the kept link to each."""
    kept = []
    for name in names:
        path = workdir / name
        with open(path, 'wb') as f:
            f.truncate(EXISTING_EXTENT_SIZE)
        link = workdir / f'{name}{KEPT_LINK_SUFFIX}'
        os.link(path, link)
        kept.append(link)
    return kept


def _describe_split_image(image: Path, result: dict) -> Optional[list]:
    """Fill `result` with the descriptor and the extents it names, and return those extents.

    None if the descriptor could not be read, in which case the parse error
    is in `result['structure']`.
    """
    try:
        text, _ = read_descriptor(image)
        # The extent filenames are read before the descriptor is normalised,
        # because normalising replaces them.
        declared = descriptor_extents(text)
    except VmdkParseError as e:
        result['structure'] = {'parse_error': str(e)}
        return None
    result['descriptor'] = normalise_descriptor(text)
    result['extent_names'] = [None if one['filename'] is None else _extent_name(one['filename'])
                              for one in declared]
    result['extent_lengths'] = [_extent_length(image.parent, one['filename']) for one in declared]
    if any(one['kind'] == VMDK_SPARSE_EXTENT for one in declared):
        # A sparse extent has a header whose fields decide how it is walked,
        # and nothing in the descriptor says what they are.
        result['structure'] = _vmdk_structure(image)
    return declared


def _run_vmdk_multi(qemu_img, case: dict, workdir: Path) -> dict:
    """Create a split VMDK and record the descriptor and the extents it names."""
    image = workdir / f'{IMAGE_STEM}.vmdk'
    kept = _place_existing(workdir, case.get('existing', []))
    proc = _create(qemu_img, case, image, workdir)
    result = {'rc': proc.returncode, 'stderr': normalise_stderr(proc.stderr, workdir), 'descriptor': None,
              'extent_names': None, 'extent_lengths': None, 'existing_kept_lengths': None, 'structure': None}
    if kept:
        result['existing_kept_lengths'] = [os.path.getsize(link) for link in kept]
    if proc.returncode == 0:
        _describe_split_image(image, result)
    return result


def _run_vmdk_monolithic(qemu_img, case: dict, workdir: Path) -> dict:
    """Create a monolithicSparse VMDK and record its header and the file's length.

    `structure` is the header the one extent is walked with, whose `flags`,
    `rgd_offset_sectors`, `gd_offset_sectors` and `overhead_sectors` say how
    the file is laid out, and the extent's `file_length` is how long qemu
    left it. The descriptor is embedded in that file, so there are no other
    files to name, and its text is deliberately not pinned (the split cases
    witness the `ddb.toolsVersion` boundary): the single version group
    speaks only for the header and the file length.
    """
    image = workdir / f'{IMAGE_STEM}.vmdk'
    proc = _create(qemu_img, case, image, workdir)
    result = {'rc': proc.returncode, 'stderr': normalise_stderr(proc.stderr, workdir), 'structure': None}
    if proc.returncode == 0:
        result['structure'] = _vmdk_structure(image)
    return result


def _split_source_blocks(size: int) -> tuple:
    """The `CONVERT_SOURCE_BLOCK` indices a split-convert source of `size` bytes holds data at.

    The first three are the VHDX convert source's, so the first extent has
    the same interior holes; every later extent gets one block, a whole
    block past its own start, so each extent's grain tables carry both
    populated and zero entries and not only the first extent's. A block
    that would not fit whole is left out.
    """
    def fits(block):
        return (block + 1) * CONVERT_SOURCE_BLOCK <= size

    blocks = [block for block in CONVERT_SOURCE_DATA_BLOCKS if fits(block)]
    per_extent = SPLIT_EXTENT_BYTES // CONVERT_SOURCE_BLOCK
    extents = (size + SPLIT_EXTENT_BYTES - 1) // SPLIT_EXTENT_BYTES
    blocks += [block for block in (extent * per_extent + 1 for extent in range(1, extents)) if fits(block)]
    return tuple(blocks)


def _read_entries(handle, offset_sectors: int, count: int, what: str) -> list:
    """`count` little-endian 32-bit entries at `offset_sectors` of an open extent."""
    handle.seek(offset_sectors * SECTOR_SIZE)
    raw = handle.read(count * GRAIN_ENTRY_BYTES)
    if len(raw) != count * GRAIN_ENTRY_BYTES:
        raise VmdkParseError(f'{what}: read {len(raw)} of {count * GRAIN_ENTRY_BYTES} bytes '
                             f'at sector {offset_sectors}')
    return list(struct.unpack(f'<{count}I', raw))


def _entry_runs(entries: list) -> list:
    """`entries` folded into `[first index, count, first value, stride]` runs.

    A grain table is mostly long runs: zeros where the input had holes, and
    an arithmetic progression where consecutive grains were placed one after
    another. Folding them is what makes a 32768-entry table a few numbers in
    the pin instead of a page of them, and it loses nothing: a run of one
    entry is a run with a zero stride.
    """
    runs = []
    index = 0
    while index < len(entries):
        first = entries[index]
        stride = entries[index + 1] - first if index + 1 < len(entries) and first and entries[index + 1] else 0
        count = 1
        while index + count < len(entries) and entries[index + count] == first + stride * count:
            count += 1
        runs.append([index, count, first, stride if count > 1 else 0])
        index += count
    return runs


def _grain_placement(directory: Path, filename: str, header: dict) -> dict:
    """Where a sparse extent's two grain directories say its grains are.

    The entries are read from the file, because the placement is the whole
    question a convert's output answers and no header field states it: an
    unallocated grain's entry is zero, and an allocated one holds the sector
    at which its grain was put. Both directories are read, so an image whose
    redundant tables disagree with its primary ones is visible rather than
    half-measured.
    """
    grain = header['grain_size_sectors']
    capacity = header['capacity_sectors']
    try:
        # Resolved as `_extent_length` resolves it, so a descriptor naming a
        # file outside its own directory is a recorded parse error rather
        # than a read of whatever is at that path.
        path = Path(resolve_extent_path(filename, directory, f'extent {filename}'))
        with open(path, 'rb') as f:
            head = f.read(VMDK4_GTE_PER_GT_OFFSET + GRAIN_ENTRY_BYTES)
            if len(head) < VMDK4_GTE_PER_GT_OFFSET + GRAIN_ENTRY_BYTES:
                raise VmdkParseError(f'{filename}: no VMDK4 header')
            per_table = struct.unpack_from('<I', head, VMDK4_GTE_PER_GT_OFFSET)[0]
            if grain <= 0 or per_table <= 0:
                raise VmdkParseError(f'{filename}: grain {grain} sectors, {per_table} entries per table')
            tables = -(-capacity // (grain * per_table))
            placement = {'entries_per_table': per_table, 'tables': tables}
            for which in ('gd', 'rgd'):
                dir_entries = _read_entries(f, header[f'{which}_offset_sectors'], tables, f'{which} directory')
                entries = []
                for table, start in enumerate(dir_entries):
                    entries.extend(_read_entries(f, start, per_table, f'{which} table {table}') if start
                                   else [0] * per_table)
                placement[f'{which}_directory_runs'] = _entry_runs(dir_entries)
                placement[f'{which}_table_runs'] = _entry_runs(entries)
                placement[f'{which}_allocated_grains'] = sum(1 for entry in entries if entry)
            return placement
    except (OSError, VmdkParseError) as e:
        return {'parse_error': str(e)}


def _grain_placements(image: Path, declared: list, structure: dict) -> Optional[list]:
    """`_grain_placement` for each sparse extent of a split image, in descriptor order."""
    extents = structure.get('extents')
    if not isinstance(extents, list) or len(extents) != len(declared):
        return None
    placements = []
    for one, summary in zip(declared, extents):
        if one['kind'] != VMDK_SPARSE_EXTENT or not isinstance(summary.get('header'), dict):
            placements.append(None)
            continue
        placements.append(_grain_placement(image.parent, one['filename'], summary['header']))
    return placements


def split_image_reduction(image: Path) -> dict:
    """What a finished split VMDK is, in the shape a pinned result records it in.

    `SPLIT_REDUCTION_FIELDS`, read off the files: the descriptor as
    normalised text, the extent names as a naming scheme, each extent's
    length, every sparse extent's header, and where its grains were put.
    Public because a test comparing its own writer's image with a pinned one
    has to reduce it the way the pinned one was reduced -- a second reduction
    written beside this one is how the two come to disagree about what they
    are comparing, which is the reason `write_case_source` is public too.

    The verdict fields a convert case also records, `check_rc` and
    `compare_rc`, are not here: they are a qemu-img run rather than a
    reading of the files, so a caller that wants them runs qemu-img itself.

    An extent named after `IMAGE_STEM` is recorded as `$STEM`, so an image
    written under another stem reduces to names that no pinned result
    spells.
    """
    image = Path(image)
    result = {field: None for field in SPLIT_REDUCTION_FIELDS}
    declared = _describe_split_image(image, result)
    if declared is not None and isinstance(result['structure'], dict):
        result['grains'] = _grain_placements(image, declared, result['structure'])
    return result


def _run_vmdk_convert(qemu_img, case: dict, workdir: Path) -> dict:
    """Convert a sparse raw source to a split VMDK and record what was written.

    The same fields as a split create, plus where the grains went, and
    qemu's own verdict on the result: `check` that it is well formed and
    `compare` that it still holds the source's data.
    """
    source = workdir / SOURCE_NAME
    write_case_source(case, source)
    image = workdir / f'{IMAGE_STEM}.vmdk'
    proc = run_command([qemu_img, 'convert', '-f', 'raw', '-O', 'vmdk', '-o', case['options'], source, image],
                       workdir)
    result = {'rc': proc.returncode, 'stderr': normalise_stderr(proc.stderr, workdir),
              **{field: None for field in SPLIT_REDUCTION_FIELDS}, 'check_rc': None, 'compare_rc': None}
    if proc.returncode != 0:
        return result
    result.update(split_image_reduction(image))
    result['check_rc'] = _check_rc(qemu_img, 'vmdk', image, workdir)
    result['compare_rc'] = run_command([qemu_img, 'compare', '-f', 'raw', '-F', 'vmdk', source, image],
                                       workdir).returncode
    return result


RUNNERS = {
    KIND_VHDX_CREATE: _run_vhdx_create,
    KIND_VHDX_CONVERT: _run_vhdx_convert,
    KIND_PREALLOC: _run_prealloc,
    KIND_VMDK_FLAT: _run_vmdk_flat,
    KIND_VMDK_MULTI: _run_vmdk_multi,
    KIND_VMDK_MONOLITHIC: _run_vmdk_monolithic,
    KIND_VMDK_CONVERT: _run_vmdk_convert,
}


def run_case(qemu_img, case, workdir) -> dict:
    """Run `case` (a `CASES` entry or its name) with `qemu_img`, and return its result.

    Everything is created in a fresh directory under `workdir` that is
    removed before returning, so a 128 GiB sparse fixed image does not
    outlive its measurement. The result is JSON-able and contains nothing
    that differs between two runs of the same `qemu-img` on any
    filesystem, so it can be compared for equality with a pinned one.
    """
    if isinstance(case, str):
        case = CASES_BY_NAME[case]
    # A bare name such as 'qemu-img' is looked up on PATH; the commands run
    # with the case directory as their working directory.
    resolved = shutil.which(str(qemu_img))
    if resolved is None:
        raise FileNotFoundError(f'no executable qemu-img at {qemu_img}')
    casedir = Path(tempfile.mkdtemp(prefix=f'{case["name"]}-', dir=workdir))
    try:
        return RUNNERS[case['kind']](Path(resolved).resolve(), case, casedir)
    finally:
        shutil.rmtree(casedir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Comparing results
# ---------------------------------------------------------------------------

def canonical(result) -> str:
    """The canonical JSON text of a result, for grouping and equality."""
    return json.dumps(result, sort_keys=True, separators=(',', ':'))


def _summary_diff(field: str, want: dict, got: dict, differ) -> List[str]:
    """Differences between two structural summaries, or between their parse errors."""
    if 'parse_error' in want or 'parse_error' in got:
        return [f'{field}: {want.get("parse_error", "parsed")!r} != {got.get("parse_error", "parsed")!r}']
    return [f'{field}: {message}' for message in differ(want, got)]


def result_diff(expected: dict, actual: dict, path: str = '') -> List[str]:
    """Human-readable differences between a pinned and a measured result.

    Each message names the field, then the pinned value, then the measured
    one. VHDX summaries are compared with `structural_diff` and VMDK ones
    with its VMDK counterpart, so a BAT difference reads as runs rather
    than as two long lists, and an extent difference names the extent.
    """
    differences = []
    for key in sorted(set(expected) | set(actual), key=str):
        field = f'{path}{key}'
        want = expected.get(key)
        got = actual.get(key)
        if want == got:
            continue
        if key == 'summary' and isinstance(want, dict) and isinstance(got, dict):
            differences.extend(_summary_diff(field, want, got, structural_diff))
        elif key == 'structure' and isinstance(want, dict) and isinstance(got, dict):
            differences.extend(_summary_diff(field, want, got, vmdk_structural_diff))
        elif isinstance(want, dict) and isinstance(got, dict):
            differences.extend(result_diff(want, got, f'{field}.'))
        elif isinstance(want, str) and isinstance(got, str) and '\n' in want + got:
            lines = difflib.unified_diff(want.splitlines(), got.splitlines(), 'pinned', 'measured', n=0, lineterm='')
            differences.append(f'{field}:\n    ' + '\n    '.join(lines))
        else:
            differences.append(f'{field}: {want!r} != {got!r}')
    return differences


def group_results(results_by_version: dict) -> dict:
    """Turn `{version: {case: result}}` into the pin's `cases` mapping.

    Versions whose results for a case are identical (canonical JSON) share
    a group; groups are ordered by their oldest version, and versions
    within a group numerically.
    """
    measured = {name for results in results_by_version.values() for name in results}
    # Case table order, so the pin reads in the order the cases are defined.
    names = [case['name'] for case in CASES if case['name'] in measured]
    names += sorted(measured - set(names))
    cases = {}
    for name in names:
        groups = {}
        for version in sorted(results_by_version, key=version_key):
            result = results_by_version[version].get(name)
            if result is None:
                continue
            groups.setdefault(canonical(result), {'versions': [], 'result': result})['versions'].append(version)
        cases[name] = sorted(groups.values(), key=lambda group: version_key(group['versions'][0]))
    return cases


# ---------------------------------------------------------------------------
# The pin file's folded BAT lists
# ---------------------------------------------------------------------------

def _shifted(run: list, index_step: int, offset_step: int, times: int) -> list:
    first_index, count, kind, state, first_offset, stride = run
    return [first_index + times * index_step, count, kind, state, first_offset + times * offset_step, stride]


def _repeats(runs: list, start: int, period: int):
    """How often `runs[start:start + period]` repeats from `start`, and its steps."""
    if start + 2 * period > len(runs):
        return 1, 0, []
    pattern = runs[start:start + period]
    index_step = runs[start + period][0] - pattern[0][0]
    offset_steps = [runs[start + period + j][4] - pattern[j][4] for j in range(period)]
    times = 1
    while start + (times + 1) * period <= len(runs):
        block = runs[start + times * period:start + (times + 1) * period]
        if any(block[j] != _shifted(pattern[j], index_step, offset_steps[j], times) for j in range(period)):
            break
        times += 1
    return times, index_step, offset_steps


def compact_bat(runs: list) -> list:
    """Fold the periodic part of a `summarise()` BAT run list.

    A large BAT alternates a run of payload entries with one sector bitmap
    slot, thousands of times: 32 TiB at 32 MiB blocks is 16384 runs. Where
    a pattern of up to `COMPACT_MAX_PERIOD` runs repeats at least
    `COMPACT_MIN_REPEATS` times, each run advancing its first index by the
    same step and its first offset by a step of its own, the repeats become
    one `{"repeat": n, "index_step": i, "offset_steps": [...], "runs":
    [...]}` entry. `expand_bat` reverses it exactly.
    """
    out = []
    i = 0
    while i < len(runs):
        best = (1, 1, 0, [])
        for period in range(1, COMPACT_MAX_PERIOD + 1):
            times, index_step, offset_steps = _repeats(runs, i, period)
            if times >= COMPACT_MIN_REPEATS and times * period > best[0] * best[1]:
                best = (times, period, index_step, offset_steps)
        times, period, index_step, offset_steps = best
        if times >= COMPACT_MIN_REPEATS:
            out.append({'repeat': times, 'index_step': index_step, 'offset_steps': offset_steps,
                        'runs': [list(run) for run in runs[i:i + period]]})
            i += times * period
        else:
            out.append(list(runs[i]))
            i += 1
    return out


def expand_bat(entries: list) -> list:
    """Undo `compact_bat`."""
    runs = []
    for entry in entries:
        if isinstance(entry, dict):
            for times in range(entry['repeat']):
                for run, offset_step in zip(entry['runs'], entry['offset_steps']):
                    runs.append(_shifted(run, entry['index_step'], offset_step, times))
        else:
            runs.append(list(entry))
    return runs


def _map_summaries(result: dict, transform) -> dict:
    result = copy.deepcopy(result)
    summary = result.get('summary')
    if isinstance(summary, dict) and isinstance(summary.get('bat'), list):
        summary['bat'] = transform(summary['bat'])
    return result


def encode_pin(versions: list, cases: dict) -> dict:
    """The pin file's content for `versions` and a `group_results` mapping."""
    return {
        'versions': sorted(versions, key=version_key),
        'cases': {name: [{'versions': group['versions'], 'result': _map_summaries(group['result'], compact_bat)}
                         for group in groups]
                  for name, groups in cases.items()},
    }


def decode_pin(data: dict) -> dict:
    """The inverse of `encode_pin`: BAT run lists unfolded."""
    return {
        'versions': list(data['versions']),
        'cases': {name: [{'versions': list(group['versions']),
                          'result': _map_summaries(group['result'], expand_bat)}
                         for group in groups]
                  for name, groups in data['cases'].items()},
    }


def _dump(value, indent: int, width: int, lead: int = 0) -> str:
    """JSON with containers indented, and with flat containers kept on one line where they fit.

    `lead` is how many characters precede the value on its first line (its
    key), beyond the indent.
    """
    pad = ' ' * indent
    inner = ' ' * (indent + 2)
    items = value.values() if isinstance(value, dict) else value
    if isinstance(value, (dict, list)) and all(not isinstance(item, (dict, list)) for item in items):
        text = json.dumps(value)
        if indent + lead + len(text) <= width:
            return text
    if isinstance(value, dict):
        rendered = []
        for key, item in value.items():
            name = json.dumps(key) + ': '
            rendered.append(inner + name + _dump(item, indent + 2, width, len(name)))
        return '{\n' + ',\n'.join(rendered) + '\n' + pad + '}'
    if isinstance(value, list):
        if all(not isinstance(item, (dict, list)) for item in value):
            # A long list of scalars: as many to a line as fit.
            lines = []
            line = ''
            for item in value:
                piece = json.dumps(item)
                if line and len(inner) + len(line) + len(piece) + 2 > width:
                    lines.append(line + ',')
                    line = ''
                line = f'{line}, {piece}' if line else piece
            lines.append(line)
            return '[\n' + '\n'.join(inner + text for text in lines) + '\n' + pad + ']'
        rendered = [inner + _dump(item, indent + 2, width) for item in value]
        return '[\n' + ',\n'.join(rendered) + '\n' + pad + ']'
    return json.dumps(value)


def dump_pin(data: dict) -> str:
    """Serialise encoded pin content as reviewable JSON text."""
    return _dump(data, 0, 120) + '\n'


# ---------------------------------------------------------------------------
# Reading the pin
# ---------------------------------------------------------------------------

_PIN_CACHE = {}


def load_pin(path=None) -> dict:
    """The pin at `path` (default `PIN_PATH`), with its BAT lists unfolded.

    Returns a fresh copy each call; the parsed file is cached.
    """
    path = Path(path) if path else PIN_PATH
    key = str(path.resolve())
    if key not in _PIN_CACHE:
        with open(path, encoding='utf-8') as f:
            _PIN_CACHE[key] = decode_pin(json.load(f))
    return copy.deepcopy(_PIN_CACHE[key])


def find_group(pin: dict, case_name: str, version: str) -> Optional[dict]:
    """The group of `case_name` listing `version`, or None."""
    for group in pin['cases'].get(case_name, []):
        if version in group['versions']:
            return group
    return None


def expected(case_name: str, version: Optional[str] = None, pin=None) -> dict:
    """The pinned result of `case_name`.

    With a version, the result of that version's group. Without one, the
    result every pinned version agrees on: a case whose behaviour changed
    between versions raises `PinError` naming the boundary, so a caller
    that assumes "qemu always does this" learns when that stops being true.
    `pin` is a `load_pin` result, or None for the committed pin.
    """
    if pin is None:
        pin = load_pin()
    groups = pin['cases'].get(case_name)
    if not groups:
        raise PinError(f'case {case_name} is not in the pin')
    if version is None:
        if len(groups) != 1:
            spans = '; '.join(f'{group["versions"][0]} to {group["versions"][-1]}' for group in groups)
            raise PinError(f'case {case_name} has {len(groups)} results across qemu versions ({spans}); '
                           f'ask for a version')
        return copy.deepcopy(groups[0]['result'])
    group = find_group(pin, case_name, version)
    if group is None:
        raise PinError(f'version {version} is not pinned for case {case_name}')
    return copy.deepcopy(group['result'])


def newest_pinned_at_or_below(version: str, pin=None) -> Optional[str]:
    """The newest pinned version not newer than `version`, or None."""
    if pin is None:
        pin = load_pin()
    candidates = [v for v in pin['versions'] if version_key(v) <= version_key(version)]
    return max(candidates, key=version_key) if candidates else None
