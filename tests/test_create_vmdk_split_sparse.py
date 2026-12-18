"""`create -f vmdk -o subformat=twoGbMaxExtentSparse`, against qemu-img's own output.

A split-sparse VMDK is a descriptor plus one sparse extent file per 2 GiB of
virtual size, and unlike its flat sibling each extent has a format inside it:
a VMDK4 header, a redundant grain directory and a primary grain directory,
written from the guest. Nothing else is written. A freshly created extent
allocates no grain, so every grain table it reserves room for is zero, and
the file is left as the zeros its extension already put there -- which is
what qemu-img does too, measured rather than assumed: its grain table
regions are holes in its own output.

Three oracles, in order of how much they can be trusted:

* `tests/golden/qemu-create-pins.json`, which records for every static
  qemu-img build in instar-testdata the descriptor (CID and extent
  filenames masked), the extent names as a naming scheme, each extent's
  apparent length, and -- for a sparse image -- every extent's VMDK4 header
  fields. `helpers.qemu_pins.run_case` reduces a create to exactly that
  shape and takes any binary, so running it with instar gives two results
  that compare field by field across 80 qemu versions. This needs no
  qemu-img installed and so cannot skip quietly.
* The host's own `qemu-img`, which gives byte-for-byte and block-for-block
  comparison that a pin cannot carry: the pin stores a summary, not the
  extents. One version only, whichever is installed.
* The bytes themselves. `helpers.vmdk_structure` deliberately ignores grain
  directory and grain table contents, so neither oracle above says anything
  about them, and an image whose two directories were filled from each
  other's offsets passes both. The directory entries are therefore asserted
  here against the tables they address, which was settled for qemu by
  reading real extents rather than by reading a specification.

The grain geometry is restated in `sparse_geometry` below rather than
imported, because the only other Python copy is in `tools/ci/` and a test
builds no path outside `tests/`. It is checked against each header instar
wrote before it is used to find anything, so the restatement cannot drift
away from the image unnoticed.

Lengths are apparent lengths except in the one test that says otherwise.
What a filesystem does with a hole is a property of the filesystem, so the
allocation comparison records which one it ran on; it was ext4 when this
was written.
"""

import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import NamedTuple

from base import InstarTestBase
from helpers import qemu_pins
from helpers.vmdk_structure import (KIND_SPARSE, check_consistency, describe_flags, descriptor_extents,
                                    parse_vmdk, read_descriptor, structural_diff)
# The split size, the extent-count ceiling and the refusal vocabulary belong
# to both split subformats, so they are read from the sibling module rather
# than written out twice and left to drift.
from test_create_vmdk_split_flat import (CEILING_BYTES, EXTENT_BYTES, FORBIDDEN_IN_REFUSALS, GIB,
                                         MAX_EXTENTS, SECTOR)

SPLIT_SPARSE = ('-f', 'vmdk', '-o', 'subformat=twoGbMaxExtentSparse')

# The pinned cases, their size arguments and the virtual size each asks
# for. 1 MiB and 2 GiB are one extent, 2049 MiB and 4 GiB two, 5 GiB three,
# 21 GiB eleven.
PINNED_CASES = (
    ('vmdk-multi-sparse-1M', '1M', 1024 * 1024),
    ('vmdk-multi-sparse-2G', '2G', 2 * GIB),
    ('vmdk-multi-sparse-2049M', '2049M', 2049 * 1024 * 1024),
    ('vmdk-multi-sparse-4G', '4G', 4 * GIB),
    ('vmdk-multi-sparse-5G', '5G', 5 * GIB),
    ('vmdk-multi-sparse-21G', '21G', 21 * GIB),
)

# The case that places a file where the second of three extents goes.
EXISTING_EXTENT_CASE = 'vmdk-multi-sparse-5G-existing-extent'

# 2049 MiB plus one sector: a size whose last extent is neither a whole
# grain nor a whole 2 GiB, which no pinned case covers. qemu-img writes
# `RW 2049` for it -- the raw remainder in sectors, never rounded up to a
# grain -- and only the extent's overhead rounds to a grain boundary.
NON_GRAIN_MULTIPLE_BYTES = 2049 * 1024 * 1024 + SECTOR
NON_GRAIN_MULTIPLE_SECTORS = (4194304, 2049)

# The VMDK4 geometry, in 512-byte VMDK sectors. The header occupies the
# first sector and the embedded descriptor region the twenty after it, so
# the first metadata region starts at sector 21 in every extent of every
# pinned version.
HEADER_SECTORS = 1
DESCRIPTOR_SECTORS = 20
# A grain directory entry and a grain table entry are both 32-bit sector
# offsets, so a sector holds 128 of either.
DIRECTORY_ENTRY_LEN = 4
ENTRIES_PER_SECTOR = SECTOR // DIRECTORY_ENTRY_LEN
# The entries in one grain table, and the grain, that qemu-img writes --
# the only ones it can write, since it exposes no grain option for vmdk.
NUM_GTES_PER_GT = 512
DEFAULT_GRAIN_SECTORS = 128
# The grain floor instar accepts as an extension of its own, in bytes.
MIN_GRAIN_SIZE = 4096

# `valid_new_line | use_rgd`: every extent of every pinned version, and the
# bit that tells a reader the redundant directory is there to be used.
EXPECTED_FLAGS = 3


def _hash(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _filesystem_of(path) -> str:
    """The filesystem type `path` sits on, by longest matching mount point.

    Hole behaviour is a property of the filesystem, so an allocation result
    that does not say where it was measured is half a measurement. Read from
    /proc/mounts rather than by running a tool, and 'unknown' where there is
    no /proc/mounts.
    """
    try:
        mounts = Path('/proc/mounts').read_text().splitlines()
    except OSError:
        return 'unknown'
    resolved = str(Path(path).resolve())
    best, kind = '', 'unknown'
    for line in mounts:
        fields = line.split()
        if len(fields) < 3:
            continue
        point = fields[1]
        if (resolved == point or resolved.startswith(point.rstrip('/') + '/')) and len(point) >= len(best):
            best, kind = point, fields[2]
    return kind


class SparseGeometry(NamedTuple):
    """Where one sparse extent's metadata regions sit, in VMDK sectors.

    The regions are contiguous in the order the fields are declared: the
    redundant grain directory, that directory's grain tables, the primary
    grain directory, and its grain tables, with padding up to the first
    grain. Each directory addresses the tables that immediately follow
    *it*, which is why `rgd_tables_offset_sectors` and
    `gd_tables_offset_sectors` are two numbers rather than one.
    """

    capacity_sectors: int
    grain_size_sectors: int
    grain_count: int
    grain_table_count: int
    directory_sectors: int
    grain_table_sectors: int
    grain_table_region_sectors: int
    rgd_offset_sectors: int
    rgd_tables_offset_sectors: int
    gd_offset_sectors: int
    gd_tables_offset_sectors: int
    metadata_end_sectors: int
    overhead_sectors: int

    @property
    def directory_entries(self) -> int:
        """The slots the directory region holds, meaningful ones and padding."""
        return self.directory_sectors * ENTRIES_PER_SECTOR


def sparse_geometry(capacity_sectors, grain_size_sectors=DEFAULT_GRAIN_SECTORS,
                    num_gtes_per_gt=NUM_GTES_PER_GT) -> SparseGeometry:
    """The metadata layout of a sparse extent of `capacity_sectors`.

    A partial last grain is still a whole grain and a partial last table
    still needs a directory entry, so both counts round up; the overhead
    rounds up to a whole grain, because a grain's file offset has to be a
    multiple of the grain size for a reader to address it.
    """
    grain_count = -(-capacity_sectors // grain_size_sectors)
    grain_table_count = -(-grain_count // num_gtes_per_gt)
    directory_sectors = -(-(grain_table_count * DIRECTORY_ENTRY_LEN) // SECTOR)
    grain_table_sectors = num_gtes_per_gt * DIRECTORY_ENTRY_LEN // SECTOR
    region = grain_table_count * grain_table_sectors
    rgd = HEADER_SECTORS + DESCRIPTOR_SECTORS
    rgd_tables = rgd + directory_sectors
    gd = rgd_tables + region
    gd_tables = gd + directory_sectors
    metadata_end = gd_tables + region
    overhead = -(-metadata_end // grain_size_sectors) * grain_size_sectors
    return SparseGeometry(
        capacity_sectors=capacity_sectors,
        grain_size_sectors=grain_size_sectors,
        grain_count=grain_count,
        grain_table_count=grain_table_count,
        directory_sectors=directory_sectors,
        grain_table_sectors=grain_table_sectors,
        grain_table_region_sectors=region,
        rgd_offset_sectors=rgd,
        rgd_tables_offset_sectors=rgd_tables,
        gd_offset_sectors=gd,
        gd_tables_offset_sectors=gd_tables,
        metadata_end_sectors=metadata_end,
        overhead_sectors=overhead,
    )


class _SplitSparseBase(InstarTestBase):

    def run_instar_create(self, *args, cwd=None, timeout=300):
        cmd = [str(self.get_instar_binary()), 'create', *[str(one) for one in args]]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd)
        return result.stdout, result.stderr, result.returncode

    def create_split_sparse(self, path, size, *extra, cwd=None, timeout=300):
        stdout, stderr, rc = self.run_instar_create(*SPLIT_SPARSE, *extra, path, size, cwd=cwd, timeout=timeout)
        self.assertEqual(0, rc, f'create of a {size} split-sparse VMDK failed: {stderr}')
        return stdout

    def create_with_qemu_img(self, path, size, timeout=300):
        """The same create through the host's qemu-img, as the comparison's other side."""
        cmd = ['qemu-img', 'create', '-f', 'vmdk', '-o', 'subformat=twoGbMaxExtentSparse', str(path), str(size)]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        self.assertEqual(0, result.returncode, f'qemu-img create of a {size} split-sparse VMDK failed: '
                                              f'{result.stderr}')

    def files_in(self, directory):
        return sorted(one.name for one in Path(directory).iterdir())

    def assert_refusal_promises_nothing(self, stderr):
        """A refusal says what it will not do, never when that changes."""
        for pattern in FORBIDDEN_IN_REFUSALS:
            self.assertIsNone(pattern.search(stderr),
                              f'the refusal must not say {pattern.pattern!r}: {stderr}')

    def declared_extents(self, descriptor):
        """The extent lines of a descriptor, as the shared parser reads them."""
        text, _ = read_descriptor(descriptor)
        extents = descriptor_extents(text)
        self.assertTrue(extents, f'{descriptor} declares no extents')
        return extents

    def extent_paths(self, descriptor):
        """Each extent file, in descriptor order."""
        directory = Path(descriptor).parent
        return [directory / one['filename'] for one in self.declared_extents(descriptor)]

    def assert_internally_consistent(self, descriptor):
        """The image agrees with itself, and every extent's layout was checked.

        `check_consistency` skips a sparse extent whose flags are not
        `valid_new_line | use_rgd`, and says so rather than finding fault; a
        writer that began emitting other flags must fail here and not pass
        unchecked.
        """
        report = check_consistency(descriptor)
        self.assertEqual([], list(report.findings), f'{descriptor} disagrees with itself')
        self.assertEqual([], list(report.unchecked), f'{descriptor} has extents whose layout was not checked')

    def geometry_of(self, extent):
        """The geometry of a parsed extent, checked against the header it carries.

        The header holds three of the geometry's boundaries -- the two
        directory offsets and the overhead -- so deriving the rest from the
        capacity and grain the same header declares is safe only once those
        three agree. They are asserted here, which is also what keeps this
        module's restatement of the arithmetic honest.
        """
        self.assertIsNotNone(extent.header, f'extent {extent.index} declares no sparse header')
        header = extent.header
        geometry = sparse_geometry(header.capacity_sectors, header.grain_size_sectors)
        self.assertEqual(
            (geometry.rgd_offset_sectors, geometry.gd_offset_sectors, geometry.overhead_sectors),
            (header.rgd_offset_sectors, header.gd_offset_sectors, header.overhead_sectors),
            f'extent {extent.index}: the header does not describe the geometry its capacity '
            f'({header.capacity_sectors} sectors) and grain ({header.grain_size_sectors} sectors) imply')
        return geometry

    def directory_entries(self, path, offset_sectors, geometry):
        """One grain directory's entries, as the 32-bit sector offsets they are."""
        with open(path, 'rb') as handle:
            handle.seek(offset_sectors * SECTOR)
            raw = handle.read(geometry.directory_sectors * SECTOR)
        self.assertEqual(geometry.directory_sectors * SECTOR, len(raw),
                         f'{path}: the grain directory at sector {offset_sectors} is not all there')
        return list(struct.unpack(f'<{geometry.directory_entries}I', raw))

    def assert_directory_addresses_its_tables(self, path, name, offset_sectors, geometry):
        """Entry `k` is the sector of grain table `k` of the copy at `offset_sectors`.

        A directory addresses the tables immediately following itself, so
        the first table is this copy's own offset plus the directory's
        length and the stride is one table. Filling a copy from the other
        copy's offset -- which is the one mistake neither the pin nor
        `structural_diff` can see, since neither reads these bytes -- moves
        every entry here.
        """
        entries = self.directory_entries(path, offset_sectors, geometry)
        first_table = offset_sectors + geometry.directory_sectors
        want = [first_table + index * geometry.grain_table_sectors
                for index in range(geometry.grain_table_count)]
        self.assertEqual(want, entries[:geometry.grain_table_count],
                         f'{path}: the {name} grain directory does not address the {geometry.grain_table_count} '
                         f'grain tables that follow it at sector {first_table}')
        self.assertEqual([0] * (geometry.directory_entries - geometry.grain_table_count),
                         entries[geometry.grain_table_count:],
                         f'{path}: the {name} grain directory pads with something other than zeros, so it '
                         f'addresses grain tables the extent does not have')
        return entries


class TestCreateVmdkSplitSparsePins(_SplitSparseBase):
    """instar's create against the committed record of what qemu-img writes.

    Nothing here runs qemu-img, so none of it can skip for want of one: the
    pin is the oracle, and it carries 80 versions where the host carries one.
    """

    def _newest_pinned_version(self):
        pin = qemu_pins.load_pin()
        return max(pin['versions'], key=qemu_pins.version_key)

    def _run_case_with_instar(self, case_name, workdir):
        return qemu_pins.run_case(self.get_instar_binary(), case_name, Path(workdir))

    def test_the_whole_reduced_result_matches_the_pin(self):
        """Every pinned size reproduces qemu's descriptor, names, lengths and headers.

        The comparison is the whole reduced result: the return code, stderr,
        the descriptor text with the CID and the extent filenames masked, the
        extent names as a naming scheme, each extent's apparent length, and
        the structure -- which for a sparse image includes every extent's
        VMDK4 header, so `flags`, the capacity, the grain, both directory
        offsets and the overhead are compared per extent. The CID mask is
        what lets this pass at all: qemu writes a random CID and instar a
        fixed one by design.

        The pin holds two answers for these cases, qemu 6.0.0 to 6.1.1 and
        6.2.0 onwards, which differ by the `ddb.toolsVersion` line qemu
        started writing in 6.2.0. instar writes the modern form, so the
        comparison is against the newest pinned build.
        """
        version = self._newest_pinned_version()
        for case_name, _, _ in PINNED_CASES:
            with self.subTest(case=case_name), tempfile.TemporaryDirectory() as workdir:
                want = qemu_pins.expected(case_name, version=version)
                got = self._run_case_with_instar(case_name, workdir)
                self.assertEqual(0, got['rc'], got['stderr'])
                differences = qemu_pins.result_diff(want, got)
                self.assertEqual([], differences,
                                 f'{case_name}: instar differs from qemu-img {version} '
                                 f'(pinned != measured):\n' + '\n'.join(differences))

    def test_every_extent_is_exactly_its_overhead_long(self):
        """An extent's file length is its metadata and nothing else, at every pinned size.

        Two statements of the same length, which is the point: the pin says
        what qemu's extent measured, and the extent's own `overhead` says
        where its first grain would start. A fresh image allocates no grain,
        so the two are the same number -- and a writer that left its extents
        at the full 2 GiB they were reserved at would fail both.
        """
        version = self._newest_pinned_version()
        for case_name, size, _ in PINNED_CASES:
            with self.subTest(size=size), tempfile.TemporaryDirectory() as workdir:
                descriptor = Path(workdir) / 'out.vmdk'
                self.create_split_sparse(descriptor, size)
                structure = parse_vmdk(descriptor)
                lengths = [extent.file_length for extent in structure.extents]
                self.assertEqual(qemu_pins.expected(case_name, version=version)['extent_lengths'], lengths,
                                 f'{case_name}: the extent lengths differ from the pinned ones')
                self.assertEqual([extent.header.overhead_sectors * SECTOR for extent in structure.extents],
                                 lengths, 'an extent is longer or shorter than the metadata it declares')
                self.assertEqual([KIND_SPARSE] * len(structure.extents),
                                 [extent.kind for extent in structure.extents])

    def test_a_pre_existing_extent_is_refused_where_qemu_truncates_it(self):
        """instar refuses the create qemu-img completes, and leaves the file alone.

        The pinned case drops a 1 MiB file at `image-s002.vmdk`, where the
        second of three extents goes, and keeps a second hard link to it
        under a name no extent uses. The link is what makes the result
        legible: the file at the extent's name says only what is there when
        the command finished, while the kept link says what became of the
        file that was there before. Every pinned build leaves that link
        holding an extent's length, so qemu truncated in place, and returns
        0. The case is pinned separately from the flat one because the two
        writers take different paths into the file -- the flat writer
        extends an extent to its full declared length where this one writes
        a header -- so what becomes of the file already there is a
        measurement rather than an inference from the other subformat.

        instar fails, writes neither descriptor nor extent, and leaves the
        file holding the 1 MiB it started with. The extents are instar's own
        invention, derived from the one path the user named, and truncating
        sixty-four files nobody asked for is not something to do silently;
        the cost is that re-running a failed create means removing them by
        hand.
        """
        want = qemu_pins.expected(EXISTING_EXTENT_CASE, version=self._newest_pinned_version())
        with tempfile.TemporaryDirectory() as workdir:
            got = self._run_case_with_instar(EXISTING_EXTENT_CASE, workdir)

        self.assertEqual(0, want['rc'])
        self.assertEqual([327680, 327680, 196608], want['extent_lengths'])
        self.assertEqual([327680], want['existing_kept_lengths'],
                         'the kept link holds an extent length, so qemu truncated the pre-existing file '
                         'in place rather than unlinking it')

        self.assertNotEqual(0, got['rc'], 'instar is expected to refuse what qemu-img accepts here')
        self.assertIsNone(got['descriptor'], 'no descriptor is written')
        self.assertIsNone(got['extent_lengths'], 'no extent is written')
        self.assertEqual([qemu_pins.EXISTING_EXTENT_SIZE], got['existing_kept_lengths'],
                         'the pre-existing file keeps its length, so instar neither truncated nor unlinked it')
        self.assertIn('image-s002.vmdk', got['stderr'], 'the refusal names the offending extent')
        self.assertIn('already exists', got['stderr'])


class TestCreateVmdkSplitSparseAgainstQemuImg(_SplitSparseBase):
    """instar's extents against extents the host's qemu-img wrote beside them.

    What the pin cannot carry: the extent files themselves, how many blocks
    they occupy, and whether qemu-img will read the result back. One
    qemu-img version, whichever is installed, where the pin carries 80.
    """

    def setUp(self):
        super().setUp()
        self._require_qemu_img()

    def _create_both(self, instar_dir, qemu_dir, size):
        """The same image from both writers, under the same name in two directories.

        The name is the same on purpose: `structural_diff` compares the
        filename each descriptor spells, so two images built by the same
        command in different directories compare equal while two built under
        different stems do not.
        """
        instar_image = Path(instar_dir) / 'out.vmdk'
        qemu_image = Path(qemu_dir) / 'out.vmdk'
        self.create_split_sparse(instar_image, size)
        self.create_with_qemu_img(qemu_image, size)
        return instar_image, qemu_image

    def assert_matches_qemu_img(self, size):
        """One size: an empty structural diff and byte-identical extents."""
        with tempfile.TemporaryDirectory() as mine, tempfile.TemporaryDirectory() as theirs:
            instar_image, qemu_image = self._create_both(mine, theirs, size)
            differences = structural_diff(parse_vmdk(instar_image), parse_vmdk(qemu_image))
            self.assertEqual([], differences,
                             f'{size}: instar differs structurally from the host qemu-img:\n'
                             + '\n'.join(differences))
            for mine_extent, their_extent in zip(self.extent_paths(instar_image),
                                                 self.extent_paths(qemu_image)):
                self.assertEqual(_hash(their_extent), _hash(mine_extent),
                                 f'{size}: {mine_extent.name} is not the extent qemu-img wrote')

    def test_the_structure_and_the_extents_match_qemu_img_at_every_pinned_size(self):
        """Every pinned size, by layout and then byte for byte.

        The structural diff covers the descriptor's shape and every extent's
        header; the digest covers everything the parser ignores -- the
        embedded descriptor area, both grain directories, the grain table
        regions and the padding. Identical digests are the strongest form of
        the claim that leaving the tables unwritten is parity rather than a
        departure from it, since qemu does not write them either.
        """
        for _, size, _ in PINNED_CASES:
            with self.subTest(size=size):
                self.assert_matches_qemu_img(size)

    def test_a_size_that_is_not_a_whole_number_of_grains_matches_qemu_img(self):
        """2049 MiB and one sector: a last extent of 2049 sectors, which no pin covers.

        Every pinned size is a whole number of grains, so the one rounding
        question the geometry raises -- what happens to a last extent that
        ends part way through a grain -- has no pinned answer. qemu declares
        the raw remainder in sectors and rounds only the overhead up to a
        grain boundary, which leaves a 2049-sector extent with the same
        65,536-byte file a 1-sector one would have. instar computes the same,
        and this asserts it against the host's qemu-img directly rather than
        against the arithmetic.
        """
        self.assert_matches_qemu_img(NON_GRAIN_MULTIPLE_BYTES)
        with tempfile.TemporaryDirectory() as workdir:
            descriptor = Path(workdir) / 'out.vmdk'
            self.create_split_sparse(descriptor, str(NON_GRAIN_MULTIPLE_BYTES))
            structure = parse_vmdk(descriptor)
            self.assertEqual(list(NON_GRAIN_MULTIPLE_SECTORS),
                             [extent.sectors for extent in structure.extents])
            self.assertEqual(NON_GRAIN_MULTIPLE_SECTORS[-1], structure.extents[-1].header.capacity_sectors,
                             'the last extent declares a grain-rounded capacity rather than the remainder')
            self.assertEqual([327680, 65536], [extent.file_length for extent in structure.extents])

    def test_the_allocated_blocks_equal_qemu_imgs(self):
        """instar allocates what qemu-img allocates, not merely less than it declares.

        qemu's grain table regions are holes in qemu's own output -- a 2 GiB
        extent of a freshly created image occupies three 4 KiB blocks, the
        header and the two grain directories -- so a writer that filled those
        regions with zeros would pass an "allocated below the apparent
        length" check while allocating 256 KiB per extent that qemu does not.
        The comparison is therefore an equality, against an image written
        beside it on the same filesystem, and the filesystem is reported
        because hole behaviour is its property and not instar's. Measured on
        ext4 when this was written.
        """
        with tempfile.TemporaryDirectory() as mine, tempfile.TemporaryDirectory() as theirs:
            instar_image, qemu_image = self._create_both(mine, theirs, '5G')
            kinds = (_filesystem_of(mine), _filesystem_of(theirs))
            mine_extents = self.extent_paths(instar_image)
            their_extents = self.extent_paths(qemu_image)
            allocated = [one.stat().st_blocks * 512 for one in mine_extents]
            theirs_allocated = [one.stat().st_blocks * 512 for one in their_extents]
            self.assertEqual(theirs_allocated, allocated,
                             f'instar does not allocate what qemu-img allocates on {kinds}')
            # A filesystem that reported nothing allocated for either side
            # would satisfy the equality above without measuring anything.
            for path, blocks in zip(mine_extents, allocated):
                self.assertGreater(blocks, 0, f'{path}: nothing is allocated at all on {kinds[0]}, so the '
                                              f'comparison above measured nothing')
                self.assertLess(blocks, path.stat().st_size,
                                f'{path}: every byte of the extent is allocated on {kinds[0]}, so the grain '
                                f'table regions are not holes')

    def test_qemu_img_reads_checks_and_converts_the_image(self):
        """qemu-img opens a 5 GiB image instar wrote, finds no errors, and reads zeros.

        The three questions a reader asks of a created image: does it open
        and report the size it was asked for, does its own consistency check
        pass, and does reading the whole virtual disk give the zeros an empty
        image is made of. The convert is where an unwritten grain table would
        show up as data if a directory pointed at something that is not a
        table.
        """
        with tempfile.TemporaryDirectory() as workdir:
            descriptor = Path(workdir) / 'out.vmdk'
            self.create_split_sparse(descriptor, '5G')

            stdout, stderr, rc = self.run_qemu_img_info(descriptor, timeout=120)
            self.assertEqual(0, rc, stderr)
            self.assertIn('file format: vmdk', stdout)
            self.assertIn(str(5 * GIB), stdout)
            self.assertIn('twoGbMaxExtentSparse', stdout)

            stdout, stderr, rc = self.run_qemu_img_check(descriptor, timeout=300)
            self.assertEqual(0, rc, f'{stdout}{stderr}')
            self.assertIn('No errors were found', stdout)

            raw = Path(workdir) / 'out.raw'
            result = subprocess.run(['qemu-img', 'convert', '-f', 'vmdk', '-O', 'raw',
                                     str(descriptor), str(raw)],
                                    capture_output=True, text=True, timeout=600)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual(5 * GIB, raw.stat().st_size)
            offset = 0
            with open(raw, 'rb') as handle:
                while True:
                    chunk = handle.read(1024 * 1024)
                    if not chunk:
                        break
                    # Reported as an offset rather than compared with a
                    # megabyte of zeros, so a failure names where the data
                    # is instead of printing the whole chunk twice.
                    if chunk.strip(b'\x00'):
                        self.fail(f'the raw of a freshly created image has data within the mebibyte at '
                                  f'offset {offset}')
                    offset += len(chunk)

    def test_a_grain_below_qemus_only_one_is_accepted_and_qemu_img_reads_it(self):
        """A 4 KiB grain is instar's own option, and the result is not instar-only.

        qemu-img exposes no grain option for vmdk at any subformat, so there
        is no parity to break and no oracle to compare against: a
        non-default grain is an extension rather than a divergence. What can
        be checked is that the image is still one qemu-img reads -- it
        reports the grain as the cluster size, finds no errors, and the
        extents come out at the lengths the geometry implies, which is
        measured here rather than asserted from the formula alone. One
        qemu-img version, whichever is installed.
        """
        with tempfile.TemporaryDirectory() as workdir:
            descriptor = Path(workdir) / 'out.vmdk'
            self.create_split_sparse(descriptor, '5G', '-o', f'grain_size={MIN_GRAIN_SIZE}')
            self.assert_internally_consistent(descriptor)
            structure = parse_vmdk(descriptor)
            grain_sectors = MIN_GRAIN_SIZE // SECTOR
            self.assertEqual([grain_sectors] * 3,
                             [extent.header.grain_size_sectors for extent in structure.extents])
            self.assertEqual([4214784, 4214784, 2113536],
                             [extent.file_length for extent in structure.extents])
            for extent, path in zip(structure.extents, self.extent_paths(descriptor)):
                geometry = self.geometry_of(extent)
                self.assertEqual(grain_sectors, geometry.grain_size_sectors)
                self.assert_directory_addresses_its_tables(path, 'redundant', geometry.rgd_offset_sectors,
                                                           geometry)
                self.assert_directory_addresses_its_tables(path, 'primary', geometry.gd_offset_sectors, geometry)

            stdout, stderr, rc = self.run_qemu_img_info(descriptor, timeout=120)
            self.assertEqual(0, rc, stderr)
            self.assertIn(f'cluster_size: {MIN_GRAIN_SIZE}', stdout)
            stdout, stderr, rc = self.run_qemu_img_check(descriptor, timeout=300)
            self.assertEqual(0, rc, f'{stdout}{stderr}')


class TestCreateVmdkSplitSparseExtentBytes(_SplitSparseBase):
    """The bytes inside an extent that no oracle in this suite compares.

    `helpers.vmdk_structure` reads a sparse extent's header and stops, by
    its own docstring: the grain directory, the grain tables and the grain
    contents are deliberately not compared, and the committed pin stores
    only what that parser reads. So an image whose two grain directories
    were filled from each other's offsets passes every comparison above --
    `structural_diff` and the pin alike -- while being an image a reader
    walks into the wrong place. These tests read those bytes.
    """

    def test_both_grain_directories_address_the_tables_that_follow_them(self):
        """Entry by entry, in both copies, in every extent of a 5 GiB image.

        Each copy addresses the tables immediately after itself, so the two
        hold entirely different values: the redundant directory's first
        entry is sector 22 and the primary's is sector 279 in a full 2 GiB
        extent. That ordering is not derivable from the pin, which does not
        record these bytes; it was settled by reading real qemu-created
        extents. Filling each copy from the other's offset leaves both
        copies self-consistent and the header unchanged, which is why it
        needs asserting here and nowhere else.

        The 1 GiB last extent is in the same image on purpose: its primary
        directory sits at a different sector from the other two, so an
        implementation that wrote one extent's offsets into every extent
        would pass on the first two and fail on the third.
        """
        with tempfile.TemporaryDirectory() as workdir:
            descriptor = Path(workdir) / 'out.vmdk'
            self.create_split_sparse(descriptor, '5G')
            self.assert_internally_consistent(descriptor)
            structure = parse_vmdk(descriptor)
            paths = self.extent_paths(descriptor)
            self.assertEqual(3, len(paths))
            for extent, path in zip(structure.extents, paths):
                with self.subTest(extent=path.name):
                    self.assertEqual(EXPECTED_FLAGS, extent.header.flags,
                                     f'{path}: flags are {describe_flags(extent.header.flags)}, and a reader '
                                     f'is told to use the redundant directory by use_rgd')
                    self.assertNotEqual(0, extent.header.rgd_offset_sectors,
                                        f'{path}: the header declares no redundant grain directory')
                    geometry = self.geometry_of(extent)
                    redundant = self.assert_directory_addresses_its_tables(
                        path, 'redundant', geometry.rgd_offset_sectors, geometry)
                    primary = self.assert_directory_addresses_its_tables(
                        path, 'primary', geometry.gd_offset_sectors, geometry)
                    self.assertNotEqual(primary[:geometry.grain_table_count],
                                        redundant[:geometry.grain_table_count],
                                        f'{path}: the two grain directories hold the same entries, so one of '
                                        f'them addresses the other copy\'s tables')

    def test_no_grain_table_is_written(self):
        """Both grain table regions of every extent read as zeros, and so does the descriptor area.

        Three regions are written and no more: the header, the redundant
        directory and the primary directory. Everything between them is the
        zeros the extent's extension already put there -- the embedded
        descriptor area, which qemu leaves zeroed in an extent of a
        multi-extent image, both grain table regions, and the padding up to
        the first grain. A fresh image allocates no grain, so every table
        entry would be the unallocated sentinel anyway, and writing
        262,144 bytes of zeros per extent would allocate blocks qemu does
        not.
        """
        with tempfile.TemporaryDirectory() as workdir:
            descriptor = Path(workdir) / 'out.vmdk'
            self.create_split_sparse(descriptor, '5G')
            for extent, path in zip(parse_vmdk(descriptor).extents, self.extent_paths(descriptor)):
                with self.subTest(extent=path.name):
                    geometry = self.geometry_of(extent)
                    regions = (
                        ('the embedded descriptor area', HEADER_SECTORS, DESCRIPTOR_SECTORS),
                        ('the redundant grain tables', geometry.rgd_tables_offset_sectors,
                         geometry.grain_table_region_sectors),
                        ('the primary grain tables', geometry.gd_tables_offset_sectors,
                         geometry.grain_table_region_sectors),
                        ('the padding up to the first grain', geometry.metadata_end_sectors,
                         geometry.overhead_sectors - geometry.metadata_end_sectors),
                    )
                    with open(path, 'rb') as handle:
                        for name, offset_sectors, length_sectors in regions:
                            handle.seek(offset_sectors * SECTOR)
                            raw = handle.read(length_sectors * SECTOR)
                            self.assertEqual(length_sectors * SECTOR, len(raw),
                                             f'{path}: {name} is not all there')
                            self.assertEqual(bytes(len(raw)), raw, f'{path}: {name} is not zeros')

    def test_instar_reads_back_the_extents_it_wrote(self):
        """info reports the virtual size create was asked for, and names every extent.

        instar's own reader walks each extent's header, so this is the half
        of the round trip qemu-img cannot stand in for: an image qemu reads
        and instar does not is still one instar should not have written,
        which is the reasoning behind the 64-extent ceiling.
        """
        for size, virtual_size in (('1M', 1024 * 1024), ('5G', 5 * GIB), ('21G', 21 * GIB)):
            with self.subTest(size=size), tempfile.TemporaryDirectory() as workdir:
                descriptor = Path(workdir) / 'out.vmdk'
                self.create_split_sparse(descriptor, size)
                stdout, stderr, rc = self.run_instar_info(descriptor, output_format='json', timeout=120)
                self.assertEqual(0, rc, stderr)
                info = json.loads(stdout)
                self.assertEqual('vmdk', info['format'])
                self.assertEqual(virtual_size, info['virtual-size'])
                self.assertEqual('twoGbMaxExtentSparse', info['format-specific']['data']['create-type'])
                self.assertEqual([one['filename'] for one in self.declared_extents(descriptor)],
                                 [Path(one['filename']).name
                                  for one in info['format-specific']['data']['extents']])


class TestCreateVmdkSplitSparseRefusals(_SplitSparseBase):
    """What the subformat declines, and that each declines without leaving a file.

    A refusal that has already made four of sixty-four extents is a refusal
    the user has to clean up by hand, so every one of these asserts the
    directory is as it was. What the two split subformats refuse for shared
    reasons -- a size past the extent ceiling, a zero size, a derived extent
    already in place -- is refused in shared code, and the reasoning for each
    is in `test_create_vmdk_split_flat.py`; asserted again here because the
    sparse writer reaches that code by its own path, opens its extents
    through a different store and runs a guest that the flat writer does not.
    """

    def test_a_backing_file_is_refused_and_writes_nothing(self):
        """A split image cannot be a differencing one, and says so rather than dropping the parent.

        The descriptor this writer emits carries no parent fields and an
        extent of a split image has nowhere to record one, so accepting `-b`
        would mean delivering a full image where a differencing one was
        asked for. Both spellings of the subformat are tried: the clap
        `--subformat` value and the `-o` key reach the same validation, and
        a refusal present on one path only is a refusal a user can walk
        around.
        """
        for spelling in (('-o', 'subformat=twoGbMaxExtentSparse'), ('--subformat', 'twoGbMaxExtentSparse')):
            with self.subTest(spelling=spelling), tempfile.TemporaryDirectory() as workdir:
                parent = Path(workdir) / 'parent.vmdk'
                self.run_instar_create('-q', '-f', 'vmdk', parent, '1M')
                _, stderr, rc = self.run_instar_create('-f', 'vmdk', *spelling, '-b', parent, '-F', 'vmdk',
                                                       Path(workdir) / 'out.vmdk', '5G')
                self.assertEqual(1, rc, stderr)
                self.assertIn('twoGbMaxExtentSparse cannot have a backing file', stderr)
                self.assert_refusal_promises_nothing(stderr)
                self.assertEqual(['parent.vmdk'], self.files_in(workdir),
                                 'neither descriptor nor extent is left behind')

    def test_a_zero_size_is_refused_and_writes_nothing(self):
        """A zero virtual size is refused before any file is opened.

        Zero bytes lays out no extents at all, and a descriptor with no
        extent lines is one instar's own reader declines -- where qemu-img
        exits 0 and writes exactly that, measured against the host build.
        The split writer refuses it on that ground, but create's generic
        size check gets there first and refuses the argument itself, which
        is why the message here is the generic one. The subformat's own
        refusal stays as the inner guard for a caller that does not come
        through the command line.
        """
        with tempfile.TemporaryDirectory() as workdir:
            _, stderr, rc = self.run_instar_create(*SPLIT_SPARSE, Path(workdir) / 'out.vmdk', '0')
            self.assertEqual(1, rc, stderr)
            self.assertIn('SIZE must be greater than zero', stderr)
            self.assert_refusal_promises_nothing(stderr)
            self.assertEqual([], self.files_in(workdir))

    def test_a_pre_existing_derived_extent_is_refused_byte_for_byte(self):
        """The file in the way is named in the refusal and is not touched.

        The pinned case proves the length is unchanged. This proves the
        contents are: the file holds a pattern no extent would, and its
        digest is the same afterwards. Each of the three derived names is
        tried in turn, so the refusal is not merely the first one -- and the
        last of them is reached only after the extents before it have been
        laid out, which is where a writer that opened as it went would
        already have made two files.
        """
        pattern = bytes(range(256)) * 97
        for index in (1, 2, 3):
            name = f'out-s{index:03d}.vmdk'
            with self.subTest(extent=name), tempfile.TemporaryDirectory() as workdir:
                existing = Path(workdir) / name
                existing.write_bytes(pattern)
                before = _hash(existing)
                _, stderr, rc = self.run_instar_create(*SPLIT_SPARSE, Path(workdir) / 'out.vmdk', '5G')
                self.assertEqual(1, rc, stderr)
                self.assertIn(name, stderr)
                self.assertIn('already exists', stderr)
                self.assert_refusal_promises_nothing(stderr)
                self.assertEqual([name], self.files_in(workdir), 'nothing else was written')
                self.assertEqual(len(pattern), existing.stat().st_size)
                self.assertEqual(before, _hash(existing))

    def test_one_byte_past_the_ceiling_is_refused_and_writes_nothing(self):
        """128 GiB + 1 needs 65 extents, so it is refused before anything is opened.

        The message names the limit and the size that reached it, and says
        the limit is instar's own rather than qemu's -- qemu-img writes a
        split image of any size it can express. instar's exists because the
        guest's extent table is a fixed array: an image past it is one
        instar's own reader declines, and output instar cannot read back is
        not worth writing.
        """
        with tempfile.TemporaryDirectory() as workdir:
            size = CEILING_BYTES + 1
            _, stderr, rc = self.run_instar_create(*SPLIT_SPARSE, Path(workdir) / 'out.vmdk', str(size))
            self.assertEqual(1, rc, stderr)
            self.assertIn('65 extents', stderr)
            self.assertIn(str(MAX_EXTENTS), stderr)
            self.assertIn(str(size), stderr)
            self.assertIn("not qemu's", stderr)
            self.assert_refusal_promises_nothing(stderr)
            self.assertEqual([], self.files_in(workdir), 'neither descriptor nor extent is left behind')

    def test_the_largest_accepted_size_writes_sixty_four_extents(self):
        """128 GiB is 64 extents exactly, each one a full extent's metadata long.

        The size either side of the ceiling, so that the refusal above is a
        boundary rather than a floor. Every extent is a whole 2 GiB one, so
        all 64 end at the same 327,680 bytes, and the guest planned and wrote
        each of them separately: one plan cannot describe more than one
        extent, and 64 extents at three writes each is past what a single
        plan holds.
        """
        with tempfile.TemporaryDirectory() as workdir:
            descriptor = Path(workdir) / 'out.vmdk'
            self.create_split_sparse(descriptor, str(CEILING_BYTES))
            structure = parse_vmdk(descriptor)
            self.assertEqual(MAX_EXTENTS, structure.extent_count)
            self.assertEqual([f'out-s{index:03d}.vmdk' for index in range(1, MAX_EXTENTS + 1)],
                             [extent.filename for extent in structure.extents])
            overhead = sparse_geometry(EXTENT_BYTES // SECTOR).overhead_sectors
            self.assertEqual([overhead * SECTOR] * MAX_EXTENTS,
                             [extent.file_length for extent in structure.extents])
            stdout, stderr, rc = self.run_instar_info(descriptor, output_format='json', timeout=120)
            self.assertEqual(0, rc, stderr)
            self.assertEqual(CEILING_BYTES, json.loads(stdout)['virtual-size'])

    def _run_instar(self, *args, timeout=300):
        cmd = [str(self.get_instar_binary()), *[str(one) for one in args]]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.stdout, result.stderr, result.returncode

    def test_convert_writes_the_split_sparse_subformat(self):
        """convert writes this subformat, where it used to refuse it.

        `create`, `convert` and `measure` each keep their own subformat list
        and their own `-o` parser, and nothing shares a list between them, so
        what each one takes is asserted against that one rather than inferred
        from another. This is convert's half; the test below is measure's,
        and the two stay separate assertions because the lists are separate.

        What convert writes is compared against qemu-img byte for byte in
        the convert suite's own file. Here it is only that the subformat is
        accepted and that what comes out is a descriptor of this createType
        naming a sparse extent file that is there -- the least this test can
        say and still notice the subformat being refused again.
        """
        with tempfile.TemporaryDirectory() as workdir:
            source = Path(workdir) / 'in.raw'
            self.run_instar_create('-q', '-f', 'raw', source, '1M')
            out = Path(workdir) / 'out.vmdk'
            _, stderr, rc = self._run_instar('convert', '-O', 'vmdk', '--subformat',
                                             'twoGbMaxExtentSparse', source, out)
            self.assertEqual(0, rc, f'convert into a split-sparse VMDK failed: {stderr}')
            structure = parse_vmdk(out)
            self.assertEqual('twoGbMaxExtentSparse', structure.create_type)
            self.assertEqual(1, structure.extent_count)
            self.assertEqual(['out-s001.vmdk'], [extent.filename for extent in structure.extents])
            self.assertEqual(KIND_SPARSE, structure.extents[0].kind)
            self.assertEqual(['in.raw', 'out-s001.vmdk', 'out.vmdk'], self.files_in(workdir))

    def test_measure_accepts_the_split_sparse_subformat_both_ways(self):
        """measure takes it by both spellings, agrees with itself, and still refuses an unknown name.

        The `-o` parser and the clap `--subformat` value list are separate
        gates, and `-o` is applied after the `--subformat` match, so a name
        accepted by one and not the other is a spelling that works only one
        way round. Each spelling must therefore give the same answer, and
        each must still refuse a name that is not a subformat. What the
        answer is, is proved in `test_measure_vmdk_split.py`. The flat
        sibling's half of this is in `test_create_vmdk_split_flat.py`, with
        its own subformat, rather than being asserted twice here.
        """
        cases = (
            ('-o subformat', ('-o', 'subformat=twoGbMaxExtentSparse')),
            ('--subformat', ('--subformat', 'twoGbMaxExtentSparse')),
        )
        refusals = (
            # Refused by instar's own validation of the -o value.
            ('-o subformat', ('-o', 'subformat=bogus'), 1),
            # Refused by the argument parser before instar's validation runs,
            # which is why the exit code differs.
            ('--subformat', ('--subformat', 'bogus'), 2),
        )
        with tempfile.TemporaryDirectory() as workdir:
            source = Path(workdir) / 'in.raw'
            self.run_instar_create('-q', '-f', 'raw', source, '1M')
            answers = {}
            for name, args in cases:
                with self.subTest(case=name):
                    stdout, stderr, rc = self._run_instar('measure', '-O', 'vmdk', *args, source)
                    self.assertEqual(0, rc, stderr)
                    self.assertIn('required size:', stdout)
                    answers[name] = stdout
            self.assertEqual(answers['-o subformat'], answers['--subformat'])
            for name, args, expected_rc in refusals:
                with self.subTest(case=f'{name} bogus'):
                    _, stderr, rc = self._run_instar('measure', '-O', 'vmdk', *args, source)
                    self.assertEqual(expected_rc, rc, stderr)
                    self.assertIn('bogus', stderr)
            self.assertEqual(['in.raw'], self.files_in(workdir))
