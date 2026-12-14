"""`convert -O vmdk --subformat twoGbMaxExtentSparse`, against qemu-img's own output.

Converting into a split sparse VMDK writes a descriptor and one extent file
per 2 GiB of virtual size, and unlike its flat sibling each extent is a VMDK
in its own right: a VMDK4 header, both grain directories, both copies of the
grain tables, and then the grains the input had data in, packed from the
first grain boundary past that metadata. The guest writes all of it; the host
writes the descriptor afterwards, last and only once every extent is
finalised.

Four oracles, in order of how much they can be trusted:

* `tests/golden/qemu-create-pins.json`, which for a split *sparse* convert
  records more than it can for a flat one: the descriptor with its random CID
  and its extent filenames masked, the extent names as a naming scheme, each
  extent's length, every extent's VMDK4 header, and -- the field a flat case
  leaves null -- where every grain went, as the two directories' entries and
  the two copies of the tables they address, folded into runs. So a pinned
  sparse case states the layout inside the extents and not only their
  lengths. It needs no qemu-img installed, so it cannot skip quietly, and it
  carries 80 versions where the host carries one.
* The host's own `qemu-img`, which gives the byte-for-byte comparison a pin
  cannot: the pin stores a reduction of the extents, not the extents.
* The source. Which grains a conversion allocates is decided by where the
  input has data, so the strongest statement about a grain table needs no
  other writer at all -- entry `k` is zero where the input's `k`th grain is
  zero and the next free offset where it is not.
* The geometry the extent's own header declares, which is checked against
  the arithmetic its capacity and grain imply before anything is read by it.
  This is what the suite exists for: an image whose directories agree with
  its own header, and whose header describes a geometry nothing else does,
  passes `qemu-img check`, passes `qemu-img compare`, and would pass every
  comparison this suite made against instar's own reader.

Three traps, all measured rather than reasoned about:

* **A descriptor is compared as normalised text, never as a file and never
  by its length.** qemu pads its convert descriptor up to a multiple of 512
  with NULs, but only when it wrote data, and formats the CID with `%x`
  rather than a fixed width, so one descriptor in sixteen is a byte shorter
  than the rest. `qemu_pins.normalise_descriptor` masks the CID and cuts at
  the terminator, and the comparison is of what it returns. The sibling
  flat suite asserts that instar's own descriptor file is exactly its text,
  which is the same host code path as this one's.
* **A comparison tool's exit code is checked for the code it means.** An
  exit code that says the tool could not read one of its inputs is not a
  parity failure, and reporting it as one discards the only evidence of
  what went wrong.
* **A grain's table entry is the one thing in the image that a reader can
  get right and a writer can still get wrong.** A table populated for holes
  as well as for data produces an image that reads back correctly and
  diverges from qemu only in bytes, so the entries are asserted per entry,
  against the source, and not only by file comparison.

The geometry arithmetic, the grain directory reader and the check of a
header against the geometry it implies are the create suite's, imported
rather than copied: a second copy of the same arithmetic beside it is a
second thing to drift, and the create suite's copy is the one the create
pins already hold it to.

Lengths are apparent lengths. What a filesystem does with a hole is a
property of the filesystem.
"""

import json
import os
import struct
import subprocess
import tempfile
from pathlib import Path

from helpers import qemu_pins
from helpers.vmdk_structure import KIND_SPARSE, parse_vmdk, read_descriptor
# The comparison exit codes and the conversion timeout are the sibling
# convert suite's, and the split size, the extent ceiling and the geometry
# are the create suites': every one of them belongs to more than this file,
# so none of them is written out a second time here.
from test_convert_vmdk_split_flat import COMPARE_DIFFERS, COMPARE_IDENTICAL, CONVERT_TIMEOUT
from test_create_vmdk_split_flat import CEILING_BYTES, EXTENT_BYTES, GIB, MAX_EXTENTS, SECTOR
from test_create_vmdk_split_sparse import (DEFAULT_GRAIN_SECTORS, DIRECTORY_ENTRY_LEN, EXPECTED_FLAGS,
                                           MIN_GRAIN_SIZE, NUM_GTES_PER_GT, _SplitSparseBase)

SPLIT_SPARSE = ('-O', 'vmdk', '--subformat', 'twoGbMaxExtentSparse')

# The pinned cases this file reproduces: one extent, two whole extents, and
# three whose last is a 1 GiB remainder. The flat cases pinned beside them
# belong to the flat writer's own suite.
PINNED_CASES = (
    'vmdk-convert-sparse-1G',
    'vmdk-convert-sparse-4G',
    'vmdk-convert-sparse-5G',
)
ONE_EXTENT_CASE = 'vmdk-convert-sparse-1G'
THREE_EXTENT_CASE = 'vmdk-convert-sparse-5G'

# The image is written under the stem the pinned cases were run under, so the
# extent names and the filenames inside the structure reduce to the `$STEM`
# naming scheme the pin records rather than to this file's own choice of
# name.
IMAGE_NAME = f'{qemu_pins.IMAGE_STEM}.vmdk'

# 2049 MiB plus one sector: a source whose second extent is 2049 sectors,
# which is neither a whole 2 GiB nor a whole grain. No pinned case covers
# it, so it is compared against the host's qemu-img directly.
REMAINDER_SOURCE_BYTES = 2049 * 1024 * 1024 + SECTOR
REMAINDER_SECTORS = (EXTENT_BYTES // SECTOR, 2049)
# Where that source holds data: two blocks inside the first extent, one
# inside the remainder, and the remainder's very last sector -- which is in
# the extent's final grain, a grain that reaches past the span and is
# allocated whole.
REMAINDER_LABEL = 'a 2049 MiB and a sector source'
REMAINDER_DATA = (
    (8 * 1024 * 1024, 64 * 1024),
    (24 * 1024 * 1024, 64 * 1024),
    (2 * GIB + 128 * 1024, SECTOR),
    (REMAINDER_SOURCE_BYTES - SECTOR, SECTOR),
)


class _SplitSparseConvertBase(_SplitSparseBase):
    """Running the conversion, reading back what it wrote, and comparing bytes.

    `_SplitSparseBase` is the create suite's, and what is taken from it is
    the part that reads an extent rather than the part that writes one:
    `geometry_of`, which holds a header to the geometry its capacity and
    grain imply, and the grain directory reader built on it.
    """

    def run_instar(self, *args, timeout=CONVERT_TIMEOUT):
        cmd = [str(self.get_instar_binary()), *[str(one) for one in args]]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.stdout, result.stderr, result.returncode

    def convert_split_sparse(self, source, output, *extra, timeout=CONVERT_TIMEOUT):
        """The conversion, asserted to have succeeded."""
        _, stderr, rc = self.run_instar('convert', *SPLIT_SPARSE, *extra, source, output, timeout=timeout)
        self.assertEqual(0, rc, f'converting {source} into a split-sparse VMDK failed: {stderr}')

    def convert_with_qemu_img(self, source, output, timeout=CONVERT_TIMEOUT):
        """The same conversion through the host qemu-img, as the comparison's other side."""
        cmd = ['qemu-img', 'convert', '-f', 'raw', '-O', 'vmdk', '-o', 'subformat=twoGbMaxExtentSparse',
               str(source), str(output)]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        self.assertEqual(0, result.returncode, f'qemu-img convert of {source} failed: {result.stderr}')

    def case_source(self, case_name, directory, name=qemu_pins.SOURCE_NAME):
        """Write a pinned case's source, and return it with its length.

        Written by the pin's own helper rather than by arithmetic here: the
        pinned result is a function of these bytes, so a source derived a
        second way is a comparison against a case that was never run.
        """
        source = Path(directory) / name
        qemu_pins.write_case_source(case_name, source)
        return source, qemu_pins.CASES_BY_NAME[case_name]['source_size']

    def sparse_source(self, directory, length, regions, name=qemu_pins.SOURCE_NAME):
        """A raw source of `length` zeros with `(offset, length)` runs of data in it."""
        source = Path(directory) / name
        with open(source, 'wb') as handle:
            handle.truncate(length)
            for offset, run in regions:
                handle.seek(offset)
                handle.write(bytes([qemu_pins.CONVERT_SOURCE_FILL]) * run)
        return source

    def newest_pinned_version(self):
        return max(qemu_pins.load_pin()['versions'], key=qemu_pins.version_key)

    def descriptor_text(self, descriptor):
        """The descriptor as text, through the shared reader."""
        text, embedded = read_descriptor(descriptor)
        self.assertFalse(embedded, f'{descriptor} carries an embedded descriptor, so it is not a split image')
        return text

    def pinned_reduction(self, case_name, version):
        """A pinned case's result, cut down to what reading a finished image can say.

        The return code and qemu's own `check` and `compare` verdicts on its
        own output are dropped: they are not a reading of the files, and
        what qemu-img says about instar's output is asserted by running it
        rather than by reading a pin.
        """
        want = qemu_pins.expected(case_name, version=version)
        self.assertEqual(0, want['rc'], f'{case_name} is pinned as a failure: {want["stderr"]}')
        return {field: want[field] for field in qemu_pins.SPLIT_REDUCTION_FIELDS}

    def assert_matches_the_pin(self, case_name, image, version):
        """instar's finished image reduces to the pinned reduction of qemu's."""
        differences = qemu_pins.result_diff(self.pinned_reduction(case_name, version),
                                            qemu_pins.split_image_reduction(image))
        self.assertEqual([], differences,
                         f'{case_name}: instar differs from qemu-img {version} '
                         f'(pinned != measured):\n' + '\n'.join(differences))

    def assert_same_bytes(self, mine, theirs, what):
        """`mine` holds what `theirs` holds, with the first difference named.

        An offset rather than a digest, so a failure says where the two
        parted: an extent whose grains are missing and an extent whose
        grains are one grain late are the same digest mismatch and very
        different bugs. A sparse extent is its metadata and its allocated
        grains, tens of megabytes at the largest pinned case, so both are
        read whole.
        """
        mine_bytes = Path(mine).read_bytes()
        their_bytes = Path(theirs).read_bytes()
        self.assertEqual(len(their_bytes), len(mine_bytes), f'{what}: {mine} is not as long as {theirs}')
        if mine_bytes == their_bytes:
            return
        for index, (ours, other) in enumerate(zip(mine_bytes, their_bytes)):
            if ours != other:
                self.fail(f'{what}: {mine} and {theirs} first differ at byte {index}')

    def grain_size_bytes(self, geometry):
        return geometry.grain_size_sectors * SECTOR

    def assert_header_states_the_entries_per_table(self, path):
        """The header's own entries-per-table is the one the geometry was derived from.

        `geometry_of` holds the header to the two directory offsets and the
        overhead the geometry implies, and all three are a function of how
        many entries a grain table holds. A header declaring some other
        number describes tables of a length nothing in the image agrees
        with, and the directory offsets alone cannot say so.
        """
        with open(path, 'rb') as handle:
            handle.seek(qemu_pins.VMDK4_GTE_PER_GT_OFFSET)
            raw = handle.read(DIRECTORY_ENTRY_LEN)
        self.assertEqual(DIRECTORY_ENTRY_LEN, len(raw), f'{path}: the header has no entries-per-table field')
        self.assertEqual(NUM_GTES_PER_GT, struct.unpack('<I', raw)[0],
                         f'{path}: the header declares grain tables of a length the geometry does not')

    def grain_table_entries(self, path, offset_sectors, geometry):
        """Every grain table entry of the copy whose directory is at `offset_sectors`.

        Read through that copy's own directory rather than from the offsets
        the geometry implies, so an image whose directory points somewhere
        else is read where it points and the entries found there are the
        ones compared. `assert_directory_addresses_its_tables` is what says
        the directory itself is right.
        """
        directory = self.directory_entries(path, offset_sectors, geometry)
        entries = []
        with open(path, 'rb') as handle:
            for table in range(geometry.grain_table_count):
                handle.seek(directory[table] * SECTOR)
                raw = handle.read(NUM_GTES_PER_GT * DIRECTORY_ENTRY_LEN)
                self.assertEqual(NUM_GTES_PER_GT * DIRECTORY_ENTRY_LEN, len(raw),
                                 f'{path}: grain table {table} at sector {directory[table]} is not all there')
                entries.extend(struct.unpack(f'<{NUM_GTES_PER_GT}I', raw))
        return entries

    def source_grains_with_data(self, source, offset, span, grain):
        """Whether each grain of the span at `offset` holds a byte the input set.

        The whole of what a sparse conversion decides, read from the input
        rather than from the pin or from the writer's own tables, so the
        claim rests on neither. A grain reaching past the end of the source
        is short rather than absent: the conversion's output declares the
        source rounded up to a sector, and there is nothing past it.
        """
        allocated = []
        with open(source, 'rb') as handle:
            for index in range(-(-span // grain)):
                handle.seek(offset + index * grain)
                allocated.append(any(handle.read(min(grain, span - index * grain))))
        return allocated

    def assert_tables_hold_the_source_grains(self, path, geometry, source, offset, what):
        """Both copies place exactly the grains the input has data in, packed in order.

        Four statements, which together are the whole of what an extent's
        tables say: an unallocated grain's entry is zero in both copies, the
        two copies are identical entry for entry, the allocated grains run
        from the first grain boundary past the metadata in input order with
        no gaps, and the entries past the extent's own grain count -- the
        padding of its last table -- are zero. Returns how many grains were
        allocated, which is what the extent's length is then checked
        against.
        """
        grain = self.grain_size_bytes(geometry)
        allocated = self.source_grains_with_data(source, offset, geometry.capacity_sectors * SECTOR, grain)
        self.assertEqual(geometry.grain_count, len(allocated),
                         f'{what}: the extent spans a different number of grains from the source region '
                         f'its tables are being compared against')

        want, placed = [], 0
        for has_data in allocated:
            want.append(geometry.overhead_sectors + placed * geometry.grain_size_sectors if has_data else 0)
            placed += 1 if has_data else 0
        want += [0] * (geometry.grain_table_count * NUM_GTES_PER_GT - geometry.grain_count)

        primary = self.grain_table_entries(path, geometry.gd_offset_sectors, geometry)
        redundant = self.grain_table_entries(path, geometry.rgd_offset_sectors, geometry)
        self.assertEqual(primary, redundant,
                         f'{what}: the redundant grain tables are not the primary ones entry for entry')
        self.assertEqual(len(want), len(primary), f'{what}: the extent has the wrong number of table entries')
        for index, (wanted, got) in enumerate(zip(want, primary)):
            if wanted != got:
                self.fail(f'{what}: grain {index} is placed at sector {got} where the input puts it at '
                          f'{wanted} ({"data" if wanted else "a hole"} in the source)')
        return placed

    def assert_extent_ends_after_its_last_grain(self, path, geometry, allocated, what):
        """An extent's length is its metadata region and the grains it allocated, and no more."""
        self.assertEqual(geometry.overhead_sectors * SECTOR + allocated * self.grain_size_bytes(geometry),
                         os.path.getsize(path),
                         f'{what}: the extent is not its {geometry.overhead_sectors * SECTOR} bytes of '
                         f'metadata and {allocated} grains')

    def assert_the_geometry_is_the_header_it_wrote(self, descriptor):
        """Every extent's declared geometry is the one its capacity and grain imply.

        The check this suite exists for, and the one that has to come before
        anything is read through the arithmetic: an extent whose directories
        agree with its own header, and whose header states a geometry its
        capacity and grain do not, is an image `qemu-img check` passes,
        `qemu-img compare` reads correctly, and every comparison of instar
        against instar agrees with.

        Five things have to agree: the span the descriptor declares and the
        capacity the header declares, the two grain directory offsets and
        the overhead against the arithmetic, the entries-per-table the
        header states, and each directory's entries against the tables that
        follow it. Returns the geometry of each extent, in extent order.
        """
        geometries = []
        structure = parse_vmdk(descriptor)
        for extent, path in zip(structure.extents, self.extent_paths(descriptor)):
            with self.subTest(extent=path.name):
                self.assertEqual(KIND_SPARSE, extent.kind)
                self.assertEqual(EXPECTED_FLAGS, extent.header.flags,
                                 f'{path}: a reader is told to use the redundant directory by use_rgd')
                self.assertEqual(extent.sectors, extent.header.capacity_sectors,
                                 f'{path}: the extent holds a span the descriptor does not declare')
                geometry = self.geometry_of(extent)
                self.assert_header_states_the_entries_per_table(path)
                self.assert_directory_addresses_its_tables(path, 'redundant', geometry.rgd_offset_sectors,
                                                           geometry)
                self.assert_directory_addresses_its_tables(path, 'primary', geometry.gd_offset_sectors, geometry)
                geometries.append(geometry)
        return structure, geometries

    def assert_qemu_img_check_is_clean(self, descriptor, what):
        stdout, stderr, rc = self.run_qemu_img_check(descriptor, timeout=CONVERT_TIMEOUT)
        self.assertEqual(0, rc, f'{what}: qemu-img check failed: {stdout}{stderr}')
        self.assertIn('No errors were found on the image.', stdout, what)

    def assert_qemu_img_compare_is_identical(self, source, descriptor, what):
        """Reading the image back through qemu-img gives the source.

        An exit code that is neither "identical" nor "differs" says qemu-img
        could not read one of the two images. That is a broken comparison
        rather than a parity failure, and reporting it as one would throw
        away the only evidence of which image it could not read.
        """
        result = subprocess.run(['qemu-img', 'compare', '-f', 'raw', '-F', 'vmdk', str(source), str(descriptor)],
                                capture_output=True, text=True, timeout=CONVERT_TIMEOUT)
        self.assertIn(result.returncode, (COMPARE_IDENTICAL, COMPARE_DIFFERS),
                      f'{what}: qemu-img compare could not read an image (exit {result.returncode}): '
                      f'{result.stdout}{result.stderr}')
        self.assertEqual(COMPARE_IDENTICAL, result.returncode,
                         f'{what}: qemu-img compare reads something other than the source back: '
                         f'{result.stdout}{result.stderr}')


class TestConvertVmdkSplitSparsePins(_SplitSparseConvertBase):
    """instar's conversion against the committed record of what qemu-img writes.

    Nothing here runs qemu-img, so none of it can skip for want of one. What
    the pin cannot carry is the extent bytes themselves, which the next class
    covers; what it does carry for this subformat, and does not for the flat
    one, is every extent's header and every grain's placement.
    """

    def test_the_whole_reduced_result_matches_the_pin(self):
        """Every pinned case reproduces qemu's descriptor, extents, headers and grain placement.

        The comparison is the whole reduced result: the descriptor text with
        the CID and the extent filenames masked, the extent names as a naming
        scheme, each extent's length, each extent's VMDK4 header, and both
        directories' entries and both copies of the tables they address.
        The CID mask is what lets this pass at all -- qemu writes a random
        CID and instar a fixed one by design.

        The pin holds two answers for these cases, qemu 6.0.0 to 6.1.1 and
        6.2.0 onwards, which differ by a `ddb.toolsVersion` line qemu started
        writing in 6.2.0. instar writes the modern form, so the comparison is
        against the newest pinned build.

        The extent cutting is checked against the source's own length beside
        it, independently of the pin, so a change that moved both the pinned
        result and instar's consistently would still be caught.
        """
        version = self.newest_pinned_version()
        for case_name in PINNED_CASES:
            with self.subTest(case=case_name), tempfile.TemporaryDirectory() as workdir:
                source, source_size = self.case_source(case_name, workdir)
                descriptor = Path(workdir) / IMAGE_NAME
                self.convert_split_sparse(source, descriptor)
                self.assert_matches_the_pin(case_name, descriptor, version)

                declared = self.declared_extents(descriptor)
                self.assertEqual([KIND_SPARSE] * len(declared), [one['kind'] for one in declared])
                self.assertEqual(source_size, sum(one['sectors'] for one in declared) * SECTOR)
                self.assertEqual([EXTENT_BYTES // SECTOR] * (len(declared) - 1),
                                 [one['sectors'] for one in declared[:-1]],
                                 'every extent but the last spans the whole split size')

    def test_every_extent_ends_after_its_last_allocated_grain(self):
        """An extent's length is its metadata plus the grains it allocated, at every pinned case.

        Three statements of one length: the pin says what qemu's extent
        measured, the extent's own header says where its first grain starts,
        and its own tables say how many grains it allocated. A writer that
        left its extents at the 2 GiB they span, or that allocated a grain
        for a hole, would fail this without failing anything a reader of the
        image would notice.
        """
        for case_name in PINNED_CASES:
            with self.subTest(case=case_name), tempfile.TemporaryDirectory() as workdir:
                source, _ = self.case_source(case_name, workdir)
                descriptor = Path(workdir) / IMAGE_NAME
                self.convert_split_sparse(source, descriptor)

                _, geometries = self.assert_the_geometry_is_the_header_it_wrote(descriptor)
                offset = 0
                for geometry, path in zip(geometries, self.extent_paths(descriptor)):
                    with self.subTest(extent=path.name):
                        allocated = self.assert_tables_hold_the_source_grains(path, geometry, source, offset,
                                                                             f'{case_name}: {path.name}')
                        self.assert_extent_ends_after_its_last_grain(path, geometry, allocated,
                                                                     f'{case_name}: {path.name}')
                    offset += geometry.capacity_sectors * SECTOR

    def test_instar_reads_back_what_convert_wrote(self):
        """info reports the virtual size and subformat of the image, and names its extents.

        instar's own reader walks the descriptor and every extent's header,
        so this is the half of the round trip qemu-img cannot stand in for:
        an image qemu reads and instar does not is still one instar should
        not have written, which is the reasoning behind the extent ceiling.
        """
        with tempfile.TemporaryDirectory() as workdir:
            source, source_size = self.case_source(THREE_EXTENT_CASE, workdir)
            descriptor = Path(workdir) / IMAGE_NAME
            self.convert_split_sparse(source, descriptor)

            stdout, stderr, rc = self.run_instar_info(descriptor, output_format='json', timeout=120)
            self.assertEqual(0, rc, stderr)
            info = json.loads(stdout)
            self.assertEqual('vmdk', info['format'])
            self.assertEqual(source_size, info['virtual-size'])
            self.assertEqual('twoGbMaxExtentSparse', info['format-specific']['data']['create-type'])
            self.assertEqual([one['filename'] for one in self.declared_extents(descriptor)],
                             [Path(one['filename']).name
                              for one in info['format-specific']['data']['extents']])


class TestConvertVmdkSplitSparseAgainstQemuImg(_SplitSparseConvertBase):
    """instar's extents against extents the host's qemu-img wrote beside them.

    What the pin cannot carry: the extent files themselves, the permissions
    they are left with, whether qemu-img will read the result back, and the
    geometries no pinned case covers. One qemu-img version, whichever is
    installed, where the pin carries 80.
    """

    def setUp(self):
        super().setUp()
        self._require_qemu_img()

    def _convert_both(self, source, workdir):
        """One source, converted by both writers into directories of their own.

        The output name is the same on both sides on purpose: a descriptor
        quotes its extents by name, so two images built by the same command
        in different directories have identical descriptors while two built
        under different stems do not.
        """
        mine = Path(workdir) / 'mine'
        theirs = Path(workdir) / 'theirs'
        mine.mkdir()
        theirs.mkdir()
        self.convert_split_sparse(source, mine / IMAGE_NAME)
        self.convert_with_qemu_img(source, theirs / IMAGE_NAME)
        return mine / IMAGE_NAME, theirs / IMAGE_NAME

    def assert_identical_to_qemu_img(self, mine, theirs, what):
        """Every extent byte for byte, the descriptor as text, and the permissions of both."""
        mine_extents = self.extent_paths(mine)
        their_extents = self.extent_paths(theirs)
        self.assertEqual([one.name for one in their_extents], [one.name for one in mine_extents])
        for ours, other in zip(mine_extents, their_extents):
            self.assert_same_bytes(ours, other, f'{what}: {ours.name}')
        self.assertEqual(qemu_pins.normalise_descriptor(self.descriptor_text(theirs)),
                         qemu_pins.normalise_descriptor(self.descriptor_text(mine)),
                         f'{what}: the descriptor text differs from qemu-img')
        for ours, other in zip([mine] + mine_extents, [theirs] + their_extents):
            self.assertEqual(other.stat().st_mode & 0o777, ours.stat().st_mode & 0o777,
                             f'{what}: {ours.name} is not left at the permissions qemu-img leaves')

    def test_every_extent_is_byte_identical_to_qemu_imgs(self):
        """Every pinned case, extent by extent, byte for byte.

        The whole of a sparse extent, which is more than the pin compares:
        the header, both directories, both copies of the tables, the padding
        up to the first grain, and the grains themselves. The descriptor is
        compared as normalised text beside them, and the permissions of
        every file as well -- a conversion whose extents are right and whose
        descriptor is group-writable under a permissive umask is still not
        what qemu-img leaves behind.
        """
        for case_name in PINNED_CASES:
            with self.subTest(case=case_name), tempfile.TemporaryDirectory() as workdir:
                source, _ = self.case_source(case_name, workdir)
                mine, theirs = self._convert_both(source, workdir)
                self.assert_identical_to_qemu_img(mine, theirs, case_name)

    def test_qemu_img_reads_checks_and_compares_the_image(self):
        """qemu-img opens the three-extent image, finds no errors, and reads the source back out.

        The three questions a reader asks of a converted image: does it open
        and report the size and subformat it was asked for, does its own
        consistency check pass, and does reading it give back what was
        converted. The last is `qemu-img compare` against the source, which
        walks the descriptor, every extent's grain directory and every grain
        table itself rather than trusting instar's own reader.
        """
        with tempfile.TemporaryDirectory() as workdir:
            source, source_size = self.case_source(THREE_EXTENT_CASE, workdir)
            descriptor = Path(workdir) / IMAGE_NAME
            self.convert_split_sparse(source, descriptor)

            stdout, stderr, rc = self.run_qemu_img_info(descriptor, timeout=120)
            self.assertEqual(0, rc, stderr)
            self.assertIn('file format: vmdk', stdout)
            self.assertIn(str(source_size), stdout)
            self.assertIn('twoGbMaxExtentSparse', stdout)
            self.assertIn(f'cluster_size: {DEFAULT_GRAIN_SECTORS * SECTOR}', stdout)

            self.assert_qemu_img_check_is_clean(descriptor, THREE_EXTENT_CASE)
            self.assert_qemu_img_compare_is_identical(source, descriptor, THREE_EXTENT_CASE)

    def test_a_remainder_extent_that_is_not_a_whole_number_of_grains_matches_qemu_img(self):
        """2049 MiB and a sector: a last extent of 2049 sectors, which no pin covers.

        Every pinned case's last extent is a whole number of grains, so the
        rounding the geometry raises -- what happens to an extent that ends
        part way through a grain -- has no pinned answer. qemu declares the
        raw remainder in sectors and rounds only the overhead up to a grain
        boundary, and a grain the span ends inside of is allocated whole:
        the source's last sector is in the extent's seventeenth grain, and
        allocating it costs a whole grain past the end of the span.

        Both writers run on the same source, so the comparison is against
        the host's qemu-img rather than against the arithmetic alone; the
        arithmetic is asserted as well, because an agreement between two
        writers says nothing about which of the two is right about where
        the data is.
        """
        with tempfile.TemporaryDirectory() as workdir:
            source = self.sparse_source(workdir, REMAINDER_SOURCE_BYTES, REMAINDER_DATA)
            mine, theirs = self._convert_both(source, workdir)
            self.assert_identical_to_qemu_img(mine, theirs, REMAINDER_LABEL)

            structure, geometries = self.assert_the_geometry_is_the_header_it_wrote(mine)
            self.assertEqual(list(REMAINDER_SECTORS), [extent.sectors for extent in structure.extents])
            self.assertEqual(list(REMAINDER_SECTORS), [geometry.capacity_sectors for geometry in geometries])
            offset = 0
            for geometry, path in zip(geometries, self.extent_paths(mine)):
                with self.subTest(extent=path.name):
                    allocated = self.assert_tables_hold_the_source_grains(path, geometry, source, offset,
                                                                         path.name)
                    self.assert_extent_ends_after_its_last_grain(path, geometry, allocated, path.name)
                offset += geometry.capacity_sectors * SECTOR
            self.assertEqual(DEFAULT_GRAIN_SECTORS, geometries[-1].overhead_sectors,
                             'the remainder extent reserves more than the one grain its metadata fits in')
            self.assert_qemu_img_check_is_clean(mine, REMAINDER_LABEL)
            self.assert_qemu_img_compare_is_identical(source, mine, REMAINDER_LABEL)


class TestConvertVmdkSplitSparseOptions(_SplitSparseConvertBase):
    """The two options that change how the extents are written rather than what they hold.

    The output device's sector size and the grain are instar's own: qemu-img
    has no grain option for VMDK at any subformat, so a sub-default grain has
    no oracle at all and what qemu-img contributes there is only that it
    reads what instar wrote. The correctness statement for it is the
    geometry and the arithmetic, which are asserted before qemu-img is run.

    One extent's worth of source for both, because a device sector of 512
    bytes is 128 writes where the default is one and the cost is in the
    writes rather than in the bytes.
    """

    def setUp(self):
        super().setUp()
        self._require_qemu_img()

    def test_a_512_byte_device_sector_writes_the_image_the_default_sector_writes(self):
        """`--sector-size 512` changes nothing about the image, only how it is written.

        The output device's sectors are the unit every byte of an extent is
        written in, and the metadata region and the grains are laid out in
        VMDK sectors and grains that have nothing to do with them. So the
        whole reduced result is the pinned one -- the same descriptor, the
        same extent length, the same header and the same grain placement --
        and the comparison is against the pin rather than against a second
        instar run, which would say only that instar agrees with itself.
        """
        with tempfile.TemporaryDirectory() as workdir:
            source, _ = self.case_source(ONE_EXTENT_CASE, workdir)
            descriptor = Path(workdir) / IMAGE_NAME
            self.convert_split_sparse(source, descriptor, '--sector-size', str(SECTOR))
            self.assert_matches_the_pin(ONE_EXTENT_CASE, descriptor, self.newest_pinned_version())
            self.assert_qemu_img_check_is_clean(descriptor, 'a 512-byte device sector')
            self.assert_qemu_img_compare_is_identical(source, descriptor, 'a 512-byte device sector')

    def test_a_grain_below_the_default_is_accepted_and_holds_the_same_grains(self):
        """A 4 KiB grain is instar's own option, and the image is still one qemu-img reads.

        qemu-img exposes no grain option for VMDK at any subformat, so there
        is no pinned case and no qemu-written image to compare against: a
        sub-default grain is an extension rather than a divergence. What can
        be asserted is everything the geometry decides -- the header against
        the capacity and grain it declares, both directories against the
        tables that follow them, every table entry against the grains the
        input has data in, and the extent's length against its metadata and
        the grains it allocated -- and then that qemu-img reports the grain
        as the cluster size, finds no errors, and reads the source back.

        Sixteen times as many grains as the default, so sixteen times as
        many table entries: the same 24 MiB of data that allocates 384
        grains at the default allocates 6144 here, and the metadata region
        grows from five default device sectors to sixty-four grains.
        """
        with tempfile.TemporaryDirectory() as workdir:
            source, _ = self.case_source(ONE_EXTENT_CASE, workdir)
            descriptor = Path(workdir) / IMAGE_NAME
            self.convert_split_sparse(source, descriptor, '--grain-size', str(MIN_GRAIN_SIZE))

            _, geometries = self.assert_the_geometry_is_the_header_it_wrote(descriptor)
            self.assertEqual(1, len(geometries))
            geometry = geometries[0]
            self.assertEqual(MIN_GRAIN_SIZE // SECTOR, geometry.grain_size_sectors)
            path = self.extent_paths(descriptor)[0]
            allocated = self.assert_tables_hold_the_source_grains(path, geometry, source, 0, path.name)
            self.assert_extent_ends_after_its_last_grain(path, geometry, allocated, path.name)

            stdout, stderr, rc = self.run_qemu_img_info(descriptor, timeout=120)
            self.assertEqual(0, rc, stderr)
            self.assertIn(f'cluster_size: {MIN_GRAIN_SIZE}', stdout)
            self.assert_qemu_img_check_is_clean(descriptor, 'a 4 KiB grain')
            self.assert_qemu_img_compare_is_identical(source, descriptor, 'a 4 KiB grain')


class TestConvertVmdkSplitSparseRefusals(_SplitSparseConvertBase):
    """What this subformat declines, and that each declines without leaving a file.

    Both refusals are shared with the flat subformat and are asserted there
    too, because the two reach the shared code by their own paths: this one
    derives a geometry per extent and runs a guest writer the flat one does
    not, and a refusal that arrived after those had run would be a refusal
    with files already on disk.
    """

    # A refusal happens before anything is read, so these need no data in
    # their source; a megabyte of zeros is enough to be an image at all.
    TINY = 1024 * 1024

    def test_one_byte_past_the_ceiling_is_refused_and_writes_nothing(self):
        """128 GiB + 1 needs 65 extents, so it is refused before anything is opened.

        The message names the limit, the count that reached it and the
        output's virtual size -- which is the input rounded up to a sector,
        because that is the size the image would declare and the figure the
        cutting was done on. It also says the limit is instar's own rather
        than qemu's: qemu-img writes a split image of any size it can
        express. instar's ceiling exists because the guest's extent table is
        a fixed array, and output instar cannot read back is not worth
        writing.
        """
        with tempfile.TemporaryDirectory() as workdir:
            source = self.sparse_source(workdir, CEILING_BYTES + 1, ())
            virtual_size = -(-(CEILING_BYTES + 1) // SECTOR) * SECTOR
            _, stderr, rc = self.run_instar('convert', *SPLIT_SPARSE, source, Path(workdir) / IMAGE_NAME)
            self.assertEqual(1, rc, stderr)
            self.assertIn('65 extents', stderr)
            self.assertIn(str(MAX_EXTENTS), stderr)
            self.assertIn(str(virtual_size), stderr)
            self.assertIn("not qemu's", stderr)
            self.assert_refusal_promises_nothing(stderr)
            self.assertEqual([qemu_pins.SOURCE_NAME], self.files_in(workdir),
                             'neither descriptor nor extent is left behind')

    def test_compression_is_refused_with_the_split_subformat(self):
        """`-c` is refused, because a compressed VMDK is a different layout.

        Compression packs grains at 512-byte granularity and writes them
        where the compressed data ends rather than at a grain boundary,
        which is not the layout this writer places grains in. The two are
        different images rather than one image with an option set, so the
        combination is refused rather than quietly producing either.
        """
        with tempfile.TemporaryDirectory() as workdir:
            source = self.sparse_source(workdir, self.TINY, ())
            _, stderr, rc = self.run_instar('convert', '-c', *SPLIT_SPARSE, source,
                                            Path(workdir) / IMAGE_NAME)
            self.assertEqual(1, rc, stderr)
            self.assertIn('twoGbMaxExtentSparse', stderr)
            self.assertIn('compression', stderr)
            self.assert_refusal_promises_nothing(stderr)
            self.assertEqual([qemu_pins.SOURCE_NAME], self.files_in(workdir))
