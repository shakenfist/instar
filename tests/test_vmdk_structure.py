"""Tests for the structural VMDK parser in helpers/vmdk_structure.py.

The parser is the oracle later tests use to judge instar's VMDK output, so
it is checked here against qemu-img, never against instar: an emitter must
not be the reference for the comparator that judges it. The extent split a
multi-extent subformat produces is computed in this file from the rule the
subformat names -- 2 GiB of virtual disk per extent, the last one holding
the remainder -- rather than transcribed from a run, so a misreading in the
parser shows up as a disagreement with that arithmetic.

The rest of the file checks that the comparison reports what it should
(nothing for two runs of one command, the named field and extent index
otherwise), and that malformed images raise `VmdkParseError` rather than an
incidental `OSError`, `struct.error` or `UnicodeDecodeError`, because the
differential fuzzer feeds the parser output that may be wrong.
"""

import os
import shutil
import struct
import tempfile
from pathlib import Path
from unittest import mock

from base import InstarTestBase
from helpers import vmdk_structure
from helpers.vmdk_structure import (
    QEMU_MAX_DESCRIPTOR_BYTES,
    SECTOR_SIZE,
    VMDK3_MAGIC,
    VMDK4_MAGIC,
    VmdkParseError,
    check_consistency,
    describe_flags,
    descriptor_extents,
    parse_vmdk,
    structural_diff,
    summarise,
)

KiB = 1024
MiB = 1024 * KiB
GiB = 1024 * MiB

# What `twoGbMaxExtent*` means: each extent carries 2 GiB of the virtual
# disk, and the last one carries what is left.
EXTENT_SECTORS = 2 * GiB // SECTOR_SIZE

# qemu's VMDK4 grain size, in sectors (block/vmdk.c, `vmdk_create_extent`).
GRAIN_SECTORS = 128

# The descriptor a sparse file reserves for itself: one sector in, twenty
# sectors long.
DESCRIPTOR_OFFSET_SECTORS = 1
DESCRIPTOR_SECTORS = 20


def extent_split(size: int) -> list:
    """The per-extent sector counts a 2 GiB-per-extent split gives `size`."""
    sectors = size // SECTOR_SIZE
    counts = [EXTENT_SECTORS] * (sectors // EXTENT_SECTORS)
    if sectors % EXTENT_SECTORS:
        counts.append(sectors % EXTENT_SECTORS)
    return counts


class _VmdkTestCase(InstarTestBase):
    """Shared scratch directory and qemu-img wrapper."""

    def setUp(self):
        super().setUp()
        self._require_qemu_img()
        self.skip_unless_qemu_supports('vmdk')
        self.workdir = Path(tempfile.mkdtemp(prefix='instar-vmdk-structure-'))
        self.addCleanup(shutil.rmtree, self.workdir, ignore_errors=True)

    def qemu_create(self, subformat, size, directory=None, name='image.vmdk'):
        """Create `name` with `qemu-img create -f vmdk`, and return its path.

        `directory` is made if it is given, so that two images can be
        created under the same name and compared without their extent
        filenames differing for that reason alone.
        """
        parent = self.workdir if directory is None else self.workdir / directory
        parent.mkdir(parents=True, exist_ok=True)
        path = parent / name
        self._run_tool(['qemu-img', 'create', '-q', '-f', 'vmdk', '-o', f'subformat={subformat}',
                        str(path), str(size)], parent)
        return path


class TestVmdkStructureQemuImages(_VmdkTestCase):
    """The parse of a qemu-written image matches what the subformat means."""

    def assert_sparse_header(self, extent):
        """A freshly created sparse extent's header, as qemu writes one."""
        header = extent.header
        self.assertIsNotNone(header, f'extent {extent.index} has no VMDK4 header')
        self.assertEqual(1, header.version)
        self.assertEqual(extent.sectors, header.capacity_sectors)
        self.assertEqual(GRAIN_SECTORS, header.grain_size_sectors)
        self.assertEqual(DESCRIPTOR_OFFSET_SECTORS, header.descriptor_offset_sectors)
        self.assertEqual(DESCRIPTOR_SECTORS, header.descriptor_size_sectors)
        # Both directories are written, the redundant one first, and an
        # empty image is exactly its own overhead long.
        self.assertLess(0, header.rgd_offset_sectors)
        self.assertLess(header.rgd_offset_sectors, header.gd_offset_sectors)
        self.assertEqual(extent.file_length, header.overhead_sectors * SECTOR_SIZE)

    def test_monolithic_sparse(self):
        structure = parse_vmdk(self.qemu_create('monolithicSparse', 64 * MiB))

        self.assertTrue(structure.descriptor_embedded)
        self.assertEqual('monolithicSparse', structure.create_type)
        self.assertEqual('1', structure.version)
        self.assertTrue(structure.has_cid)
        self.assertEqual('ffffffff', structure.parent_cid)
        self.assertEqual(1, structure.extent_count)
        self.assertEqual(64 * MiB // SECTOR_SIZE, structure.total_sectors)

        extent = structure.extents[0]
        self.assertEqual(('RW', 'SPARSE', 'image.vmdk'), (extent.access, extent.kind, extent.filename))
        self.assertIsNone(extent.flat_offset_sectors)
        self.assert_sparse_header(extent)

    def test_monolithic_flat(self):
        structure = parse_vmdk(self.qemu_create('monolithicFlat', 64 * MiB))

        self.assertFalse(structure.descriptor_embedded)
        self.assertEqual('monolithicFlat', structure.create_type)
        self.assertEqual(1, structure.extent_count)

        extent = structure.extents[0]
        self.assertEqual(('RW', 'FLAT', 'image-flat.vmdk'), (extent.access, extent.kind, extent.filename))
        self.assertEqual(0, extent.flat_offset_sectors)
        self.assertEqual(64 * MiB, extent.file_length)
        self.assertIsNone(extent.header)

    def test_two_gb_max_extent_sparse(self):
        structure = parse_vmdk(self.qemu_create('twoGbMaxExtentSparse', 5 * GiB))

        self.assertFalse(structure.descriptor_embedded)
        self.assertEqual('twoGbMaxExtentSparse', structure.create_type)
        self.assertEqual(extent_split(5 * GiB), [e.sectors for e in structure.extents])
        self.assertEqual(['image-s001.vmdk', 'image-s002.vmdk', 'image-s003.vmdk'],
                         [e.filename for e in structure.extents])
        self.assertEqual(5 * GiB // SECTOR_SIZE, structure.total_sectors)
        for extent in structure.extents:
            with self.subTest(extent=extent.index):
                self.assertEqual('SPARSE', extent.kind)
                self.assertIsNone(extent.flat_offset_sectors)
                self.assert_sparse_header(extent)

    def test_two_gb_max_extent_flat(self):
        structure = parse_vmdk(self.qemu_create('twoGbMaxExtentFlat', 5 * GiB))

        self.assertFalse(structure.descriptor_embedded)
        self.assertEqual('twoGbMaxExtentFlat', structure.create_type)
        self.assertEqual(extent_split(5 * GiB), [e.sectors for e in structure.extents])
        self.assertEqual(['image-f001.vmdk', 'image-f002.vmdk', 'image-f003.vmdk'],
                         [e.filename for e in structure.extents])
        for extent in structure.extents:
            with self.subTest(extent=extent.index):
                self.assertEqual('FLAT', extent.kind)
                self.assertEqual(0, extent.flat_offset_sectors)
                self.assertEqual(extent.sectors * SECTOR_SIZE, extent.file_length)
                self.assertIsNone(extent.header)


class TestVmdkStructuralDiff(_VmdkTestCase):
    """What the comparison says about two images."""

    def test_same_command_twice_is_no_difference(self):
        first = self.qemu_create('twoGbMaxExtentSparse', 5 * GiB, directory='a')
        second = self.qemu_create('twoGbMaxExtentSparse', 5 * GiB, directory='b')

        # Only the CID differs between the two, and the parse keeps its
        # presence and not its value.
        self.assertEqual([], structural_diff(parse_vmdk(first), parse_vmdk(second)))

    def test_summary_compares_equal_to_the_structure(self):
        structure = parse_vmdk(self.qemu_create('twoGbMaxExtentSparse', 5 * GiB))

        self.assertEqual([], structural_diff(structure, summarise(structure)))

    def test_sparse_and_flat_differ_by_create_type(self):
        sparse = self.qemu_create('monolithicSparse', 64 * MiB, directory='a')
        flat = self.qemu_create('monolithicFlat', 64 * MiB, directory='b')

        differences = structural_diff(parse_vmdk(sparse), parse_vmdk(flat))
        self.assertIn("create_type: 'monolithicSparse' != 'monolithicFlat'", differences)

    def test_a_changed_extent_is_named_by_index(self):
        first = self.qemu_create('twoGbMaxExtentSparse', 5 * GiB, directory='a')
        second = self.qemu_create('twoGbMaxExtentSparse', 5 * GiB, directory='b')
        text = second.read_text(encoding='utf-8')
        second.write_text(text.replace('RW 2097152 SPARSE', 'RW 2097151 SPARSE'), encoding='utf-8')

        differences = structural_diff(parse_vmdk(first), parse_vmdk(second))
        self.assertEqual(['extent 2 sectors: 2097152 != 2097151',
                          'total_sectors: 10485760 != 10485759'], differences)


class TestVmdkStructureMalformed(_VmdkTestCase):
    """Malformed images raise VmdkParseError and nothing else."""

    def truncated(self, source, length):
        """A copy of `source` cut to `length` bytes."""
        path = self.workdir / f'truncated-{length}.vmdk'
        shutil.copyfile(source, path)
        os.truncate(path, length)
        return path

    def test_truncated_file(self):
        image = self.qemu_create('monolithicSparse', 64 * MiB)
        # Shorter than the magic, inside the magic, inside the VMDK4
        # header, and past the header but short of the grain directory the
        # header points at.
        for length in (0, 3, 40, 2 * KiB):
            with self.subTest(length=length):
                self.assertRaises(VmdkParseError, parse_vmdk, self.truncated(image, length))

    def test_bad_magic(self):
        embedded = self.qemu_create('monolithicSparse', 64 * MiB, directory='a')
        multi = self.qemu_create('twoGbMaxExtentSparse', 5 * GiB, directory='b')
        extent = multi.parent / 'image-s002.vmdk'
        for path in (embedded, extent):
            with open(path, 'r+b') as handle:
                handle.write(b'XXXX')
        self.assertNotEqual(VMDK4_MAGIC, embedded.read_bytes()[:4])

        # The image that is its own extent, and the second extent of one
        # whose descriptor is a file of its own.
        self.assertRaises(VmdkParseError, parse_vmdk, embedded)
        self.assertRaises(VmdkParseError, parse_vmdk, multi)

    def test_missing_extent(self):
        image = self.qemu_create('twoGbMaxExtentSparse', 5 * GiB)
        os.unlink(image.parent / 'image-s003.vmdk')

        self.assertRaises(VmdkParseError, parse_vmdk, image)

    def test_descriptor_without_extents(self):
        image = self.qemu_create('twoGbMaxExtentSparse', 5 * GiB)
        text = image.read_text(encoding='utf-8')
        stripped = '\n'.join(line for line in text.splitlines() if not line.startswith('RW '))
        image.write_text(stripped + '\n', encoding='utf-8')

        self.assertRaises(VmdkParseError, parse_vmdk, image)


class TestVmdkStructureHostileDescriptor(_VmdkTestCase):
    """An extent line names a file this image does not own."""

    def rewritten(self, image, filename):
        """A copy of a flat image whose single extent line names `filename`."""
        source = self.qemu_create('monolithicFlat', 64 * MiB, directory=image, name='image.vmdk')
        text = source.read_text(encoding='utf-8')
        lines = [f'RW 131072 FLAT "{filename}" 0' if line.startswith('RW ') else line
                 for line in text.splitlines()]
        source.write_text('\n'.join(lines) + '\n', encoding='utf-8')
        return source

    def test_absolute_extent_path(self):
        image = self.rewritten('one', '/dev/zero')

        with self.assertRaises(VmdkParseError) as caught:
            parse_vmdk(image)
        # The reason, not just a refusal: without the absolute-path rule the
        # containment rule refuses this too, and an assertion that cannot
        # tell them apart cannot tell whether the first rule is still there.
        self.assertIn('absolute extent path', str(caught.exception))

    def test_extent_path_climbing_out(self):
        # A real file, so that without the containment rule the parse
        # succeeds rather than failing for want of something to open.
        target = self.workdir / 'target.raw'
        target.write_bytes(b'\0' * SECTOR_SIZE)
        image = self.rewritten('two', '../target.raw')

        with self.assertRaises(VmdkParseError) as caught:
            parse_vmdk(image)
        self.assertIn('resolves outside', str(caught.exception))

    def test_extent_symlink_pointing_away(self):
        outside = self.workdir / 'away.raw'
        outside.write_bytes(b'\0' * SECTOR_SIZE)
        image = self.rewritten('three', 'extent.vmdk')
        os.symlink(outside, image.parent / 'extent.vmdk')

        # The name stays inside the directory; what it resolves to does not.
        with self.assertRaises(VmdkParseError, msg='a symlink out of the directory was followed'):
            parse_vmdk(image)

    def test_extent_fifo_does_not_block(self):
        image = self.rewritten('four', 'extent.vmdk')
        os.mkfifo(image.parent / 'extent.vmdk')

        # With no writer, a blocking open of this never returns. The test
        # hanging rather than failing is itself the regression.
        with self.assertRaises(VmdkParseError) as caught:
            parse_vmdk(image)
        self.assertIn('not a regular file', str(caught.exception))


class TestDescriptorExtentLines(InstarTestBase):
    """descriptor_extents reads every extent line, or refuses."""

    HEAD = 'version=1\nCID=fffffffe\nparentCID=ffffffff\ncreateType="twoGbMaxExtentFlat"\n'

    def test_non_extent_lines_are_passed_over(self):
        text = self.HEAD + '\n# Extent description\nRW 4194304 FLAT "a-f001.vmdk" 0\n\nddb.adapterType = "ide"\n'

        extents = descriptor_extents(text)

        self.assertEqual(1, len(extents))
        self.assertEqual('a-f001.vmdk', extents[0]['filename'])

    def test_a_malformed_extent_line_is_refused(self):
        # One good line and one that opens like an extent and is not: the
        # count alone would read as a one-extent image.
        text = self.HEAD + 'RW 4194304 FLAT "a-f001.vmdk" 0\nRW 4194304 FLAT "a-f002.vmdk\n'

        with self.assertRaises(VmdkParseError) as caught:
            descriptor_extents(text)
        self.assertIn('malformed extent line', str(caught.exception))

    def test_non_rw_access_modes_are_read(self):
        text = self.HEAD + 'RDONLY 2048 FLAT "a-f001.vmdk" 0\nNOACCESS 4096 ZERO\n'

        extents = descriptor_extents(text)

        self.assertEqual(['RDONLY', 'NOACCESS'], [extent['access'] for extent in extents])
        self.assertEqual([2048, 4096], [extent['sectors'] for extent in extents])


class TestVmdkStructureRefusals(InstarTestBase):
    """The refusals that no qemu build produces, so nothing else reaches."""

    def setUp(self):
        super().setUp()
        self.workdir = Path(tempfile.mkdtemp(prefix='instar-vmdk-refusals-'))
        self.addCleanup(shutil.rmtree, self.workdir, ignore_errors=True)

    def sparse_header(self, name, *, grain_size=128, descriptor_sectors=20, length=64 * KiB):
        """A file with a hand-built VMDK4 header and nothing else in it."""
        header = bytearray(length)
        header[0:4] = VMDK4_MAGIC
        struct.pack_into('<II', header, 4, 1, 0)
        struct.pack_into('<QQ', header, 12, 131072, grain_size)
        struct.pack_into('<QQ', header, 28, 1, descriptor_sectors)
        path = self.workdir / name
        path.write_bytes(bytes(header))
        return path

    def test_vmdk3_is_refused(self):
        path = self.workdir / 'cowd.vmdk'
        path.write_bytes(VMDK3_MAGIC + bytes(4096))

        with self.assertRaises(VmdkParseError) as caught:
            parse_vmdk(path)
        self.assertIn('VMDK3', str(caught.exception))

    def test_oversized_standalone_descriptor_is_refused(self):
        path = self.workdir / 'huge.vmdk'
        path.write_bytes(b'createType="monolithicFlat"\n'.ljust(QEMU_MAX_DESCRIPTOR_BYTES + 1, b'#'))

        with self.assertRaises(VmdkParseError) as caught:
            parse_vmdk(path)
        self.assertIn('maximum for a descriptor file', str(caught.exception))

    def test_embedded_descriptor_larger_than_the_maximum_is_refused(self):
        # The sector count is the file's own, so without a cap this reads
        # as much of the image as the header asks for and decodes it.
        sectors = (QEMU_MAX_DESCRIPTOR_BYTES // SECTOR_SIZE) + 1
        path = self.sparse_header('oversized.vmdk', descriptor_sectors=sectors, length=4 * MiB)

        with self.assertRaises(VmdkParseError) as caught:
            parse_vmdk(path)
        self.assertIn('past the', str(caught.exception))

    def test_embedded_descriptor_of_no_size_is_refused(self):
        path = self.sparse_header('empty-descriptor.vmdk', descriptor_sectors=0)

        with self.assertRaises(VmdkParseError) as caught:
            parse_vmdk(path)
        self.assertIn('reserves no descriptor', str(caught.exception))

    def test_zero_grain_size_is_refused(self):
        path = self.sparse_header('no-grain.vmdk', grain_size=0)

        with self.assertRaises(VmdkParseError) as caught:
            parse_vmdk(path)
        self.assertIn('grain size of zero', str(caught.exception))

    def test_describe_flags_names_the_bits_it_knows(self):
        self.assertEqual('none', describe_flags(0))
        self.assertIn('compressed', describe_flags(1 << 16))
        # An unknown bit is reported rather than dropped.
        self.assertIn('0x80000000', describe_flags(1 << 31))

    def test_structural_diff_refuses_something_that_is_neither(self):
        with self.assertRaises(TypeError):
            structural_diff({'extents': []}, 'not a structure')


class TestVmdkHeaderDiff(_VmdkTestCase):
    """A sparse header present on one side and absent on the other."""

    def test_header_present_on_one_side_only(self):
        sparse = summarise(parse_vmdk(self.qemu_create('monolithicSparse', 64 * MiB, directory='s')))
        flat = summarise(parse_vmdk(self.qemu_create('monolithicFlat', 64 * MiB, directory='f')))

        differences = structural_diff(sparse, flat)

        self.assertTrue(any('header' in message for message in differences), differences)

    def test_one_header_field_differs(self):
        image = self.qemu_create('monolithicSparse', 64 * MiB)
        one = summarise(parse_vmdk(image))
        other = summarise(parse_vmdk(image))
        other['extents'][0]['header']['grain_size_sectors'] = 999

        differences = structural_diff(one, other)

        self.assertEqual(1, len(differences), differences)
        self.assertIn('grain_size_sectors', differences[0])


class TestVmdkConsistency(_VmdkTestCase):
    """`check_consistency` reports what an image says about itself, and each rule has a test that fires it.

    Each inconsistent image is a qemu-written one with one thing changed
    afterwards, by editing the descriptor, truncating an extent or patching
    a header or directory word, so a test names the one rule it breaks and
    asserts that finding is the only one.
    """

    def extent(self, name):
        return self.workdir / name

    def edit_descriptor(self, descriptor, old, new):
        text = descriptor.read_text(encoding='utf-8')
        self.assertIn(old, text)
        descriptor.write_text(text.replace(old, new, 1), encoding='utf-8')

    def patch(self, path, offset, fmt, value):
        with open(path, 'r+b') as handle:
            handle.seek(offset)
            handle.write(struct.pack(fmt, value))

    def read(self, path, offset, fmt):
        with open(path, 'rb') as handle:
            handle.seek(offset)
            return struct.unpack(fmt, handle.read(struct.calcsize(fmt)))[0]

    def only_finding(self, descriptor, fragment):
        report = check_consistency(descriptor)
        self.assertEqual((), report.unchecked)
        self.assertEqual(1, len(report.findings), report.findings)
        self.assertIn(fragment, report.findings[0])
        return report

    def split_sparse(self):
        return self.qemu_create('twoGbMaxExtentSparse', 5 * GiB)

    def split_flat(self):
        return self.qemu_create('twoGbMaxExtentFlat', 5 * GiB)

    def test_images_qemu_wrote_are_consistent(self):
        for subformat, size in (('monolithicSparse', 64 * MiB), ('monolithicFlat', 64 * MiB),
                                ('twoGbMaxExtentSparse', 5 * GiB), ('twoGbMaxExtentFlat', 5 * GiB)):
            with self.subTest(subformat=subformat):
                report = check_consistency(self.qemu_create(subformat, size, directory=subformat))
                self.assertEqual(((), ()), (report.findings, report.unchecked))
                self.assertTrue(report.consistent)

    def test_the_vmware_split_sparse_fixture_is_consistent(self):
        # The rules are writer-agnostic: this 26-extent image has rgd at
        # sector 1, gd at 510 and overhead 1024, none of which qemu's
        # arithmetic would produce, and it must still report clean.
        image = self.get_image('osboxes-vmdk-split-sparse').path
        if not image.exists():
            self.skipTest(f'Test image not found: {image}')
        report = check_consistency(image)
        self.assertEqual(((), ()), (report.findings, report.unchecked))

    def test_a_descriptor_and_header_that_disagree_about_the_span(self):
        descriptor = self.split_sparse()
        self.edit_descriptor(descriptor, 'RW 2097152 SPARSE', 'RW 2097024 SPARSE')

        self.only_finding(descriptor, 'extent 2 capacity: the descriptor declares 2097024 sectors and the header '
                                      '2097152')

    def test_an_extent_that_declares_no_sectors(self):
        descriptor = self.split_sparse()
        self.edit_descriptor(descriptor, 'RW 4194304 SPARSE "image-s001.vmdk"', 'RW 0 SPARSE "image-s001.vmdk"')

        report = check_consistency(descriptor)

        # The header still says what it says, so the capacity rule fires too.
        self.assertEqual(2, len(report.findings), report.findings)
        self.assertIn('extent 0 declares 0 sectors', report.findings[0])

    def test_an_extent_kind_with_no_rules_is_unchecked_not_clean(self):
        descriptor = self.split_sparse()
        self.edit_descriptor(descriptor, 'RW 4194304 SPARSE "image-s001.vmdk"',
                             'RW 4194304 VMFS "image-s001.vmdk"')

        report = check_consistency(descriptor)

        self.assertEqual((), report.findings)
        self.assertEqual(1, len(report.unchecked), report.unchecked)
        self.assertIn('extent 0: a VMFS extent has no rules here', report.unchecked[0])

    def test_a_sparse_extent_with_no_filename(self):
        descriptor = self.split_sparse()
        self.edit_descriptor(descriptor, 'RW 4194304 SPARSE "image-s001.vmdk"', 'RW 4194304 SPARSE')

        self.only_finding(descriptor, 'extent 0 is a SPARSE extent with no filename')

    def test_a_flat_extent_with_no_start_offset(self):
        descriptor = self.split_flat()
        text = descriptor.read_text(encoding='utf-8')
        line = next(one for one in text.splitlines() if one.startswith('RW ') and ' FLAT ' in one)
        self.edit_descriptor(descriptor, line, line.rsplit(' ', 1)[0])

        self.only_finding(descriptor, 'extent 0 is a FLAT extent with no start offset')

    def test_entries_per_grain_table_other_than_512(self):
        descriptor = self.split_sparse()
        self.patch(self.extent('image-s001.vmdk'), 44, '<I', 256)

        self.only_finding(descriptor, 'extent 0 entries per grain table: the header states 256, not 512')

    def test_a_directory_entry_out_of_stride_in_either_copy(self):
        for which in ('primary', 'redundant'):
            with self.subTest(which=which):
                descriptor = self.qemu_create('twoGbMaxExtentSparse', 5 * GiB, directory=which)
                path = descriptor.parent / 'image-s001.vmdk'
                header = parse_vmdk(descriptor).extents[0].header
                sectors = header.gd_offset_sectors if which == 'primary' else header.rgd_offset_sectors
                entry = sectors * SECTOR_SIZE + 2 * 4
                self.patch(path, entry, '<I', self.read(path, entry, '<I') + 1)

                self.only_finding(descriptor, f'extent 0 {which} grain directory: entry 2 is sector')

    def test_a_directory_whose_first_entry_is_zero(self):
        descriptor = self.split_sparse()
        path = self.extent('image-s001.vmdk')
        self.patch(path, parse_vmdk(descriptor).extents[0].header.gd_offset_sectors * SECTOR_SIZE, '<I', 0)

        self.only_finding(descriptor, 'extent 0 primary grain directory: the first entry is 0')

    def test_a_last_grain_table_past_the_end_of_the_file(self):
        descriptor = self.split_sparse()
        header = parse_vmdk(descriptor).extents[0].header
        # Through the primary directory and short of the tables it addresses.
        os.truncate(self.extent('image-s001.vmdk'), (header.gd_offset_sectors + 1) * SECTOR_SIZE)

        self.only_finding(descriptor, 'extent 0 primary grain directory: the last grain table ends at byte')

    def test_a_directory_outside_the_file_is_a_finding(self):
        descriptor = self.split_sparse()
        os.truncate(self.extent('image-s001.vmdk'), 100 * SECTOR_SIZE)

        report = check_consistency(descriptor)
        self.assertEqual(1, len(report.findings), report.findings)
        self.assertIn('lies outside', report.findings[0])

    def test_a_directory_read_in_pieces_names_the_same_entry(self):
        descriptor = self.split_sparse()
        path = self.extent('image-s001.vmdk')
        header = parse_vmdk(descriptor).extents[0].header
        entry = header.gd_offset_sectors * SECTOR_SIZE + 40 * 4
        self.patch(path, entry, '<I', self.read(path, entry, '<I') + 1)

        with mock.patch.object(vmdk_structure, '_DIRECTORY_CHUNK_ENTRIES', 16):
            self.only_finding(descriptor, 'extent 0 primary grain directory: entry 40 is sector')

    def test_a_capacity_whose_directory_cannot_fit_in_the_file_is_a_finding(self):
        # The directory's length comes from the header's own capacity, so a
        # large one asks for far more than the file holds and is not read.
        descriptor = self.split_sparse()
        self.patch(self.extent('image-s001.vmdk'), 12, '<Q', 1 << 40)

        report = check_consistency(descriptor)
        outside = [one for one in report.findings if 'grain directory at offset' in one and 'lies outside' in one]
        self.assertEqual(2, len(outside), report.findings)
        self.assertIn('extent 0 (image-s001.vmdk): redundant grain directory', outside[0])
        self.assertIn('extent 0 (image-s001.vmdk): primary grain directory', outside[1])

    def test_what_a_directory_holds_past_its_last_table_is_not_looked_at(self):
        # qemu zeroes it and VMware addresses a further table with it.
        descriptor = self.split_sparse()
        path = self.extent('image-s001.vmdk')
        header = parse_vmdk(descriptor).extents[0].header
        self.patch(path, header.gd_offset_sectors * SECTOR_SIZE + 64 * 4, '<I', 7)

        self.assertTrue(check_consistency(descriptor).consistent)

    def test_other_flags_are_named_as_unchecked_and_not_reported(self):
        descriptor = self.split_sparse()
        first = self.extent('image-s001.vmdk')
        self.patch(first, 8, '<I', 0x30003)
        # Everything the skipped rules would catch, in the same extent.
        self.patch(first, 44, '<I', 256)
        self.patch(first, parse_vmdk(descriptor).extents[0].header.gd_offset_sectors * SECTOR_SIZE, '<I', 0)

        report = check_consistency(descriptor)
        self.assertEqual((), report.findings)
        self.assertTrue(report.consistent)
        self.assertEqual(1, len(report.unchecked), report.unchecked)
        self.assertIn('extent 0: flags 0x30003', report.unchecked[0])

        # Extent 1 keeps its flags, so it is still checked.
        self.patch(self.extent('image-s002.vmdk'), 44, '<I', 256)
        report = check_consistency(descriptor)
        self.assertEqual(1, len(report.findings), report.findings)
        self.assertIn('extent 1 entries per grain table', report.findings[0])
        self.assertEqual(1, len(report.unchecked))

    def test_zero_grain_does_not_stop_the_layout_being_checked(self):
        descriptor = self.split_sparse()
        first = self.extent('image-s001.vmdk')
        self.patch(first, 8, '<I', 0x7)
        self.patch(first, 44, '<I', 256)

        report = check_consistency(descriptor)
        self.assertEqual((), report.unchecked)
        self.assertIn('extent 0 entries per grain table', report.findings[0])

    def test_a_zero_directory_offset_is_named_and_not_read_as_a_directory(self):
        descriptor = self.split_sparse()
        self.patch(self.extent('image-s001.vmdk'), 48, '<Q', 0)

        report = check_consistency(descriptor)
        self.assertEqual(1, len(report.findings), report.findings)
        self.assertIn('extent 0 redundant grain directory: the flags promise one', report.findings[0])

    def test_the_capacity_is_checked_when_the_layout_is_not(self):
        descriptor = self.split_sparse()
        self.patch(self.extent('image-s001.vmdk'), 8, '<I', 0x30003)
        self.edit_descriptor(descriptor, 'RW 4194304 SPARSE "image-s001.vmdk"', 'RW 4194176 SPARSE "image-s001.vmdk"')

        report = check_consistency(descriptor)
        self.assertEqual(1, len(report.findings), report.findings)
        self.assertIn('extent 0 capacity', report.findings[0])
        self.assertEqual(1, len(report.unchecked))

    def test_a_flat_extent_claiming_more_than_its_file_holds(self):
        descriptor = self.split_flat()
        os.truncate(self.extent('image-f001.vmdk'), 1 * MiB)

        self.only_finding(descriptor, 'extent 0 span: 4194304 sectors from sector 0 need 2147483648 bytes and the '
                                      'file is 1048576')

    def test_a_flat_file_longer_than_its_extent_needs_is_not_a_finding(self):
        descriptor = self.split_flat()
        path = self.extent('image-f001.vmdk')
        os.truncate(path, path.stat().st_size + SECTOR_SIZE)

        self.assertTrue(check_consistency(descriptor).consistent)

    def test_a_flat_start_offset_at_or_past_the_end_of_the_file(self):
        descriptor = self.split_flat()
        self.edit_descriptor(descriptor, '"image-f001.vmdk" 0', '"image-f001.vmdk" 4194304')

        report = check_consistency(descriptor)
        self.assertEqual(2, len(report.findings), report.findings)
        self.assertIn('extent 0 start offset: sector 4194304 is at or past the end of the 2147483648-byte file',
                      report.findings[0])
        self.assertIn('extent 0 span', report.findings[1])

    def test_a_flat_start_offset_the_file_has_room_for_is_not_a_finding(self):
        descriptor = self.split_flat()
        path = self.extent('image-f001.vmdk')
        os.truncate(path, path.stat().st_size + 8 * SECTOR_SIZE)
        self.edit_descriptor(descriptor, '"image-f001.vmdk" 0', '"image-f001.vmdk" 8')

        self.assertTrue(check_consistency(descriptor).consistent)

    def test_a_start_offset_on_a_sparse_extent(self):
        descriptor = self.split_sparse()
        self.edit_descriptor(descriptor, '"image-s001.vmdk"', '"image-s001.vmdk" 0')

        self.only_finding(descriptor, 'extent 0 is a SPARSE extent that carries a start offset of 0')

    def test_a_start_offset_on_an_extent_with_no_file_is_still_reported(self):
        descriptor = self.split_sparse()
        self.edit_descriptor(descriptor, '"image-s001.vmdk"', '"image-s001.vmdk" 0')
        os.remove(self.extent('image-s001.vmdk'))

        report = check_consistency(descriptor)
        self.assertEqual(2, len(report.findings), report.findings)
        self.assertIn('carries a start offset', report.findings[0])
        self.assertIn('cannot open', report.findings[1])

    def test_a_zero_extent_that_names_a_file(self):
        descriptor = self.split_sparse()
        self.edit_descriptor(descriptor, 'RW ', 'RW 128 ZERO "image-s001.vmdk"\nRW ')

        self.only_finding(descriptor, "extent 0 is a ZERO extent that names 'image-s001.vmdk'")

    def test_a_zero_extent_is_never_opened(self):
        descriptor = self.split_sparse()
        self.edit_descriptor(descriptor, 'RW ', 'RW 128 ZERO "nowhere.vmdk"\nRW ')

        report = self.only_finding(descriptor, "extent 0 is a ZERO extent that names 'nowhere.vmdk'")
        self.assertNotIn('cannot open', report.findings[0])

    def test_a_zero_extent_with_no_file_is_not_a_finding(self):
        descriptor = self.split_sparse()
        self.edit_descriptor(descriptor, 'RW ', 'RW 128 ZERO\nRW ')

        self.assertTrue(check_consistency(descriptor).consistent)

    def test_a_missing_extent_is_a_finding_and_the_rest_are_still_checked(self):
        descriptor = self.split_sparse()
        os.remove(self.extent('image-s002.vmdk'))
        self.patch(self.extent('image-s003.vmdk'), 44, '<I', 256)

        report = check_consistency(descriptor)
        self.assertEqual(2, len(report.findings), report.findings)
        self.assertIn('extent 1 (image-s002.vmdk): cannot open', report.findings[0])
        self.assertIn('extent 2 entries per grain table', report.findings[1])

    def test_a_file_that_is_not_a_vmdk_is_a_finding_and_not_an_exception(self):
        junk = self.workdir / 'junk.vmdk'
        junk.write_bytes(os.urandom(4096))

        report = check_consistency(junk)
        self.assertEqual(1, len(report.findings), report.findings)
        self.assertTrue(report.findings[0].startswith('descriptor: '))
        self.assertFalse(report.consistent)
