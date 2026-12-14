"""`convert -O vmdk --subformat twoGbMaxExtentFlat`, against qemu-img's own output.

Converting into a split flat VMDK writes a descriptor and one extent file per
2 GiB of virtual size. The guest writes raw sectors through a concatenation of
those files and never learns the output is a VMDK; the host writes the
descriptor afterwards, last and only once every extent is finalised, which is
the reverse of qemu's order and is deliberate.

Three oracles, in order of how much they can be trusted:

* `tests/golden/qemu-create-pins.json`, which records for every static
  qemu-img build in instar-testdata what `qemu-img convert -O vmdk -o
  subformat=twoGbMaxExtentFlat` wrote for a source of each pinned length: the
  descriptor with its random CID and its extent filenames masked, the extent
  names as a naming scheme, and each extent's length. This needs no qemu-img
  installed, so it cannot skip quietly, and it carries 80 versions where the
  host carries one.
* The host's own `qemu-img`, which gives the byte-for-byte comparison a pin
  cannot: the pin stores a summary of the extents, not the extents.
* The source. A flat extent is a slice of the input, so the strongest
  statement about one needs no other writer at all -- extent `k` is the
  input's bytes from `k * 2 GiB`, and an image of the pinned lengths holding
  none of the input's data would satisfy both oracles above.

Two traps, both measured rather than reasoned about, and both easy to write a
test that passes fifteen times out of sixteen against:

* **A descriptor is compared as normalised text, never as a file and never by
  its length.** qemu pads its convert descriptor up to a multiple of 512 with
  NULs, but only when it wrote data, so one image gets a 349-byte file from an
  empty source and a 512-byte file from a source with a data block in it.
  instar writes exactly the text in both cases, which is what
  `test_the_descriptor_file_holds_exactly_its_text` asserts. On top of that
  the text's own length varies: qemu formats the CID with `%x` rather than a
  fixed width, so one descriptor in sixteen is a byte shorter than the rest.
  `qemu_pins.normalise_descriptor` masks the CID and cuts at the terminator,
  and the comparison is of what it returns.
* **A comparison tool's exit code is checked for the code it means.** An exit
  code that says the tool could not read one of its inputs is not a parity
  failure, and reporting it as one discards the only evidence of what went
  wrong. Every comparison here either reads the bytes itself, and so names the
  offset at which two files part, or checks for the specific codes it means
  and keeps the tool's stderr in the failure message.

The extents are mostly holes: the largest case writes 5 GiB of apparent
length and a few tens of MiB of real bytes, so reading both writers' output in
full is cheaper than it looks. Lengths here are always apparent lengths; what
a filesystem does with a hole is a property of the filesystem.
"""

import json
import os
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase
from helpers import qemu_pins
from helpers.vmdk_structure import KIND_FLAT, descriptor_extents, read_descriptor
# The split size, the extent-count ceiling and the refusal vocabulary belong
# to every split VMDK instar writes, so they are read from the create suite
# rather than written out twice and left to drift.
from test_create_vmdk_split_flat import (CEILING_BYTES, EXTENT_BYTES, FORBIDDEN_IN_REFUSALS, GIB,
                                         MAX_EXTENTS, SECTOR)

SPLIT_FLAT = ('-O', 'vmdk', '--subformat', 'twoGbMaxExtentFlat')
SPLIT_SPARSE = ('-O', 'vmdk', '--subformat', 'twoGbMaxExtentSparse')

# The pinned cases this file reproduces: one extent, two whole extents, and
# three whose last is a 1 GiB remainder. The sparse cases pinned beside them
# belong to the sparse writer's own suite.
PINNED_CASES = (
    'vmdk-convert-flat-1G',
    'vmdk-convert-flat-4G',
    'vmdk-convert-flat-5G',
)
ONE_EXTENT_CASE = 'vmdk-convert-flat-1G'
THREE_EXTENT_CASE = 'vmdk-convert-flat-5G'

# A byte no extent of these cases can hold: the sources are zeros and whole
# blocks of `qemu_pins.CONVERT_SOURCE_FILL`. A file of it dropped where an
# extent goes therefore says, by its absence afterwards, that the extent was
# emptied rather than written over in part.
EXISTING_FILL = 0xE5
EXISTING_LENGTH = 1024 * 1024

# `qemu-img compare`: identical, and differing in content. Any other code
# means it could not read an image, which is a different finding and must not
# be reported as a difference.
COMPARE_IDENTICAL = 0
COMPARE_DIFFERS = 1

# Read in megabyte-and-a-bit pieces when comparing two extents or an extent
# with the slice of the source it covers.
COMPARE_CHUNK = 4 * 1024 * 1024

# Long enough for the largest case on a loaded host; the 5 GiB conversion
# takes seconds when the host is idle.
CONVERT_TIMEOUT = 600


class _SplitFlatConvertBase(InstarTestBase):
    """Running the conversion, reading back what it wrote, and comparing bytes."""

    def run_instar(self, *args, timeout=CONVERT_TIMEOUT):
        cmd = [str(self.get_instar_binary()), *[str(one) for one in args]]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.stdout, result.stderr, result.returncode

    def convert_split_flat(self, source, output, *extra, timeout=CONVERT_TIMEOUT):
        """The conversion, asserted to have succeeded."""
        _, stderr, rc = self.run_instar('convert', *SPLIT_FLAT, *extra, source, output, timeout=timeout)
        self.assertEqual(0, rc, f'converting {source} into a split-flat VMDK failed: {stderr}')

    def convert_with_qemu_img(self, source, output, timeout=CONVERT_TIMEOUT):
        """The same conversion through the host qemu-img, as the comparison's other side."""
        cmd = ['qemu-img', 'convert', '-f', 'raw', '-O', 'vmdk', '-o', 'subformat=twoGbMaxExtentFlat',
               str(source), str(output)]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        self.assertEqual(0, result.returncode, f'qemu-img convert of {source} failed: {result.stderr}')

    def case_source(self, case_name, directory, name='source.raw'):
        """Write a pinned case's source, and return it with its length.

        Written by the pin's own helper rather than by arithmetic here: the
        pinned result is a function of these bytes, so a source derived a
        second way is a comparison against a case that was never run.
        """
        source = Path(directory) / name
        qemu_pins.write_case_source(case_name, source)
        return source, qemu_pins.CASES_BY_NAME[case_name]['source_size']

    def case_source_size(self, case_name):
        """The length of the source a pinned case converts."""
        return qemu_pins.CASES_BY_NAME[case_name]['source_size']

    def zero_source(self, directory, length, name='source.raw'):
        """A raw source of `length` zeros, which costs nothing to write."""
        source = Path(directory) / name
        with open(source, 'wb') as handle:
            handle.truncate(length)
        return source

    def newest_pinned_version(self):
        pin = qemu_pins.load_pin()
        return max(pin['versions'], key=qemu_pins.version_key)

    def files_in(self, directory):
        return sorted(one.name for one in Path(directory).iterdir())

    def assert_refusal_promises_nothing(self, stderr):
        """A refusal says what it will not do, never when that changes."""
        for pattern in FORBIDDEN_IN_REFUSALS:
            self.assertIsNone(pattern.search(stderr),
                              f'the refusal must not say {pattern.pattern!r}: {stderr}')

    def descriptor_text(self, descriptor):
        """The descriptor as text, through the shared reader."""
        text, embedded = read_descriptor(descriptor)
        self.assertFalse(embedded, f'{descriptor} carries an embedded descriptor, so it is not a split image')
        return text

    def declared_extents(self, descriptor):
        """The extent lines of a descriptor, as the shared parser reads them."""
        extents = descriptor_extents(self.descriptor_text(descriptor))
        self.assertTrue(extents, f'{descriptor} declares no extents')
        return extents

    def extent_paths(self, descriptor):
        """Each extent file, in descriptor order."""
        directory = Path(descriptor).parent
        return [directory / one['filename'] for one in self.declared_extents(descriptor)]

    def reduction(self, descriptor):
        """A finished conversion in the shape the pin records qemu's in.

        The descriptor is its normalised text, which is the only form in
        which two writers' descriptors can be compared at all.
        """
        declared = self.declared_extents(descriptor)
        directory = Path(descriptor).parent
        return {
            'descriptor': qemu_pins.normalise_descriptor(self.descriptor_text(descriptor)),
            'extent_names': [one['filename'] for one in declared],
            'extent_lengths': [(directory / one['filename']).stat().st_size for one in declared],
        }

    def pinned_reduction(self, case_name, version, stem):
        """The same shape, from the pin, with the extent names spelled for `stem`."""
        want = qemu_pins.expected(case_name, version=version)
        self.assertEqual(0, want['rc'], f'{case_name} is pinned as a failure: {want["stderr"]}')
        return {
            'descriptor': want['descriptor'],
            'extent_names': [name.replace(qemu_pins.STEM_PLACEHOLDER, stem) for name in want['extent_names']],
            'extent_lengths': want['extent_lengths'],
        }

    def first_difference(self, ours, other, length):
        """The offset within `length` at which two open files first differ, or None.

        An offset rather than a digest, so a failure says where the two
        parted: an extent whose data is missing and an extent whose data is
        one sector late are the same digest mismatch and very different
        bugs. Nothing here depends on another tool's exit code, and neither
        file is copied to compare it, because a copy of five gigabytes of
        holes is five gigabytes of real blocks.
        """
        read = 0
        while read < length:
            want = min(COMPARE_CHUNK, length - read)
            ours_chunk = ours.read(want)
            other_chunk = other.read(want)
            if ours_chunk != other_chunk:
                common = min(len(ours_chunk), len(other_chunk))
                for index in range(common):
                    if ours_chunk[index] != other_chunk[index]:
                        return read + index
                return read + common
            if not ours_chunk:
                return read
            read += len(ours_chunk)
        return None

    def assert_same_bytes(self, mine, theirs, what):
        """`mine` holds what `theirs` holds, with the first difference named."""
        length = os.path.getsize(theirs)
        self.assertEqual(length, os.path.getsize(mine), f'{what}: {mine} is not as long as {theirs}')
        with open(mine, 'rb') as ours, open(theirs, 'rb') as other:
            offset = self.first_difference(ours, other, length)
        self.assertIsNone(offset, f'{what}: {mine} and {theirs} first differ at byte {offset}')

    def assert_holds_source_region(self, extent, source, offset, what):
        """`extent` holds the bytes of `source` that begin at `offset`."""
        length = os.path.getsize(extent)
        self.assertLessEqual(offset + length, os.path.getsize(source),
                             f'{what}: the extent reaches past the end of {source}')
        with open(extent, 'rb') as ours, open(source, 'rb') as other:
            other.seek(offset)
            difference = self.first_difference(ours, other, length)
        self.assertIsNone(difference,
                          f'{what}: {extent.name} differs from the source at byte {difference} of the '
                          f'extent, which is byte {offset + (difference or 0)} of the source')

    def place_a_file_where_an_extent_goes(self, directory, name):
        """A file at a derived extent path, with a second link kept to it.

        The link is what makes the result legible. The file at the extent
        name says only what is there when the command finished, while the
        kept link says what became of the file that was there before: a kept
        link still holding its own length means the writer unlinked what it
        found and made a file of its own, and a kept link holding an extent
        means the writer emptied and filled the one that was already there.
        """
        existing = Path(directory) / name
        existing.write_bytes(bytes([EXISTING_FILL]) * EXISTING_LENGTH)
        kept = Path(directory) / f'{name}.kept'
        os.link(existing, kept)
        return existing, kept

    def assert_emptied_in_place(self, extent, kept, length, source, offset):
        """The file that was in the way became this extent, without being replaced.

        Read through the kept link rather than through the extent's own name,
        so a writer that unlinked what it found and made a file of its own
        fails here however right the file at the extent name looks. The
        contents are compared with the region of the source the extent
        covers, which says that every byte written there before the
        conversion is gone -- not only the first megabyte of them, and not
        only that the length changed.
        """
        self.assertEqual(extent.stat().st_ino, kept.stat().st_ino,
                         f'{extent} is a different file from the one that was there, so it was replaced '
                         f'rather than emptied in place')
        self.assertEqual(length, kept.stat().st_size, f'{kept} does not hold an extent of {length} bytes')
        self.assert_holds_source_region(kept, source, offset, f'{kept.name} after being emptied in place')


class TestConvertVmdkSplitFlatPins(_SplitFlatConvertBase):
    """instar's conversion against the committed record of what qemu-img writes.

    Nothing here runs qemu-img, so none of it can skip for want of one. What
    the pin cannot carry is the extents themselves -- it records their lengths
    and the descriptor, not their bytes -- which the next class covers.
    """

    def test_the_whole_reduced_result_matches_the_pin(self):
        """Every pinned case reproduces qemu's descriptor, extent names and extent lengths.

        The comparison is the reduced result: the descriptor text with the
        CID and the extent filenames masked, the extent names as a naming
        scheme, and each extent's length. The CID mask is what lets this
        pass at all -- qemu writes a random CID and instar writes a fixed one
        by design -- and the filename mask turns the extent lines into the
        order and count of the extents rather than a list of paths.

        The pin holds two answers for these cases, qemu 6.0.0 to 6.1.1 and
        6.2.0 onwards, which differ by a `ddb.toolsVersion` line qemu started
        writing in 6.2.0. instar writes the modern form, so the comparison is
        against the newest pinned build.

        The sector counts are checked against the source's length as well,
        independently of the pin, so a change that moved both the pinned
        descriptor and instar's consistently would still be caught.
        """
        version = self.newest_pinned_version()
        for case_name in PINNED_CASES:
            with self.subTest(case=case_name), tempfile.TemporaryDirectory() as workdir:
                source, source_size = self.case_source(case_name, workdir)
                descriptor = Path(workdir) / 'out.vmdk'
                self.convert_split_flat(source, descriptor)

                want = self.pinned_reduction(case_name, version, descriptor.stem)
                got = self.reduction(descriptor)
                differences = qemu_pins.result_diff(want, got)
                self.assertEqual([], differences,
                                 f'{case_name}: instar differs from qemu-img {version} '
                                 f'(pinned != measured):\n' + '\n'.join(differences))

                declared = self.declared_extents(descriptor)
                self.assertEqual([KIND_FLAT] * len(declared), [one['kind'] for one in declared])
                self.assertEqual(source_size, sum(one['sectors'] for one in declared) * SECTOR)
                self.assertEqual([EXTENT_BYTES] * (len(declared) - 1),
                                 got['extent_lengths'][:-1],
                                 'every extent but the last is the whole split size')

    def test_the_descriptor_file_holds_exactly_its_text(self):
        """The descriptor is the text, with nothing after it, for an empty source and a full one.

        qemu's convert pads the descriptor file with NULs up to a multiple of
        512, but only when it wrote data: the same image gets a padded file
        from a source with a data block in it and an unpadded one from a
        source of zeros. Matching that would mean deciding a descriptor
        file's length by whether the input happened to hold a non-zero byte,
        so instar writes the text in both cases. The divergence is confined
        to padding after a NUL-terminated string, which every reader of
        either file parses identically.

        Asserted of instar against itself, never against qemu: the text's own
        length varies by a byte with the width of the CID qemu printed, so a
        length is not a thing this suite compares between writers.
        """
        for label, with_data in (('a source with data', True), ('a source of zeros', False)):
            with self.subTest(source=label), tempfile.TemporaryDirectory() as workdir:
                if with_data:
                    source, _ = self.case_source(ONE_EXTENT_CASE, workdir)
                else:
                    source = self.zero_source(workdir, self.case_source_size(ONE_EXTENT_CASE))
                descriptor = Path(workdir) / 'out.vmdk'
                self.convert_split_flat(source, descriptor)

                raw = descriptor.read_bytes()
                self.assertNotIn(b'\0', raw, f'{label}: the descriptor file is padded past its text')
                self.assertTrue(raw.endswith(b'\n'), f'{label}: the descriptor does not end in a newline')
                self.assertEqual(len(raw), len(self.descriptor_text(descriptor).encode('utf-8')),
                                 f'{label}: the descriptor file is longer than the descriptor')


class TestConvertVmdkSplitFlatAgainstQemuImg(_SplitFlatConvertBase):
    """instar's extents against extents the host's qemu-img wrote beside them.

    What the pin cannot carry: the extent files themselves, the permissions
    they are left with, and whether qemu-img will read the result back. One
    qemu-img version, whichever is installed, where the pin carries 80.
    """

    def setUp(self):
        super().setUp()
        self._require_qemu_img()

    def _convert_both(self, case_name, workdir):
        """One source, converted by both writers into directories of their own.

        The output name is the same on both sides on purpose: a descriptor
        quotes its extents by name, so two images built by the same command
        in different directories have identical descriptors while two built
        under different stems do not.
        """
        source, source_size = self.case_source(case_name, workdir)
        mine = Path(workdir) / 'mine'
        theirs = Path(workdir) / 'theirs'
        mine.mkdir()
        theirs.mkdir()
        self.convert_split_flat(source, mine / 'out.vmdk')
        self.convert_with_qemu_img(source, theirs / 'out.vmdk')
        return source, source_size, mine / 'out.vmdk', theirs / 'out.vmdk'

    def test_every_extent_is_byte_identical_to_qemu_imgs(self):
        """Every pinned case, extent by extent, byte for byte.

        The descriptor is compared as normalised text beside them, and the
        permissions of every file as well: a conversion whose extents are
        right and whose descriptor is group-writable under a permissive
        umask is still not what qemu-img leaves behind.
        """
        for case_name in PINNED_CASES:
            with self.subTest(case=case_name), tempfile.TemporaryDirectory() as workdir:
                _, _, mine, theirs = self._convert_both(case_name, workdir)

                mine_extents = self.extent_paths(mine)
                their_extents = self.extent_paths(theirs)
                self.assertEqual([one.name for one in their_extents], [one.name for one in mine_extents])
                for ours, other in zip(mine_extents, their_extents):
                    self.assert_same_bytes(ours, other, f'{case_name}: {ours.name}')

                self.assertEqual(qemu_pins.normalise_descriptor(self.descriptor_text(theirs)),
                                 qemu_pins.normalise_descriptor(self.descriptor_text(mine)),
                                 f'{case_name}: the descriptor text differs from qemu-img')
                for ours, other in zip([mine] + mine_extents, [theirs] + their_extents):
                    self.assertEqual(other.stat().st_mode & 0o777, ours.stat().st_mode & 0o777,
                                     f'{case_name}: {ours.name} is not left at the permissions qemu-img leaves')

    def test_qemu_img_reads_checks_and_compares_the_image(self):
        """qemu-img opens the three-extent image, finds no errors, and reads the source back out.

        The three questions a reader asks of a converted image: does it open
        and report the size and subformat it was asked for, does its own
        consistency check pass, and does reading it give back what was
        converted. The last is `qemu-img compare` against the source, which
        reads the descriptor and walks the extents itself rather than
        trusting instar's own reader.
        """
        with tempfile.TemporaryDirectory() as workdir:
            source, source_size = self.case_source(THREE_EXTENT_CASE, workdir)
            descriptor = Path(workdir) / 'out.vmdk'
            self.convert_split_flat(source, descriptor)

            stdout, stderr, rc = self.run_qemu_img_info(descriptor, timeout=120)
            self.assertEqual(0, rc, stderr)
            self.assertIn('file format: vmdk', stdout)
            self.assertIn(str(source_size), stdout)
            self.assertIn('twoGbMaxExtentFlat', stdout)

            stdout, stderr, rc = self.run_qemu_img_check(descriptor, timeout=300)
            self.assertEqual(0, rc, f'{stdout}{stderr}')
            self.assertIn('No errors were found on the image.', stdout)

            result = subprocess.run(['qemu-img', 'compare', '-f', 'raw', '-F', 'vmdk',
                                     str(source), str(descriptor)],
                                    capture_output=True, text=True, timeout=CONVERT_TIMEOUT)
            # An exit code that is neither "identical" nor "differs" says
            # qemu-img could not read one of the two images. That is a broken
            # comparison rather than a parity failure, and reporting it as
            # one would throw away the only evidence of which image it could
            # not read.
            self.assertIn(result.returncode, (COMPARE_IDENTICAL, COMPARE_DIFFERS),
                          f'qemu-img compare could not read an image (exit {result.returncode}): '
                          f'{result.stdout}{result.stderr}')
            self.assertEqual(COMPARE_IDENTICAL, result.returncode,
                             f'qemu-img compare reads something other than the source back: '
                             f'{result.stdout}{result.stderr}')

    def test_qemu_img_empties_a_pre_existing_extent_in_place(self):
        """The qemu-img behaviour instar's own handling of a file in the way follows.

        A convert's contract is to write the output it was given, and the
        extent paths are derived from it rather than typed by the user, so
        what happens to a file already at one of them is a measurement rather
        than a choice. Measured against the host build, on the same shape the
        next class runs instar on: a 1 MiB file at the second of three
        extents, with a second link kept to it. qemu succeeds, and the kept
        link holds the extent -- so the file that was there was emptied and
        filled in place, neither refused nor unlinked.
        """
        with tempfile.TemporaryDirectory() as workdir:
            source, _ = self.case_source(THREE_EXTENT_CASE, workdir)
            theirs = Path(workdir) / 'theirs'
            theirs.mkdir()
            extent, kept = self.place_a_file_where_an_extent_goes(theirs, 'out-f002.vmdk')
            descriptor = theirs / 'out.vmdk'
            self.convert_with_qemu_img(source, descriptor)

            self.assertEqual([EXTENT_BYTES, EXTENT_BYTES, GIB],
                             [one.stat().st_size for one in self.extent_paths(descriptor)])
            self.assert_emptied_in_place(extent, kept, EXTENT_BYTES, source, EXTENT_BYTES)


class TestConvertVmdkSplitFlat(_SplitFlatConvertBase):
    """The command itself: what it writes, what it reads back, and what it finds in its way."""

    def test_every_extent_holds_the_source_bytes_it_covers(self):
        """Extent `k` is the input's bytes from `k * 2 GiB`, for the three-extent case.

        A flat extent is a slice of the input, so this is the whole of what a
        split flat conversion has to get right, stated without reference to
        another writer: lengths that match the pin and a descriptor that
        matches qemu's say nothing about whether any of the data arrived, and
        an image of zeros would satisfy both. The last extent is a 1 GiB
        remainder, so an off-by-one in the cutting shows up as a shift rather
        than only as a short file.
        """
        with tempfile.TemporaryDirectory() as workdir:
            source, source_size = self.case_source(THREE_EXTENT_CASE, workdir)
            descriptor = Path(workdir) / 'out.vmdk'
            self.convert_split_flat(source, descriptor)

            extents = self.extent_paths(descriptor)
            self.assertEqual(3, len(extents))
            offset = 0
            for extent in extents:
                with self.subTest(extent=extent.name):
                    self.assert_holds_source_region(extent, source, offset, THREE_EXTENT_CASE)
                offset += extent.stat().st_size
            self.assertEqual(source_size, offset, 'the extents do not cover the source exactly')

    def test_instar_reads_back_what_convert_wrote(self):
        """info reports the virtual size and subformat of the image, and names its extents.

        instar's own reader walks the descriptor and the extent table, so
        this is the half of the round trip qemu-img cannot stand in for: an
        image qemu reads and instar does not is still one instar should not
        have written, which is the reasoning behind the extent ceiling.
        """
        with tempfile.TemporaryDirectory() as workdir:
            source, source_size = self.case_source(THREE_EXTENT_CASE, workdir)
            descriptor = Path(workdir) / 'out.vmdk'
            self.convert_split_flat(source, descriptor)

            stdout, stderr, rc = self.run_instar_info(descriptor, output_format='json', timeout=120)
            self.assertEqual(0, rc, stderr)
            info = json.loads(stdout)
            self.assertEqual('vmdk', info['format'])
            self.assertEqual(source_size, info['virtual-size'])
            self.assertEqual('twoGbMaxExtentFlat', info['format-specific']['data']['create-type'])
            self.assertEqual([one['filename'] for one in self.declared_extents(descriptor)],
                             [Path(one['filename']).name
                              for one in info['format-specific']['data']['extents']])

    def test_a_pre_existing_derived_extent_is_emptied_in_place_rather_than_refused(self):
        """A file where the second of three extents goes is emptied and filled, and the rest is written.

        create refuses this, because a create derives sixty-four paths
        nobody named and truncating files nobody asked for is not something
        to do silently. A convert's contract is the other way round: it
        writes the output it was given, and so does qemu-img, which empties
        such a file in place rather than refusing or unlinking it -- the
        measurement the sibling class makes against the host build.

        The kept link is the proof that the file was emptied rather than
        replaced: it is the same inode, it holds an extent's worth of bytes
        afterwards, and the megabyte that held a byte no extent of this
        source can hold reads as the zeros the source has there.
        """
        with tempfile.TemporaryDirectory() as workdir:
            source, _ = self.case_source(THREE_EXTENT_CASE, workdir)
            extent, kept = self.place_a_file_where_an_extent_goes(workdir, 'out-f002.vmdk')
            descriptor = Path(workdir) / 'out.vmdk'
            self.convert_split_flat(source, descriptor)

            self.assertEqual([EXTENT_BYTES, EXTENT_BYTES, GIB],
                             [one.stat().st_size for one in self.extent_paths(descriptor)])
            self.assert_emptied_in_place(extent, kept, EXTENT_BYTES, source, EXTENT_BYTES)
            self.assertEqual(['out-f001.vmdk', 'out-f002.vmdk', 'out-f002.vmdk.kept', 'out-f003.vmdk',
                              'out.vmdk', 'source.raw'], self.files_in(workdir))

    def test_a_pre_existing_descriptor_is_overwritten(self):
        """The one path the user named keeps convert's documented contract.

        The output is overwritten if it already exists, matching qemu-img,
        and the split subformat is not an exception to it. Only the extent
        paths instar derived are a question at all, and the answer to that
        one is the test above.
        """
        with tempfile.TemporaryDirectory() as workdir:
            source, _ = self.case_source(ONE_EXTENT_CASE, workdir)
            descriptor = Path(workdir) / 'out.vmdk'
            descriptor.write_bytes(b'this is not a descriptor\n' * 100)
            self.convert_split_flat(source, descriptor)

            text = self.descriptor_text(descriptor)
            self.assertIn('createType="twoGbMaxExtentFlat"', text)
            self.assertNotIn('this is not a descriptor', text)
            self.assertEqual([GIB], [one.stat().st_size for one in self.extent_paths(descriptor)])


class TestConvertVmdkSplitFlatRefusals(_SplitFlatConvertBase):
    """What the subformat declines, and that each declines without leaving a file.

    A refusal that has already made four of sixty-four extents is a refusal
    the user has to clean up by hand, so every one of these asserts the
    directory holds what it held before.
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
            source = self.zero_source(workdir, CEILING_BYTES + 1)
            virtual_size = -(-(CEILING_BYTES + 1) // SECTOR) * SECTOR
            _, stderr, rc = self.run_instar('convert', *SPLIT_FLAT, source, Path(workdir) / 'out.vmdk')
            self.assertEqual(1, rc, stderr)
            self.assertIn('65 extents', stderr)
            self.assertIn(str(MAX_EXTENTS), stderr)
            self.assertIn(str(virtual_size), stderr)
            self.assertIn("not qemu's", stderr)
            self.assert_refusal_promises_nothing(stderr)
            self.assertEqual(['source.raw'], self.files_in(workdir),
                             'neither descriptor nor extent is left behind')

    def test_compression_is_refused_with_the_split_subformat(self):
        """`-c` is refused, because a compressed VMDK is a different layout.

        Compression packs grains at 512-byte granularity, which forces a
        512-byte output device sector, where a split output's extents are
        laid out as whole device sectors of the size convert defaults to.
        The two are different images rather than one image with an option
        set, so the combination is refused rather than quietly producing
        either.
        """
        with tempfile.TemporaryDirectory() as workdir:
            source = self.zero_source(workdir, self.TINY)
            _, stderr, rc = self.run_instar('convert', '-c', *SPLIT_FLAT, source, Path(workdir) / 'out.vmdk')
            self.assertEqual(1, rc, stderr)
            self.assertIn('twoGbMaxExtentFlat', stderr)
            self.assertIn('compression', stderr)
            self.assert_refusal_promises_nothing(stderr)
            self.assertEqual(['source.raw'], self.files_in(workdir))

    def test_the_sparse_split_subformat_is_accepted_beside_this_one(self):
        """twoGbMaxExtentSparse is written too, and an unknown subformat names both.

        The sibling subformat, which shares this one's naming, its extent
        cutting and its extent-count ceiling, and needs a writer inside each
        extent that the flat one does not. It used to be refused here, so
        what the file asserts about it is now that it is accepted: this one
        assertion is what stops the flat half's plumbing being wired in a way
        that takes only the flat subformat.

        Both halves of the subformat list are asserted, because they are two
        pieces of one answer: the list that decides what is written, and the
        message that tells a user what they could have asked for. The sparse
        subformat's own bytes are compared against qemu-img in its own file.
        """
        with tempfile.TemporaryDirectory() as workdir:
            source = self.zero_source(workdir, self.TINY)
            out = Path(workdir) / 'out.vmdk'
            _, stderr, rc = self.run_instar('convert', *SPLIT_SPARSE, source, out)
            self.assertEqual(0, rc, f'converting into a split-sparse VMDK failed: {stderr}')
            text, _ = read_descriptor(out)
            self.assertIn('createType="twoGbMaxExtentSparse"', text)
            self.assertEqual(['out-s001.vmdk', 'out.vmdk', 'source.raw'], self.files_in(workdir))

            _, stderr, rc = self.run_instar('convert', '-O', 'vmdk', '--subformat', 'nope',
                                            source, Path(workdir) / 'other.vmdk')
            self.assertEqual(1, rc, stderr)
            self.assertIn('twoGbMaxExtentFlat', stderr)
            self.assertIn('twoGbMaxExtentSparse', stderr)
            self.assert_refusal_promises_nothing(stderr)

    def test_converting_into_an_existing_split_image_is_refused(self):
        """`-n` is refused: every extent name a split output has is instar's to derive.

        `--no-create` writes into an output that already exists, which means
        taking the output as it is rather than making it. A split image's
        extent paths are derived from the descriptor's path rather than read
        out of the descriptor, so converting into one would rewrite the
        descriptor to name the extents instar chose and leave the ones it
        named before it as files nothing points at. Both spellings are
        tried, and the descriptor that was there is untouched.
        """
        for spelling in ('-n', '--no-create'):
            with self.subTest(spelling=spelling), tempfile.TemporaryDirectory() as workdir:
                source = self.zero_source(workdir, self.TINY)
                descriptor = Path(workdir) / 'out.vmdk'
                before = b'# Disk DescriptorFile\ncreateType="twoGbMaxExtentFlat"\n'
                descriptor.write_bytes(before)
                _, stderr, rc = self.run_instar('convert', spelling, *SPLIT_FLAT, source, descriptor)
                self.assertEqual(1, rc, stderr)
                self.assertIn('--no-create', stderr)
                self.assertIn('twoGbMaxExtentFlat', stderr)
                self.assert_refusal_promises_nothing(stderr)
                self.assertEqual(before, descriptor.read_bytes(), 'the descriptor that was there was rewritten')
                self.assertEqual(['out.vmdk', 'source.raw'], self.files_in(workdir))

    def test_a_failure_opening_an_extent_leaves_only_what_was_already_there(self):
        """An extent path that cannot be opened removes this run's files and keeps the rest.

        A directory where the second of three extents goes, which no write
        can be made into. Nothing has been converted when the open fails --
        the guest has not run -- so the extent files already made are litter
        rather than the partial output a conversion that wrote bytes
        deliberately keeps, and they are removed. What was there before is
        not: the directory survives, and so would a file this run had found
        rather than created.

        The descriptor is the part that says what the other parts are, and
        it is written last, so a conversion that got this far leaves no
        image that reads at all.
        """
        with tempfile.TemporaryDirectory() as workdir:
            source, _ = self.case_source(THREE_EXTENT_CASE, workdir)
            blocked = Path(workdir) / 'out-f002.vmdk'
            blocked.mkdir()
            _, stderr, rc = self.run_instar('convert', *SPLIT_FLAT, source, Path(workdir) / 'out.vmdk')
            self.assertEqual(1, rc, stderr)
            self.assertIn('out.vmdk', stderr)
            self.assert_refusal_promises_nothing(stderr)
            self.assertEqual(['out-f002.vmdk', 'source.raw'], self.files_in(workdir),
                             'the extents this run created were not removed')
            self.assertTrue(blocked.is_dir(), 'the directory in the way was removed')
            self.assertEqual([], self.files_in(blocked))
