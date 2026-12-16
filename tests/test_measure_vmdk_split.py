"""`measure -O vmdk` for the two `twoGbMaxExtent` subformats, against what gets written.

`measure` predicts what an image will cost before anything writes it, and for
every other target that prediction has a second opinion: `qemu-img measure`
answers for raw and qcow2, and the cross-version baselines in
`tests/test_measure.py` hold instar to it. There is no such opinion here.
`qemu-img measure -O vmdk` answers `Block driver 'vmdk' does not support size
measurement` and exits 1 at every pinned version and on the host's own build,
for both split subformats and for plain `monolithicSparse` alike, so nothing
outside instar can say whether the number is right.

What stands in for it is instar's own writers. `create` and `convert` for
both split subformats are held to `qemu-img`'s output by
`tests/test_create_vmdk_split_{flat,sparse}.py` and
`tests/test_convert_vmdk_split_{flat,sparse}.py`: descriptor text, extent
lengths and structure across the eighty pinned builds in
`tests/golden/qemu-create-pins.json`, and whole-file bytes against the host
build. So the prediction is checked
against the artefact rather than against another tool's prediction, which is
the stronger of the two comparisons: a measure-to-measure comparison agrees
whenever two models are wrong in the same way, and this one cannot.

The shape of every assertion here follows from what `measure` can and cannot
know:

* **The extent bytes are exact.** Every extent's length follows from the
  virtual size, the 2 GiB split and -- for sparse -- the grain geometry, all
  of which `measure` is given. An inequality here would be a defect, so the
  extent term is asserted as an equality.
* **The total is an upper bound.** A split descriptor's length depends on the
  extent filenames, which derive from the output path, and `measure` is never
  given one: it predicts a hypothetical target. So the descriptor is bounded
  rather than computed, at `512 + 128 * extent_count` bytes, and the
  prediction overshoots the real total by that bound less the real
  descriptor. The overshoot is asserted as an equality too, so a change to
  either end of it has to be made deliberately.
* **The real descriptor is asserted by length.** Not because a length is the
  interesting thing about a descriptor -- the sibling suites compare its text
  against the pin -- but because a descriptor that grew past the bound would
  make `required` smaller than the file, which is the one direction a
  `required` figure must never go.

Three traps, all of which cost something to find:

* **A raw source is not usable as the non-empty case.** instar's raw scanner
  does not use `SEEK_HOLE`/`SEEK_DATA` and so reports every block of a sparse
  raw file as allocated, a registered divergence in `docs/measure.md`. Its
  `required` for a 5 GiB raw file holding 192 KiB of data is the fully
  allocated figure, while `convert` writes the 192 KiB. The source here is
  therefore a qcow2, built by instar itself from a raw file so the case needs
  no `qemu-img`, and its `required` is exact.
* **A partial last grain is still a whole grain, and the capacity is still
  exact.** `create -f vmdk` rounds a monolithicSparse capacity up to a grain
  and records the rounded value where qemu-img records the size it was given
  (#904). The split writers do not: a 2049 MiB and a sector image is recorded
  as `RW 2049`, and only the extent's own overhead and its last grain round
  up. Both halves of that are asserted, because a model that rounded the
  capacity would still produce a plausible number.
* **A 21 GiB split-flat image is 21 GB apparent and some kilobytes real.**
  The extents are holes. Lengths here are apparent lengths, as in the sibling
  suites; what a filesystem does with a hole is a property of the filesystem.

The split size, the grain geometry and the conversion timeout are the sibling
split suites', imported rather than restated: each of them belongs to more
than one file, and a second copy beside the first is a second thing to drift.
The descriptor bound's two constants are the exception -- they are restated
here deliberately, because holding them honest is what this file is for.
"""

import json
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase
from helpers.vmdk_structure import descriptor_extents, read_descriptor
# The split size and the sector belong to both split subformats and the grain
# geometry to the sparse one, so they are read from the sibling create suites
# rather than written out again; the timeout is the convert suite's for the
# same reason.
from test_convert_vmdk_split_flat import CONVERT_TIMEOUT
from test_create_vmdk_split_flat import EXTENT_BYTES, GIB, SECTOR
from test_create_vmdk_split_sparse import (DEFAULT_GRAIN_SECTORS, NON_GRAIN_MULTIPLE_BYTES,
                                           sparse_geometry)

SPLIT_FLAT = 'twoGbMaxExtentFlat'
SPLIT_SPARSE = 'twoGbMaxExtentSparse'

GRAIN_BYTES = DEFAULT_GRAIN_SECTORS * SECTOR

# The descriptor bound measure applies: a preamble and ddb block inside one
# sector, plus room for one `RW <sectors> FLAT "<name>" 0` line per extent.
# These are measure's own constants, restated rather than imported -- a test
# that derived the bound from the code it checks would agree with any bound
# at all, and the whole point of this file is that the bound is held to the
# descriptors that actually get written.
DESCRIPTOR_BOUND_BASE = 512
DESCRIPTOR_BOUND_PER_EXTENT = 128

# The stem every image here is written under. The descriptor lengths below
# are measured, and a descriptor's length moves with the stem: each extent
# line carries the filename, so a longer stem lengthens the descriptor by one
# byte per extent per character.
IMAGE_STEM = 'out'
IMAGE_NAME = f'{IMAGE_STEM}.vmdk'

# measure is also given a size argument, and both commands are given the byte
# count rather than a suffixed size, so that the suffix parser is not part of
# what is being compared.
#
# (label, virtual size, extents, flat descriptor bytes, sparse descriptor bytes)
#
# The descriptor lengths are measured from the files `create` writes under
# the stem above. A sparse descriptor is two bytes longer than its flat
# sibling at the same size: `createType="twoGbMaxExtentSparse"` is two
# characters longer, and the extent lines are the same length either way,
# `SPARSE` being two characters longer than `FLAT` and only the flat form
# carrying the trailing ` 0`.
CASES = (
    ('one extent, 1 GiB', GIB, 1, 349, 351),
    ('two extents, the last a partial grain', NON_GRAIN_MULTIPLE_BYTES, 2, 380, 382),
    ('three extents, 5 GiB', 5 * GIB, 3, 418, 420),
    ('eleven extents, 21 GiB', 21 * GIB, 11, 690, 692),
)

# The non-empty source: a 5 GiB image holding three 64 KiB blocks, one in
# each of the three extents the conversion writes. Each is grain-aligned and
# grain-sized, so each costs exactly one grain, and the grains are spread so
# that a model summing them per extent and a model summing them once over the
# image can still be told apart by the per-extent lengths.
SOURCE_BYTES = 5 * GIB
SOURCE_DATA = (
    (8 * 1024 * 1024, GRAIN_BYTES),
    (2 * GIB + 128 * 1024, GRAIN_BYTES),
    (4 * GIB + GRAIN_BYTES, GRAIN_BYTES),
)
# The same, for the size whose last extent is a partial grain, with its last
# block in that grain: the grain reaches past the extent's capacity and is
# allocated whole regardless.
TAIL_SOURCE_BYTES = NON_GRAIN_MULTIPLE_BYTES
TAIL_SOURCE_DATA = (
    (8 * 1024 * 1024, GRAIN_BYTES),
    (TAIL_SOURCE_BYTES - SECTOR, SECTOR),
)


def descriptor_bound(extent_count):
    """The length measure allows for a descriptor of `extent_count` extents."""
    return DESCRIPTOR_BOUND_BASE + DESCRIPTOR_BOUND_PER_EXTENT * extent_count


def extent_capacities(virtual_size):
    """Each extent's capacity in bytes, as the 2 GiB split implies."""
    whole, remainder = divmod(virtual_size, EXTENT_BYTES)
    return [EXTENT_BYTES] * whole + ([remainder] if remainder else [])


def grains_covering(byte_count):
    """`byte_count` rounded up to a whole number of grains."""
    return -(-byte_count // GRAIN_BYTES) * GRAIN_BYTES


class _SplitMeasureBase(InstarTestBase):
    """Running measure, running the writer, and reading back what it wrote."""

    def run_instar(self, *args, timeout=CONVERT_TIMEOUT):
        cmd = [str(self.get_instar_binary()), *[str(one) for one in args]]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.stdout, result.stderr, result.returncode

    def measure_json(self, subformat, *target, spelling='-o'):
        """measure's JSON answer for a split target, asserted to have succeeded.

        `spelling` selects which of the two ways of naming a subformat is
        used. They reach the config byte through entirely separate parsers --
        `--subformat` through clap's value list and `-o subformat=` through
        measure's own option parser, applied afterwards as an override -- so
        a widening of one would leave the other refusing.
        """
        option = (f'subformat={subformat}',) if spelling == '-o' else (subformat,)
        stdout, stderr, rc = self.run_instar('measure', '-O', 'vmdk', spelling, *option,
                                             *target, '--output', 'json')
        self.assertEqual(0, rc, f'measure -O vmdk {spelling} {subformat} failed: {stderr}')
        return json.loads(stdout)

    def create_split(self, subformat, path, virtual_size):
        """`create` the same target measure was just asked about."""
        _, stderr, rc = self.run_instar('create', '-q', '-f', 'vmdk',
                                        '-o', f'subformat={subformat}', path, virtual_size)
        self.assertEqual(0, rc, f'create of a {virtual_size} byte {subformat} VMDK failed: {stderr}')

    def convert_split(self, subformat, source, path):
        """`convert` into the same target measure was just asked about."""
        _, stderr, rc = self.run_instar('convert', '-O', 'vmdk', '--subformat', subformat,
                                        source, path)
        self.assertEqual(0, rc, f'converting {source} into a {subformat} VMDK failed: {stderr}')

    def written_lengths(self, descriptor):
        """Every extent's apparent length in descriptor order, and the descriptor's own.

        Read through the descriptor rather than by listing the directory, so
        that a writer which left a file behind that the descriptor does not
        declare is not quietly counted as part of the image.
        """
        text, _ = read_descriptor(descriptor)
        extents = descriptor_extents(text)
        self.assertTrue(extents, f'{descriptor} declares no extents')
        directory = Path(descriptor).parent
        return ([(directory / one['filename']).stat().st_size for one in extents],
                Path(descriptor).stat().st_size)

    def assert_prediction_covers(self, label, predicted, extent_lengths, descriptor_bytes):
        """The three statements the prediction makes about the files that got written.

        The extent bytes are exact, the total is never short, and the
        overshoot is the descriptor bound less the descriptor that was
        actually written -- an equality rather than a ceiling, so that
        tightening either end of it is a deliberate change.
        """
        bound = descriptor_bound(len(extent_lengths))
        written_extents = sum(extent_lengths)
        written_total = written_extents + descriptor_bytes
        self.assertEqual(written_extents, predicted - bound,
                         f'{label}: measure predicts {predicted - bound} extent bytes, '
                         f'the writer wrote {written_extents} ({extent_lengths})')
        self.assertGreaterEqual(predicted, written_total,
                                f'{label}: measure predicts {predicted}, under the '
                                f'{written_total} bytes the writer wrote')
        self.assertEqual(bound - descriptor_bytes, predicted - written_total,
                         f'{label}: the overshoot is {predicted - written_total}, not the '
                         f'{bound - descriptor_bytes} the bound of {bound} leaves over a '
                         f'{descriptor_bytes} byte descriptor')

    def write_source(self, path, virtual_size, blocks):
        """A sparse raw file of `virtual_size` holding `blocks`, and its qcow2 copy.

        The qcow2 is what gets measured. A raw source cannot be used: instar's
        raw scanner reports every block of a sparse file as allocated, a
        divergence `docs/measure.md` registers, and its `required` would be
        the fully allocated figure rather than the cost of the data. It is
        built by instar rather than by `qemu-img` so that the case does not
        skip where no qemu-img is installed.
        """
        raw = Path(path).with_suffix('.raw')
        with open(raw, 'wb') as handle:
            handle.truncate(virtual_size)
            for offset, length in blocks:
                handle.seek(offset)
                handle.write(b'\xab' * length)
        _, stderr, rc = self.run_instar('convert', '-O', 'qcow2', raw, path)
        self.assertEqual(0, rc, f'building the qcow2 source failed: {stderr}')
        return Path(path)


class TestMeasureVmdkSplitSpellings(_SplitMeasureBase):
    """The two ways of naming a split subformat answer the same thing."""

    def test_both_spellings_agree_for_every_size(self):
        """`-o subformat=` and `--subformat` give byte-identical answers.

        The two are separate code paths to the same config byte, and the `-o`
        override is applied after the `--subformat` match rather than through
        it, so neither spelling proves the other.
        """
        for subformat in (SPLIT_FLAT, SPLIT_SPARSE):
            for label, virtual_size, _, _, _ in CASES:
                with self.subTest(subformat=subformat, case=label):
                    option = self.measure_json(subformat, '--size', virtual_size, spelling='-o')
                    flag = self.measure_json(subformat, '--size', virtual_size, spelling='--subformat')
                    self.assertEqual(option, flag,
                                     f'{subformat} at {virtual_size} bytes: -o says {option}, '
                                     f'--subformat says {flag}')

    def test_both_spellings_agree_on_the_human_output_too(self):
        """The default output is compared as the bytes it is, not as parsed numbers.

        `--output json` and the human form are rendered separately, so a
        spelling that reached a different model would be invisible in a
        comparison of only one of them.
        """
        for subformat in (SPLIT_FLAT, SPLIT_SPARSE):
            with self.subTest(subformat=subformat):
                option, _, option_rc = self.run_instar('measure', '-O', 'vmdk', '-o',
                                                       f'subformat={subformat}', '--size', 5 * GIB)
                flag, _, flag_rc = self.run_instar('measure', '-O', 'vmdk', '--subformat',
                                                   subformat, '--size', 5 * GIB)
                self.assertEqual(0, option_rc)
                self.assertEqual(0, flag_rc)
                self.assertEqual(option, flag)


class TestMeasureVmdkSplitFlatAgainstCreate(_SplitMeasureBase):
    """The split-flat prediction against the files `create` writes."""

    def test_the_prediction_covers_exactly_what_create_writes(self):
        """Extent bytes exact, total never short, overshoot the bound less the descriptor."""
        for label, virtual_size, extents, flat_descriptor, _ in CASES:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as workdir:
                measured = self.measure_json(SPLIT_FLAT, '--size', virtual_size)
                descriptor = Path(workdir) / IMAGE_NAME
                self.create_split(SPLIT_FLAT, descriptor, virtual_size)
                extent_lengths, descriptor_bytes = self.written_lengths(descriptor)
                self.assertEqual(extents, len(extent_lengths))
                self.assertEqual(flat_descriptor, descriptor_bytes,
                                 f'{label}: the descriptor is {descriptor_bytes} bytes, not the '
                                 f'measured {flat_descriptor}')
                self.assert_prediction_covers(label, measured['required'], extent_lengths,
                                              descriptor_bytes)

    def test_the_extent_files_are_the_virtual_size_between_them(self):
        """A flat extent holds the bytes it maps and nothing else.

        This is what makes the extent term predictable at all, and it is the
        half of the model a wrong split size would break without changing the
        extent count.
        """
        for label, virtual_size, _, _, _ in CASES:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as workdir:
                descriptor = Path(workdir) / IMAGE_NAME
                self.create_split(SPLIT_FLAT, descriptor, virtual_size)
                extent_lengths, _ = self.written_lengths(descriptor)
                self.assertEqual(extent_capacities(virtual_size), extent_lengths)
                self.assertEqual(virtual_size, sum(extent_lengths))

    def test_required_and_fully_allocated_are_equal(self):
        """Nothing in a flat image is allocated on demand, so the two figures are one.

        That is `monolithicFlat`'s rule, and the split layout inherits it: the
        extents are their full length the moment they exist.
        """
        for label, virtual_size, _, _, _ in CASES:
            with self.subTest(case=label):
                measured = self.measure_json(SPLIT_FLAT, '--size', virtual_size)
                self.assertEqual(measured['required'], measured['fully-allocated'], label)

    def test_a_descriptor_outgrows_one_sector_before_it_outgrows_the_bound(self):
        """Why the bound has to grow with the extent count rather than stay a sector.

        Both subformats' descriptors are checked against the bound at every
        extent count here, and the eleven-extent case is checked against the
        one sector a monolithic descriptor is bounded by: it exceeds it,
        which is the measurement that says reusing the monolithic bound for a
        split image would under-report `required`.
        """
        for label, _, extents, flat_descriptor, sparse_descriptor in CASES:
            with self.subTest(case=label):
                for written in (flat_descriptor, sparse_descriptor):
                    self.assertLess(written, descriptor_bound(extents), label)
        eleven = [one for one in CASES if one[2] == 11]
        self.assertEqual(1, len(eleven), 'the eleven-extent case is what this asserts about')
        self.assertGreater(eleven[0][3], DESCRIPTOR_BOUND_BASE,
                           'an eleven-extent descriptor no longer exceeds one sector, so the '
                           'reason the bound scales with the extent count has gone')


class TestMeasureVmdkSplitSparseAgainstCreate(_SplitMeasureBase):
    """The split-sparse prediction against the files `create` writes."""

    def test_the_prediction_covers_exactly_what_create_writes(self):
        """An empty split-sparse image costs its metadata, and `required` says so.

        Every extent file is written whether or not it will ever hold a
        grain, so an empty image's whole cost is the per-extent overhead plus
        the descriptor -- and that overhead is the term a model which
        measured only the first extent, or only the grains, would get wrong.
        """
        for label, virtual_size, extents, _, sparse_descriptor in CASES:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as workdir:
                measured = self.measure_json(SPLIT_SPARSE, '--size', virtual_size)
                descriptor = Path(workdir) / IMAGE_NAME
                self.create_split(SPLIT_SPARSE, descriptor, virtual_size)
                extent_lengths, descriptor_bytes = self.written_lengths(descriptor)
                self.assertEqual(extents, len(extent_lengths))
                self.assertEqual(sparse_descriptor, descriptor_bytes,
                                 f'{label}: the descriptor is {descriptor_bytes} bytes, not the '
                                 f'measured {sparse_descriptor}')
                self.assert_prediction_covers(label, measured['required'], extent_lengths,
                                              descriptor_bytes)

    def test_each_extent_costs_the_overhead_its_own_geometry_implies(self):
        """Per extent, the file is exactly its metadata, rounded up to a grain.

        The per-extent figure matters on its own and not only in the sum: a
        model that charged every extent the first one's overhead would get a
        whole-extent image right and every remainder wrong.
        """
        for label, virtual_size, _, _, _ in CASES:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as workdir:
                descriptor = Path(workdir) / IMAGE_NAME
                self.create_split(SPLIT_SPARSE, descriptor, virtual_size)
                extent_lengths, _ = self.written_lengths(descriptor)
                expected = [sparse_geometry(capacity // SECTOR).overhead_sectors * SECTOR
                            for capacity in extent_capacities(virtual_size)]
                self.assertEqual(expected, extent_lengths, label)

    def test_fully_allocated_adds_every_grain_to_required(self):
        """The fully allocated figure is the empty cost plus a grain for every grain.

        A partial last grain counts whole, which is where the figure parts
        company with the virtual size.
        """
        for label, virtual_size, _, _, _ in CASES:
            with self.subTest(case=label):
                measured = self.measure_json(SPLIT_SPARSE, '--size', virtual_size)
                grains = sum(grains_covering(capacity)
                             for capacity in extent_capacities(virtual_size))
                self.assertEqual(measured['required'] + grains, measured['fully-allocated'], label)

    def test_the_capacity_is_recorded_exactly_and_only_the_grain_rounds(self):
        """A size that is not a whole grain is recorded as it was given.

        `create -f vmdk` rounds a monolithicSparse capacity up to a grain and
        records the rounded figure, where qemu-img records the exact size.
        The split writers do not, and a measure model that assumed they did
        would over-report by up to a grain per image while still looking
        plausible.
        """
        with tempfile.TemporaryDirectory() as workdir:
            descriptor = Path(workdir) / IMAGE_NAME
            self.create_split(SPLIT_SPARSE, descriptor, NON_GRAIN_MULTIPLE_BYTES)
            text, _ = read_descriptor(descriptor)
            declared = [one['sectors'] for one in descriptor_extents(text)]
            self.assertEqual([capacity // SECTOR
                              for capacity in extent_capacities(NON_GRAIN_MULTIPLE_BYTES)],
                             declared)
            self.assertEqual(NON_GRAIN_MULTIPLE_BYTES, sum(declared) * SECTOR)
            self.assertNotEqual(0, declared[-1] % DEFAULT_GRAIN_SECTORS,
                                'the last extent is a whole number of grains, so this case '
                                'no longer covers a partial one')


class TestMeasureVmdkSplitAgainstConvert(_SplitMeasureBase):
    """The prediction for a source with data in it, against what `convert` writes.

    The empty cases above exercise the overhead and the bound and nothing
    else: every one of them predicts an image with no grain in it. These
    exercise the allocated-grain term, which is the part of the model that
    depends on the source rather than on the size.
    """

    def test_a_non_empty_source_predicts_what_convert_writes_sparse(self):
        """Three grains in three extents, predicted and then written."""
        with tempfile.TemporaryDirectory() as workdir:
            source = self.write_source(Path(workdir) / 'in.qcow2', SOURCE_BYTES, SOURCE_DATA)
            measured = self.measure_json(SPLIT_SPARSE, source)
            descriptor = Path(workdir) / IMAGE_NAME
            self.convert_split(SPLIT_SPARSE, source, descriptor)
            extent_lengths, descriptor_bytes = self.written_lengths(descriptor)
            self.assert_prediction_covers('5 GiB source, three grains', measured['required'],
                                          extent_lengths, descriptor_bytes)
            overhead = [sparse_geometry(capacity // SECTOR).overhead_sectors * SECTOR
                        for capacity in extent_capacities(SOURCE_BYTES)]
            self.assertEqual([one + GRAIN_BYTES for one in overhead], extent_lengths,
                             'each extent should hold its overhead and exactly one grain')

    def test_a_non_empty_source_predicts_what_convert_writes_flat(self):
        """A flat conversion costs its full extents whatever the source holds.

        The source is the same one the sparse case uses, so the pair says
        plainly that the two subformats answer differently for one source --
        which is the whole reason the subformat reaches the model at all.
        """
        with tempfile.TemporaryDirectory() as workdir:
            source = self.write_source(Path(workdir) / 'in.qcow2', SOURCE_BYTES, SOURCE_DATA)
            measured = self.measure_json(SPLIT_FLAT, source)
            descriptor = Path(workdir) / IMAGE_NAME
            self.convert_split(SPLIT_FLAT, source, descriptor)
            extent_lengths, descriptor_bytes = self.written_lengths(descriptor)
            self.assert_prediction_covers('5 GiB source, flat', measured['required'],
                                          extent_lengths, descriptor_bytes)
            self.assertEqual(measured['required'], measured['fully-allocated'])
            self.assertEqual(SOURCE_BYTES, sum(extent_lengths))

    def test_a_grain_in_a_partial_last_grain_is_predicted_whole(self):
        """Data in the last grain of a partial extent costs a whole grain.

        The grain reaches past the extent's capacity, and the writer
        allocates it whole. A model that charged only the bytes inside the
        capacity would under-report, and `required` under-reporting is the
        one failure this suite exists to catch.
        """
        with tempfile.TemporaryDirectory() as workdir:
            source = self.write_source(Path(workdir) / 'in.qcow2', TAIL_SOURCE_BYTES,
                                       TAIL_SOURCE_DATA)
            measured = self.measure_json(SPLIT_SPARSE, source)
            descriptor = Path(workdir) / IMAGE_NAME
            self.convert_split(SPLIT_SPARSE, source, descriptor)
            extent_lengths, descriptor_bytes = self.written_lengths(descriptor)
            self.assert_prediction_covers('2049 MiB and a sector source', measured['required'],
                                          extent_lengths, descriptor_bytes)
            overhead = [sparse_geometry(capacity // SECTOR).overhead_sectors * SECTOR
                        for capacity in extent_capacities(TAIL_SOURCE_BYTES)]
            self.assertEqual([one + GRAIN_BYTES for one in overhead], extent_lengths,
                             'the partial last grain should be allocated whole')

    def test_the_prediction_follows_the_number_of_allocated_grains(self):
        """One more grain in the source is one more grain in the prediction.

        Measured as a difference between two sources rather than against a
        figure, so it says that the grain term tracks the source and not
        merely that one number came out right.
        """
        with tempfile.TemporaryDirectory() as workdir:
            fewer = self.write_source(Path(workdir) / 'fewer.qcow2', SOURCE_BYTES,
                                      SOURCE_DATA[:1])
            more = self.write_source(Path(workdir) / 'more.qcow2', SOURCE_BYTES, SOURCE_DATA)
            lower = self.measure_json(SPLIT_SPARSE, fewer)
            upper = self.measure_json(SPLIT_SPARSE, more)
            self.assertEqual(2 * GRAIN_BYTES, upper['required'] - lower['required'],
                             f'two more grains in the source should cost two grains: '
                             f'{lower["required"]} against {upper["required"]}')
            self.assertEqual(lower['fully-allocated'], upper['fully-allocated'],
                             'the fully allocated figure does not depend on the source')
