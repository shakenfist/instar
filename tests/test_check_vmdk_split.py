"""`check` and `resize` against a damaged `twoGbMaxExtent` VMDK, one extent at a time.

A split VMDK is a descriptor and several extent files, and `check` has to
look at every one of them. It once looked at the first alone, so an image
whose second extent was truncated, or whose third extent had no grain
directory, was called clean. These tests damage each of the first, second and
last extent of a three-extent image in turn and hold `check` to what the
damage warrants. Which exit code that is depends on where `qemu-img` stops
looking, and the answers fall in three groups.

**Exit 1, refused when the chain is discovered and before the guest runs.**
An extent whose VMDK4 magic is gone, one shorter than the metadata its own
header declares, and one that is not there at all. `qemu-img info` refuses
all three when it opens the image, with the same message `check` gives, so
this is parity and not instar's own convention. The length test is sharp: it
compares the length rounded up to a whole sector with the header's overhead,
so an extent declaring 640 sectors is refused at 327,168 bytes and passes
discovery at 327,169. Both sides of that are pinned.

**Exit 2, found by the guest's grain walk.** A grain directory offset that is
the footer sentinel or points past the end of the file, a grain directory
entry past the end, a grain table entry past the end, and a grain table entry
in one extent that points into the next one. `qemu-img` opens through most of
these and `qemu-img check` never exits 2 on a VMDK at all, so the exit code is
instar's own and not parity; it is what `check` already answered for the first
extent and for every `monolithicSparse` image.

**Exit 0, and these matter as much as the failures.** A sound image, an
extent cut off inside its grain data with its metadata intact, and a
descriptor whose declared span is longer or shorter than the extent file.
`qemu-img` accepts all of them, so none may tighten later. A grain that
`qemu-img` finds missing its tail is a read of zeros, not an error, and the
same holds here at the default 64 KiB sector size.

The one place instar is stricter than `qemu-img` inside an extent it opened is
a truncated grain read at `--sector-size 512` or `4096`: the guest then reads
in sectors small enough to notice that the last grain is short, and exits 2.
`monolithicSparse` has always answered the same way at those sizes, so a split
image now matches that shipped behaviour rather than gaining new strictness.

Fixtures are made when a test runs and are never committed. A split-sparse
extent is mostly holes and git-LFS stores holes as bytes; the data-bearing
image is built once per process, from a blank `create` with a grain mapped into
each extent, and every test damages its own copy, never the original. A split-flat image is created
fresh each time, because copying one would materialise 5 GiB of zeros.
"""

import atexit
import json
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase
from helpers import qemu_pins
from helpers.vmdk_structure import (HEADER_DESCRIPTOR_OFFSET, HEADER_GD_OFFSET,
                                    HEADER_OVERHEAD, HEADER_RGD_OFFSET,
                                    descriptor_extents, read_descriptor)
from test_create_vmdk_split_flat import GIB, SECTOR

SPLIT_FLAT = 'twoGbMaxExtentFlat'
SPLIT_SPARSE = 'twoGbMaxExtentSparse'

# Five GiB is three extents: two whole ones and a one GiB tail.
IMAGE_BYTES = 5 * GIB
IMAGE_STEM = 'split'
COMMAND_TIMEOUT = 300

# The extents are named by where they sit, which is also how a damage report
# reads: "the second extent exited 0".
POSITIONS = ((0, 'first'), (1, 'second'), (2, 'last'))

# Where in its extent's address space each extent's one grain of data goes, as a
# grain index inside the first grain table: 16 grains of 64 KiB is 1 MiB in.
GRAIN_INDEX = 16
GRAIN_BYTES = 64 * 1024
FILL = b'\xab'

# A sector number far beyond any extent, in the grain directory, grain table or
# header: 0x10000000 sectors is 128 GiB.
PAST_EOF_SECTORS = 0x10000000
GD_FOOTER_SENTINEL = 0xFFFFFFFFFFFFFFFF
# How far a descriptor's declared span is moved from the extent file's length.
SPAN_SKEW_SECTORS = 65536

# `qemu-img` builds the parity check runs against, besides the host's. The
# floor and the ceiling are both here because a change in either direction is
# the kind of thing a version-specific regression hides in.
PARITY_VERSIONS = ('6.0.0', '7.2.0', '8.2.0', '9.0.0', '10.0.0', '10.2.0')

# Bytes of grain data left in an extent cut off inside a grain.
GRAIN_PREFIX_BYTES = 32 * 1024

_PRISTINE_SPARSE = {}


def _instar_run(binary, *args):
    result = subprocess.run([str(binary), *[str(one) for one in args]], capture_output=True, text=True,
                            timeout=COMMAND_TIMEOUT)
    return result.stdout, result.stderr, result.returncode


def _pristine_sparse(binary):
    """The data-bearing split-sparse image, built once per process, and its directory.

    It is a blank image from `create` with one grain written into each extent
    by `_add_grain`, rather than a `convert` of a sparse raw file: `convert`
    reads all 5 GiB of the source, and one of these is built per stestr worker.
    The directory is removed when the process exits. Nothing in it is ever
    damaged; tests copy it.
    """
    if 'directory' not in _PRISTINE_SPARSE:
        directory = Path(tempfile.mkdtemp(prefix='check-vmdk-split-'))
        atexit.register(shutil.rmtree, directory, ignore_errors=True)
        image = directory / f'{IMAGE_STEM}.vmdk'
        _, stderr, rc = _instar_run(binary, 'create', '-q', '-f', 'vmdk', '-o', f'subformat={SPLIT_SPARSE}', image,
                                    IMAGE_BYTES)
        if rc != 0:
            shutil.rmtree(directory, ignore_errors=True)
            raise RuntimeError(f'building the split-sparse fixture failed: {stderr}')
        for extent in _Image(image).extents:
            _add_grain(extent)
        _PRISTINE_SPARSE['directory'] = directory
    return _PRISTINE_SPARSE['directory']


class _Image:
    """A split image in a directory of its own: the descriptor and the extents in descriptor order."""

    def __init__(self, descriptor):
        self.descriptor = Path(descriptor)
        text, _ = read_descriptor(self.descriptor)
        self.declared = descriptor_extents(text)
        self.extents = [self.descriptor.parent / one['filename'] for one in self.declared]


def _patch(path, offset, fmt, value):
    with open(path, 'r+b') as handle:
        handle.seek(offset)
        handle.write(struct.pack(fmt, value))


def _read(path, offset, fmt):
    with open(path, 'rb') as handle:
        handle.seek(offset)
        return struct.unpack(fmt, handle.read(struct.calcsize(fmt)))[0]


def _overhead_bytes(extent):
    """What the extent's own header says its metadata occupies."""
    return _read(extent, HEADER_OVERHEAD, '<Q') * SECTOR


def _first_grain_table_entry(extent):
    """The file offsets of the first populated grain directory entry and of the first grain it maps.

    The grain table entry is found by walking the extent's own grain directory,
    so the damage lands on a real entry wherever the writer put it.
    """
    directory = _read(extent, HEADER_GD_OFFSET, '<Q') * SECTOR
    for slot in range(64):
        table_sector = _read(extent, directory + 4 * slot, '<I')
        if table_sector == 0:
            continue
        for index in range(512):
            grain_sector = _read(extent, table_sector * SECTOR + 4 * index, '<I')
            if grain_sector:
                return directory + 4 * slot, table_sector * SECTOR + 4 * index
    raise AssertionError(f'{extent} maps no grain, so there is nothing to damage')


def _add_grain(extent):
    """Append one grain of data to a blank sparse extent and map it, in both grain tables.

    The grain goes at the end of the file, which is grain aligned because the
    overhead is, and is mapped at `GRAIN_INDEX` in the first grain table of the
    grain directory and of the redundant one, as a writer would.
    """
    grain_sector = os.path.getsize(extent) // SECTOR
    with open(extent, 'ab') as handle:
        handle.write(FILL * GRAIN_BYTES)
    for directory_offset in (HEADER_GD_OFFSET, HEADER_RGD_OFFSET):
        directory = _read(extent, directory_offset, '<Q') * SECTOR
        table = _read(extent, directory, '<I') * SECTOR
        _patch(extent, table + 4 * GRAIN_INDEX, '<I', grain_sector)


def damage_magic(extent):
    _patch(extent, 0, '<4s', b'XXXX')


def damage_gd_sentinel(extent):
    _patch(extent, HEADER_GD_OFFSET, '<Q', GD_FOOTER_SENTINEL)


def damage_gd_past_eof(extent):
    _patch(extent, HEADER_GD_OFFSET, '<Q', PAST_EOF_SECTORS)


def damage_gde_past_eof(extent):
    entry, _ = _first_grain_table_entry(extent)
    _patch(extent, entry, '<I', PAST_EOF_SECTORS)


def damage_gte_past_eof(extent):
    _, entry = _first_grain_table_entry(extent)
    _patch(extent, entry, '<I', PAST_EOF_SECTORS)


def damage_gte_into_next_extent(extent):
    """Point the first grain at the sector just past this extent's own end."""
    _, entry = _first_grain_table_entry(extent)
    _patch(extent, entry, '<I', os.path.getsize(extent) // SECTOR)


def damage_truncate_inside_grain(extent):
    os.truncate(extent, _overhead_bytes(extent) + GRAIN_PREFIX_BYTES)


def damage_truncate_to_header(extent):
    os.truncate(extent, SECTOR)


def damage_remove(extent):
    os.unlink(extent)


def damage_embedded_descriptor_names_two_extents(extent):
    """Write two extent lines into the extent's own reserved descriptor region."""
    region = _read(extent, HEADER_DESCRIPTOR_OFFSET, '<Q') * SECTOR
    assert region, f'{extent} has no embedded descriptor region'
    with open(extent, 'r+b') as handle:
        handle.seek(region)
        handle.write(b'RW 1 FLAT "a" 0\nRW 1 FLAT "b" 0\n\0')


class _SplitCheckBase(InstarTestBase):
    """Making split images, damaging copies of them and running `check` over the result."""

    def setUp(self):
        super().setUp()
        self.workdir = Path(tempfile.mkdtemp(prefix='check-vmdk-split-test-'))
        self.addCleanup(shutil.rmtree, self.workdir, ignore_errors=True)
        self.instar = self.get_instar_binary()
        self._copies = 0

    def run_instar(self, *args):
        return _instar_run(self.instar, *args)

    def check(self, image, *options):
        """`check` over an image's descriptor: (stdout, stderr, exit code)."""
        descriptor = image.descriptor if isinstance(image, _Image) else image
        return self.run_instar('check', *options, descriptor)

    def fresh_dir(self):
        self._copies += 1
        directory = self.workdir / f'case-{self._copies}'
        directory.mkdir()
        return directory

    def sparse_image(self):
        """A copy of the data-bearing split-sparse image, in a directory of its own."""
        pristine = _pristine_sparse(self.instar)
        directory = self.fresh_dir()
        for source in sorted(pristine.iterdir()):
            shutil.copy(source, directory / source.name)
        return _Image(directory / f'{IMAGE_STEM}.vmdk')

    def blank_sparse_image(self):
        """A split-sparse image with no grains, created rather than converted."""
        return self.created_image(SPLIT_SPARSE)

    def flat_image(self):
        """A fresh split-flat image. Its extents are holes, so creating one is free and copying one is not."""
        return self.created_image(SPLIT_FLAT)

    def created_image(self, subformat):
        directory = self.fresh_dir()
        image = directory / f'{IMAGE_STEM}.vmdk'
        _, stderr, rc = self.run_instar('create', '-q', '-f', 'vmdk', '-o', f'subformat={subformat}', image,
                                        IMAGE_BYTES)
        self.assertEqual(0, rc, f'creating a {subformat} image failed: {stderr}')
        built = _Image(image)
        self.assertEqual(3, len(built.extents), f'{subformat} at {IMAGE_BYTES} bytes should be three extents')
        return built

    def set_span(self, image, index, delta_sectors):
        """Rewrite one extent line of the descriptor to declare `delta_sectors` more (or fewer) sectors."""
        text, _ = read_descriptor(image.descriptor)
        declared = image.declared[index]
        old = f'RW {declared["sectors"]} {declared["kind"]} "{declared["filename"]}"'
        new = f'RW {declared["sectors"] + delta_sectors} {declared["kind"]} "{declared["filename"]}"'
        self.assertEqual(1, text.count(old), f'{old!r} not found exactly once in the descriptor')
        image.descriptor.write_text(text.replace(old, new))

    def sweep(self, make_image, damage, *options):
        """Damage each extent in turn on a fresh image: [(position name, stdout, stderr, exit code)]."""
        results = []
        for index, name in POSITIONS:
            image = make_image()
            damage(image, index)
            stdout, stderr, rc = self.check(image, *options)
            results.append((name, stdout, stderr, rc))
        return results

    def assert_sweep(self, results, expected_rc, label, *, stdout_has=None, stderr_has=None, stderr_lacks=None):
        """Every position exited `expected_rc` and its output says what it should.

        All positions are reported together rather than stopping at the first,
        because which of the three disagrees is most of the diagnosis. A loop
        of `subTest` is not used: a failing subTest is left unresolved by
        stestr and the run reads as a lost worker.
        """
        problems = []
        for name, stdout, stderr, rc in results:
            if rc != expected_rc:
                problems.append(f'{name} extent: exit {rc}, expected {expected_rc}; stdout {stdout!r} '
                                f'stderr {stderr!r}')
                continue
            if stdout_has is not None and stdout_has not in stdout:
                problems.append(f'{name} extent: stdout lacks {stdout_has!r}: {stdout!r}')
            if stderr_has is not None and stderr_has not in stderr:
                problems.append(f'{name} extent: stderr lacks {stderr_has!r}: {stderr!r}')
            if stderr_lacks is not None and stderr_lacks in stderr:
                problems.append(f'{name} extent: stderr contains {stderr_lacks!r}: {stderr!r}')
        self.assertEqual([], problems, f'{label}: {len(problems)} of {len(results)} positions wrong')

    def assert_errors_found(self, make_image, damage, label, *options):
        """The guest's grain walk exits 2 on the damage, at every position, and says it found errors."""
        results = self.sweep(make_image, damage, '--output', 'json', *options)
        self.assert_sweep(results, 2, label)
        problems = []
        for name, stdout, _, _ in results:
            report = json.loads(stdout)
            if report['check-errors'] < 1 or report['format'] != 'vmdk':
                problems.append(f'{name} extent: reported {report}')
        self.assertEqual([], problems, f'{label}: exit 2 without an error in the report')

    def assert_clean(self, results, label):
        self.assert_sweep(results, 0, label, stdout_has='No errors were found')


def _on_extent(damage):
    """Adapt a one-extent damage function to the (image, index) shape a sweep applies."""
    def apply(image, index):
        damage(image.extents[index])
    return apply


class TestCheckSplitSound(_SplitCheckBase):
    """A split image nobody damaged is clean, and `qemu-img check` agrees."""

    def assert_clean_image(self, image, label):
        stdout, stderr, rc = self.check(image)
        self.assertEqual(0, rc, f'{label}: exit {rc}, stdout {stdout!r} stderr {stderr!r}')
        self.assertIn('No errors were found on the image.', stdout)

    def test_sound_split_sparse_is_clean(self):
        """The data-bearing image, and a blank one, exit 0 and say so."""
        self.assert_clean_image(self.sparse_image(), 'data-bearing split-sparse')
        self.assert_clean_image(self.blank_sparse_image(), 'blank split-sparse')

    def test_sound_split_flat_is_clean(self):
        self.assert_clean_image(self.flat_image(), 'split-flat')

    def test_a_flat_extent_after_a_sparse_one_is_not_walked(self):
        """A descriptor that leads with a sparse extent and names a flat one later is clean.

        A flat extent has no grain metadata to walk, and walking one as though
        it had would read its payload as a header and report errors on a sound
        image. `qemu-img check` exits 0 on the same image. instar's writers
        never produce this shape, so the descriptor is rewritten here: the
        second extent of a three GiB split-sparse image is replaced by a flat
        file of the same span. A descriptor led by a flat extent takes another
        route entirely, which is why the sparse extent comes first.
        """
        directory = self.fresh_dir()
        descriptor = directory / f'{IMAGE_STEM}.vmdk'
        _, stderr, rc = self.run_instar('create', '-q', '-f', 'vmdk', '-o', f'subformat={SPLIT_SPARSE}', descriptor,
                                        3 * GIB)
        self.assertEqual(0, rc, f'creating the image failed: {stderr}')
        image = _Image(descriptor)
        self.assertEqual(2, len(image.extents), 'three GiB should be two extents')

        second = image.declared[1]
        flat = directory / f'{IMAGE_STEM}-f002.vmdk'
        with open(flat, 'wb') as handle:
            handle.truncate(second['sectors'] * SECTOR)
        image.extents[1].unlink()
        text, _ = read_descriptor(descriptor)
        old = f'RW {second["sectors"]} {second["kind"]} "{second["filename"]}"'
        self.assertEqual(1, text.count(old), f'{old!r} not found exactly once in the descriptor')
        descriptor.write_text(text.replace(old, f'RW {second["sectors"]} FLAT "{flat.name}" 0'))

        self.assert_clean_image(_Image(descriptor), 'sparse extent then flat extent')

    def test_sound_split_sparse_reports_the_first_extents_allocation(self):
        """The report counts clusters on the first extent alone, three extents or not.

        That is a known limit and it is pinned so that it changes
        deliberately: the later extents are walked for errors, not counted.
        """
        stdout, _, rc = self.check(self.sparse_image(), '--output=json')
        self.assertEqual(0, rc)
        report = json.loads(stdout)
        self.assertEqual((65, 32832), (report['allocated-clusters'], report['total-clusters']))

    def test_sound_split_sparse_is_clean_at_small_sector_sizes(self):
        """The 512 and 4096 byte reads that exit 2 on a cut grain are clean on an uncut image."""
        for sector_size in ('512', '4096'):
            image = self.sparse_image()
            stdout, stderr, rc = self.check(image, '--sector-size', sector_size)
            self.assertEqual(0, rc, f'--sector-size {sector_size}: exit {rc}, stdout {stdout!r} stderr {stderr!r}')

    def qemu_exit_code(self, qemu_img, image):
        result = subprocess.run([str(qemu_img), 'check', str(image.descriptor)], capture_output=True, text=True,
                                timeout=COMMAND_TIMEOUT)
        return result.returncode, result.stdout + result.stderr

    def assert_agrees_with(self, qemu_img, label):
        """Both subformats exit the same code as this `qemu-img check`, and that code is 0."""
        problems = []
        for name, make_image in (('split-sparse', self.sparse_image), ('split-flat', self.flat_image)):
            image = make_image()
            qemu_rc, qemu_output = self.qemu_exit_code(qemu_img, image)
            _, stderr, instar_rc = self.check(image)
            if qemu_rc != instar_rc or instar_rc != 0:
                problems.append(f'{name}: instar exit {instar_rc} ({stderr!r}), qemu-img exit {qemu_rc} '
                                f'({qemu_output!r})')
        self.assertEqual([], problems, f'{label}: instar and qemu-img disagree on a sound image')

    def test_agrees_with_the_host_qemu_img(self):
        host = shutil.which('qemu-img')
        if host is None:
            self.skipTest('no qemu-img on PATH')
        self.assert_agrees_with(host, f'host qemu-img {qemu_pins.qemu_img_version(host)}')

    def test_agrees_with_pinned_qemu_img_builds(self):
        """Six pinned builds, the oldest and newest included, agree on both subformats.

        The builds must be present: a missing one is a missing dependency, and
        a test that skipped for it would turn that into a green run.
        """
        builds = qemu_pins.qemu_img_builds(self._testdata_root / 'qemu-img-binaries' / 'x86_64')
        missing = [version for version in PARITY_VERSIONS if version not in builds]
        self.assertEqual([], missing, 'pinned qemu-img builds missing from instar-testdata')
        for version in PARITY_VERSIONS:
            self.assert_agrees_with(builds[version], f'qemu-img {version}')


class TestCheckSplitRefusedAtDiscovery(_SplitCheckBase):
    """Damage `qemu-img info` refuses at open is exit 1 here, before the guest runs."""

    def refused(self, results, label, message):
        """Exit 1, the named refusal on stderr, and nothing on stdout: no report means the guest never ran."""
        self.assert_sweep(results, 1, label, stderr_has=message)
        problems = [f'{name} extent: stdout {stdout!r}' for name, stdout, _, _ in results if stdout]
        self.assertEqual([], problems, f'{label}: a report was printed, so the guest ran')

    def test_overwritten_magic_is_refused(self):
        """An extent that is no longer a VMDK4 file is refused, not read as raw.

        The first extent used to fall back to a raw read and exit 63 with
        `This image format (raw) does not support checks`, and a later one
        exited 0.
        """
        results = self.sweep(self.sparse_image, _on_extent(damage_magic))
        self.refused(results, 'overwritten magic', 'is not in VMDK format')
        self.assertEqual([], [name for name, _, stderr, _ in results if 'does not support checks' in stderr])

    def test_info_still_describes_an_image_check_refuses(self):
        """Deliberate divergence from `qemu-img info`: only `check` applies the open-time extent tests."""
        image = self.sparse_image()
        damage_magic(image.extents[1])
        _, stderr, rc = self.check(image)
        self.assertEqual(1, rc, stderr)
        stdout, stderr, rc = self.run_instar('info', image.descriptor)
        self.assertEqual(0, rc, f'stdout {stdout!r} stderr {stderr!r}')
        self.assertIn('vmdk', stdout)

    def test_truncation_below_the_metadata_is_refused(self):
        """An extent shorter than the overhead its own header declares is refused, whatever its length."""
        results = self.sweep(self.sparse_image, _on_extent(damage_truncate_to_header))
        self.refused(results, 'truncated to one sector', 'is truncated')

    def test_the_truncation_boundary_is_sharp_to_the_byte(self):
        """A whole sector short is refused; a sector rounded up to the header's overhead is not.

        Measured on a 640-sector overhead: 327,168 bytes is refused and
        327,169 passes discovery, which is a comparison of the length rounded
        up to a whole sector with the overhead. The 327,169 byte file is still
        damaged -- its first grain starts past the end -- so the guest walk
        finds it and exits 2; the point is that discovery let it through.
        """
        refused = []
        passed = []
        for index, name in POSITIONS:
            image = self.sparse_image()
            extent = image.extents[index]
            overhead = _overhead_bytes(extent)
            os.truncate(extent, overhead - SECTOR)
            refused.append((name, *self.check(image)))
            os.truncate(extent, overhead - SECTOR + 1)
            passed.append((name, *self.check(image)))
        self.refused(refused, 'one sector short of the overhead', 'is truncated')
        self.assert_sweep(passed, 2, 'one byte into the last sector of the overhead', stderr_lacks='is truncated')

    def test_the_truncation_message_names_the_numbers(self):
        """The refusal says how long the metadata is and how long the file is."""
        image = self.sparse_image()
        extent = image.extents[0]
        os.truncate(extent, _overhead_bytes(extent) - SECTOR)
        _, stderr, rc = self.check(image)
        self.assertEqual(1, rc)
        self.assertIn(extent.name, stderr)
        self.assertIn(f'declares {_overhead_bytes(extent)} bytes of metadata and the file is '
                      f'{os.path.getsize(extent)} bytes', stderr)

    def test_an_absent_extent_is_refused_for_both_subformats(self):
        """A missing extent file is an extent, not a backing file, and says so."""
        for label, make_image in (('split-sparse', self.sparse_image), ('split-flat', self.flat_image)):
            results = self.sweep(make_image, _on_extent(damage_remove))
            self.refused(results, f'absent {label} extent', 'Extent file not found')
            problems = [f'{name} extent: {stderr!r}' for name, _, stderr, _ in results if 'Backing file' in stderr]
            self.assertEqual([], problems, f'{label}: a missing extent was called a backing file')

    def test_an_absent_extent_is_named(self):
        image = self.sparse_image()
        damage_remove(image.extents[1])
        _, stderr, rc = self.check(image)
        self.assertEqual(1, rc)
        self.assertIn(image.extents[1].name, stderr)


class TestCheckSplitFoundByTheWalk(_SplitCheckBase):
    """Damage `qemu-img` opens through, or only partly sees, is exit 2 from the grain walk."""

    def test_footer_sentinel_in_gd_offset(self):
        self.assert_errors_found(self.sparse_image, _on_extent(damage_gd_sentinel),
                                 'gdOffset of 0xffff_ffff_ffff_ffff')

    def test_gd_offset_past_eof(self):
        """A grain directory offset past the end that is not the sentinel: qemu-img calls this clean."""
        self.assert_errors_found(self.sparse_image, _on_extent(damage_gd_past_eof), 'gdOffset past the end')

    def test_grain_directory_entry_past_eof(self):
        self.assert_errors_found(self.sparse_image, _on_extent(damage_gde_past_eof), 'grain directory entry past EOF')

    def test_grain_table_entry_past_eof(self):
        """The one grain-level fault `qemu-img check` also reports, as exit 1 where this is 2."""
        self.assert_errors_found(self.sparse_image, _on_extent(damage_gte_past_eof), 'grain table entry past EOF')

    def test_grain_table_entry_into_the_next_extent(self):
        """An entry in one extent addressing the bytes of the next is corrupt, wherever they sit.

        The first extent used to be bounded by the whole concatenated device
        rather than by its own file, so an entry just past its end landed in
        the second extent's bytes and `check` exited 0. The last extent has no
        neighbour, so there the same entry is simply past the end of the file.
        """
        self.assert_errors_found(self.sparse_image, _on_extent(damage_gte_into_next_extent),
                                 'grain table entry just past the extent end')

    def test_a_later_extents_descriptor_region_does_not_hide_earlier_errors(self):
        """A later extent naming several extents of its own must not turn exit 2 into 'not supported'."""
        image = self.sparse_image()
        damage_gte_past_eof(image.extents[0])
        damage_embedded_descriptor_names_two_extents(image.extents[2])
        stdout, stderr, rc = self.check(image, '--output', 'json')
        self.assertEqual(2, rc, f'stdout {stdout!r} stderr {stderr!r}')
        report = json.loads(stdout)
        self.assertGreaterEqual(report['check-errors'], 1, report)

    def test_each_error_exits_2_not_a_discovery_refusal(self):
        """Walk-found damage prints a report, which is how it differs from a refusal at discovery."""
        results = self.sweep(self.sparse_image, _on_extent(damage_gte_past_eof))
        self.assert_sweep(results, 2, 'grain table entry past EOF', stdout_has='errors were found on the image',
                          stderr_lacks='Error:')


class TestCheckSplitMustNotTighten(_SplitCheckBase):
    """Images `qemu-img` accepts stay accepted. A tightening here would be a regression."""

    def test_truncation_inside_the_grain_data_is_clean(self):
        """An extent cut off inside a grain, metadata intact, exits 0 at the default sector size.

        `qemu-img` rejects a grain table entry only when the grain starts at or
        beyond the end of the file, so a grain missing its tail reads as
        zeros. The same must hold here.
        """
        results = self.sweep(self.sparse_image, _on_extent(damage_truncate_inside_grain))
        self.assert_clean(results, 'extent cut off 32 KiB into its grain')

    def test_truncation_inside_the_grain_data_exits_2_at_small_sector_sizes(self):
        """At `--sector-size 512` or `4096` the same image exits 2, which `qemu-img` does not.

        This is not new strictness: `monolithicSparse` already answered 2 at
        these sizes before the split subformats were checked per extent, and
        `test_monolithic_sparse_does_the_same` pins that. Holding exit 0 at
        every sector size would need a partial-grain tolerance that does not
        exist for `monolithicSparse` either.
        """
        for sector_size in ('512', '4096'):
            results = self.sweep(self.sparse_image, _on_extent(damage_truncate_inside_grain), '--sector-size',
                                 sector_size)
            self.assert_sweep(results, 2, f'--sector-size {sector_size}', stdout_has='errors were found')

    def test_monolithic_sparse_does_the_same(self):
        """The precedent the split subformats follow: a cut grain is clean by default and an error at 512.

        The image is written by a pinned `qemu-img`, whose layout puts the
        grains last, so that cutting the file's tail cuts a grain and not the
        grain directory that instar's own `monolithicSparse` writer leaves
        there.
        """
        builds = qemu_pins.qemu_img_builds(self._testdata_root / 'qemu-img-binaries' / 'x86_64')
        self.assertIn('10.2.0', builds)
        directory = self.fresh_dir()
        raw = directory / 'source.raw'
        with open(raw, 'wb') as handle:
            handle.truncate(16 * 1024 * 1024)
            handle.seek(1024 * 1024)
            handle.write(FILL * GRAIN_BYTES)
        image = directory / 'mono.vmdk'
        result = subprocess.run([str(builds['10.2.0']), 'convert', '-f', 'raw', '-O', 'vmdk',
                                 '-o', 'subformat=monolithicSparse', str(raw), str(image)],
                                capture_output=True, text=True, timeout=COMMAND_TIMEOUT)
        self.assertEqual(0, result.returncode, result.stderr)
        stdout, stderr, rc = self.check(image)
        self.assertEqual(0, rc, f'sound, default sector size: stdout {stdout!r} stderr {stderr!r}')
        os.truncate(image, os.path.getsize(image) - GRAIN_BYTES + GRAIN_PREFIX_BYTES)
        stdout, stderr, rc = self.check(image)
        self.assertEqual(0, rc, f'cut, default sector size: stdout {stdout!r} stderr {stderr!r}')
        stdout, stderr, rc = self.check(image, '--sector-size', '512')
        self.assertEqual(2, rc, f'cut, --sector-size 512: stdout {stdout!r} stderr {stderr!r}')

    def test_span_longer_than_a_flat_extent_is_clean(self):
        """A descriptor declaring more than the extent file holds is served as zeros, and `qemu-img` passes it."""
        results = self.sweep(self.flat_image, lambda image, index: self.set_span(image, index, SPAN_SKEW_SECTORS))
        self.assert_clean(results, 'flat extent declared longer than its file')

    def test_span_shorter_than_a_flat_extent_is_clean(self):
        results = self.sweep(self.flat_image, lambda image, index: self.set_span(image, index, -SPAN_SKEW_SECTORS))
        self.assert_clean(results, 'flat extent declared shorter than its file')

    def test_span_longer_than_a_sparse_extent_is_clean(self):
        """`qemu-img` ignores a sparse extent's descriptor span and takes the size from the extent's header."""
        results = self.sweep(self.sparse_image, lambda image, index: self.set_span(image, index, SPAN_SKEW_SECTORS))
        self.assert_clean(results, 'sparse extent declared longer than its header')

    def test_span_shorter_than_a_sparse_extent_is_clean(self):
        results = self.sweep(self.sparse_image, lambda image, index: self.set_span(image, index, -SPAN_SKEW_SECTORS))
        self.assert_clean(results, 'sparse extent declared shorter than its header')

    def test_a_longer_extent_file_than_the_metadata_requires_is_clean(self):
        """An extent file with bytes after its last grain is not an error; only a short one is."""
        def extend(image, index):
            with open(image.extents[index], 'ab') as handle:
                handle.write(b'\0' * 4 * GRAIN_BYTES)
        results = self.sweep(self.sparse_image, extend)
        self.assert_clean(results, 'extent file longer than its metadata requires')


class TestResizeVmdkDescriptor(_SplitCheckBase):
    """`resize` refuses a VMDK descriptor, says why, and still resizes `monolithicSparse`."""

    REFUSAL = ('instar cannot resize a VMDK descriptor in place, and qemu-img cannot resize any VMDK subformat '
               'either')

    def create_vmdk(self, subformat, size):
        image = self.fresh_dir() / 'resize.vmdk'
        _, stderr, rc = self.run_instar('create', '-q', '-f', 'vmdk', '-o', f'subformat={subformat}', image, size)
        self.assertEqual(0, rc, f'creating a {subformat} image failed: {stderr}')
        return image

    def assert_refused(self, subformat, size):
        image = self.create_vmdk(subformat, size)
        before = image.read_bytes()
        stdout, stderr, rc = self.run_instar('resize', image, '+1M')
        self.assertEqual(1, rc, f'{subformat}: exit {rc}, stdout {stdout!r} stderr {stderr!r}')
        self.assertIn(self.REFUSAL, stderr, subformat)
        self.assertIn('convert', stderr, subformat)
        self.assertIn('create', stderr, subformat)
        # The refusal is about the container and not about one subformat's name, and the
        # format enum's own spelling is an implementation detail that must not reach a user.
        self.assertNotIn('VmdkDescriptor', stderr, subformat)
        for name in (SPLIT_SPARSE, SPLIT_FLAT, 'monolithicFlat'):
            self.assertNotIn(name, stderr, f'{subformat}: the refusal names {name}')
        self.assertEqual(before, image.read_bytes(), f'{subformat}: a refused resize changed the descriptor')

    def test_split_sparse_is_refused(self):
        self.assert_refused(SPLIT_SPARSE, '5G')

    def test_split_flat_is_refused(self):
        self.assert_refused(SPLIT_FLAT, '5G')

    def test_monolithic_flat_is_refused(self):
        self.assert_refused('monolithicFlat', '16M')

    def test_monolithic_sparse_still_resizes(self):
        """A VMDK4 file with its own grain directory is resized in place, so the refusal must not claim otherwise."""
        image = self.create_vmdk('monolithicSparse', '16M')
        stdout, stderr, rc = self.run_instar('resize', image, '+16M')
        self.assertEqual(0, rc, f'exit {rc}, stdout {stdout!r} stderr {stderr!r}')
        stdout, stderr, rc = self.run_instar('info', '--output', 'json', image)
        self.assertEqual(0, rc, stderr)
        self.assertEqual(32 * 1024 * 1024, json.loads(stdout)['virtual-size'])
