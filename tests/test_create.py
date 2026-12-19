"""Integration tests for `instar create`.

The smoke tests confirm end-to-end invocation works for each target
format plus a couple of error and option-flag paths. Later classes
cover -o target options, backing files, preallocation, and the
comprehensive matrix: every CREATE_CASES entry (cluster_size,
refcount_bits, subformat, preallocation, ...) compared against
qemu-img info baselines recorded across the ~80 pinned qemu-img
versions, cross-validated against the live system qemu-img, and
round-tripped through `instar check`.

These tests require /dev/kvm access for the non-raw paths.
"""

import copy
import errno
import json
import os
import resource
import shutil
import signal
import stat
import struct
import subprocess
import tempfile
from pathlib import Path

from base import QEMU_TOOL_TIMEOUT, InstarTestBase
from helpers import qemu_pins
from helpers import vhdx_structure
from helpers.info_json import FLAT_EXTENT_NAMES, assert_info_equivalent
from test_vhdx_fixed_fixtures import PARTIAL_PAST_FIRST_CHUNK, RUNTIME_CREATE_IMAGES

# ----------------------------------------------------------------------
# Differencing identity readers
#
# These parse the few fields a differencing child records about its
# parent, so a round-trip test can compare the child's claim against the
# parent's own bytes. Kept here rather than reaching for instar itself:
# the point is to check instar's output against the format, not against
# instar's reader.
# ----------------------------------------------------------------------

# VHD footer, big-endian, 512 bytes at the end of the file (with a copy
# at offset 0 for dynamic and differencing disks).
_VHD_FOOTER_SIZE = 512
_VHD_FOOTER_DATA_OFFSET = 16
_VHD_FOOTER_TIMESTAMP = 24
_VHD_FOOTER_DISK_TYPE = 60
_VHD_FOOTER_CHECKSUM = 64
_VHD_FOOTER_UUID = 68

# VHD dynamic-disk header, big-endian, at the footer's data_offset.
_VHD_DYN_PARENT_UUID = 40
_VHD_DYN_PARENT_TIMESTAMP = 56

# VHDX headers, little-endian, at fixed offsets.
_VHDX_HEADER_OFFSETS = (64 * 1024, 128 * 1024)
_VHDX_HEADER_SEQUENCE_NUMBER = 8
_VHDX_HEADER_DATA_WRITE_GUID = 32


def _vhd_footer_disk_type(data):
    """The disk_type of the VHD footer at offset 0 (4 == differencing)."""
    return struct.unpack_from('>I', data, _VHD_FOOTER_DISK_TYPE)[0]


def _vhd_footer_identity(data):
    """The (uuid, timestamp) a child of this VHD would record.

    Read from the trailing footer, which every VHD has; the copy at
    offset 0 exists only for dynamic and differencing disks.
    """
    footer = data[-_VHD_FOOTER_SIZE:]
    uuid = footer[_VHD_FOOTER_UUID:_VHD_FOOTER_UUID + 16]
    timestamp = struct.unpack_from('>I', footer, _VHD_FOOTER_TIMESTAMP)[0]
    return uuid, timestamp


def _vhd_child_parent_identity(data):
    """The (parent uuid, parent timestamp) recorded in a VHD child."""
    dyn_offset = struct.unpack_from('>Q', data, _VHD_FOOTER_DATA_OFFSET)[0]
    header = data[dyn_offset:dyn_offset + 1024]
    uuid = header[_VHD_DYN_PARENT_UUID:_VHD_DYN_PARENT_UUID + 16]
    timestamp = struct.unpack_from(
        '>I', header, _VHD_DYN_PARENT_TIMESTAMP)[0]
    return uuid, timestamp


def _stamp_vhd_footer_checksum(footer):
    """Write the VHD footer checksum a validating reader will expect.

    The field is the ones' complement of the sum of the footer's other
    508 bytes, so it is computed with the field itself zeroed.
    """
    struct.pack_into('>I', footer, _VHD_FOOTER_CHECKSUM, 0)
    struct.pack_into('>I', footer, _VHD_FOOTER_CHECKSUM,
                     (~sum(footer)) & 0xFFFFFFFF)
    return footer


def _fixed_vhd_from(dynamic_path, dest):
    """Write a fixed-subformat VHD carrying a dynamic fixture's identity.

    A fixed VHD is `current_size` bytes of data followed by the
    512-byte footer, with `disk_type` 2 and `data_offset` all-ones --
    and, crucially, *no* copy of the footer at offset 0. That is what
    makes header-only format detection call it raw.

    Built from a fixture's own footer rather than by instar so the
    identity is a real third-party one: every VHD instar writes today
    carries the same constant identity (#566), so a child of an
    instar-written parent would satisfy an identity check by comparing
    zeros to zeros.
    """
    footer = bytearray(Path(dynamic_path).read_bytes()[-_VHD_FOOTER_SIZE:])
    current_size = struct.unpack_from('>Q', footer, 48)[0]
    struct.pack_into('>Q', footer, _VHD_FOOTER_DATA_OFFSET, 0xFFFFFFFFFFFFFFFF)
    struct.pack_into('>I', footer, _VHD_FOOTER_DISK_TYPE, 2)
    # Checksum is the ones' complement of the byte sum with the
    # checksum field zeroed. Every reader that acts on a footer's
    # fields verifies it (#583), so without this the fixture would not
    # be read as a VHD at all.
    _stamp_vhd_footer_checksum(footer)
    with open(dest, 'wb') as f:
        f.truncate(current_size)
        f.seek(current_size)
        f.write(bytes(footer))
    return Path(dest)


def _vhdx_active_data_write_guid(data):
    """The DataWriteGuid of the VHDX's active header.

    The active header is the one with the higher sequence number, with
    header 1 winning a tie -- the same rule instar's reader applies.
    """
    best = None
    for offset in _VHDX_HEADER_OFFSETS:
        if data[offset:offset + 4] != b'head':
            continue
        sequence = struct.unpack_from(
            '<Q', data, offset + _VHDX_HEADER_SEQUENCE_NUMBER)[0]
        if best is None or sequence > best[0]:
            guid_at = offset + _VHDX_HEADER_DATA_WRITE_GUID
            best = (sequence, data[guid_at:guid_at + 16])
    if best is None:
        raise AssertionError('no VHDX header found')
    return best[1]


# VHDX region table: two copies, 64 KiB apart, each a 16-byte header
# ('regi', checksum, entry count, reserved) followed by 32-byte entries
# of (GUID, file offset u64, length u32, required u32).
_VHDX_REGION_TABLE_OFFSETS = (192 * 1024, 256 * 1024)
_VHDX_REGION_TABLE_HEADER_SIZE = 16
_VHDX_REGION_TABLE_ENTRY_SIZE = 32
# 2DC27766-F623-4200-9D64-115E9BFD4A08, stored mixed-endian: the first
# three groups little-endian, the last eight bytes as written.
_VHDX_BAT_REGION_GUID = (struct.pack('<IHH', 0x2DC27766, 0xF623, 0x4200)
                         + bytes.fromhex('9D64115E9BFD4A08'))


def _vhdx_bat_region(data):
    """The (file_offset, length) the VHDX's region table gives the BAT.

    Read from the first region table copy, which is the one instar
    writes first and the one a reader consults first. Parsed here rather
    than asked of `instar info`, which reports no region geometry at
    all: the point is what the file declares about itself.
    """
    for table in _VHDX_REGION_TABLE_OFFSETS:
        if data[table:table + 4] != b'regi':
            continue
        count = struct.unpack_from('<I', data, table + 8)[0]
        for i in range(count):
            at = table + _VHDX_REGION_TABLE_HEADER_SIZE + \
                i * _VHDX_REGION_TABLE_ENTRY_SIZE
            if data[at:at + 16] != _VHDX_BAT_REGION_GUID:
                continue
            offset, length = struct.unpack_from('<QI', data, at + 16)
            return offset, length
    raise AssertionError('no BAT region entry in either region table')


def _format_guid(raw):
    """Render 16 raw GUID bytes the way VHDX writes parent_linkage.

    Mixed endian: the first three groups are little-endian, the rest
    are byte order as stored, wrapped in braces and lower case.
    """
    d1, d2, d3 = struct.unpack_from('<IHH', raw, 0)
    rest = raw[8:]
    return '{{{:08x}-{:04x}-{:04x}-{}-{}}}'.format(
        d1, d2, d3, rest[:2].hex(), rest[2:].hex())


class _CreateCommandHelpers:
    """`instar create` / `instar info` wrappers, without the tests.

    A class that wants the wrappers mixes this in rather than
    subclassing a test class to inherit them: unittest discovers a
    subclass's inherited `test_` methods too, so deriving from
    `TestCreateSmoke` for its helpers runs all 28 of its
    guest-spawning cases a second time under the new name.
    """

    def run_instar_create(self, *args, timeout=60, cwd=None):
        """Helper: invoke `instar create` with the given args.

        `cwd` runs the command from a directory, so a relative `-b`
        resolves the way a user's would.

        Returns (stdout, stderr, returncode).
        """
        instar = self.get_instar_binary()
        cmd = [str(instar), 'create', *[str(a) for a in args]]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                               cwd=str(cwd) if cwd is not None else None)
            return r.stdout, r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            return '', f'Timeout after {timeout}s', -1

    def run_instar_info(self, path, *, output='human', timeout=30):
        """Helper: invoke `instar info <path>`.

        Returns (stdout, stderr, returncode).
        """
        instar = self.get_instar_binary()
        cmd = [str(instar), 'info']
        if output == 'json':
            cmd += ['--output', 'json']
        cmd.append(str(path))
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return r.stdout, r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            return '', f'Timeout after {timeout}s', -1


class TestCreateSmoke(_CreateCommandHelpers, InstarTestBase):
    """End-to-end smoke tests for `instar create`."""

    # ------------------------------------------------------------------
    # Baseline reachability
    # ------------------------------------------------------------------

    def test_create_baselines_present(self):
        """The create-info-json baselines must be reachable via get_output_profiles."""
        profiles = self.get_output_profiles(output_type='json', command='create')
        self.assertIn('profiles', profiles)
        self.assertGreater(len(profiles['profiles']), 0,
                           'expected at least one create-info-json profile')
        self.assertIn('version_to_profile', profiles)
        self.assertGreater(len(profiles['version_to_profile']), 0,
                           'expected at least one qemu version in the map')

    # ------------------------------------------------------------------
    # Happy paths: raw + every guest-emitted format default
    # ------------------------------------------------------------------

    def test_create_raw_produces_sparse_file_of_requested_size(self):
        """`-f raw foo.raw 4M` produces a 4 MiB sparse file."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.raw'
            stdout, stderr, rc = self.run_instar_create('-f', 'raw', str(path), '4M')
            self.assertEqual(rc, 0, f'create raw failed: rc={rc}, stderr={stderr}')
            self.assertTrue(path.exists(), 'raw output file was not created')
            st = path.stat()
            self.assertEqual(st.st_size, 4 * 1024 * 1024,
                             f'raw file size {st.st_size} != 4 MiB')
            # Sparse (no blocks allocated) when preallocation is off.
            self.assertEqual(st.st_blocks, 0,
                             'raw file should be sparse (st_blocks == 0)')
            self.assertIn('Created:', stdout)

    def test_create_raw_falloc_allocates_blocks(self):
        """`-f raw --preallocation falloc` actually reserves blocks."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.raw'
            _, stderr, rc = self.run_instar_create(
                '-f', 'raw', '--preallocation', 'falloc', str(path), '4M')
            self.assertEqual(rc, 0, f'create raw+falloc failed: rc={rc}, stderr={stderr}')
            st = path.stat()
            self.assertEqual(st.st_size, 4 * 1024 * 1024)
            self.assertGreater(st.st_blocks, 0,
                               'falloc should reserve blocks (st_blocks > 0)')

    def test_create_qcow2_default(self):
        """`-f qcow2 foo.qcow2 16M` produces a parseable qcow2."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.qcow2'
            _, stderr, rc = self.run_instar_create('-f', 'qcow2', str(path), '16M')
            self.assertEqual(rc, 0, f'create qcow2 failed: rc={rc}, stderr={stderr}')
            self.assertTrue(path.exists())
            self._assert_info_reports(path, fmt='qcow2', virtual_size=16 * 1024 * 1024)

    def test_create_vmdk_default(self):
        """`-f vmdk foo.vmdk 16M` produces a parseable monolithicSparse vmdk."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.vmdk'
            _, stderr, rc = self.run_instar_create('-f', 'vmdk', str(path), '16M')
            self.assertEqual(rc, 0, f'create vmdk failed: rc={rc}, stderr={stderr}')
            self._assert_info_reports(path, fmt='vmdk', virtual_size=16 * 1024 * 1024)

    def test_create_vhd_default(self):
        """`-f vpc foo.vhd 16M` produces a parseable dynamic VHD."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.vhd'
            _, stderr, rc = self.run_instar_create('-f', 'vpc', str(path), '16M')
            self.assertEqual(rc, 0, f'create vpc failed: rc={rc}, stderr={stderr}')
            self._assert_info_reports(path, fmt='vpc', virtual_size=16 * 1024 * 1024)

    def test_create_vhdx_default(self):
        """`-f vhdx foo.vhdx 16M` produces a parseable Dynamic VHDX."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.vhdx'
            _, stderr, rc = self.run_instar_create('-f', 'vhdx', str(path), '16M')
            self.assertEqual(rc, 0, f'create vhdx failed: rc={rc}, stderr={stderr}')
            self._assert_info_reports(path, fmt='vhdx', virtual_size=16 * 1024 * 1024)

    # ------------------------------------------------------------------
    # Per-format option flags
    # ------------------------------------------------------------------

    def test_create_qcow2_cluster_size_4k_round_trips(self):
        """`--cluster-size 4096` round-trips through `instar info`."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.qcow2'
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '--cluster-size', '4096', str(path), '16M')
            self.assertEqual(rc, 0, f'create with --cluster-size failed: {stderr}')
            self._assert_info_reports(
                path, fmt='qcow2', virtual_size=16 * 1024 * 1024,
                cluster_size=4096)

    # ------------------------------------------------------------------
    # Backing files
    # ------------------------------------------------------------------

    def test_create_qcow2_with_backing_defaults_virtual_size(self):
        """`-b parent.qcow2 -F qcow2` defaults child's virtual_size to parent's."""
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td) / 'parent.qcow2'
            child = Path(td) / 'child.qcow2'
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', str(parent), '32M')
            self.assertEqual(rc, 0, f'parent create failed: {stderr}')

            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '-b', 'parent.qcow2', '-F', 'qcow2',
                str(child))
            self.assertEqual(rc, 0, f'child create failed: {stderr}')
            self._assert_info_reports(
                child, fmt='qcow2', virtual_size=32 * 1024 * 1024,
                backing_file='parent.qcow2')

    def test_create_qcow2_explicit_size_overrides_backing(self):
        """Explicit SIZE wins over backing-derived default."""
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td) / 'parent.qcow2'
            child = Path(td) / 'child.qcow2'
            _, _, rc = self.run_instar_create('-f', 'qcow2', str(parent), '32M')
            self.assertEqual(rc, 0)
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '-b', 'parent.qcow2', '-F', 'qcow2',
                str(child), '64M')
            self.assertEqual(rc, 0, f'child create with explicit size failed: {stderr}')
            self._assert_info_reports(
                child, fmt='qcow2', virtual_size=64 * 1024 * 1024)

    # ------------------------------------------------------------------
    # JSON output
    # ------------------------------------------------------------------

    def test_create_qcow2_json_output_is_well_formed(self):
        """`--output json` emits a parseable JSON object with the right keys."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.qcow2'
            stdout, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '--output', 'json', str(path), '16M')
            self.assertEqual(rc, 0, f'json create failed: {stderr}')
            obj = json.loads(stdout)
            self.assertEqual(obj['format'], 'qcow2')
            self.assertEqual(obj['virtual_size'], 16 * 1024 * 1024)
            self.assertEqual(obj['filename'], str(path))
            self.assertGreater(obj['metadata_bytes_written'], 0)
            self.assertGreaterEqual(obj['file_size_after'], obj['metadata_bytes_written'])
            self.assertEqual(obj['resolved_unit_size'], 65536)

    def test_create_quiet_suppresses_human_output(self):
        """`-q` produces no stdout on success."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.qcow2'
            stdout, _, rc = self.run_instar_create(
                '-f', 'qcow2', '-q', str(path), '16M')
            self.assertEqual(rc, 0)
            self.assertEqual(stdout, '', f'-q should be silent, got {stdout!r}')
            self.assertTrue(path.exists())

    # ------------------------------------------------------------------
    # Error paths
    # ------------------------------------------------------------------

    def test_create_qcow2_without_size_or_backing_errors(self):
        """`instar create -f qcow2 foo.qcow2` (no SIZE, no -b) is an error."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.qcow2'
            _, stderr, rc = self.run_instar_create('-f', 'qcow2', str(path))
            self.assertNotEqual(rc, 0,
                                'expected error when neither SIZE nor -b given')
            self.assertIn('SIZE', stderr)
            self.assertFalse(path.exists(),
                             'no file should be created on validation failure')

    def test_create_qcow2_missing_backing_errors_without_u(self):
        """Missing backing without -u rejects up front."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.qcow2'
            missing = Path(td) / 'nonexistent.qcow2'
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '-b', str(missing), '-F', 'qcow2', str(path))
            self.assertNotEqual(rc, 0)
            self.assertIn('not accessible', stderr)

    def test_create_raw_rejects_backing(self):
        """`-f raw -b BACKING` is rejected."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.raw'
            parent = Path(td) / 'parent.raw'
            parent.write_bytes(b'\x00' * 4096)
            _, stderr, rc = self.run_instar_create(
                '-f', 'raw', '-b', str(parent), '-u', str(path), '4M')
            self.assertNotEqual(rc, 0)
            self.assertIn('raw', stderr.lower())

    def test_create_refuses_a_windows_convention_backing_reference(self):
        """`-b` in Windows convention is refused rather than recorded.

        instar records the reference as typed, and chain discovery
        refuses such a reference when it reads one back, so writing one
        would author an image whose chain neither instar nor qemu-img
        can walk (#980). `-o backing_file=` is the same reference by
        another route, and is refused the same way.
        """
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.qcow2'
            cases = [(reference, ('-b', reference, '-F', 'qcow2'))
                     for reference in (r'C:\images\base.qcow2',
                                       'C:/images/base.qcow2',
                                       'C:base.qcow2',
                                       r'\\server\share\base.qcow2')]
            cases.append((
                'via -o',
                ('-o', r'backing_file=C:\images\base.qcow2,backing_fmt=qcow2')))
            for reference, backing_args in cases:
                _, stderr, rc = self.run_instar_create(
                    '-f', 'qcow2', *backing_args, str(path), '1M')
                self.assertNotEqual(
                    rc, 0, f'expected {reference!r} to be refused')
                self.assertIn(
                    'Windows convention', stderr,
                    f'unexpected stderr for {reference!r}: {stderr}')
                self.assertFalse(
                    path.exists(),
                    'a refused create must leave no output file behind')

    def _copy_diff_parent(self, name, dest_dir):
        """Copy a third-party differencing parent fixture into dest_dir.

        Copying rather than referencing in place keeps the emitted
        parent path short and relative, and keeps the test from writing
        beside the fixture.

        An absent fixture fails rather than skips. Every end-to-end
        proof that this feature works at all goes through this helper,
        so a skip here would turn the feature's only integration
        coverage green while testing nothing. A missing testdata
        checkout needs no branch of its own: `InstarTestBase._load_manifest`
        already raises in `setUpClass` (tests/base.py), so no test in
        this class runs without one.
        """
        src = (self._testdata_root / 'custom' / 'format-coverage' / name)
        self.assertTrue(
            src.exists(),
            f'testdata is present but the parent fixture is not: {src}')
        dest = Path(dest_dir) / name
        shutil.copyfile(src, dest)
        return dest

    def test_create_vhd_and_vhdx_differencing_round_trip(self):
        """`-f vpc|vhdx -b PARENT` writes a child that names its parent.

        Both planners could always build the metadata for a differencing
        child; what was missing was a parent identity to put in it, so
        the create operation refused `-b` outright. It now reads the
        parent's identity -- a VHD parent's footer `uuid` and
        `timestamp`, a VHDX parent's active-header `DataWriteGuid` --
        and records it in the child. See
        docs/plans/PLAN-differencing.md.

        The parents are third-party fixtures rather than images this
        test creates, deliberately. Every image instar writes today
        carries the same constant identity (#566), so a child instar
        wrote against a parent instar wrote would satisfy an identity
        check by comparing zeros to zeros and would keep passing if the
        plumbing were ripped out. A qemu-img-written parent has a real,
        non-zero identity, so the comparison below can actually fail.
        """
        cases = (
            ('vpc', 'vhd-diff-parent.vhd', 'child.vhd'),
            ('vhdx', 'vhdx-diff-parent.vhdx', 'child.vhdx'),
        )
        for fmt, fixture, child_name in cases:
            with self.subTest(format=fmt):
                with tempfile.TemporaryDirectory() as td:
                    parent = self._copy_diff_parent(fixture, td)
                    child = Path(td) / child_name

                    _, stderr, rc = self.run_instar_create(
                        '-f', fmt, '-b', parent.name, '-F', fmt,
                        str(child), cwd=td)
                    self.assertEqual(
                        rc, 0, f'creating the {fmt} child failed: {stderr}')
                    self.assertTrue(child.exists(),
                                    f'{fmt} -b exited 0 but wrote no child')

                    # instar's own reader sees a child with a parent.
                    stdout, stderr, rc = self.run_instar_info(
                        child, output='json')
                    self.assertEqual(rc, 0, f'info on {child} failed: {stderr}')
                    info = json.loads(stdout)
                    self.assertEqual(info.get('format'), fmt)
                    self.assertEqual(info.get('backing-filename-format'), fmt)
                    # The exact string, not merely that one exists.
                    # `-b parent.name` was typed relative, so both
                    # formats must report it back as typed. VHD did
                    # already -- info reads its parent *unicode name*
                    # field, which the emitter keeps verbatim -- while
                    # VHDX has no such field and info reads the parent
                    # locator, whose `relative_path` key holds the
                    # Windows rendering `.\\parent.vhdx`. Asserting
                    # only that a backing filename existed is what let
                    # `info` report an unopenable path on the VHDX side
                    # while this test stayed green.
                    self.assertEqual(
                        info.get('backing-filename'), parent.name,
                        f'{fmt} child reports a backing filename that is '
                        f'not what -b was given: {info!r}')

                    child_bytes = child.read_bytes()
                    parent_bytes = parent.read_bytes()
                    if fmt == 'vpc':
                        self.assertEqual(
                            _vhd_footer_disk_type(child_bytes), 4,
                            'child VHD disk_type is not differencing')
                        want_uuid, want_ts = _vhd_footer_identity(parent_bytes)
                        self.assertNotEqual(
                            want_uuid, b'\x00' * 16,
                            'parent fixture has a zero uuid, so this test '
                            'cannot tell a real identity from the placeholder')
                        got_uuid, got_ts = _vhd_child_parent_identity(child_bytes)
                        self.assertEqual(
                            got_uuid, want_uuid,
                            'child parent_unique_id does not match the '
                            "parent's footer uuid")
                        self.assertEqual(
                            got_ts, want_ts,
                            'child parent_timestamp does not match the '
                            "parent's footer timestamp")
                    else:
                        guid = _vhdx_active_data_write_guid(parent_bytes)
                        self.assertNotEqual(
                            guid, b'\x00' * 16,
                            'parent fixture has a zero DataWriteGuid, so this '
                            'test cannot tell a real identity from the '
                            'placeholder')
                        linkage = _format_guid(guid)
                        self.assertIn(
                            linkage.encode('utf-16-le'), child_bytes,
                            f'child does not record parent_linkage {linkage}')

    def test_create_vhdx_differencing_bat_region_holds_the_padded_bat(self):
        """A differencing VHDX child declares a BAT padded to whole groups.

        A VHDX BAT interleaves one sector-bitmap entry after every
        `chunk_ratio` payload entries, and that bitmap entry comes
        *last* in its group. A differencing image therefore reserves
        whole groups of `chunk_ratio + 1` entries, where an image with
        no parent stops at the last entry its virtual disk needs. instar
        sized both by the no-parent rule (issue #623), so the last
        group's bitmap entry -- the one describing which sectors of the
        disk's final blocks the child owns -- fell outside the BAT
        region the child's own region table declared.

        The geometry is chosen so the shortfall is visible. The two
        rules differ by at most `chunk_ratio` entries and the BAT
        region is rounded up to a whole megabyte, so at most sizes the
        difference is absorbed by the rounding and a test would pass
        either way. At 126 977 blocks of 1 MiB the no-parent rule needs
        126 977 + 126 976 // 4096 = 127 008 entries, which is 1 016 064
        bytes and rounds to exactly one 1 MiB region of 131 072 entries,
        while the differencing rule
        needs 131 104 -- 32 more than that region holds. The final
        group's bitmap entry sits at BAT index 131 103.

        126 GiB of virtual disk costs nothing here: neither image
        allocates a payload block, so both files are a handful of
        megabytes of metadata.

        The parent is written by instar too, unlike the identity round
        trip above. Nothing about a parent's identity is under test, and
        no third-party fixture has this geometry.
        """
        block_size = 1024 * 1024
        blocks = 126977
        chunk_ratio = (1 << 23) * 512 // block_size
        self.assertEqual(4096, chunk_ratio)
        size = f'{blocks}M'

        with tempfile.TemporaryDirectory() as td:
            parent = Path(td) / 'parent.vhdx'
            _, stderr, rc = self.run_instar_create(
                '-f', 'vhdx', '-o', 'block_size=1M', str(parent), size)
            self.assertEqual(rc, 0, f'creating the parent failed: {stderr}')

            child = Path(td) / 'child.vhdx'
            _, stderr, rc = self.run_instar_create(
                '-f', 'vhdx', '-o', 'block_size=1M', '-b', parent.name,
                '-F', 'vhdx', str(child), cwd=td)
            self.assertEqual(rc, 0, f'creating the child failed: {stderr}')

            _, child_len = _vhdx_bat_region(child.read_bytes())
            _, parent_len = _vhdx_bat_region(parent.read_bytes())

        # The child's own declaration must cover the padded count, and
        # the parent's -- no parent of its own -- must not have grown.
        padded = -(-blocks // chunk_ratio) * (chunk_ratio + 1)
        self.assertEqual(131104, padded)
        self.assertGreaterEqual(
            child_len // 8, padded,
            f'the child declares a BAT region of {child_len} bytes, which '
            f'holds {child_len // 8} entries, short of the {padded} a '
            f'differencing BAT of this geometry has')
        self.assertEqual(
            1024 * 1024, parent_len,
            'the parent is not differencing and must keep the shorter '
            'region, or this test is measuring the geometry rather than '
            'the rule')

        # And the entry a reader actually needs: the bitmap entry of
        # the group the last payload block falls in.
        last_sb_index = ((blocks - 1) // chunk_ratio) * (chunk_ratio + 1) \
            + chunk_ratio
        self.assertEqual(131103, last_sb_index)
        self.assertLess(
            last_sb_index, child_len // 8,
            f'the last group\'s sector bitmap entry is at BAT index '
            f'{last_sb_index}, outside the {child_len // 8} entries the '
            f'child declares')

    def test_create_vhd_differencing_from_a_fixed_parent(self):
        """A fixed-subformat VHD is a valid differencing parent.

        A fixed VHD carries the `conectix` cookie only in its trailing
        footer, so detecting its format from the first sector alone
        calls it raw -- and a vpc child then gets refused for having a
        non-VHD parent, even though `instar info` reports the same file
        as vpc and instar itself writes fixed VHDs with `-o
        subformat=fixed`. Hyper-V accepts a fixed parent. The probe now
        falls back to the footer, as info, check and resize already do.

        The child is necessarily dynamic: only a dynamic VHD has the
        header and BAT a differencing disk needs. The *parent* is the
        fixed one.
        """
        with tempfile.TemporaryDirectory() as td:
            dynamic = self._copy_diff_parent('vhd-diff-parent.vhd', td)
            parent = _fixed_vhd_from(dynamic, Path(td) / 'fixed-parent.vhd')
            dynamic.unlink()

            # The premise: the first sector says nothing, the footer
            # says VHD. Without the fallback there is nothing to find.
            self.assertNotEqual(
                parent.read_bytes()[:8], b'conectix',
                'a fixed VHD must not carry a footer copy at offset 0, '
                'or this test is not exercising the fallback')
            stdout, stderr, rc = self.run_instar_info(parent, output='json')
            self.assertEqual(rc, 0, f'info on the fixed parent failed: {stderr}')
            self.assertEqual(
                json.loads(stdout).get('format'), 'vpc',
                'instar info does not call this parent vpc, so create '
                'refusing it would not be an inconsistency')

            child = Path(td) / 'child.vhd'
            _, stderr, rc = self.run_instar_create(
                '-f', 'vpc', '-b', parent.name, '-F', 'vpc',
                str(child), cwd=td)
            self.assertEqual(
                rc, 0, f'a fixed VHD parent was refused: {stderr}')

            child_bytes = child.read_bytes()
            self.assertEqual(
                _vhd_footer_disk_type(child_bytes), 4,
                'child VHD disk_type is not differencing')
            want_uuid, want_ts = _vhd_footer_identity(parent.read_bytes())
            self.assertNotEqual(
                want_uuid, b'\x00' * 16,
                'the fixed parent has a zero uuid, so this test cannot '
                'tell a real identity from the placeholder')
            self.assertEqual(
                _vhd_child_parent_identity(child_bytes), (want_uuid, want_ts),
                "child does not record the fixed parent's identity")

    def test_create_differencing_relative_parent_in_a_subdirectory(self):
        """A relative parent with a separator, write and read.

        Every other CLI test passes a bare filename as the relative
        `-b`, so the separator substitution itself was only ever
        exercised at the crate level. The two halves live in different
        crates and run in different guest binaries -- `crates/create`
        renders `/` to `\\` on the way in, `crates/vhdx` renders it
        back on the way out for `info` -- and nothing proved they
        compose until a path had a separator in it to compose over.

        `full-backing-filename` is the assertion that matters. It is
        resolved against the child's own directory, so it is only
        correct if the reported path is the POSIX one; the Windows
        rendering would resolve to `<dir>/.\\sub\\parent.vhdx`, which
        names nothing.
        """
        cases = (
            ('vpc', 'vhd-diff-parent.vhd', 'child.vhd'),
            ('vhdx', 'vhdx-diff-parent.vhdx', 'child.vhdx'),
        )
        for fmt, fixture, child_name in cases:
            with self.subTest(format=fmt):
                with tempfile.TemporaryDirectory() as td:
                    sub = Path(td) / 'sub'
                    sub.mkdir()
                    parent = self._copy_diff_parent(fixture, str(sub))
                    child = Path(td) / child_name
                    typed = f'sub/{parent.name}'

                    _, stderr, rc = self.run_instar_create(
                        '-f', fmt, '-b', typed, '-F', fmt,
                        str(child), cwd=td)
                    self.assertEqual(
                        rc, 0,
                        f'a {fmt} parent in a subdirectory was refused: '
                        f'{stderr}')

                    # Written in the Windows convention...
                    self.assertIn(
                        f'.\\sub\\{parent.name}'.encode('utf-16-le'),
                        child.read_bytes(),
                        f'a nested relative {fmt} parent did not reach the '
                        f'image as .\\sub\\{parent.name}')

                    # ...and reported back in the POSIX one.
                    stdout, stderr, rc = self.run_instar_info(
                        child, output='json')
                    self.assertEqual(
                        rc, 0, f'info on {child} failed: {stderr}')
                    info = json.loads(stdout)
                    self.assertEqual(
                        info.get('backing-filename'), typed,
                        f'{fmt} child does not report the parent path as '
                        f'typed: {info!r}')
                    resolved = info.get('full-backing-filename')
                    self.assertIsNotNone(
                        resolved,
                        f'{fmt} child reports no resolved parent path')
                    self.assertTrue(
                        Path(resolved).exists(),
                        f'the resolved parent path does not exist, so the '
                        f'reported path is not openable: {resolved!r}')
                    self.assertEqual(
                        Path(resolved).resolve(), parent.resolve(),
                        f'the resolved parent path is not the parent: '
                        f'{resolved!r}')

    def test_create_differencing_absolute_parent_and_absent_hint(self):
        """Two CLI routes the crate-level tests cannot reach.

        The locator's absolute-vs-relative split is pinned byte-wise in
        the create crate, but nothing drove it through the CLI: an
        absolute `-b` must keep its POSIX bytes rather than being
        rendered into the Windows convention a relative one gets.

        And `parent_format_matches` accepts a parent whose format the
        user did not assert, which from the CLI means `-u` in place of
        `-F` -- the only way to omit `-F` at all.
        """
        cases = (('vpc', 'vhd-diff-parent.vhd'), ('vhdx', 'vhdx-diff-parent.vhdx'))
        for fmt, fixture in cases:
            with self.subTest(format=fmt, path='absolute'):
                with tempfile.TemporaryDirectory() as td:
                    parent = self._copy_diff_parent(fixture, td)
                    child = Path(td) / f'child-abs.{fmt}'
                    _, stderr, rc = self.run_instar_create(
                        '-f', fmt, '-b', str(parent), '-F', fmt, str(child))
                    self.assertEqual(
                        rc, 0, f'an absolute {fmt} parent was refused: {stderr}')
                    child_bytes = child.read_bytes()
                    self.assertIn(
                        str(parent).encode('utf-16-le'), child_bytes,
                        'the absolute parent path is not recorded verbatim')
                    self.assertNotIn(
                        str(parent).replace('/', '\\').encode('utf-16-le'),
                        child_bytes,
                        'an absolute path was rendered into the Windows '
                        'convention; only relative paths are')
                    # And it reads back verbatim. A VHDX absolute parent
                    # lands under `absolute_win32_path`, the key info
                    # reports without rewriting separators -- the other
                    # branch of the rendering the relative case exercises.
                    stdout, stderr, rc = self.run_instar_info(
                        child, output='json')
                    self.assertEqual(rc, 0, f'info on {child} failed: {stderr}')
                    self.assertEqual(
                        json.loads(stdout).get('backing-filename'),
                        str(parent),
                        f'an absolute {fmt} parent is not reported verbatim')

            with self.subTest(format=fmt, hint='absent'):
                with tempfile.TemporaryDirectory() as td:
                    parent = self._copy_diff_parent(fixture, td)
                    child = Path(td) / f'child-u.{fmt}'
                    _, stderr, rc = self.run_instar_create(
                        '-f', fmt, '-b', parent.name, '-u',
                        str(child), cwd=td)
                    self.assertEqual(
                        rc, 0,
                        f'-u without -F was refused for {fmt}: {stderr}')
                    stdout, stderr, rc = self.run_instar_info(
                        child, output='json')
                    self.assertEqual(rc, 0, f'info on {child} failed: {stderr}')
                    self.assertEqual(
                        json.loads(stdout).get('backing-filename'),
                        parent.name,
                        f'{fmt} child created with -u reports a backing '
                        f'filename that is not what -b was given')
                    # The relative leg of the locator split, through the
                    # CLI. round_trip.rs pins the bytes the emitters
                    # write, but only this path exercises the seam where
                    # the host embeds the typed path and the guest
                    # normalises it -- which could break without a crate
                    # test noticing.
                    self.assertIn(
                        f'.\\{parent.name}'.encode('utf-16-le'),
                        child.read_bytes(),
                        f'a relative {fmt} parent did not reach the image as '
                        f'.\\{parent.name}')

    def test_create_differencing_refuses_a_backslash_in_a_relative_parent(self):
        """A backslash a user typed cannot be told from one instar wrote.

        A parent locator holds a Windows path, so instar renders `/` as
        `\\` when it fills one. A `\\` already in a POSIX filename is
        then indistinguishable from a separator: `a\\b.vhd` (one file)
        and `a/b.vhd` (a file in a subdirectory) would emit the same
        locator, and a VHDX child has no other record of its parent's
        path to disambiguate with. Refused rather than written.
        """
        cases = (('vpc', 'vhd-diff-parent.vhd'), ('vhdx', 'vhdx-diff-parent.vhdx'))
        for fmt, fixture in cases:
            with self.subTest(format=fmt):
                with tempfile.TemporaryDirectory() as td:
                    parent = self._copy_diff_parent(fixture, td)
                    odd = parent.with_name('back\\slash-' + parent.name)
                    parent.rename(odd)
                    child = Path(td) / f'child.{fmt}'
                    _, stderr, rc = self.run_instar_create(
                        '-f', fmt, '-b', odd.name, '-F', fmt,
                        str(child), cwd=td)
                    self.assertNotEqual(
                        rc, 0,
                        f'{fmt} accepted a backslash in a relative parent')
                    self.assertIn('backslash', stderr)
                    self.assertFalse(
                        child.exists(),
                        f'{fmt} refused the parent but still wrote {child}')

    def test_create_vhd_and_vhdx_reject_mismatched_parent_format(self):
        """A differencing child must be the same format as its parent.

        Neither VHD nor VHDX has a way to say "my parent is some other
        format", so a mismatch is refused rather than written as an
        image whose parent can never be resolved. Detection decides:
        the `-F` hint is only populated when the user passes one, and a
        hint that the parent's bytes disprove is refused too.
        """
        cases = (
            ('vpc', 'vhdx-diff-parent.vhdx', 'vhdx', 'child.vhd'),
            ('vhdx', 'vhd-diff-parent.vhd', 'vpc', 'child.vhdx'),
            # The bytes are a VHD and the target is vpc, but the user
            # asserted qcow2; refuse rather than silently prefer the
            # bytes and hide the mistake.
            ('vpc', 'vhd-diff-parent.vhd', 'qcow2', 'child.vhd'),
        )
        for fmt, fixture, hint, child_name in cases:
            with self.subTest(format=fmt, parent=fixture, hint=hint):
                with tempfile.TemporaryDirectory() as td:
                    parent = self._copy_diff_parent(fixture, td)
                    child = Path(td) / child_name
                    _, stderr, rc = self.run_instar_create(
                        '-f', fmt, '-b', parent.name, '-F', hint,
                        str(child), cwd=td)
                    self.assertNotEqual(rc, 0)
                    self.assertIn('required parent', stderr)
                    self.assertFalse(
                        child.exists(),
                        f'{fmt} mismatch was refused but still wrote {child}')

    def test_create_honours_an_explicit_raw_backing_hint(self):
        """`-F raw` stops the probe second-guessing the user.

        A fixed VHD has no `conectix` at offset 0, so header detection
        calls it raw and the footer fallback reclassifies it as VHD.
        That is what makes a fixed parent usable for a differencing
        child -- but it must not override a user who said `-F raw`,
        because the hint is also what the child records as its backing
        format. Sizing the parent from a VHD footer while writing
        `raw` into the child's metadata would have the two disagree by
        the footer's 512 bytes.

        The two readings of the same file differ, which is what makes
        this test able to fail: the VHD reading is the footer's
        `current_size`, the raw reading is the whole file.

        `-u` is checked here too, and takes the *other* answer: it
        asserts nothing about the format, so the fallback still
        applies. Only a literal `-F raw` suppresses it.
        """
        with tempfile.TemporaryDirectory() as td:
            dynamic = self._copy_diff_parent('vhd-diff-parent.vhd', td)
            parent = _fixed_vhd_from(dynamic, Path(td) / 'fixed.vhd')
            dynamic.unlink()
            current_size = struct.unpack_from(
                '>Q', parent.read_bytes()[-_VHD_FOOTER_SIZE:], 48)[0]
            file_len = parent.stat().st_size
            self.assertEqual(
                file_len, current_size + _VHD_FOOTER_SIZE,
                'the two readings must differ or this test cannot fail')

            def child_size(name, *hint):
                child = Path(td) / name
                _, stderr, rc = self.run_instar_create(
                    '-f', 'qcow2', '-b', parent.name, *hint,
                    str(child), cwd=td)
                self.assertEqual(
                    rc, 0, f'{" ".join(hint)} was refused: {stderr}')
                stdout, stderr, rc = self.run_instar_info(
                    child, output='json')
                self.assertEqual(rc, 0, stderr)
                return json.loads(stdout)['virtual-size']

            self.assertEqual(
                child_size('as-vpc.qcow2', '-F', 'vpc'), current_size,
                'a vpc-hinted parent was not sized from its footer')
            self.assertGreaterEqual(
                child_size('as-raw.qcow2', '-F', 'raw'), file_len,
                'a raw-hinted parent was sized from its VHD footer, so the '
                'child records a backing format the probe disagreed with')

            # `-u` is not `-F raw`. It says "do not fail if the backing
            # file is inaccessible" and asserts nothing about the
            # format, so the footer fallback still applies and the
            # parent is sized as a VHD. Pinned because the two
            # spellings of "assume raw" behaving differently is a trap,
            # and because documenting it (docs/create.md) without a
            # test would leave the claim unchecked.
            self.assertEqual(
                child_size('as-unsafe.qcow2', '-u'), current_size,
                '-u suppressed the footer fallback; it asserts nothing '
                'about the format, so only -F raw should')

    def test_create_refuses_a_planted_footer_as_a_vhd_parent(self):
        """A `conectix` block alone does not make a file a VHD parent.

        `create -b` with no `-F` scans a raw-looking backing file's last
        sector for a VHD footer, and what it finds there decides the
        parent's size -- and, for a vpc child, is copied into the
        child's parent identity. The cookie is eight bytes any file can
        hold, so before #583 a raw image whose tail began with
        `conectix` was promoted on the strength of it and sized from
        attacker-chosen bytes. The checksum is the only field in a
        footer that constrains the other 508, so it is now verified.

        The fixture is built here rather than taken from testdata so
        this runs without it, and the two sizes differ by construction:
        the planted footer declares a `current_size` of 1 MiB while the
        file itself is 4 MiB + 512, so a child sized from the footer and
        a child sized from the file length cannot be confused.

        `-u` is the flag that matters: it is what a caller reaches for
        when they cannot vouch for the file, and it leaves the format
        hint unset, so the fallback runs.
        """
        planted_size = 1 * 1024 * 1024
        file_data_len = 4 * 1024 * 1024

        def planted_parent(path, valid_checksum):
            footer = bytearray(_VHD_FOOTER_SIZE)
            footer[0:8] = b'conectix'
            struct.pack_into('>Q', footer, _VHD_FOOTER_DATA_OFFSET,
                             0xFFFFFFFFFFFFFFFF)
            struct.pack_into('>I', footer, 12, 0x00010000)
            struct.pack_into('>Q', footer, 48, planted_size)
            struct.pack_into('>I', footer, _VHD_FOOTER_DISK_TYPE, 2)
            _stamp_vhd_footer_checksum(footer)
            if not valid_checksum:
                struct.pack_into('>I', footer, _VHD_FOOTER_CHECKSUM,
                                 0xDEADBEEF)
            with open(path, 'wb') as f:
                f.truncate(file_data_len)
                f.seek(file_data_len)
                f.write(bytes(footer))
            return Path(path)

        def child_virtual_size(td, parent, name):
            child = Path(td) / name
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '-b', parent.name, '-u', str(child), cwd=td)
            self.assertEqual(rc, 0, f'create was refused: {stderr}')
            stdout, stderr, rc = self.run_instar_info(child, output='json')
            self.assertEqual(rc, 0, stderr)
            return json.loads(stdout)['virtual-size']

        with tempfile.TemporaryDirectory() as td:
            # A correct checksum still promotes the file: the fix is
            # about unconstrained bytes, not about refusing VHDs.
            good = planted_parent(Path(td) / 'good.img', True)
            self.assertEqual(
                child_virtual_size(td, good, 'from-good.qcow2'), planted_size,
                'a footer whose checksum holds up was not used to size the '
                'parent, so the fallback has stopped working altogether')

            # The same bytes with the checksum broken: the tail is no
            # longer a footer, so the parent is sized as the raw file it
            # is, which is larger than the planted declaration.
            bad = planted_parent(Path(td) / 'bad.img', False)
            self.assertEqual(
                child_virtual_size(td, bad, 'from-bad.qcow2'),
                file_data_len + _VHD_FOOTER_SIZE,
                'a planted footer with a wrong checksum was still read as a '
                'VHD footer, so the parent was sized from unverified bytes')

    def test_create_differencing_refuses_a_size_that_is_not_the_parents(self):
        """A differencing child inherits its parent's size, or is refused.

        The child stores only the blocks that differ and reads every
        other block from the parent at the same offset, so a chain
        whose two images describe different disks cannot be composed.

        The case that bites is not a deliberate mismatch: qemu-img
        rounds a VHD's virtual size up to CHS geometry and instar does
        not, so a parent qemu-img created as 64M declares 67,125,248
        bytes and `-b parent.vhd ... 64M` disagrees with it by 16,384.
        """
        for fmt, fixture in (('vpc', 'vhd-diff-parent.vhd'),
                             ('vhdx', 'vhdx-diff-parent.vhdx')):
            with self.subTest(format=fmt):
                with tempfile.TemporaryDirectory() as td:
                    parent = self._copy_diff_parent(fixture, td)
                    if fmt == 'vpc':
                        parent_size = struct.unpack_from(
                            '>Q', parent.read_bytes()[-_VHD_FOOTER_SIZE:], 48)[0]
                    else:
                        stdout, _, rc = self.run_instar_info(
                            parent, output='json')
                        self.assertEqual(rc, 0)
                        parent_size = json.loads(stdout)['virtual-size']

                    # A size that is not the parent's is refused...
                    child = Path(td) / f'wrong.{fmt}'
                    _, stderr, rc = self.run_instar_create(
                        '-f', fmt, '-b', parent.name, '-F', fmt,
                        str(child), str(parent_size + 1024 * 1024), cwd=td)
                    self.assertNotEqual(
                        rc, 0,
                        f'{fmt} accepted a size that is not the parent\'s')
                    self.assertIn('same virtual size as its', stderr)
                    self.assertFalse(child.exists())

                    # ...the parent's own size is accepted...
                    exact = Path(td) / f'exact.{fmt}'
                    _, stderr, rc = self.run_instar_create(
                        '-f', fmt, '-b', parent.name, '-F', fmt,
                        str(exact), str(parent_size), cwd=td)
                    self.assertEqual(
                        rc, 0,
                        f'{fmt} refused the parent\'s own size: {stderr}')

                    # ...and omitting it inherits.
                    inherited = Path(td) / f'inherit.{fmt}'
                    _, stderr, rc = self.run_instar_create(
                        '-f', fmt, '-b', parent.name, '-F', fmt,
                        str(inherited), cwd=td)
                    self.assertEqual(rc, 0, stderr)
                    stdout, _, rc = self.run_instar_info(
                        inherited, output='json')
                    self.assertEqual(rc, 0)
                    self.assertEqual(
                        json.loads(stdout)['virtual-size'], parent_size,
                        f'{fmt} child did not inherit the parent size')

    def test_create_accepts_a_backing_image_it_cannot_size(self):
        """An unsizeable parent is only fatal where a size is needed.

        The backing probe runs whenever `-b` is given (#579), but what
        it could not determine is not automatically an error: qcow2 and
        vmdk record a parent by path and never ask how big it is. These
        all worked on develop with an explicit size, and under qemu-img,
        so refusing them would be a regression rather than a new check.
        """
        # vmdk and vdi are in every qemu-img the project targets, but
        # qed is not: the RHEL-family builds omit that driver, so the
        # arm is asked for only where the host can drive it. This is a
        # capability check and not a version one -- Rocky 9, Rocky 10
        # and Fedora all ship qemu-img 10.1.0 and only Fedora has qed.
        wanted = [
            ('flat.vmdk', ('-f', 'vmdk', '-o',
                           'subformat=monolithicFlat')),
            ('disk.vdi', ('-f', 'vdi',)),
        ]
        if self.qemu_img_supports_format('qed'):
            wanted.append(('disk.qed', ('-f', 'qed',)))

        with tempfile.TemporaryDirectory() as td:
            parents = {}
            for name, args in wanted:
                path = Path(td) / name
                r = subprocess.run(
                    ['qemu-img', 'create', *args, str(path), '8M'],
                    capture_output=True, text=True)
                if r.returncode == 0 and path.exists():
                    parents[name] = path
            # Whatever survived the capability check is then required in
            # full. Keeping whichever parents qemu-img happened to manage
            # would let this narrow to one format and still report green,
            # hiding a regression in the arms it stopped covering.
            missing = sorted({n for n, _ in wanted} - set(parents))
            self.assertEqual(
                missing, [],
                f'qemu-img did not create {missing}; the probe arms for those '
                f'formats would go unexercised')

            for name, parent in parents.items():
                with self.subTest(parent=name):
                    child = Path(td) / f'child-{name}.qcow2'
                    _, stderr, rc = self.run_instar_create(
                        '-f', 'qcow2', '-b', str(parent), '-u',
                        str(child), '8M')
                    self.assertEqual(
                        rc, 0,
                        f'a qcow2 child of {name} with an explicit size was '
                        f'refused: {stderr}')
                    self.assertTrue(child.exists())

                    # Without a size there is nothing to infer, so this
                    # one is refused -- and that is the only reason.
                    nosize = Path(td) / f'nosize-{name}.qcow2'
                    _, stderr, rc = self.run_instar_create(
                        '-f', 'qcow2', '-b', str(parent), '-u', str(nosize))
                    self.assertNotEqual(
                        rc, 0,
                        f'{name} yielded a size it cannot have')

    def test_create_differencing_names_a_corrupt_parent_as_corrupt(self):
        """A parent of the right format that will not parse says so.

        A dynamic VHD carries a copy of its footer at offset 0, so
        header detection still calls a footerless one `vpc` -- the
        format is right, and only the trailing structures are gone.
        Before this, the probe returned that format with no identity,
        `parent_format_matches` passed it, and the refusal surfaced
        from `vhd_opts_from` as a *format mismatch*: telling the user
        their VHD parent is not a VHD, which is false and gives them
        nothing to act on.

        The ordering is the substance of the test. A genuinely
        wrong-format parent must still be reported as a mismatch, so
        the mismatch check has to run first and only a parent that
        passed it can be diagnosed as corrupt.

        Both cases carry an explicit SIZE, and that is load-bearing
        rather than incidental. Omitting it reaches
        `ERROR_BACKING_PARSE_FAILED` by an entirely different route --
        a size was asked for and the probe could not supply one -- so a
        no-size version of this test passes whether the parse-failure
        diagnosis exists or not. Mutating the guard away is what
        surfaced that; it is the only reason the sizes are here.
        """
        with tempfile.TemporaryDirectory() as td:
            parent = self._copy_diff_parent('vhd-diff-parent.vhd', td)
            intact = parent.read_bytes()

            # Truncating the trailing footer leaves the offset-0 copy,
            # so the file still detects as vpc.
            truncated = Path(td) / 'truncated.vhd'
            truncated.write_bytes(intact[:-_VHD_FOOTER_SIZE])
            child = Path(td) / 'child.vhd'
            _, stderr, rc = self.run_instar_create(
                '-f', 'vpc', '-b', truncated.name, '-F', 'vpc',
                str(child), '16M', cwd=td)
            self.assertNotEqual(rc, 0, 'a footerless VHD parent was accepted')
            self.assertIn(
                'could not be parsed', stderr,
                f'a corrupt VHD parent was not diagnosed as corrupt: {stderr}')
            # Named honestly, too. This parent's *header* parsed
            # perfectly -- it is the trailing footer that is gone -- so
            # a message blaming the header is false in the same way the
            # format-mismatch one it replaced was. Asserting only the
            # substring above passes on either wording.
            self.assertIn(
                'footer', stderr,
                f'the parse failure blames the header alone, but this '
                f'parent lost its footer: {stderr}')
            self.assertNotIn(
                'does not match the target format', stderr,
                'a VHD parent was reported as not being a VHD')

            # ...and the other side of the ordering: a parent that
            # really is the wrong format still says so. `-F` is not
            # optional here -- the CLI refuses to guess a backing
            # format -- so the hint agrees with the bytes and the
            # refusal comes from the target/parent rule alone.
            qcow2_parent = Path(td) / 'parent.qcow2'
            r = subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2', str(qcow2_parent), '64M'],
                capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            child2 = Path(td) / 'child2.vhd'
            _, stderr, rc = self.run_instar_create(
                '-f', 'vpc', '-b', qcow2_parent.name, '-F', 'qcow2',
                str(child2), '64M', cwd=td)
            self.assertNotEqual(rc, 0, 'a qcow2 parent was accepted for a vpc child')
            self.assertIn(
                'does not match the target format', stderr,
                f'a wrong-format parent lost its mismatch diagnosis: {stderr}')

    def test_create_vpc_fixed_subformat_still_refuses_backing(self):
        """A differencing child is necessarily dynamic.

        Only a dynamic VHD has the header and BAT a parent reference
        lives in. Documented in docs/create.md; this pins it now that
        `-b` is accepted for vpc at all, and that `vhd_opts_from` runs
        before `plan_vhd`'s Fixed arm can reach it.
        """
        with tempfile.TemporaryDirectory() as td:
            parent = self._copy_diff_parent('vhd-diff-parent.vhd', td)
            child = Path(td) / 'child.vhd'
            _, stderr, rc = self.run_instar_create(
                '-f', 'vpc', '-o', 'subformat=fixed', '-b', parent.name,
                '-F', 'vpc', str(child), cwd=td)
            self.assertNotEqual(
                rc, 0, 'a fixed VHD was created with a backing file')
            self.assertIn('invalid option', stderr)
            self.assertFalse(child.exists())

    def test_create_backing_checks_run_with_explicit_size(self):
        """An explicit SIZE does not skip the checks on the parent.

        The backing probe used to run only when the virtual size had to
        be inferred from the parent, so passing a size skipped the
        differencing refusal, the parse check and the format detection
        alike (#579). A differencing parent is refused either way now.
        """
        for args in ((), ('64M',)):
            with self.subTest(size=args or 'inferred'):
                with tempfile.TemporaryDirectory() as td:
                    parent = self._copy_diff_parent(
                        'vhd-differencing.vhd', td)
                    child = Path(td) / 'child.qcow2'
                    _, stderr, rc = self.run_instar_create(
                        '-f', 'qcow2', '-b', parent.name, '-F', 'vpc',
                        str(child), *args, cwd=td)
                    self.assertNotEqual(
                        rc, 0,
                        'a differencing parent was accepted with '
                        f'args={args!r}')
                    self.assertIn('differencing', stderr)
                    self.assertFalse(
                        child.exists(),
                        f'refused but still wrote {child}')

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _assert_info_reports(self, path, *, fmt, virtual_size,
                             cluster_size=None, backing_file=None):
        """Run `instar info --output json` and assert key fields match."""
        stdout, stderr, rc = self.run_instar_info(path, output='json')
        self.assertEqual(rc, 0, f'info on {path} failed: {stderr}')
        info = json.loads(stdout)
        # info's JSON puts format under "format" at the top level.
        self.assertEqual(info.get('format'), fmt,
                         f'format mismatch: expected {fmt}, got {info!r}')
        self.assertEqual(info.get('virtual-size'), virtual_size,
                         f'virtual-size mismatch for {path}')
        if cluster_size is not None:
            self.assertEqual(info.get('cluster-size'), cluster_size,
                             f'cluster-size mismatch for {path}')
        if backing_file is not None:
            self.assertEqual(info.get('backing-filename'), backing_file,
                             f'backing-filename mismatch for {path}')


class TestCreateFractionalSize(_CreateCommandHelpers, InstarTestBase):
    """A size may carry a decimal fraction, as qemu-img's does.

    qemu-img takes a fraction before a scaling suffix (do_strtosz in util/cutils.c); instar refused one, so a size
    spelt the way qemu-img takes it -- `4608.5M`, the size in the fixed-VHDX pins -- had to be converted to a byte
    count before instar would take it. Both tools are given the identical spelling here.
    """

    def _qemu_create(self, path, fmt, size):
        r = subprocess.run(['qemu-img', 'create', '-q', '-f', fmt, str(path), size],
                           capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
        self.assertEqual(0, r.returncode, f'qemu-img create {fmt} {size}: {r.stderr}')

    def test_raw_fractional_size(self):
        """`1.5M` is 1572864 bytes, and instar's file is as long as qemu-img's."""
        with tempfile.TemporaryDirectory() as td:
            ours = Path(td) / 'ours.raw'
            theirs = Path(td) / 'theirs.raw'
            _, stderr, rc = self.run_instar_create('-f', 'raw', ours, '1.5M')
            self.assertEqual(0, rc, f'create -f raw 1.5M: {stderr}')
            self._qemu_create(theirs, 'raw', '1.5M')
            self.assertEqual(1572864, ours.stat().st_size)
            self.assertEqual(theirs.stat().st_size, ours.stat().st_size)

    def test_qcow2_fractional_size(self):
        """`20.5M` reaches the qcow2 header as 21495808, the size qemu-img records."""
        with tempfile.TemporaryDirectory() as td:
            ours = Path(td) / 'ours.qcow2'
            theirs = Path(td) / 'theirs.qcow2'
            _, stderr, rc = self.run_instar_create('-f', 'qcow2', ours, '20.5M')
            self.assertEqual(0, rc, f'create -f qcow2 20.5M: {stderr}')
            self._qemu_create(theirs, 'qcow2', '20.5M')
            out, _, info_rc = self.run_instar_info(ours, output='json')
            self.assertEqual(0, info_rc)
            self.assertEqual(21495808, json.loads(out)['virtual-size'])
            r = subprocess.run(['qemu-img', 'info', '--output=json', str(theirs)],
                               capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(json.loads(r.stdout)['virtual-size'], 21495808)

    def test_fraction_without_a_scale_is_refused(self):
        """A fraction of a byte is not a size, and qemu-img refuses it too."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'f.raw'
            _, stderr, rc = self.run_instar_create('-f', 'raw', path, '1.5')
            self.assertNotEqual(0, rc, 'expected a bare fraction to be refused')
            self.assertIn('1.5', stderr)
            self.assertFalse(path.exists(), 'nothing should have been created')


class TestCreateSubSectorSize(_CreateCommandHelpers, InstarTestBase):
    """A SIZE that is not a whole sector is rounded up, as qemu-img rounds it.

    The unit tests in `src/vmm` pin the arithmetic
    (`create_rounds_a_recorded_size_up_to_a_sector`); these pin that the
    rounded value actually reaches the header emitters in the guest and
    the raw preallocation syscall on the host, which is a different
    claim and the one #903 was about. Before that fix instar recorded
    the requested size verbatim for raw and rounded *down* for the
    formats that state their size in sectors, so `create -f qcow2 x 511`
    wrote a zero-byte image and reported nothing wrong.

    Two formats are deliberately absent, both documented divergences:

    * `vpc`. `qemu-img create -f vpc` rounds to a CHS-representable
      size instead of a sector -- every size below 34816 comes out
      34816 -- while instar records the sector-rounded size and stamps
      `qem2` so the declared size is authoritative.
    * `vmdk`. A sparse VMDK's recorded capacity is still rounded up to
      a grain, so `create -f vmdk x 511` records 65536 where qemu-img
      records 512. That is issue #904, left open because it sits in the
      active multi-extent VMDK plan's area; this test was written
      against vmdk first and is what measured the number.
    """

    # Measured against qemu-img 10.0.13: for raw, qcow2, vmdk and vhdx
    # every one of these sizes comes out as the next multiple of 512,
    # both in the recorded virtual size and (for raw) in the file
    # length.
    ROUNDED = {1: 512, 511: 512, 1025: 1536, 1537: 2048}

    def _qemu_virtual_size(self, path):
        r = subprocess.run(['qemu-img', 'info', '--output=json', str(path)],
                           capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
        self.assertEqual(0, r.returncode, f'qemu-img info {path}: {r.stderr}')
        return json.loads(r.stdout)['virtual-size']

    def _qemu_create(self, path, fmt, size):
        r = subprocess.run(['qemu-img', 'create', '-q', '-f', fmt, str(path), str(size)],
                           capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
        self.assertEqual(0, r.returncode, f'qemu-img create {fmt} {size}: {r.stderr}')

    def test_raw_file_length_is_the_rounded_size(self):
        """A raw file is as long as the rounded size, and as long as qemu-img's.

        The raw path is the one that used to be able to produce a
        zero-length file, because it preallocated the requested byte
        count rather than a whole number of sectors.
        """
        self.skip_unless_qemu_supports('raw')
        for asked, expected in sorted(self.ROUNDED.items()):
            with tempfile.TemporaryDirectory() as td:
                ours = Path(td) / 'ours.raw'
                theirs = Path(td) / 'theirs.raw'
                _, stderr, rc = self.run_instar_create('-f', 'raw', ours, str(asked))
                self.assertEqual(0, rc, f'create -f raw {asked}: {stderr}')
                self._qemu_create(theirs, 'raw', asked)
                self.assertEqual(expected, ours.stat().st_size,
                                 f'create -f raw {asked} should write {expected} bytes')
                self.assertEqual(theirs.stat().st_size, ours.stat().st_size,
                                 f'raw file length should match qemu-img for {asked}')
                out, _, info_rc = self.run_instar_info(ours, output='json')
                self.assertEqual(0, info_rc)
                self.assertEqual(expected, json.loads(out)['virtual-size'])
                self.assertEqual(self._qemu_virtual_size(theirs),
                                 json.loads(out)['virtual-size'])

    def test_a_hexadecimal_size_reaches_create_and_resize(self):
        """`0x10` is 16 bytes at the CLI, rounded to 512, as qemu-img takes it.

        #902's grammar is unit-tested at `parse_qemu_size_classified`,
        which every size-taking subcommand shares, but nothing ran a hex
        size through an actual invocation. Measured against qemu-img
        10.0.13: `create -f raw x 0x10` is 512 bytes, `0x1000` is 4096,
        and `resize +0x1000` adds 4096.
        """
        self.skip_unless_qemu_supports('raw')
        with tempfile.TemporaryDirectory() as td:
            tiny = Path(td) / 'tiny.raw'
            _, stderr, rc = self.run_instar_create('-f', 'raw', tiny, '0x10')
            self.assertEqual(0, rc, f'create -f raw 0x10: {stderr}')
            self.assertEqual(512, tiny.stat().st_size)

            grown = Path(td) / 'grown.raw'
            _, stderr, rc = self.run_instar_create('-f', 'raw', grown, '0x1000')
            self.assertEqual(0, rc, f'create -f raw 0x1000: {stderr}')
            self.assertEqual(4096, grown.stat().st_size)

            r = subprocess.run(
                [str(self.get_instar_binary()), 'resize', '-f', 'raw',
                 str(grown), '+0x1000'],
                capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(0, r.returncode, f'resize +0x1000: {r.stderr}')
            self.assertEqual(8192, grown.stat().st_size)

            # A multiplier suffix after a hex number is refused, which is
            # qemu-img's behaviour from 8.0.0 on. The message is checked
            # too: without it any other failure of this invocation --
            # a missing binary, an unwritable directory -- passes the
            # assertion as if the size had been refused.
            _, stderr, rc = self.run_instar_create(
                '-f', 'raw', Path(td) / 'bad.raw', '0x10M')
            self.assertNotEqual(0, rc, 'a suffixed hex size should be refused')
            self.assertIn('0x10M', stderr,
                          f'the refusal should name the size it refused: {stderr}')

    def test_a_sub_sector_raw_parent_is_inherited_as_qemu_img_inherits_it(self):
        """`-b` on a 1025-byte raw parent records 1536, as qemu-img does.

        The inherited size is resolved in the guest, from the virtio
        capacity rather than from a host-stat'd length, so it is the one
        raw size path #907 did not touch. It needs no threading of the
        file length: `create` refuses any `--sector-size` but 512, so
        the capacity is counted in 512-byte sectors and the product is
        the length rounded up to a sector already. This test is what
        makes that argument checkable rather than read off the
        restriction, in both directions -- the recorded size matches
        qemu-img, and it matches what `instar info` says about the
        parent itself.
        """
        self.skip_unless_qemu_supports('raw', 'qcow2')
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td) / 'short.raw'
            parent.write_bytes(b'\xab' * 1025)
            parent_size = self._qemu_virtual_size(parent)
            self.assertEqual(1536, parent_size)

            ours = Path(td) / 'ours.qcow2'
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '-b', 'short.raw', '-F', 'raw', ours)
            self.assertEqual(0, rc, f'create -b short.raw: {stderr}')

            theirs = Path(td) / 'theirs.qcow2'
            r = subprocess.run(
                ['qemu-img', 'create', '-q', '-f', 'qcow2',
                 '-b', 'short.raw', '-F', 'raw', str(theirs)],
                capture_output=True, text=True, cwd=td, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(0, r.returncode, f'qemu-img create -b: {r.stderr}')

            out, _, info_rc = self.run_instar_info(ours, output='json')
            self.assertEqual(0, info_rc, 'info on the child failed')
            recorded = json.loads(out)['virtual-size']
            self.assertEqual(parent_size, recorded,
                             'the child should inherit the virtual size of its parent')
            self.assertEqual(self._qemu_virtual_size(theirs), recorded,
                             'the inherited size should match qemu-img')

    def test_structured_headers_record_the_rounded_size(self):
        """qcow2 and vhdx headers record the rounded size, as qemu-img's do.

        511 and 1025 are the two shapes that mattered: 511 rounded down
        to zero sectors and produced an image declaring nothing, and
        1025 rounded down to 1024 where qemu-img records 1536.
        """
        # Checked once, ahead of the loop: a mid-loop skip would retire
        # the whole guard on the first unsupported format rather than
        # the arm that needs it.
        self.skip_unless_qemu_supports('qcow2', 'vhdx')
        for fmt, suffix in (('qcow2', 'qcow2'), ('vhdx', 'vhdx')):
            for asked in (511, 1025):
                expected = self.ROUNDED[asked]
                with tempfile.TemporaryDirectory() as td:
                    ours = Path(td) / f'ours.{suffix}'
                    theirs = Path(td) / f'theirs.{suffix}'
                    _, stderr, rc = self.run_instar_create('-f', fmt, ours, str(asked))
                    self.assertEqual(0, rc, f'create -f {fmt} {asked}: {stderr}')
                    self._qemu_create(theirs, fmt, asked)
                    out, _, info_rc = self.run_instar_info(ours, output='json')
                    self.assertEqual(0, info_rc, f'info on {fmt} {asked} failed')
                    recorded = json.loads(out)['virtual-size']
                    self.assertEqual(expected, recorded,
                                     f'create -f {fmt} {asked} should record {expected}')
                    self.assertEqual(self._qemu_virtual_size(theirs), recorded,
                                     f'{fmt} recorded size should match qemu-img for {asked}')
                    self.assertGreater(ours.stat().st_size, 0,
                                       f'create -f {fmt} {asked} wrote an empty file')


class TestCreateOOptions(InstarTestBase):
    """Integration tests for `-o key=value,...` parsing wired through to run_create."""

    def run_instar_create(self, *args, timeout=60):
        instar = self.get_instar_binary()
        cmd = [str(instar), 'create', *[str(a) for a in args]]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return r.stdout, r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            return '', f'Timeout after {timeout}s', -1

    def run_instar_info(self, path, *, timeout=30):
        instar = self.get_instar_binary()
        cmd = [str(instar), 'info', '--output', 'json', str(path)]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return r.stdout, r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            return '', f'Timeout after {timeout}s', -1

    def _info_json(self, path):
        stdout, stderr, rc = self.run_instar_info(path)
        self.assertEqual(rc, 0, f'info on {path} failed: {stderr}')
        return json.loads(stdout)

    # ------------------------------------------------------------------
    # Happy paths
    # ------------------------------------------------------------------

    def test_o_cluster_size_round_trips(self):
        """`-o cluster_size=4k` round-trips through info."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.qcow2'
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '-o', 'cluster_size=4k', str(path), '16M')
            self.assertEqual(rc, 0, f'create failed: {stderr}')
            info = self._info_json(path)
            self.assertEqual(info['cluster-size'], 4096)

    def test_o_extended_l2_round_trips(self):
        """`-o extended_l2=on` sets the bit."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.qcow2'
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '-o', 'extended_l2=on', str(path), '16M')
            self.assertEqual(rc, 0, f'create failed: {stderr}')
            info = self._info_json(path)
            self.assertTrue(info.get('format-specific', {})
                            .get('data', {}).get('extended-l2', False),
                            f'extended_l2 should be set; got info={info!r}')

    def test_o_size_alone_works_without_positional(self):
        """`-o size=16M` works as the only size source."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.qcow2'
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '-o', 'size=16M', str(path))
            self.assertEqual(rc, 0, f'create -o size failed: {stderr}')
            info = self._info_json(path)
            self.assertEqual(info['virtual-size'], 16 * 1024 * 1024)

    def test_o_size_overrides_positional(self):
        """`-o size=64M` wins over positional SIZE=16M."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.qcow2'
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '-o', 'size=64M', str(path), '16M')
            self.assertEqual(rc, 0, f'override failed: {stderr}')
            info = self._info_json(path)
            self.assertEqual(info['virtual-size'], 64 * 1024 * 1024,
                             f'-o size should win; got {info}')

    def test_o_backing_file_and_fmt(self):
        """`-o backing_file=...,backing_fmt=qcow2` as an alternative to -b -F."""
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td) / 'parent.qcow2'
            child = Path(td) / 'child.qcow2'
            _, _, rc = self.run_instar_create('-f', 'qcow2', str(parent), '32M')
            self.assertEqual(rc, 0, 'parent create failed')
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2',
                '-o', 'backing_file=parent.qcow2,backing_fmt=qcow2',
                str(child))
            self.assertEqual(rc, 0, f'-o backing create failed: {stderr}')
            info = self._info_json(child)
            self.assertEqual(info.get('backing-filename'), 'parent.qcow2')
            self.assertEqual(info['virtual-size'], 32 * 1024 * 1024)

    def test_o_compound_value_with_multiple_keys(self):
        """Comma-separated values parse multiple keys in one -o.

        Uses cluster_size + extended_l2 because both round-trip
        through `instar info`. (refcount_bits != 16 also round-trips
        now that build_header derives refcount_order from
        refcount_bits — instar #365.)

        The cluster size is 16k, not 4k: extended L2 needs
        subclusters of at least 512 bytes, so `create` refuses
        anything smaller, as `qemu-img create` does (#805). What this
        test is about is the comma, not the cluster size.
        """
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.qcow2'
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2',
                '-o', 'cluster_size=16k,extended_l2=on',
                str(path), '16M')
            self.assertEqual(rc, 0, f'compound -o failed: {stderr}')
            info = self._info_json(path)
            self.assertEqual(info['cluster-size'], 16384)
            self.assertTrue(info.get('format-specific', {})
                            .get('data', {}).get('extended-l2', False))

    def test_o_wins_over_individual_flag(self):
        """When both --cluster-size and -o cluster_size are given, -o wins."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.qcow2'
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2',
                '--cluster-size', '65536',
                '-o', 'cluster_size=4k',
                str(path), '16M')
            self.assertEqual(rc, 0, f'override-flag failed: {stderr}')
            info = self._info_json(path)
            self.assertEqual(info['cluster-size'], 4096,
                             '-o should win over --cluster-size')

    # ------------------------------------------------------------------
    # Error paths
    # ------------------------------------------------------------------

    def test_o_unknown_key_errors(self):
        """`-o nonsense=1` returns non-zero with the unknown-key message."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.qcow2'
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '-o', 'nonsense=1', str(path), '16M')
            self.assertNotEqual(rc, 0)
            self.assertIn('nonsense', stderr)
            self.assertIn('qcow2', stderr)

    def test_o_encrypt_key_errors_with_future_work(self):
        """`-o encrypt.cipher=aes` returns the not-implemented message."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.qcow2'
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '-o', 'encrypt.cipher=aes', str(path), '16M')
            self.assertNotEqual(rc, 0)
            self.assertIn('encrypt', stderr)
            self.assertIn('not implemented', stderr)



class TestCreateBackingChain(InstarTestBase):
    """Backing-file tests.

    Covers vhdx-as-backing, the vmdk-from-vmdk CID round-trip,
    non-recursion through grandparent chains, format-mismatch
    auto-detect, and the BACKING_SIZE_TOO_LARGE error.
    """

    def run_instar_create(self, *args, timeout=60):
        instar = self.get_instar_binary()
        cmd = [str(instar), 'create', *[str(a) for a in args]]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return r.stdout, r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            return '', f'Timeout after {timeout}s', -1

    def run_instar_info(self, path, *, timeout=30):
        instar = self.get_instar_binary()
        cmd = [str(instar), 'info', '--output', 'json', str(path)]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return r.stdout, r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            return '', f'Timeout after {timeout}s', -1

    def _info_json(self, path):
        stdout, stderr, rc = self.run_instar_info(path)
        self.assertEqual(rc, 0, f'info on {path} failed: {stderr}')
        return json.loads(stdout)

    def test_vpc_backing_inherits_the_resolved_size(self):
        """A `vpc `-created VHD parent is inherited at its resolved size.

        A VHD footer states its size twice -- in `current_size` and in
        the CHS geometry -- and for a `vpc ` or `qemu` creator the CHS
        product is the one a reader sees. `qemu-img create -b` takes the
        inherited size from `bs->total_sectors`, which `vpc_open` has
        already resolved, so a child of instar-testdata's
        virtualpc-dynamic.vhd records 136363130880 and not the footer's
        136365211648.

        instar read the footer field here until the #1015 series: the
        rename that found the scanner path's copy of the rule did not
        catch this call site, because it goes through `VhdFooter`
        directly rather than `VhdState`. qemu-img is the oracle rather
        than a hard-coded number on both sides.
        """
        self.skip_unless_qemu_supports('vpc')
        image = self.get_image('virtualpc-vhd')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        with tempfile.TemporaryDirectory() as td:
            parent = Path(td) / 'parent.vhd'
            shutil.copy(image.path, parent)
            ours = Path(td) / 'ours.qcow2'
            theirs = Path(td) / 'theirs.qcow2'

            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '-b', str(parent), '-F', 'vpc', str(ours))
            self.assertEqual(rc, 0, f'qcow2-with-vpc-backing failed: {stderr}')

            r = subprocess.run(
                ['qemu-img', 'create', '-q', '-f', 'qcow2',
                 '-b', str(parent), '-F', 'vpc', str(theirs)],
                capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(0, r.returncode, f'qemu-img create -b: {r.stderr}')
            expected = json.loads(subprocess.run(
                ['qemu-img', 'info', '--output=json', str(theirs)],
                capture_output=True, text=True,
                timeout=QEMU_TOOL_TIMEOUT).stdout)['virtual-size']

            inherited = self._info_json(ours)['virtual-size']
            self.assertEqual(
                expected, inherited,
                'a vpc parent should be inherited at the size qemu-img reads '
                f'from it ({expected}), not its declared current_size')
            # And the parent's own reported size agrees, which is the
            # self-consistency #1015 was about.
            self.assertEqual(expected, self._info_json(parent)['virtual-size'])

    def test_vhdx_as_backing(self):
        """Create a vhdx parent, use it as backing for a qcow2 child.

        The child's virtual_size should be inferred from the parent
        via VhdxState::init's metadata-region walk.
        """
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td) / 'parent.vhdx'
            child = Path(td) / 'child.qcow2'
            _, stderr, rc = self.run_instar_create(
                '-f', 'vhdx', str(parent), '32M')
            self.assertEqual(rc, 0, f'vhdx parent failed: {stderr}')

            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '-b', 'parent.vhdx', '-F', 'vhdx', str(child))
            self.assertEqual(rc, 0, f'qcow2-with-vhdx-backing failed: {stderr}')

            info = self._info_json(child)
            self.assertEqual(info['virtual-size'], 32 * 1024 * 1024,
                             f'child should inherit parent size; got {info!r}')
            self.assertEqual(info.get('backing-filename'), 'parent.vhdx')
            self.assertEqual(info.get('backing-filename-format'), 'vhdx')

    def test_vmdk_from_vmdk_parentcid(self):
        """vmdk-from-vmdk reads the parent's CID into parentCID."""
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td) / 'parent.vmdk'
            child = Path(td) / 'child.vmdk'
            _, _, rc = self.run_instar_create('-f', 'vmdk', str(parent), '32M')
            self.assertEqual(rc, 0)
            _, stderr, rc = self.run_instar_create(
                '-f', 'vmdk', '-b', 'parent.vmdk', '-F', 'vmdk', str(child))
            self.assertEqual(rc, 0, f'vmdk-from-vmdk failed: {stderr}')

            # The descriptor's parentCID should match the parent's CID,
            # not the old 0xdeadbeef sentinel.
            parent_bytes = parent.read_bytes()[:1024]
            child_bytes = child.read_bytes()[:1024]
            # Extract CID= from the parent (first 8 hex chars).
            parent_cid = None
            for line in parent_bytes.split(b'\n'):
                if line.startswith(b'CID='):
                    parent_cid = line[4:12]
                    break
            self.assertIsNotNone(parent_cid, 'parent CID line not found')
            # Extract parentCID= from the child.
            child_parent_cid = None
            for line in child_bytes.split(b'\n'):
                if line.startswith(b'parentCID='):
                    child_parent_cid = line[10:18]
                    break
            self.assertIsNotNone(child_parent_cid, 'child parentCID line not found')
            self.assertEqual(
                child_parent_cid, parent_cid,
                f"child's parentCID={child_parent_cid!r} should match "
                f"parent's CID={parent_cid!r} (not deadbeef sentinel)")
            self.assertNotEqual(child_parent_cid, b'deadbeef',
                                'parentCID should no longer be the sentinel')

    def test_backing_chain_non_recursion(self):
        """Three-level chain: child references its immediate parent only.

        instar (like qemu-img) records one backing reference per
        image. info on the child should report `backing-filename=
        parent.qcow2` — not `grandparent.qcow2`.
        """
        with tempfile.TemporaryDirectory() as td:
            grand = Path(td) / 'grandparent.qcow2'
            parent = Path(td) / 'parent.qcow2'
            child = Path(td) / 'child.qcow2'

            _, _, rc = self.run_instar_create('-f', 'qcow2', str(grand), '32M')
            self.assertEqual(rc, 0)
            _, _, rc = self.run_instar_create(
                '-f', 'qcow2', '-b', 'grandparent.qcow2', '-F', 'qcow2',
                str(parent))
            self.assertEqual(rc, 0)
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '-b', 'parent.qcow2', '-F', 'qcow2', str(child))
            self.assertEqual(rc, 0, f'child create failed: {stderr}')

            info = self._info_json(child)
            self.assertEqual(info.get('backing-filename'), 'parent.qcow2',
                             'child should reference the immediate parent only')
            # virtual_size inherits up the chain via the same lookup.
            self.assertEqual(info['virtual-size'], 32 * 1024 * 1024)

    def test_backing_format_mismatch_auto_detect_wins(self):
        """When -F lies, auto-detect picks the real format from the magic.

        Create a qcow2 file, then `create -b foo.qcow2 -F raw child.qcow2`
        — the guest's first-sector detect-format helper returns qcow2
        from the magic, ignoring the wrong -F hint. The child still
        inherits the parent's virtual_size.
        """
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td) / 'parent.qcow2'
            child = Path(td) / 'child.qcow2'
            _, _, rc = self.run_instar_create('-f', 'qcow2', str(parent), '32M')
            self.assertEqual(rc, 0)

            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '-b', 'parent.qcow2', '-F', 'raw', str(child))
            self.assertEqual(rc, 0,
                             f'auto-detect should override wrong -F: {stderr}')
            info = self._info_json(child)
            self.assertEqual(info['virtual-size'], 32 * 1024 * 1024,
                             'child should inherit real virtual_size')

    def test_backing_too_large_for_target(self):
        """A 4 TiB raw backing exceeds qcow2 cluster_size=512 addressable range.

        The backing-size ceiling check should fire, returning
        ERROR_BACKING_SIZE_TOO_LARGE with the actionable hint in
        stderr.
        """
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td) / 'big.raw'
            # truncate is the cheapest way to make a 4 TiB sparse file
            with open(parent, 'wb') as f:
                f.truncate(4 * 1024 * 1024 * 1024 * 1024)
            child = Path(td) / 'small.qcow2'
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '-b', 'big.raw', '-F', 'raw',
                '--cluster-size', '512', str(child))
            self.assertNotEqual(rc, 0, 'expected failure for backing-too-large')
            self.assertIn('too large', stderr.lower())
            self.assertIn('cluster size', stderr.lower())


# Preallocation pin cases instar cannot create yet, each with the reason and
# the message it fails with. A case that starts to work fails its test, which
# says to remove the entry; a case that fails differently fails it too. Empty
# while instar creates every case, and kept so the next refusal has a place.
KNOWN_PREALLOCATION_REFUSALS = {}


def known_refusal_problem(case_name, reason, message, run):
    """Why the KNOWN_PREALLOCATION_REFUSALS entry for `case_name` is stale, or None while it still holds.

    `run` runs the pin case. A case that gets through has been fixed, and a
    case that fails with some other message has changed; either way the
    entry no longer describes instar.
    """
    try:
        run()
    except RuntimeError as e:
        failure = str(e)
    else:
        return (f'instar now creates {case_name} ({reason}): remove this entry, {case_name!r}, '
                f'from KNOWN_PREALLOCATION_REFUSALS')
    if message not in failure:
        return (f'instar refuses {case_name}, but not with the message KNOWN_PREALLOCATION_REFUSALS records '
                f'({message!r}) for it ({reason}): {failure}')
    return None


class TestCreatePreallocation(InstarTestBase):
    """Preallocation tests.

    Covers the accept set: raw + falloc/full, qcow2 +
    metadata/falloc/full, vmdk/vpc/vhdx + falloc/full (which write what
    `off` writes, as qemu does), plus rejections for raw+metadata and
    vmdk/vpc/vhdx + metadata.
    """

    def run_instar_create(self, *args, timeout=120):
        instar = self.get_instar_binary()
        cmd = [str(instar), 'create', *[str(a) for a in args]]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return r.stdout, r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            return '', f'Timeout after {timeout}s', -1

    def test_raw_full_writes_zeros(self):
        """`-f raw --preallocation full` allocates blocks and content is zero."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'r.raw'
            _, stderr, rc = self.run_instar_create(
                '-f', 'raw', '--preallocation', 'full', str(path), '4M')
            self.assertEqual(rc, 0, f'raw + full failed: {stderr}')
            st = path.stat()
            self.assertEqual(st.st_size, 4 * 1024 * 1024)
            # st_blocks counts 512-byte units; expect ≈ size/512.
            self.assertGreaterEqual(st.st_blocks * 512, 4 * 1024 * 1024,
                                    f'raw + full should allocate blocks; '
                                    f'got st_blocks={st.st_blocks}')
            # Whole file should be zero.
            with open(path, 'rb') as f:
                data = f.read()
            self.assertEqual(data, b'\x00' * (4 * 1024 * 1024),
                             'raw + full content should be all zero')

    def test_qcow2_off_stays_sparse(self):
        """`-f qcow2` default (off) produces a small sparse file."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'q.qcow2'
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', str(path), '64M')
            self.assertEqual(rc, 0, f'qcow2 default failed: {stderr}')
            st = path.stat()
            # Off-mode qcow2 file is just header + L1 + refcount —
            # well under 1 MiB for 64 MiB virtual.
            self.assertLess(st.st_size, 1 * 1024 * 1024,
                            f'qcow2 off should be tiny; got {st.st_size}')

    def test_qcow2_metadata_extends_file(self):
        """`-o preallocation=metadata` extends the file past the data region."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'q.qcow2'
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '-o', 'preallocation=metadata',
                str(path), '64M')
            self.assertEqual(rc, 0, f'qcow2 metadata failed: {stderr}')
            st = path.stat()
            # File must cover header + metadata + 64 MiB data region.
            self.assertGreaterEqual(st.st_size, 64 * 1024 * 1024,
                                    f'qcow2 metadata file_size={st.st_size} '
                                    f'should cover 64 MiB data region')
            # No host falloc/zero pass — file stays sparse on the data
            # region (single trailing-sector write on most filesystems).
            self.assertLess(st.st_blocks * 512, 64 * 1024 * 1024,
                            f'qcow2 metadata should be sparse; '
                            f'st_blocks={st.st_blocks}')

    def test_qcow2_falloc_reserves_blocks(self):
        """`-o preallocation=falloc` reserves the data region via posix_fallocate."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'q.qcow2'
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '-o', 'preallocation=falloc',
                str(path), '4M')
            self.assertEqual(rc, 0, f'qcow2 falloc failed: {stderr}')
            st = path.stat()
            self.assertGreaterEqual(st.st_size, 4 * 1024 * 1024)
            # Falloc should reserve ≈ 4 MiB on disk.
            self.assertGreaterEqual(st.st_blocks * 512, 4 * 1024 * 1024,
                                    f'qcow2 falloc should allocate blocks; '
                                    f'st_blocks={st.st_blocks}')

    def test_qcow2_full_writes_zeros(self):
        """`-o preallocation=full` reserves blocks and the data region is zero."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'q.qcow2'
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '-o', 'preallocation=full',
                str(path), '4M')
            self.assertEqual(rc, 0, f'qcow2 full failed: {stderr}')
            st = path.stat()
            self.assertGreaterEqual(st.st_blocks * 512, 4 * 1024 * 1024,
                                    f'qcow2 full should allocate blocks; '
                                    f'st_blocks={st.st_blocks}')
            # The trailing 4 MiB data region should be all zero.
            with open(path, 'rb') as f:
                f.seek(st.st_size - 4 * 1024 * 1024)
                data = f.read(4 * 1024 * 1024)
            self.assertEqual(data, b'\x00' * (4 * 1024 * 1024),
                             'qcow2 full data region should be all zero')

    def test_raw_metadata_rejected(self):
        """`-f raw --preallocation metadata` is rejected (raw has no metadata)."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'r.raw'
            _, stderr, rc = self.run_instar_create(
                '-f', 'raw', '--preallocation', 'metadata', str(path), '4M')
            self.assertNotEqual(rc, 0)
            self.assertIn('raw has no metadata', stderr)

    def _instar_pin_results(self, case_name):
        """Run pin case `case_name` with instar in place of qemu-img, and return (pinned, measured)."""
        with tempfile.TemporaryDirectory() as td:
            measured = qemu_pins.run_case(self.get_instar_binary(), case_name, Path(td))
        return qemu_pins.expected(case_name), measured

    def _assert_noop_preallocation(self, case_name):
        """Every mode behaves as the qemu pin says: falloc and full are `off`, metadata is refused."""
        pinned, measured = self._instar_pin_results(case_name)
        off_length = measured['modes']['off']['file_length']
        for mode in qemu_pins.PREALLOC_MODES:
            want = pinned['modes'][mode]
            got = measured['modes'][mode]
            for field in ('rc', 'same_bytes_as_off', 'same_allocation_as_off'):
                self.assertEqual(want[field], got[field], f'{case_name} preallocation={mode}: {field}')
            if mode == 'metadata':
                self.assertIsNone(got['file_length'], f'{case_name}: metadata left a file behind')
                self.assertIn('preallocation=metadata is not supported for', got['stderr'])
            else:
                # qemu's absolute lengths are not instar's (the pin notes why), so compare with instar's own off.
                self.assertEqual(off_length, got['file_length'], f'{case_name} preallocation={mode}: file_length')

    def test_vpc_noop_preallocation(self):
        """`-f vpc` accepts falloc and full and writes what `off` writes, as qemu does."""
        self._assert_noop_preallocation('prealloc-vpc')

    def test_vpc_fixed_noop_preallocation(self):
        """`-f vpc -o subformat=fixed` accepts falloc and full and writes what `off` writes."""
        self._assert_noop_preallocation('prealloc-vpc-fixed')

    def test_vmdk_noop_preallocation(self):
        """`-f vmdk` accepts falloc and full and writes what `off` writes, as qemu does."""
        self._assert_noop_preallocation('prealloc-vmdk')

    def test_vhdx_noop_preallocation(self):
        """`-f vhdx` accepts falloc and full and writes what `off` writes, as qemu does."""
        self._assert_noop_preallocation('prealloc-vhdx')

    def test_vhdx_fixed_noop_preallocation(self):
        """`-f vhdx -o subformat=fixed` accepts falloc and full and writes what `off` writes."""
        self._assert_noop_preallocation('prealloc-vhdx-fixed')

    def test_vmdk_monolithic_flat_noop_preallocation(self):
        """A monolithicFlat extent is the same sparse file under off, falloc and full, as qemu writes it."""
        self._assert_noop_preallocation('prealloc-vmdk-monolithicFlat')

    def test_metadata_refusal_text(self):
        """metadata is refused for vmdk, vpc and vhdx, through -o and through --preallocation."""
        for fmt in ('vmdk', 'vpc', 'vhdx'):
            for spelling in (['-o', 'preallocation=metadata'], ['--preallocation', 'metadata']):
                with tempfile.TemporaryDirectory() as td:
                    path = Path(td) / f'image.{fmt}'
                    _, stderr, rc = self.run_instar_create('-f', fmt, *spelling, str(path), '4M')
                    self.assertEqual(rc, 1, f'{fmt} {spelling}: {stderr}')
                    self.assertIn(f'create: preallocation=metadata is not supported for {fmt}', stderr)
                    self.assertNotIn('not yet', stderr)
                    self.assertFalse(path.exists(), f'{fmt} {spelling} left an image behind')

    def test_noop_preallocation_through_flag(self):
        """`--preallocation falloc|full` is accepted for vmdk, vpc and vhdx as `-o preallocation=` is."""
        for fmt in ('vmdk', 'vpc', 'vhdx'):
            for mode in ('falloc', 'full'):
                with tempfile.TemporaryDirectory() as td:
                    path = Path(td) / f'image.{fmt}'
                    _, stderr, rc = self.run_instar_create('-f', fmt, '--preallocation', mode, str(path), '4M')
                    self.assertEqual(rc, 0, f'{fmt} {mode}: {stderr}')
                    self.assertTrue(path.exists())

    def test_known_refusals_still_refuse(self):
        """Each KNOWN_PREALLOCATION_REFUSALS case fails with its recorded message, until its entry is removed."""
        binary = self.get_instar_binary()
        for case_name, (reason, message) in KNOWN_PREALLOCATION_REFUSALS.items():
            with self.subTest(case=case_name):
                with tempfile.TemporaryDirectory() as td:
                    problem = known_refusal_problem(
                        case_name, reason, message, lambda: qemu_pins.run_case(binary, case_name, Path(td)))
                if problem:
                    self.fail(problem)

    def test_known_refusal_check_rejects_a_passing_entry(self):
        """An entry whose case now succeeds is reported, with the instruction to remove it."""
        problem = known_refusal_problem('prealloc-x', 'a reason', 'some message', lambda: {'modes': {}})
        self.assertIsNotNone(problem)
        self.assertIn('remove this entry', problem)
        self.assertIn("'prealloc-x'", problem)

    def test_known_refusal_check_rejects_a_different_failure(self):
        """An entry whose case fails with some other message is reported."""
        def fails():
            raise RuntimeError('preallocation=off failed: something else entirely')

        problem = known_refusal_problem('prealloc-x', 'a reason', 'some message', fails)
        self.assertIsNotNone(problem)
        self.assertIn("'some message'", problem)
        self.assertIn('something else entirely', problem)

    def test_known_refusal_check_accepts_the_recorded_failure(self):
        """An entry whose case fails with its recorded message is not a problem."""
        def fails():
            raise RuntimeError('preallocation=off failed: Error: some message here')

        self.assertIsNone(known_refusal_problem('prealloc-x', 'a reason', 'some message', fails))


# ----------------------------------------------------------------------
# monolithicFlat VMDK
# ----------------------------------------------------------------------

def descriptor_without_ddb(descriptor):
    """A VMDK descriptor with qemu's DDB entries removed, for comparing with instar's.

    instar writes no `ddb.` lines (docs/create.md says why). Dropping them
    leaves qemu's blank separator line after `#DDB` at the end of the text,
    so trailing blank lines are reduced to a single final newline on both
    sides.
    """
    lines = [line for line in descriptor.split('\n') if not line.startswith('ddb.')]
    return '\n'.join(lines).rstrip('\n') + '\n'


def drop_keys(value, keys):
    """`value` (parsed JSON) with every dict entry named in `keys` removed, at any depth."""
    if isinstance(value, dict):
        return {k: drop_keys(v, keys) for k, v in value.items() if k not in keys}
    if isinstance(value, list):
        return [drop_keys(v, keys) for v in value]
    return value


# BAT entry states (SPEC(VHDX) 2.5.1.1).
BAT_NOT_PRESENT = 0
BAT_ZERO = 2


def as_instar_writes_it(want, block_state_zero):
    """qemu-img's pinned summary of a dynamic VHDX, with the two fields instar writes differently set to instar's.

    instar's dynamic `create` writes qemu-img's structure field for field
    except two. qemu extends the file to its data start, 4 MiB past the
    end of the metadata region (vhdx_create_bat, qemu 7.0.0 block/vhdx.c);
    instar's file ends with the metadata region. And with
    block_state_zero on, which is qemu's default, qemu gives every payload
    block a ZERO entry, where instar leaves the BAT NOT_PRESENT. Both read
    back as the same disk. Returns the adjusted summary and the names of
    the fields that needed adjusting, so a caller can insist that each
    difference it allows is really there.
    """
    adjusted = copy.deepcopy(want)
    changed = []
    metadata = next(entry for entry in want['region_table_1'] if entry['region'] == 'metadata')
    metadata_end = metadata['offset'] + metadata['length']
    if adjusted['file_length'] != metadata_end:
        adjusted['file_length'] = metadata_end
        changed.append('file_length')
    if block_state_zero:
        for run in adjusted['bat']:
            if run[2] == vhdx_structure.KIND_PAYLOAD and run[3] == BAT_ZERO:
                run[3] = BAT_NOT_PRESENT
                if 'bat state' not in changed:
                    changed.append('bat state')
    return adjusted, changed


class _DynamicPinComparison:
    """The comparison of instar's dynamic VHDX with a pinned qemu-img one, shared by the classes below."""

    def assert_matches_qemu(self, summary, want, case, label):
        """`summary` is qemu's `want` but for the file length and, at the default block_state_zero, the BAT state.

        The allowed differences must be present as well as the only ones:
        if instar ever writes qemu's file length or ZERO entries, this
        fails, so the allowance is removed rather than left masking a
        field that now agrees.
        """
        block_state_zero = '-bsz-off' not in case
        adjusted, changed = as_instar_writes_it(want, block_state_zero)
        self.assertEqual([], vhdx_structure.structural_diff(summary, adjusted), f'{label}: against {case}')
        self.assertIn('file_length', changed, f'{label}: qemu\'s {case} no longer ends past its metadata region')
        if block_state_zero:
            self.assertIn('bat state', changed, f'{label}: qemu\'s {case} has no ZERO payload entries')
        raw = vhdx_structure.structural_diff(summary, want)
        self.assertTrue(any(d.startswith('file_length:') for d in raw), f'{label}: {raw}')
        self.assertEqual(block_state_zero, any(d.startswith('bat') for d in raw), f'{label}: {raw}')


class TestCreateVhdxPinLayout(_DynamicPinComparison, InstarTestBase):
    """instar's dynamic VHDX has the structure every pinned qemu-img writes, but for two known fields."""

    def test_dynamic_131041m_block_1m_regions(self):
        """`-o block_size=1M` at 131041M declares a 1 MiB BAT region at 2 MiB and metadata at 3 MiB.

        131041 payload entries and 131040 // 4096 = 31 sector bitmap entries
        make 131072 entries, exactly 1 MiB (SPEC(VHDX) 2.5). instar used to
        count one bitmap entry more (#626), so it declared a 2 MiB BAT region
        and put the metadata region 1 MiB later than qemu does. Every other
        field is compared too, against every pinned qemu-img.
        """
        case = 'vhdx-dynamic-131041M-block-1M'
        with tempfile.TemporaryDirectory() as td:
            got = qemu_pins.run_case(self.get_instar_binary(), case, Path(td))
        self.assertEqual(0, got['rc'], got['stderr'])
        self.assertNotIn('parse_error', got['summary'])
        mib = 1024 * 1024
        for table in ('region_table_1', 'region_table_2'):
            self.assertEqual([{'region': 'bat', 'offset': 2 * mib, 'length': mib, 'required': 0},
                              {'region': 'metadata', 'offset': 3 * mib, 'length': mib, 'required': 0}],
                             got['summary'][table], f'instar {table}')
        for group in qemu_pins.load_pin()['cases'][case]:
            self.assert_matches_qemu(got['summary'], group['result']['summary'], case,
                                     f'qemu-img {group["versions"][0]} to {group["versions"][-1]}')


class TestCreateVhdxDefaultBlockSize(_DynamicPinComparison, InstarTestBase):
    """With no block_size, instar chooses the block size qemu-img does, and so lays its regions out the same way.

    qemu's default scales with the virtual size: 8 MiB up to 1 GiB, 16 MiB up to 100 GiB, 32 MiB up to 32 TiB and
    64 MiB up to the 64 TiB limit, each threshold a strict `>` (vhdx_co_create, qemu 7.0.0 block/vhdx.c). Each case is
    compared with the pin, which every pinned qemu-img agrees on, not with the host qemu-img. Every image is sparse
    and dynamic; the largest file is the 64 TiB image's 12 MiB of metadata. The whole structure is compared, but for
    the file length and the BAT state, which `as_instar_writes_it` describes.
    """

    # Borrowed rather than inherited, so the smoke tests do not run twice.
    run_instar_create = TestCreateSmoke.run_instar_create

    # Each side of every threshold, the 64 TiB limit, and the two other dynamic pin cases with no block_size.
    PIN_CASES = (
        'vhdx-dynamic-64M',
        'vhdx-dynamic-1024M',
        'vhdx-dynamic-1025M',
        'vhdx-dynamic-102400M',
        'vhdx-dynamic-102401M',
        'vhdx-dynamic-4161792M',
        'vhdx-dynamic-33554432M',
        'vhdx-dynamic-33554433M',
        'vhdx-dynamic-64T',
    )

    # One sector above each threshold, which the pin does not hold, with the pin case one MiB above it. The block
    # size is the same on both, and so is the payload block count, because 512 bytes and 1 MiB above a threshold
    # both add one partial block at the new block size; so the BAT, and the metadata region after it, are too.
    ONE_SECTOR_ABOVE = (
        (1073742336, 'vhdx-dynamic-1025M', 16 * 1024 * 1024),
        (107374182912, 'vhdx-dynamic-102401M', 32 * 1024 * 1024),
        (35184372089344, 'vhdx-dynamic-33554433M', 64 * 1024 * 1024),
    )

    def test_pin_cases(self):
        for case in self.PIN_CASES:
            with self.subTest(case=case):
                with tempfile.TemporaryDirectory() as td:
                    got = qemu_pins.run_case(self.get_instar_binary(), case, Path(td))
                self.assertEqual(0, got['rc'], got['stderr'])
                self.assertNotIn('parse_error', got['summary'])
                self.assert_matches_qemu(got['summary'], qemu_pins.expected(case)['summary'], case, 'instar')

    def test_one_sector_above_each_threshold(self):
        for size, case, block_size in self.ONE_SECTOR_ABOVE:
            with self.subTest(size=size):
                with tempfile.TemporaryDirectory() as td:
                    path = Path(td) / 't.vhdx'
                    stdout, stderr, rc = self.run_instar_create('-f', 'vhdx', str(path), str(size))
                    self.assertEqual(rc, 0, stderr)
                    self.assertIn(f'unit_size={block_size})', stdout)
                    summary = vhdx_structure.summarise(vhdx_structure.parse_vhdx(path))
                self.assertEqual(size, summary['virtual_disk_size'])
                self.assertEqual(block_size, summary['block_size'])
                # The pin case is the same image 1 MiB - 512 bytes larger, so only its size is put aside.
                want = copy.deepcopy(qemu_pins.expected(case)['summary'])
                self.assertNotEqual(size, want['virtual_disk_size'])
                want['virtual_disk_size'] = size
                self.assert_matches_qemu(summary, want, case, f'instar at {size}')


# The fixed VHDX refusal pin cases, and the message instar refuses each with. qemu-img refuses both too, in its own
# words: it creates no VHDX with a backing file (bdrv_img_create, qemu 7.0.0 block.c), and metadata preallocation is
# refused by the file protocol under the image (handle_aiocb_truncate, qemu 7.0.0 block/file-posix.c).
VHDX_FIXED_PIN_REFUSALS = {
    'vhdx-fixed-backing': 'create: vhdx subformat=fixed cannot have a backing file',
    'vhdx-fixed-prealloc-metadata': 'create: preallocation=metadata is not supported for vhdx',
}

# Every fixed VHDX the pin holds an image of, in the pin's own order.
VHDX_FIXED_PIN_CASES = tuple(
    case['name'] for case in qemu_pins.CASES
    if case['kind'] == qemu_pins.KIND_VHDX_CREATE and case['name'].startswith('vhdx-fixed-')
    and case['name'] not in VHDX_FIXED_PIN_REFUSALS)

# The one fixed pin case that is not small: a 128 GiB sparse file, which the qemu-img checks below would read whole.
VHDX_FIXED_LARGE_PIN_CASE = 'vhdx-fixed-131041M-block-1M-bsz-off'


class TestCreateVhdxFixedPinLayout(InstarTestBase):
    """instar's fixed VHDX has the structure every pinned qemu-img writes, field for field.

    Unlike the dynamic comparison, nothing is put aside: the file length, every BAT run, LeaveBlocksAllocated and both
    region tables must equal qemu's at every pinned version. Every image is sparse; the largest is the 128 GiB pin
    case, of which a few MiB is allocated.
    """

    run_instar_create = TestCreateSmoke.run_instar_create

    def _create_case(self, case_name, workdir):
        """Create pin case `case_name` with instar in `workdir`, and return the image's path."""
        case = qemu_pins.CASES_BY_NAME[case_name]
        path = Path(workdir) / 'image.vhdx'
        _, stderr, rc = self.run_instar_create(*case['args'], str(path), case['size'])
        self.assertEqual(0, rc, f'{case_name}: {stderr}')
        return path

    def test_pin_covers_every_fixed_case(self):
        """The ten small fixed cases and the 128 GiB one, so a pin edit cannot quietly shrink what is compared."""
        self.assertEqual(11, len(VHDX_FIXED_PIN_CASES), VHDX_FIXED_PIN_CASES)
        self.assertIn(VHDX_FIXED_LARGE_PIN_CASE, VHDX_FIXED_PIN_CASES)

    def test_pin_cases(self):
        """Each fixed pin case, created by instar, equals qemu-img's structure at every pinned version."""
        for case in VHDX_FIXED_PIN_CASES:
            with self.subTest(case=case):
                with tempfile.TemporaryDirectory() as td:
                    got = qemu_pins.run_case(self.get_instar_binary(), case, Path(td))
                self.assertEqual(0, got['rc'], got['stderr'])
                self.assertNotIn('parse_error', got['summary'])
                # run_case checks the image with the binary it created it with, here instar.
                self.assertEqual(0, got['check_rc'], f'instar check of {case}')
                self.assertTrue(got['summary']['leave_blocks_allocated'], case)
                for group in qemu_pins.load_pin()['cases'][case]:
                    label = f'qemu-img {group["versions"][0]} to {group["versions"][-1]}'
                    self.assertEqual([], vhdx_structure.structural_diff(got['summary'], group['result']['summary']),
                                     f'{case} against {label}')

    def test_small_cases_check_clean_and_read_as_zeros_with_qemu_img(self):
        """qemu-img checks each small fixed image clean, and reads it as identical to a raw image of zeros."""
        self._require_qemu_img()
        for case in VHDX_FIXED_PIN_CASES:
            if case == VHDX_FIXED_LARGE_PIN_CASE:
                continue
            with self.subTest(case=case):
                with tempfile.TemporaryDirectory() as td:
                    path = self._create_case(case, td)
                    r = subprocess.run(['qemu-img', 'check', '-f', 'vhdx', str(path)], capture_output=True,
                                       text=True, timeout=60)
                    self.assertEqual(0, r.returncode, r.stdout + r.stderr)
                    zeros = Path(td) / 'zeros.raw'
                    with open(zeros, 'wb') as f:
                        f.truncate(vhdx_structure.parse_vhdx(path).virtual_disk_size)
                    r = subprocess.run(['qemu-img', 'compare', '-f', 'vhdx', '-F', 'raw', str(path), str(zeros)],
                                       capture_output=True, text=True, timeout=120)
                    self.assertEqual(0, r.returncode, r.stdout + r.stderr)
                    self.assertIn('Images are identical', r.stdout)

    def test_refusals(self):
        """A backing file and metadata preallocation are refused with instar's messages, and leave no file."""
        for case_name, message in VHDX_FIXED_PIN_REFUSALS.items():
            with self.subTest(case=case_name):
                for group in qemu_pins.load_pin()['cases'][case_name]:
                    self.assertNotEqual(0, group['result']['rc'], f'qemu-img {group["versions"]} accepts {case_name}')
                case = qemu_pins.CASES_BY_NAME[case_name]
                with tempfile.TemporaryDirectory() as td:
                    base = Path(td) / 'base.vhdx'
                    _, stderr, rc = self.run_instar_create('-f', 'vhdx', str(base), '64M')
                    self.assertEqual(0, rc, stderr)
                    args = [str(base) if arg == '{base}' else arg for arg in case['args']]
                    path = Path(td) / 'image.vhdx'
                    _, stderr, rc = self.run_instar_create(*args, str(path), case['size'])
                    self.assertEqual(1, rc, stderr)
                    self.assertIn(message, stderr)
                    self.assertFalse(path.exists(), f'{case_name} left an image behind')

    def test_spellings_write_identical_bytes(self):
        """`--subformat fixed` is `-o subformat=fixed`, and an explicit qemu default is the default.

        instar's VHDX GUIDs are constant (#566), so two images of the same request are byte for byte equal. On a
        dynamic image `block_state_zero=off` is accepted and changes nothing, because a dynamic BAT is NOT_PRESENT
        whatever it says; pinned here so that a change to that is deliberate.
        """
        pairs = (
            ('vhdx-fixed-16M', ('-o', 'subformat=fixed'), ('--subformat', 'fixed')),
            ('vhdx-fixed-16M', ('-o', 'subformat=fixed'), ('-o', 'subformat=fixed,block_state_zero=on')),
            ('vhdx-fixed-16M-bsz-off', ('-o', 'subformat=fixed,block_state_zero=off'),
             ('--subformat', 'fixed', '-o', 'block_state_zero=off')),
            ('vhdx-dynamic-64M', (), ('-o', 'block_state_zero=off')),
            ('vhdx-dynamic-64M', (), ('--subformat', 'dynamic', '-o', 'block_state_zero=on')),
        )
        for case_name, first, second in pairs:
            with self.subTest(first=first, second=second):
                size = qemu_pins.CASES_BY_NAME[case_name]['size']
                images = []
                with tempfile.TemporaryDirectory() as td:
                    for index, spelling in enumerate((first, second)):
                        path = Path(td) / f'{index}.vhdx'
                        _, stderr, rc = self.run_instar_create('-f', 'vhdx', *spelling, str(path), size)
                        self.assertEqual(0, rc, stderr)
                        images.append(path.read_bytes())
                self.assertEqual(images[0], images[1])

    def test_block_state_zero_takes_only_a_boolean(self):
        """`-o block_state_zero=bogus` is refused for both subformats, as qemu-img refuses it, and leaves no file."""
        for options in ('block_state_zero=bogus', 'subformat=fixed,block_state_zero=bogus'):
            with self.subTest(options=options):
                with tempfile.TemporaryDirectory() as td:
                    path = Path(td) / 'image.vhdx'
                    _, stderr, rc = self.run_instar_create('-f', 'vhdx', '-o', options, str(path), '16M')
                    self.assertEqual(1, rc, stderr)
                    self.assertIn("bad value 'bogus' for -o key 'block_state_zero'", stderr)
                    self.assertFalse(path.exists())


TiB = 1 << 40

# The fixed VHDX sizes compared with the host qemu-img rather than with the pin: 2 TiB at 1 MiB blocks, in both
# block_state_zero modes. Each is a sparse file of a little over 2 TiB, of which some 17 MiB is allocated.
VHDX_FIXED_2_TIB_OPTIONS = ('subformat=fixed,block_size=1M', 'subformat=fixed,block_size=1M,block_state_zero=off')

# A fixed VHDX that ext4, whose largest file is 16 TiB less 4 KiB, cannot hold. At 16 TiB qemu's default block size is
# 32 MiB (vhdx_co_create, qemu 7.0.0 block/vhdx.c), so the BAT holds 524288 payload and 4096 sector bitmap entries, a
# 5 MiB region at 2 MiB. vhdx_create_bat puts the data start 5 MiB past the end of the BAT region, at 12 MiB, and
# truncates a fixed image to the data start plus the virtual size. A dynamic 16 TiB image from the host qemu-img
# 10.0.13, truncated to the data start alone, is 12582912 bytes long (measured).
VHDX_FIXED_TOO_LARGE_FOR_EXT4 = 16 * TiB
VHDX_FIXED_TOO_LARGE_FOR_EXT4_FILE_LENGTH = VHDX_FIXED_TOO_LARGE_FOR_EXT4 + 12 * 1024 * 1024


def skip_unless_the_filesystem_refuses(case, directory, length):
    """Skip unless `directory`'s filesystem refuses a sparse file of `length` bytes.

    A test that needs an `ftruncate` to fail with `EFBIG` is really a
    test about a filesystem's largest file, and only some filesystems
    have one small enough to reach: ext4's is 16 TiB less 4 KiB, XFS's
    is 8 EiB, and tmpfs is bounded by memory instead. Naming ext4 in a
    comment and hoping makes the test fail for an unrelated reason
    wherever the scratch directory is something else -- and wherever it
    *succeeds*, the failure the test wants to inject never happens.

    So ask the filesystem rather than assuming which one it is: truncate
    a probe to the length the test needs refused, and skip if it is
    given one. The probe allocates nothing (it is a hole), so it costs a
    create and an unlink wherever it does succeed.

    One caller is left, `test_file_too_large_for_the_filesystem_is_refused`,
    whose subject *is* the filesystem's ceiling -- so a host without one
    has nothing for it to test, and the skip says so rather than hiding
    anything. Every other test that needed an `EFBIG` injects it with
    `RLIMIT_FSIZE` instead, which reaches the same `ftruncate` failure on
    any filesystem; `test_file_size_limit_is_refused_like_a_filesystem_ceiling`
    is what holds the two injections to the same refusal. A test whose
    subject is not the ceiling must not be able to skip, because a skip
    reads as a pass.
    """
    probe = Path(directory) / 'filesystem-ceiling-probe'
    try:
        with open(probe, 'wb') as f:
            f.truncate(length)
    except OSError as e:
        if e.errno != errno.EFBIG:
            raise
    else:
        case.skipTest(f'the filesystem holding {directory} stores a sparse file of '
                      f'{length} bytes, so it has no ceiling to refuse')
    finally:
        probe.unlink(missing_ok=True)

# How instar refuses a fixed VHDX whose file the filesystem cannot store, up to the OS error that follows it.
VHDX_FIXED_FILE_TOO_LARGE_MESSAGE = ("create: a fixed VHDX of {size} bytes needs a {length}-byte file, which the "
                                     "filesystem holding '{path}' cannot store: ")

class TestCreateVhdxFixedLarge(InstarTestBase):
    """Fixed VHDX at sizes the pin does not hold: compared with the host qemu-img, and against the filesystem.

    The pin holds every pinned qemu-img's structure only up to 128 GiB. Above that, and at the size qemu-img creates
    but cannot open again, instar's structure is compared with the host qemu-img's, whole and with nothing put aside.
    One build is enough here, because for every fixed pin case all the pinned builds write the same structure. Every
    image is sparse: no test allocates a data region.
    """

    def run_instar_create(self, *args, preexec_fn=None, timeout=QEMU_TOOL_TIMEOUT):
        cmd = [str(self.get_instar_binary()), 'create', *[str(a) for a in args]]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, preexec_fn=preexec_fn)
        return r.stdout, r.stderr, r.returncode

    def _create_both(self, workdir, options, size):
        """Create the same fixed VHDX with instar and with the host qemu-img; return their paths."""
        ours = Path(workdir) / 'instar.vhdx'
        # instar and qemu-img are handed the identical size spelling, fractions and all.
        _, stderr, rc = self.run_instar_create('-f', 'vhdx', '-o', options, ours, size)
        self.assertEqual(0, rc, f'instar create -o {options} {size}: {stderr}')
        theirs = Path(workdir) / 'qemu.vhdx'
        self._run_tool(['qemu-img', 'create', '-q', '-f', 'vhdx', '-o', options, str(theirs), size], workdir)
        return ours, theirs

    def _assert_same_structure(self, ours, theirs, label):
        differences = vhdx_structure.structural_diff(vhdx_structure.parse_vhdx(ours),
                                                     vhdx_structure.parse_vhdx(theirs))
        self.assertEqual([], differences, f'{label}: instar != qemu-img:\n' + '\n'.join(differences))

    def _assert_instar_checks_clean(self, path, label):
        stdout, stderr, rc = self.run_instar_check(path, timeout=QEMU_TOOL_TIMEOUT)
        self.assertEqual(0, rc, f'instar check of {label}: {stdout}{stderr}')

    def test_2_tib_matches_qemu_img(self):
        """At 2 TiB with 1 MiB blocks, both modes have qemu-img's structure, and both tools check them clean."""
        self._require_qemu_img()
        self.skip_unless_qemu_supports('vhdx')
        for options in VHDX_FIXED_2_TIB_OPTIONS:
            with self.subTest(options=options):
                with tempfile.TemporaryDirectory() as td:
                    ours, theirs = self._create_both(td, options, '2T')
                    self.assertEqual(2 * TiB, vhdx_structure.parse_vhdx(ours).virtual_disk_size)
                    self._assert_same_structure(ours, theirs, f'-o {options} 2T')
                    self._assert_instar_checks_clean(ours, f'-o {options} 2T')
                    r = subprocess.run(['qemu-img', 'check', '-f', 'vhdx', str(ours)], capture_output=True,
                                       text=True, timeout=QEMU_TOOL_TIMEOUT)
                    self.assertEqual(0, r.returncode, f'qemu-img check of -o {options} 2T: {r.stdout}{r.stderr}')

    def test_partial_last_block_past_the_first_chunk_matches_qemu_img(self):
        """The size qemu-img creates but cannot open has qemu-img's structure, and instar checks it clean.

        Its last payload block is partial, FULLY_PRESENT and past the first chunk, so qemu's open-time BAT check
        demands a whole block the file does not hold ("VHDX partial last block past the first chunk" in
        docs/quirks/image-structure.md). instar writes the same file, so qemu-img cannot open instar's either, and
        neither `qemu-img check` nor `info` can be an oracle for it; the structure is compared instead.
        """
        self._require_qemu_img()
        self.skip_unless_qemu_supports('vhdx')
        options, size = RUNTIME_CREATE_IMAGES[PARTIAL_PAST_FIRST_CHUNK]
        with tempfile.TemporaryDirectory() as td:
            ours, theirs = self._create_both(td, options, size)
            self._assert_same_structure(ours, theirs, PARTIAL_PAST_FIRST_CHUNK)
            self._assert_instar_checks_clean(ours, PARTIAL_PAST_FIRST_CHUNK)

    def test_file_too_large_for_the_filesystem_is_refused(self):
        """16 TiB is refused, naming the file length the filesystem cannot store, and leaves no file.

        Only a filesystem with a file-size ceiling below the fixed file length can refuse it, ext4 among them. The
        test first asks the directory's filesystem for a sparse file of that length, and skips if it is given one.
        """
        with tempfile.TemporaryDirectory() as td:
            skip_unless_the_filesystem_refuses(self, td, VHDX_FIXED_TOO_LARGE_FOR_EXT4_FILE_LENGTH)

            path = Path(td) / 'big.vhdx'
            _, stderr, rc = self.run_instar_create('-f', 'vhdx', '-o', 'subformat=fixed', path,
                                                   VHDX_FIXED_TOO_LARGE_FOR_EXT4)
            self.assertEqual(1, rc, stderr)
            self.assertIn(VHDX_FIXED_FILE_TOO_LARGE_MESSAGE.format(
                size=VHDX_FIXED_TOO_LARGE_FOR_EXT4, length=VHDX_FIXED_TOO_LARGE_FOR_EXT4_FILE_LENGTH, path=path)
                + os.strerror(errno.EFBIG), stderr)
            self.assertEqual([], os.listdir(td), 'a refused create left a file behind')

    def test_file_size_limit_is_refused_like_a_filesystem_ceiling(self):
        """A process file-size limit fails the same way as a filesystem ceiling, so the refusal is seen everywhere.

        Extending a file past RLIMIT_FSIZE fails with EFBIG, as extending it past ext4's ceiling does, on any
        filesystem. The file length is the pin's, so it is qemu-img's length for the image that was refused.
        """
        def limit_file_size():
            # The signal that comes with EFBIG is ignored, so the error is seen.
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (1024 * 1024, 1024 * 1024))

        want = qemu_pins.expected('vhdx-fixed-16M')['summary']
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'limited.vhdx'
            _, stderr, rc = self.run_instar_create('-f', 'vhdx', '-o', 'subformat=fixed', path, '16M',
                                                   preexec_fn=limit_file_size)
            self.assertEqual(1, rc, stderr)
            self.assertIn(VHDX_FIXED_FILE_TOO_LARGE_MESSAGE.format(
                size=want['virtual_disk_size'], length=want['file_length'], path=path) + os.strerror(errno.EFBIG),
                stderr)
            self.assertEqual([], os.listdir(td), 'a refused create left a file behind')


# The largest VHDX qemu-img creates (VHDX_MAX_IMAGE_SIZE, refused with a strict `>` in vhdx_co_create, qemu 7.0.0
# block/vhdx.c), and the message instar refuses a larger one with.
VHDX_MAX_VIRTUAL_SIZE = 64 << 40
VHDX_CEILING_MESSAGE = f'exceeds the VHDX maximum of 64 TiB ({VHDX_MAX_VIRTUAL_SIZE} bytes)'


class TestCreateVhdxSizeLimits(InstarTestBase):
    """The 64 TiB VHDX ceiling and the 512-byte rounding of a VHDX's size.

    qemu-img refuses to create a VHDX above 64 TiB but opens one, so
    instar's readers have no ceiling and its writers do. Every size here
    stays sparse: the largest file is the 64 TiB image's metadata.
    """

    # Borrowed rather than inherited, so the smoke tests do not run twice.
    run_instar_create = TestCreateSmoke.run_instar_create
    run_instar_info = TestCreateSmoke.run_instar_info

    def _assert_refused_without_a_file(self, size):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 't.vhdx'
            stdout, stderr, rc = self.run_instar_create('-f', 'vhdx', str(path), str(size))
            self.assertNotEqual(rc, 0, f'stdout={stdout!r}')
            self.assertIn(f'create: virtual size {size} {VHDX_CEILING_MESSAGE}', stderr)
            # qemu-img leaves an empty file behind here; instar refuses
            # before it opens the output.
            self.assertFalse(path.exists(), 'a refused create left a file behind')

    def test_64_tib_is_created(self):
        """64 TiB is the largest size accepted, and the image stays sparse."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 't.vhdx'
            _, stderr, rc = self.run_instar_create('-f', 'vhdx', str(path), str(VHDX_MAX_VIRTUAL_SIZE))
            self.assertEqual(rc, 0, stderr)
            self.assertLess(path.stat().st_size, 32 * 1024 * 1024)
            stdout, stderr, rc = self.run_instar_info(path, output='json')
            self.assertEqual(rc, 0, stderr)
            self.assertEqual(json.loads(stdout)['virtual-size'], VHDX_MAX_VIRTUAL_SIZE)

    def test_one_byte_above_64_tib_is_refused(self):
        """64 TiB + 1 rounds up to 64 TiB + 512, above the ceiling."""
        self._assert_refused_without_a_file(VHDX_MAX_VIRTUAL_SIZE + 1)

    def test_one_sector_above_64_tib_is_refused(self):
        self._assert_refused_without_a_file(VHDX_MAX_VIRTUAL_SIZE + 512)

    def _patched_65_tib_parent(self, td):
        """A dynamic 64 TiB VHDX whose VirtualDiskSize claims 65 TiB.

        64 MiB blocks leave its BAT region room for 65 TiB of entries.
        """
        path = Path(td) / 'parent.vhdx'
        _, stderr, rc = self.run_instar_create(
            '-f', 'vhdx', '-o', 'block_size=64M', str(path), str(VHDX_MAX_VIRTUAL_SIZE))
        self.assertEqual(rc, 0, stderr)
        vhdx_structure.patch_virtual_disk_size(path, 65 << 40)
        return path

    def test_readers_open_a_vhdx_above_64_tib(self):
        """info and check read a 65 TiB VHDX, as qemu-img opens one it would not create."""
        with tempfile.TemporaryDirectory() as td:
            path = self._patched_65_tib_parent(td)
            stdout, stderr, rc = self.run_instar_info(path, output='json')
            self.assertEqual(rc, 0, stderr)
            self.assertEqual(json.loads(stdout)['virtual-size'], 65 << 40)
            stdout, stderr, rc = self.run_instar_check(path)
            self.assertEqual(rc, 0, f'stdout={stdout!r} stderr={stderr!r}')

    def test_child_of_a_parent_above_64_tib_is_refused(self):
        """A size taken from `-b` is refused in the guest, and names the ceiling."""
        with tempfile.TemporaryDirectory() as td:
            parent = self._patched_65_tib_parent(td)
            child = Path(td) / 'child.vhdx'
            _, stderr, rc = self.run_instar_create('-f', 'vhdx', '-b', str(parent), '-F', 'vhdx', str(child))
            self.assertNotEqual(rc, 0)
            self.assertIn(f"backing file's virtual size {VHDX_CEILING_MESSAGE}", stderr)
            self.assertFalse(child.exists(), 'a refused create left a file behind')

    ODD_SIZE = 1073741825
    ROUNDED_SIZE = 1073742336

    def test_odd_size_is_rounded_up_to_512(self):
        """VirtualDiskSize must be a multiple of the logical sector size, so it is rounded up, as qemu-img does."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 't.vhdx'
            stdout, stderr, rc = self.run_instar_create('-f', 'vhdx', str(path), str(self.ODD_SIZE))
            self.assertEqual(rc, 0, stderr)
            self.assertIn(f'virtual_size={self.ROUNDED_SIZE}', stdout)
            self.assertEqual(vhdx_structure.parse_vhdx(path).virtual_disk_size, self.ROUNDED_SIZE)
            stdout, stderr, rc = self.run_instar_info(path, output='json')
            self.assertEqual(rc, 0, stderr)
            self.assertEqual(json.loads(stdout)['virtual-size'], self.ROUNDED_SIZE)

    def test_odd_size_rounding_matches_qemu_img_info(self):
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 't.vhdx'
            _, stderr, rc = self.run_instar_create('-f', 'vhdx', str(path), str(self.ODD_SIZE))
            self.assertEqual(rc, 0, stderr)
            r = subprocess.run(['qemu-img', 'info', '--output=json', str(path)],
                               capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)['virtual-size'], self.ROUNDED_SIZE)


# Output name -> the extent qemu-img writes beside it. Defined in
# helpers/info_json.py, beside the baseline-normalisation rule that has
# to recognise every name in it.
FLAT_CREATE_EXTENT_NAMES = FLAT_EXTENT_NAMES

FLAT = ('-f', 'vmdk', '-o', 'subformat=monolithicFlat')

# Output names whose extent name a monolithicFlat descriptor cannot record, as (name, exit code, message): a quote or
# line break would end the quoted name or the line, and the descriptor is UTF-8 text, so argument parsing already
# refuses a non-UTF-8 name.
UNRECORDABLE_FLAT_NAMES = (
    ('a"b.vmdk', 1, 'vmdk monolithicFlat cannot record the extent name'),
    ('a\nb.vmdk', 1, 'vmdk monolithicFlat cannot record the extent name'),
    ('a\rb.vmdk', 1, 'vmdk monolithicFlat cannot record the extent name'),
    (os.fsdecode(b'\xff.vmdk'), 2, 'invalid UTF-8 was detected in one or more arguments'),
)


class TestCreateVmdkFlat(InstarTestBase):
    """`create -f vmdk -o subformat=monolithicFlat`, written on the host."""

    def run_instar_create(self, *args, cwd=None, preexec_fn=None, timeout=120):
        cmd = [str(self.get_instar_binary()), 'create', *[str(a) for a in args]]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd, preexec_fn=preexec_fn)
        return r.stdout, r.stderr, r.returncode

    def create_flat(self, path, size, *extra, **kwargs):
        stdout, stderr, rc = self.run_instar_create(*FLAT, *extra, path, size, **kwargs)
        self.assertEqual(rc, 0, f'create {path} failed: {stderr}')
        return stdout

    def files_in(self, directory):
        return sorted(p.name for p in Path(directory).iterdir())

    def test_pin_64m_descriptor_and_extent(self):
        """The 64M case matches the newest qemu's descriptor (without DDB lines) and extent length."""
        pin = qemu_pins.load_pin()
        newest = max(pin['versions'], key=qemu_pins.version_key)
        want = qemu_pins.expected('vmdk-flat-64M', version=newest)
        with tempfile.TemporaryDirectory() as td:
            got = qemu_pins.run_case(self.get_instar_binary(), 'vmdk-flat-64M', Path(td))
        self.assertEqual(want['rc'], got['rc'], got['stderr'])
        self.assertEqual(want['stderr'], got['stderr'])
        self.assertEqual(want['extent_length'], got['extent_length'])
        self.assertIsNotNone(got['descriptor'])
        self.assertEqual(descriptor_without_ddb(want['descriptor']), descriptor_without_ddb(got['descriptor']))

    def test_pin_backing_is_refused(self):
        """A backing file is refused, as by every pinned qemu, and nothing is written."""
        want = qemu_pins.expected('vmdk-flat-backing')
        with tempfile.TemporaryDirectory() as td:
            got = qemu_pins.run_case(self.get_instar_binary(), 'vmdk-flat-backing', Path(td))
        self.assertEqual(want['rc'], got['rc'])
        self.assertIsNone(got['descriptor'])
        self.assertIsNone(got['extent_length'])
        self.assertIn('create: vmdk monolithicFlat cannot have a backing file', got['stderr'])

    def test_size_is_rounded_up_to_a_sector(self):
        """A 1000-byte request gives a 1024-byte extent and `RW 2 FLAT`, as qemu writes it."""
        with tempfile.TemporaryDirectory() as td:
            stdout = self.create_flat(Path(td) / 'out.img', '1000')
            self.assertEqual(self.files_in(td), ['out-flat.img', 'out.img'])
            self.assertEqual((Path(td) / 'out-flat.img').stat().st_size, 1024)
            self.assertIn('RW 2 FLAT "out-flat.img" 0\n', (Path(td) / 'out.img').read_text())
            self.assertIn('virtual_size=1024', stdout)

    def test_full_allocates_what_off_allocates(self):
        """The extent stays sparse under falloc and full: its blocks equal those under off."""
        blocks = {}
        with tempfile.TemporaryDirectory() as td:
            for mode in ('off', 'falloc', 'full'):
                directory = Path(td) / mode
                directory.mkdir()
                self.create_flat(directory / 'c.vmdk', '64M', '-o', f'preallocation={mode}')
                extent = directory / 'c-flat.vmdk'
                with open(extent, 'rb') as f:
                    os.fsync(f.fileno())
                self.assertEqual(extent.stat().st_size, 64 * 1024 * 1024)
                blocks[mode] = extent.stat().st_blocks
        self.assertEqual(blocks['off'], blocks['full'], blocks)
        self.assertEqual(blocks['off'], blocks['falloc'], blocks)

    def test_subformat_spellings_are_identical(self):
        """`-o subformat=monolithicFlat` and `--subformat monolithicFlat` write the same files."""
        with tempfile.TemporaryDirectory() as td:
            outputs = {}
            for label, args in (('o', FLAT), ('flag', ('-f', 'vmdk', '--subformat', 'monolithicFlat'))):
                directory = Path(td) / label
                directory.mkdir()
                stdout, stderr, rc = self.run_instar_create(*args, '--output', 'json', 'c.vmdk', '3M',
                                                            cwd=directory)
                self.assertEqual(rc, 0, stderr)
                outputs[label] = (stdout, (directory / 'c.vmdk').read_bytes(),
                                  (directory / 'c-flat.vmdk').stat().st_size, self.files_in(directory))
            self.assertEqual(outputs['o'], outputs['flag'])

    def test_json_and_quiet_output(self):
        """JSON reports the descriptor, and -q prints nothing."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'c.vmdk'
            stdout = self.create_flat(path, '64M', '--output', 'json')
            report = json.loads(stdout)
            length = path.stat().st_size
            self.assertEqual(report, {
                'filename': str(path), 'format': 'vmdk', 'virtual_size': 64 * 1024 * 1024,
                'metadata_bytes_written': length, 'file_size_after': length, 'resolved_unit_size': 0,
            })
            self.assertEqual(self.create_flat(path, '64M', '-q'), '')
            human = self.create_flat(path, '64M')
            self.assertEqual(human.strip(), f'Created: {path} (format=vmdk, virtual_size=67108864)')

    def test_instar_info_and_check_read_it(self):
        """instar info reads the image, and check treats it as it treats a flat image convert wrote."""
        with tempfile.TemporaryDirectory() as td:
            created = Path(td) / 'created' / 'c.vmdk'
            created.parent.mkdir()
            self.create_flat(created, '1M')
            stdout, stderr, rc = self.run_instar_info(created, output_format='json')
            self.assertEqual(rc, 0, stderr)
            info = json.loads(stdout)
            self.assertEqual(info['format'], 'vmdk')
            self.assertEqual(info['virtual-size'], 1024 * 1024)
            self.assertEqual(info['format-specific']['data']['create-type'], 'monolithicFlat')
            self.assertEqual([Path(e['filename']).name for e in info['format-specific']['data']['extents']],
                             ['c-flat.vmdk'])

            source = Path(td) / 'src.raw'
            source.write_bytes(bytes(1024 * 1024))
            converted = Path(td) / 'converted' / 'c.vmdk'
            converted.parent.mkdir()
            _, stderr, rc = self.run_instar_convert(source, converted, output_format='vmdk',
                                                    subformat='monolithicFlat', timeout=60)
            self.assertEqual(rc, 0, stderr)
            want = self.run_instar_check(converted)
            got = self.run_instar_check(created)
            self.assertEqual(want[2], got[2], got)
            # check refuses monolithicFlat images (exit 63) until #822 is fixed; tighten this to 0 then.
            self.assertIn(got[2], (0, 63), got)

    def test_qemu_img_info_matches_qemu_created_image(self):
        """qemu-img info of instar's flat image matches qemu's own, apart from the CID and allocation."""
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            infos = {}
            for label in ('instar', 'qemu'):
                directory = Path(td) / label
                directory.mkdir()
                if label == 'instar':
                    self.create_flat('c.vmdk', '64M', cwd=directory)
                else:
                    r = subprocess.run(['qemu-img', 'create', '-q', *FLAT, 'c.vmdk', '64M'], cwd=directory,
                                       capture_output=True, text=True)
                    self.assertEqual(r.returncode, 0, r.stderr)
                r = subprocess.run(['qemu-img', 'info', '--output=json', 'c.vmdk'], cwd=directory,
                                   capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)
                infos[label] = drop_keys(json.loads(r.stdout), {'cid', 'actual-size'})
            self.assertEqual(infos['qemu'], infos['instar'])

    def test_extent_names_match_qemu(self):
        """The extent is named as qemu-img names it, whatever the output is called."""
        have_qemu = shutil.which('qemu-img') is not None
        for name, extent_name in FLAT_CREATE_EXTENT_NAMES:
            with self.subTest(output=name), tempfile.TemporaryDirectory() as td:
                instar_dir = Path(td) / 'instar'
                instar_dir.mkdir()
                self.create_flat(name, '1M', cwd=instar_dir)
                self.assertEqual(self.files_in(instar_dir), sorted([name, extent_name]))
                self.assertIn(f'FLAT "{extent_name}"', (instar_dir / name).read_text())
                if have_qemu:
                    qemu_dir = Path(td) / 'qemu'
                    qemu_dir.mkdir()
                    r = subprocess.run(['qemu-img', 'create', '-q', *FLAT, name, '1M'], cwd=qemu_dir,
                                       capture_output=True, text=True)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertEqual(self.files_in(qemu_dir), self.files_in(instar_dir))
                    self.assertIn(f'FLAT "{extent_name}"', (qemu_dir / name).read_text())

    def test_refusals_write_nothing(self):
        """Each refused option fails with its message before either file is opened."""
        cases = [
            (('-b', 'base.vmdk', '-F', 'vmdk', 'c.vmdk', '64M'),
             'create: vmdk monolithicFlat cannot have a backing file'),
            (('-o', 'zeroed_grain=on', 'c.vmdk', '64M'), 'create: vmdk monolithicFlat cannot enable zeroed_grain'),
            (('-o', 'grain_size=4096', 'c.vmdk', '64M'),
             'create: vmdk monolithicFlat has no grains, so it takes no grain size (got 4096)'),
            (('--grain-size', '65536', 'c.vmdk', '64M'),
             'create: vmdk monolithicFlat has no grains, so it takes no grain size (got 65536)'),
            (('-o', 'preallocation=metadata', 'c.vmdk', '64M'),
             'create: preallocation=metadata is not supported for vmdk'),
            (('c.vmdk',), 'create: vmdk monolithicFlat requires SIZE'),
        ]
        for args, message in cases:
            with self.subTest(args=args), tempfile.TemporaryDirectory() as td:
                (Path(td) / 'base.vmdk').write_bytes(b'')
                _, stderr, rc = self.run_instar_create(*FLAT, *args, cwd=td)
                self.assertEqual(rc, 1, stderr)
                self.assertIn(message, stderr)
                self.assertEqual(self.files_in(td), ['base.vmdk'])

    def test_unrecordable_extent_names_write_nothing(self):
        """An extent name the descriptor cannot record is refused before either file is opened."""
        for name, want_rc, message in UNRECORDABLE_FLAT_NAMES:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as td:
                _, stderr, rc = self.run_instar_create(*FLAT, name, '1M', cwd=td)
                self.assertEqual(rc, want_rc, stderr)
                self.assertIn(message, stderr)
                self.assertEqual(self.files_in(td), [])

    def test_existing_files_are_truncated(self):
        """An existing descriptor and extent are replaced, as qemu replaces them."""
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / 'c.vmdk').write_bytes(b'\xaa' * 8192)
            (Path(td) / 'c-flat.vmdk').write_bytes(b'\xaa' * 200000)
            self.create_flat(Path(td) / 'c.vmdk', '4096')
            self.assertEqual((Path(td) / 'c-flat.vmdk').read_bytes(), bytes(4096))
            descriptor = (Path(td) / 'c.vmdk').read_bytes()
            self.assertTrue(descriptor.startswith(b'# Disk DescriptorFile\n'))
            self.assertNotIn(b'\xaa', descriptor)

    def test_failure_opening_the_extent_keeps_a_descriptor_it_found(self):
        """When the extent cannot be opened, a descriptor that was already there is kept.

        Opening the descriptor truncates it, so what survives is empty. The guarantee is
        that create does not delete a file it did not make, not that it preserves the
        contents of one it overwrote; qemu-img leaves a truncated file behind too.
        """
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / 'c.vmdk').write_bytes(b'old')
            (Path(td) / 'c-flat.vmdk').mkdir()
            _, stderr, rc = self.run_instar_create(*FLAT, 'c.vmdk', '1M', cwd=td)
            self.assertEqual(rc, 1)
            self.assertIn("open 'c-flat.vmdk' failed", stderr)
            self.assertEqual(self.files_in(td), ['c-flat.vmdk', 'c.vmdk'])
            self.assertEqual((Path(td) / 'c.vmdk').stat().st_size, 0)
            self.assertTrue((Path(td) / 'c-flat.vmdk').is_dir())

    def test_failure_sizing_the_extent_removes_both_files(self):
        """When the extent cannot be sized, neither file is left behind."""
        def limit_file_size():
            # A file-size limit makes ftruncate past it fail with EFBIG; the
            # signal that also comes with it is ignored so the error is seen.
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (1024 * 1024, 1024 * 1024))

        with tempfile.TemporaryDirectory() as td:
            _, stderr, rc = self.run_instar_create(*FLAT, 'c.vmdk', '64M', cwd=td, preexec_fn=limit_file_size)
            self.assertEqual(rc, 1, stderr)
            self.assertIn("ftruncate 'c-flat.vmdk' failed", stderr)
            self.assertEqual(self.files_in(td), [])

    def test_unwritable_directory_leaves_nothing(self):
        """In a directory that cannot be written, create fails and writes nothing."""
        if os.geteuid() == 0:
            self.skipTest('root can write a read-only directory')
        with tempfile.TemporaryDirectory() as td:
            directory = Path(td) / 'ro'
            directory.mkdir()
            directory.chmod(0o555)
            try:
                _, stderr, rc = self.run_instar_create(*FLAT, directory / 'c.vmdk', '1M')
                self.assertEqual(rc, 1)
                self.assertIn('Permission denied', stderr)
                self.assertEqual(self.files_in(directory), [])
            finally:
                directory.chmod(0o755)


class TestCreateOutputIsNotADeviceNode(InstarTestBase):
    """A create that fails never unlinks an output that is not a regular file.

    An output path naming a FIFO, a block device or a character device is a
    target the invoking user supplied, not a file this run made, so a failed
    create has no business removing the node: as root, a failed
    `create -f raw /dev/sdX` would destroy the device. `convert`, `dd` and
    `copy` were given that rule in #945; create's own error paths kept
    unlinking whatever the path named.

    A FIFO is the reproduction because it needs no privileges and no device
    to spare: `ftruncate` on one fails with `EINVAL`, and a guest write to
    one fails on its own, so each path refuses for a reason of its own
    making rather than one injected into it.
    """

    def run_instar_create(self, *args, cwd=None, timeout=120):
        cmd = [str(self.get_instar_binary()), 'create', *[str(a) for a in args]]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd)
        return r.stdout, r.stderr, r.returncode

    def assert_fifo_survives(self, *create_args, expect):
        """Run create against a FIFO output and assert the node is still there."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'out.img'
            os.mkfifo(path)
            _, stderr, rc = self.run_instar_create(*create_args, path, '1M', cwd=td)
            self.assertEqual(rc, 1, stderr)
            self.assertIn(expect, stderr)
            self.assertTrue(path.exists(), f'{path} was unlinked: {stderr}')
            self.assertTrue(stat.S_ISFIFO(path.stat(follow_symlinks=False).st_mode),
                            f'{path} is no longer a FIFO: {stderr}')

    def test_raw_create_keeps_a_fifo(self):
        """`create -f raw` fails at ftruncate and leaves the FIFO alone."""
        self.assert_fifo_survives('-f', 'raw', expect='ftruncate failed')

    def test_qcow2_create_keeps_a_fifo(self):
        """`create -f qcow2` fails on the guest's first output write, FIFO intact."""
        self.assert_fifo_survives('-f', 'qcow2', expect='write to output device failed')

    def test_vmdk_create_keeps_a_fifo(self):
        """The guest-written VMDK path fails the same way and leaves the node."""
        self.assert_fifo_survives('-f', 'vmdk', expect='write to output device failed')


class TestCreateKeepsAFileItDidNotMake(InstarTestBase):
    """A failed create removes the files it made and keeps the ones it found.

    The guarantee is that create does not delete a file the user already
    had, not that it preserves its contents: opening the output truncates
    it, and qemu-img leaves a truncated file behind after its own failed
    create too. Restoring the contents would mean copying the file aside
    before opening it, which is a much larger promise.

    The flat VMDK writers were given this rule when they were written;
    `create -f raw` kept an unconditional unlink, and the guest-written
    formats and the fixed-VHDX sizing removed any regular file, so a
    failed create of any of them deleted a pre-existing file (#985).

    The failure injected everywhere here is `RLIMIT_FSIZE`: a process
    file-size limit below the output the create must write, which makes
    the host's `ftruncate` -- or, for a guest-written format, the guest's
    first output write -- fail with `EFBIG`. It needs no privileges, no
    full filesystem and no race.

    It replaced `skip_unless_the_filesystem_refuses`, which asked the
    scratch filesystem for a file past its largest and skipped when it
    was given one. That was honest about what it could not do, but only
    some filesystems have a ceiling low enough to reach -- ext4's is 16
    TiB less 4 KiB, XFS's is 8 EiB, tmpfs is bounded by memory -- so on
    anything but ext4 the raw and fixed-VHDX halves of this class
    skipped, and a skip reads as a pass. These are the regression tests
    for a defect that deleted the user's file; they should not be able to
    vanish quietly on a CI runner whose scratch directory moved. A file
    the filesystem will not store and a file the limit will not let this
    process write are the same `EFBIG` from the same `ftruncate`, and
    `TestCreateVhdxFixedLarge.test_file_size_limit_is_refused_like_a_filesystem_ceiling`
    is the test that both paths answer it the same way.
    """

    #: The virtual size asked for, and a limit well below the file it
    #: needs, so the create's own sizing is what fails.
    SIZE = '64M'
    FILE_SIZE_LIMIT = 4096

    def limited_create(self, *args, cwd=None, limit=None):
        """`create` under a file-size limit, so its first sizing write fails EFBIG."""
        bound = self.FILE_SIZE_LIMIT if limit is None else limit

        def limit_file_size():
            # The signal that comes with EFBIG is ignored, so the error is seen.
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (bound, bound))

        return self.run_instar_create(*args, cwd=cwd, preexec_fn=limit_file_size)

    def run_instar_create(self, *args, cwd=None, timeout=120, preexec_fn=None):
        cmd = [str(self.get_instar_binary()), 'create', *[str(a) for a in args]]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd,
                           preexec_fn=preexec_fn)
        return r.stdout, r.stderr, r.returncode

    def test_raw_keeps_a_file_it_found(self):
        """A raw create that fails leaves a pre-existing output in place."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'mine.raw'
            path.write_bytes(b'bytes the user had')
            _, stderr, rc = self.limited_create('-f', 'raw', path, self.SIZE, cwd=td)
            self.assertEqual(rc, 1, stderr)
            self.assertIn('ftruncate failed: ' + os.strerror(errno.EFBIG), stderr)
            self.assertTrue(path.exists(), f'create deleted a file it did not make: {stderr}')
            # Truncated by the open, which is the documented limit of the
            # promise and what qemu-img leaves too.
            self.assertEqual(path.stat().st_size, 0)

    def test_raw_removes_a_file_it_made(self):
        """A raw create that fails removes an output it created itself."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'fresh.raw'
            _, stderr, rc = self.limited_create('-f', 'raw', path, self.SIZE, cwd=td)
            self.assertEqual(rc, 1, stderr)
            self.assertIn('ftruncate failed: ' + os.strerror(errno.EFBIG), stderr)
            self.assertFalse(path.exists(), f'create left the file it made: {stderr}')
            self.assertEqual(sorted(p.name for p in Path(td).iterdir()), [])

    def test_raw_matches_the_flat_vmdk_writer(self):
        """Raw and monolithicFlat answer a pre-existing output the same way.

        The divergence #985 was filed over: the same injected failure, the
        same shape of pre-existing output, and two different answers.
        """
        answers = {}
        with tempfile.TemporaryDirectory() as td:
            for label, args, name, expect in (
                ('raw', ('-f', 'raw'), 'mine.raw', 'ftruncate failed: '),
                ('flat', ('-f', 'vmdk', '-o', 'subformat=monolithicFlat'), 'mine.vmdk',
                 "mine-flat.vmdk' failed: "),
            ):
                directory = Path(td) / label
                directory.mkdir()
                path = directory / name
                path.write_bytes(b'bytes the user had')
                _, stderr, rc = self.limited_create(*args, path, self.SIZE, cwd=directory)
                self.assertEqual(rc, 1, stderr)
                # Each half names the failure it was given, so neither
                # can satisfy the comparison by failing for its own
                # unrelated reason -- which would make two writers look
                # like they agree when nothing was injected into either.
                self.assertIn(expect + os.strerror(errno.EFBIG), stderr)
                answers[label] = path.exists()
        self.assertEqual({'raw': True, 'flat': True}, answers)

    def test_qcow2_keeps_a_file_it_found(self):
        """A guest-written create that fails leaves a pre-existing output in place.

        `run_create_nonraw` opened its output with no record of whether
        the file had been there and removed any regular file on every
        error path, so a failed `create -f qcow2 over-a-file-the-user-had`
        deleted it -- while docs/create.md promised the opposite.

        The injected failure is the class's own: a file-size limit below
        what the guest must write, which here fails the guest's first
        output write rather than the host's `ftruncate`.
        """
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'mine.qcow2'
            path.write_bytes(b'bytes the user had')
            _, stderr, rc = self.limited_create('-f', 'qcow2', path, self.SIZE, cwd=td)
            self.assertNotEqual(rc, 0, 'the injected write failure did not fail the create')
            # The injected failure is named, so the test cannot pass on an
            # earlier unrelated one: a file-size limit applies to every
            # file this process writes, and a run that died before
            # touching the output satisfies "the output is still there"
            # for the wrong reason.
            self.assertIn('write to output device failed', stderr)
            self.assertTrue(path.exists(), f'create deleted a file it did not make: {stderr}')
            # Emptied by the open and then holding whatever the guest
            # managed to write before the limit bit -- at most the limit
            # itself. Not deleted is the promise; the contents of a file
            # this run overwrote are not preserved either way.
            self.assertLessEqual(path.stat().st_size, self.FILE_SIZE_LIMIT)

    def test_qcow2_removes_a_file_it_made(self):
        """The other half: a guest-written create removes an output it created."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'fresh.qcow2'
            _, stderr, rc = self.limited_create('-f', 'qcow2', path, self.SIZE, cwd=td)
            self.assertNotEqual(rc, 0, 'the injected write failure did not fail the create')
            self.assertIn('write to output device failed', stderr)
            self.assertFalse(path.exists(), f'create left the file it made: {stderr}')

    def test_fixed_vhdx_keeps_a_file_it_found(self):
        """A fixed VHDX whose file cannot be sized keeps a pre-existing output.

        `open_fixed_vhdx_output` sizes the file up front and removed it
        again on `EFBIG`, which is the same gap: the file it removed may
        be one the user already had.

        A 16 MiB fixed VHDX needs a 25,165,824-byte file, so a 1 MiB
        limit refuses it -- the same `EFBIG` from the same `ftruncate`
        that ext4's 16 TiB ceiling used to be asked for, and reachable on
        every filesystem.
        """
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'mine.vhdx'
            path.write_bytes(b'bytes the user had')
            _, stderr, rc = self.limited_create(
                '-f', 'vhdx', '-o', 'subformat=fixed', path, '16M',
                cwd=td, limit=1024 * 1024)
            self.assertEqual(rc, 1, stderr)
            self.assertIn('cannot store: ' + os.strerror(errno.EFBIG), stderr)
            self.assertTrue(path.exists(), f'create deleted a file it did not make: {stderr}')
            self.assertEqual(path.stat().st_size, 0)

    def test_fixed_vhdx_removes_a_file_it_made(self):
        """The other half, so the fixed-VHDX opener is pinned on both sides."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'fresh.vhdx'
            _, stderr, rc = self.limited_create(
                '-f', 'vhdx', '-o', 'subformat=fixed', path, '16M',
                cwd=td, limit=1024 * 1024)
            self.assertEqual(rc, 1, stderr)
            self.assertIn('cannot store: ' + os.strerror(errno.EFBIG), stderr)
            self.assertFalse(path.exists(), f'create left the file it made: {stderr}')



# ----------------------------------------------------------------------
# Cross-version baseline matrix
# ----------------------------------------------------------------------
#
# Mirror of instar-testdata/scripts/generate-baselines.py:CREATE_CASES.
# Each entry: (case_name, size_str, options_list).
#
# Drift between this mirror and the generator is caught by
# TestCreateBaselineMatrix.test_create_cases_match_baselines.
CREATE_CASES = {
    'qcow2': [
        ('1M-default',              '1M',  []),
        ('64M-default',             '64M', []),
        ('1G-default',              '1G',  []),
        ('1G-cs-512',               '1G',  ['cluster_size=512']),
        ('1G-cs-4k',                '1G',  ['cluster_size=4k']),
        ('1G-cs-64k',               '1G',  ['cluster_size=64k']),
        ('1G-cs-1M',                '1G',  ['cluster_size=1M']),
        ('1G-cs-2M',                '1G',  ['cluster_size=2M']),
        ('1G-rb-1',                 '1G',  ['refcount_bits=1']),
        ('1G-rb-8',                 '1G',  ['refcount_bits=8']),
        ('1G-rb-64',                '1G',  ['refcount_bits=64']),
        ('1G-extended-l2',          '1G',  ['extended_l2=on,cluster_size=64k']),
        ('64M-extended-l2',         '64M', ['extended_l2=on,cluster_size=64k']),
        ('1G-compat-v2',            '1G',  ['compat=0.10']),
        ('1G-lazy-refcounts',       '1G',  ['lazy_refcounts=on']),
        ('1G-zstd',                 '1G',  ['compression_type=zstd']),
        ('1M-prealloc-metadata',    '1M',  ['preallocation=metadata']),
        ('1M-prealloc-falloc',      '1M',  ['preallocation=falloc']),
        ('1M-prealloc-full',        '1M',  ['preallocation=full']),
    ],
    'vmdk': [
        ('1M-default',              '1M',  []),
        ('64M-default',             '64M', []),
        ('1G-default',              '1G',  []),
        ('1G-stream-optimized',     '1G',  ['subformat=streamOptimized']),
        ('1G-monolithic-sparse',    '1G',  ['subformat=monolithicSparse']),
        ('1M-monolithic-flat',      '1M',  ['subformat=monolithicFlat']),
        ('1M-prealloc-falloc',      '1M',  ['preallocation=falloc']),
        ('1M-prealloc-full',        '1M',  ['preallocation=full']),
    ],
    'vhd': [
        ('1M-default',              '1M',  []),
        ('64M-default',             '64M', []),
        ('1G-default',              '1G',  []),
        ('1M-fixed',                '1M',  ['subformat=fixed']),
        ('16M-fixed',               '16M', ['subformat=fixed']),
        ('1M-prealloc-falloc',      '1M',  ['preallocation=falloc']),
        ('1M-prealloc-full',        '1M',  ['preallocation=full']),
    ],
    'vhdx': [
        ('1M-default',              '1M',  []),
        ('64M-default',             '64M', []),
        ('1G-default',              '1G',  []),
        ('1G-block-16M',            '1G',  ['block_size=16M']),
        ('1G-block-32M',            '1G',  ['block_size=32M']),
        ('16M-fixed',               '16M', ['subformat=fixed']),
        ('17M-fixed',               '17M', ['subformat=fixed']),
        ('16M-fixed-bsz-off',       '16M', ['subformat=fixed,block_state_zero=off']),
        ('1M-prealloc-falloc',      '1M',  ['preallocation=falloc']),
        ('1M-prealloc-full',        '1M',  ['preallocation=full']),
    ],
    'raw': [
        ('1M-default',              '1M',  []),
        ('1G-default',              '1G',  []),
    ],
}


def _instar_target_name(target):
    """Translate the CREATE_CASES key to instar's CLI -f value.

    The case-dict key follows the on-disk baseline directory name
    (which mirrors instar's user-facing format vocabulary). instar
    itself accepts 'vpc' for the VHD format, matching qemu-img's
    canonical name; the dict uses 'vhd' so its keys match the baseline
    directory names in instar-testdata.
    """
    return 'vpc' if target == 'vhd' else target


# Cases where instar's writer is known to diverge from qemu-img's writer
# in a documented way. Each entry maps (target, case_name) to a reason
# the test skips. These should shrink over time as instar gains feature
# parity; in the meantime the divergence is on the record.
#
# A case NOT in this dict that fails baseline comparison is a real
# regression (a new divergence between instar and qemu-img) and must
# be investigated rather than added to the dict to make CI green.
KNOWN_WRITER_DIVERGENCES = {
    # NOTE: the qcow2 refcount_bits cases ('1G-rb-1', '1G-rb-8',
    # '1G-rb-64') were removed once build_header began deriving
    # refcount_order from refcount_bits (and set_refcount_to_one was
    # corrected to LSB-first) — instar now emits the requested width and
    # matches qemu (instar #365).
    # qcow2: build_header hardcodes compat=1.1; -o compat=0.10 is ignored.
    ('qcow2', '1G-compat-v2'): 'instar hardcodes compat=1.1',
    # qcow2: compression_type=zstd is accept-ignored, header records zlib.
    ('qcow2', '1G-zstd'): 'instar accept-ignores compression_type=zstd',
    # vhd: qemu-img rounds virtual_size up to the next CHS-aligned
    # multiple (legacy geometry layout); instar uses the exact byte
    # count. Both files are valid VHDs but report different
    # virtual-size values in qemu-img info.
    ('vhd', '1M-default'):  'qemu rounds VHD virtual_size to CHS geometry',
    ('vhd', '64M-default'): 'qemu rounds VHD virtual_size to CHS geometry',
    ('vhd', '1G-default'):  'qemu rounds VHD virtual_size to CHS geometry',
    ('vhd', '1M-fixed'):    'qemu rounds VHD virtual_size to CHS geometry',
    ('vhd', '16M-fixed'):   'qemu rounds VHD virtual_size to CHS geometry',
    # The preallocation modes change only how much of the file is written, so
    # they inherit the same geometry divergence as the cases above: qemu-img
    # reports virtual-size 1079296 for a 1M VHD where instar reports 1048576,
    # exactly as it does for '1M-default'. Skipping here does not leave the
    # vhd preallocation no-op unasserted: test_vpc_noop_preallocation and
    # test_vpc_fixed_noop_preallocation prove it directly against the pinned
    # qemu-img behaviour, where no virtual-size comparison is involved.
    ('vhd', '1M-prealloc-falloc'):
        'qemu rounds VHD virtual_size to CHS geometry',
    ('vhd', '1M-prealloc-full'):
        'qemu rounds VHD virtual_size to CHS geometry',
}


class TestCreateBaselineMatrix(TestCreateSmoke):
    """Cross-version baseline comparison for every (target, case) pair.

    For each entry in CREATE_CASES the test runs ``instar create`` then
    ``qemu-img info --output=json`` on the produced file, normalises both
    sides via the divergence whitelist, and asserts byte-equivalence
    against the version-matched baseline recorded in instar-testdata.

    Reads the derived profile for the host's qemu-img, the same way
    every other output type does. This class used to bypass the profile
    layer and read the raw per-target buckets, because
    ``detect-profiles.py`` flat-copied into ``profiles/profile-NN/``
    under bare case names and the five targets' shared cases
    (1M-default, 64M-default, 1G-default) silently overwrote each other,
    leaving only vmdk. The generator now names create-info-json profile
    files ``<target>-<case>``, so the workaround is gone.
    """

    @classmethod
    def _profile_dir(cls, profile):
        return (cls._testdata_root / 'expected-outputs' /
                'create-info-json' / 'profiles' / profile)

    def _baseline_profile(self):
        """Resolve the create-info-json profile matching the host qemu."""
        return self.get_profile_for_installed_qemu('json', 'create')

    def _baseline_path(self, target, case_name, suffix):
        """Path to one baseline file, or None when it isn't recorded.

        create-info-json qualifies every profile filename with its
        target bucket, so ``vhd-`` and ``vhdx-`` stay distinct and a
        name is derivable from (target, case) without listing the
        directory.
        """
        p = self._profile_dir(self._baseline_profile()) / (
            f'{target}-{case_name}.{suffix}')
        return p if p.exists() else None

    def _baseline_stdout(self, target, case_name):
        return self._baseline_path(target, case_name, 'stdout.txt')

    def _baseline_meta(self, target, case_name):
        p = self._baseline_path(target, case_name, 'meta.json')
        if p is None:
            return None
        with open(p) as f:
            return json.load(f)

    @staticmethod
    def _args_for_case(target, case):
        case_name, size_str, options_list = case
        # instar's CLI uses 'vpc' for VHD; the CREATE_CASES key uses
        # 'vhd' for symmetry with the baseline directory layout.
        args = ['-f', _instar_target_name(target)]
        for opt in options_list:
            args.extend(['-o', opt])
        # Filename + size positional — appended by caller (needs tempdir).
        return args, case_name, size_str

    @staticmethod
    def _run_qemu_img_info(path, timeout=30):
        """Run system qemu-img info --output=json. No -f flag so the
        auto-detect path matches what the baseline generator recorded.
        Returns (stdout, stderr, rc).
        """
        try:
            r = subprocess.run(
                ['qemu-img', 'info', '--output=json', str(path)],
                capture_output=True, text=True, timeout=timeout,
            )
            return r.stdout, r.stderr, r.returncode
        except FileNotFoundError:
            return '', 'qemu-img not installed', -1
        except subprocess.TimeoutExpired:
            return '', f'qemu-img info timeout after {timeout}s', -1

    def test_create_cases_match_baselines(self):
        """Every baseline on disk must have a matching CREATE_CASES entry.

        Walks the host's create-info-json profile and asserts that, for
        each target, the set of <target>-<case>.stdout.txt files matches
        the case-name set in CREATE_CASES[target]. Catches drift between
        this mirror and the generator.
        """
        profile_dir = self._profile_dir(self._baseline_profile())
        if not profile_dir.is_dir():
            self.skipTest(f'no create-info-json profile at {profile_dir}')

        for target, cases in CREATE_CASES.items():
            prefix = f'{target}-'
            on_disk = {
                p.name[len(prefix):-len('.stdout.txt')]
                for p in profile_dir.glob(f'{prefix}*.stdout.txt')
            }
            if not on_disk:
                self.skipTest(f'no baselines for target {target}')
            in_mirror = {c[0] for c in cases}
            missing_from_mirror = on_disk - in_mirror
            missing_from_disk = in_mirror - on_disk
            self.assertEqual(
                missing_from_mirror, set(),
                f'{target}: baselines on disk not in CREATE_CASES: '
                f'{missing_from_mirror}'
            )
            self.assertEqual(
                missing_from_disk, set(),
                f'{target}: CREATE_CASES entries with no baseline: '
                f'{missing_from_disk}. Regenerate baselines via '
                f'instar-testdata.'
            )


def _make_baseline_test(target, case):
    """Factory: one test method per (target, case)."""
    case_name = case[0]

    def test(self):
        known = KNOWN_WRITER_DIVERGENCES.get((target, case_name))
        if known is not None:
            self.skipTest(f'known writer divergence: {known}')
        baseline_path = self._baseline_stdout(target, case_name)
        if baseline_path is None:
            self.skipTest(
                f'no baseline for {target}/{case_name} '
                f'(installed qemu version not in matrix?)'
            )
        meta = self._baseline_meta(target, case_name)
        if meta is None:
            self.skipTest(f'no meta.json for {target}/{case_name}')
        if meta.get('create_return_code', 0) != 0:
            self.skipTest(
                f'baseline has create_return_code='
                f'{meta["create_return_code"]} (qemu-img rejected case)'
            )
        if meta.get('info_return_code', 0) != 0:
            self.skipTest(
                f'baseline has info_return_code='
                f'{meta["info_return_code"]} (no comparable JSON)'
            )

        args, _, size_str = self._args_for_case(target, case)
        with tempfile.TemporaryDirectory() as td:
            ext = {'qcow2': 'qcow2', 'vmdk': 'vmdk', 'vhd': 'vhd',
                   'vhdx': 'vhdx', 'raw': 'raw'}[target]
            tmp_path = Path(td) / f'image.{ext}'
            full_args = [*args, str(tmp_path), size_str]
            stdout, stderr, rc = self.run_instar_create(*full_args)
            self.assertEqual(
                rc, 0,
                f'instar create failed for {target}/{case_name}: '
                f'stderr={stderr}'
            )
            info_stdout, info_stderr, info_rc = self._run_qemu_img_info(
                tmp_path)
            if info_rc == -1 and 'not installed' in info_stderr:
                self.skipTest('system qemu-img not installed')
            self.assertEqual(
                info_rc, 0,
                f'qemu-img info failed on instar output for '
                f'{target}/{case_name}: stderr={info_stderr}'
            )
            expected = baseline_path.read_text()
            assert_info_equivalent(
                self, info_stdout, expected, target,
                tmp_path=str(tmp_path),
                msg=f'{target}/{case_name}',
            )

    test.__name__ = (
        f'test_baseline_{target}_{case_name.replace("-", "_")}'
    )
    test.__doc__ = (
        f'instar create -f {target} {" ".join(case[2])} {case[1]} '
        f'matches the qemu-img baseline.'
    )
    return test


for _target, _cases in CREATE_CASES.items():
    for _case in _cases:
        _name = (
            f'test_baseline_{_target}_{_case[0].replace("-", "_")}'
        )
        setattr(
            TestCreateBaselineMatrix, _name,
            _make_baseline_test(_target, _case),
        )


# ----------------------------------------------------------------------
# instar-vs-qemu-img cross-validation via instar info
# ----------------------------------------------------------------------
#
# Curated subset of CREATE_CASES chosen to avoid the known writer
# divergences. Each test creates the same image twice — once with
# `instar create`, once with the system `qemu-img create` — then runs
# `instar info --output=json` on both and asserts the normalised dicts
# match. Validates the master-plan contract that "instar create |
# instar info ≡ qemu-img create | instar info" (modulo the divergence
# whitelist) on the live system qemu-img rather than against frozen
# baselines.
CROSS_VALIDATION_CASES = [
    ('qcow2', ('1M-default',          '1M', [])),
    ('qcow2', ('1G-default',          '1G', [])),
    ('qcow2', ('1G-cs-64k',           '1G', ['cluster_size=64k'])),
    ('qcow2', ('1G-extended-l2',      '1G', ['extended_l2=on,cluster_size=64k'])),
    ('qcow2', ('1G-lazy-refcounts',   '1G', ['lazy_refcounts=on'])),
    ('vmdk',  ('1M-default',          '1M', [])),
    ('vmdk',  ('1G-default',          '1G', [])),
    ('vmdk',  ('1G-stream-optimized', '1G', ['subformat=streamOptimized'])),
    ('vhdx',  ('1G-block-16M',        '1G', ['block_size=16M'])),
    ('vhdx',  ('1G-block-32M',        '1G', ['block_size=32M'])),
    ('raw',   ('1M-default',          '1M', [])),
    ('raw',   ('1G-default',          '1G', [])),
]


class TestCreateCrossValidation(TestCreateSmoke):
    """Runtime cross-validation against the system qemu-img.

    Compares `instar create | instar info` to `qemu-img create | instar
    info` on the live system qemu-img — no baseline lookup. Catches
    writer divergences that surface against the *currently installed*
    qemu-img version rather than the frozen baseline matrix. Independent
    of the testdata repo.

    The same KNOWN_WRITER_DIVERGENCES set applies: if instar's writer
    deliberately picks a different layout from qemu's, this surface
    will also fail. Skip via the dict; do not extend it to silence new
    failures.
    """

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        try:
            r = subprocess.run(['qemu-img', '--version'],
                               capture_output=True, text=True)
            cls._system_qemu_available = (r.returncode == 0)
        except FileNotFoundError:
            cls._system_qemu_available = False

    def _run_qemu_create(self, target, size_str, options_list, out_path,
                         timeout=60):
        """Invoke the system qemu-img create. Returns (stdout, stderr, rc)."""
        qemu_target = 'vpc' if target == 'vhd' else target
        cmd = ['qemu-img', 'create', '-f', qemu_target]
        for opt in options_list:
            cmd.extend(['-o', opt])
        cmd.extend([str(out_path), size_str])
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=timeout)
            return r.stdout, r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            return '', f'qemu-img create timeout after {timeout}s', -1


def _make_xval_test(target, case):
    case_name, size_str, options_list = case

    def test(self):
        if not getattr(type(self), '_system_qemu_available', False):
            self.skipTest('system qemu-img not available')
        known = KNOWN_WRITER_DIVERGENCES.get((target, case_name))
        if known is not None:
            self.skipTest(f'known writer divergence: {known}')

        ext = {'qcow2': 'qcow2', 'vmdk': 'vmdk', 'vhd': 'vhd',
               'vhdx': 'vhdx', 'raw': 'raw'}[target]
        with tempfile.TemporaryDirectory() as td_a, \
                tempfile.TemporaryDirectory() as td_b:
            inst_path = Path(td_a) / f'instar.{ext}'
            qemu_path = Path(td_b) / f'qemu.{ext}'

            inst_args = ['-f', _instar_target_name(target)]
            for opt in options_list:
                inst_args.extend(['-o', opt])
            inst_args.extend([str(inst_path), size_str])
            _, stderr, rc = self.run_instar_create(*inst_args)
            self.assertEqual(
                rc, 0,
                f'instar create failed for {target}/{case_name}: '
                f'stderr={stderr}',
            )

            _, q_stderr, q_rc = self._run_qemu_create(
                target, size_str, options_list, qemu_path)
            if q_rc != 0:
                self.skipTest(
                    f'qemu-img rejected case (rc={q_rc}): '
                    f'{q_stderr.strip()}'
                )

            inst_info, inst_err, inst_rc = self.run_instar_info(
                inst_path, output='json')
            self.assertEqual(
                inst_rc, 0,
                f'instar info on instar output failed: {inst_err}',
            )
            qemu_info, qemu_err, qemu_rc = self.run_instar_info(
                qemu_path, output='json')
            self.assertEqual(
                qemu_rc, 0,
                f'instar info on qemu output failed: {qemu_err}',
            )

            assert_info_equivalent(
                self, inst_info, qemu_info, target,
                tmp_path=str(inst_path),
                expected_tmp_path=str(qemu_path),
                msg=(f'cross-validation {target}/{case_name}: '
                     f'instar={inst_path}, qemu={qemu_path}'),
            )

    test.__name__ = (
        f'test_xval_{target}_{case_name.replace("-", "_")}'
    )
    test.__doc__ = (
        f'instar create vs qemu-img create for -f {target} '
        f'{" ".join(options_list)} {size_str} agree via instar info.'
    )
    return test


for _target, _case in CROSS_VALIDATION_CASES:
    _name = f'test_xval_{_target}_{_case[0].replace("-", "_")}'
    setattr(TestCreateCrossValidation, _name,
            _make_xval_test(_target, _case))


# ----------------------------------------------------------------------
# instar check round-trip across the full matrix
# ----------------------------------------------------------------------
#
# Light-weight write-then-read sanity check: for each (target, case),
# instar create the image, then instar check it, assert rc==0. Catches
# any case-specific writer bug that produces a file `qemu-img info`
# accepts (matrix surface) but `instar check` flags.
#
# raw isn't checkable (instar check rejects raw inputs), so it's
# skipped here.


# Cases where `instar create` produces a file that `instar check`
# flags as malformed. These are tighter than KNOWN_WRITER_DIVERGENCES
# (which lists every instar/qemu disagreement); the check-failing set
# is the subset where instar's writer emits a header/payload pair the
# instar reader itself rejects. Each entry should have a tracking
# issue or a planned fix; the skip is documented in line.
KNOWN_CHECK_FAILURES = {
    # (Previously held ('qcow2', '1G-rb-64'): instar emitted a
    # refcount_order=4 header over differently-packed on-disk entries and
    # instar check rejected it. Fixed by deriving refcount_order from
    # refcount_bits and packing sub-byte widths LSB-first — instar #365.)
    #
    # instar check exits 63 with 'This image format (vmdk) does not support
    # checks' on a monolithicFlat VMDK — whether instar or qemu-img wrote it —
    # while it checks the monolithicSparse, streamOptimized and preallocated
    # VMDKs in this same matrix cleanly, and qemu-img check reports the flat
    # image free of errors. The writer is fine (the create baseline matches);
    # it is the reader that has no check path for a flat extent. Tracked as
    # instar #822, which also covers the docs/check.md claim that check
    # validates these images; TestCreateVmdkFlat accepts exit 0 or
    # 63 for the same reason and tightens to 0 when #822 is fixed.
    ('vmdk', '1M-monolithic-flat'):
        'instar check has no path for a monolithicFlat extent (#822)',
}


class TestCreateRoundTripCheck(TestCreateSmoke):
    """`instar create` then `instar check` for every CREATE_CASES entry.

    Excludes raw targets (instar check is a no-op for raw). Skips cases
    listed in KNOWN_CHECK_FAILURES (writer/reader disagreement inside
    instar — distinct from KNOWN_WRITER_DIVERGENCES which is about
    instar-vs-qemu).
    """

    pass


def _make_check_test(target, case):
    case_name, size_str, options_list = case

    def test(self):
        if target == 'raw':
            self.skipTest('instar check does not apply to raw images')
        check_skip = KNOWN_CHECK_FAILURES.get((target, case_name))
        if check_skip is not None:
            self.skipTest(f'known check failure: {check_skip}')

        ext = {'qcow2': 'qcow2', 'vmdk': 'vmdk', 'vhd': 'vhd',
               'vhdx': 'vhdx'}[target]
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / f'image.{ext}'
            args = ['-f', _instar_target_name(target)]
            for opt in options_list:
                args.extend(['-o', opt])
            args.extend([str(path), size_str])
            _, c_stderr, c_rc = self.run_instar_create(*args)
            if c_rc != 0:
                self.skipTest(
                    f'instar create rejected {target}/{case_name}: '
                    f'{c_stderr.strip()}'
                )
            _, k_stderr, k_rc = self.run_instar_check(path)
            self.assertEqual(
                k_rc, 0,
                f'instar check failed on freshly-created '
                f'{target}/{case_name}: stderr={k_stderr}',
            )

    test.__name__ = (
        f'test_check_{target}_{case_name.replace("-", "_")}'
    )
    test.__doc__ = (
        f'instar check passes on instar create -f {target} '
        f'{" ".join(options_list)} {size_str}.'
    )
    return test


for _target, _cases in CREATE_CASES.items():
    for _case in _cases:
        _name = (
            f'test_check_{_target}_{_case[0].replace("-", "_")}'
        )
        setattr(TestCreateRoundTripCheck, _name,
                _make_check_test(_target, _case))


class TestCreateOutputToADeviceNode(InstarTestBase):
    """`create` into a character device finishes instead of failing at the flush.

    The final flush this change adds (#946) makes a created image
    durable before success is reported. It is defined in terms of a
    cache this process dirtied, and a device node has none: `fsync` on
    `/dev/null` fails with `EINVAL`, because its `null_fops` defines no
    `fsync`, so flushing unconditionally failed the create at the very
    end with the image already written.

    `TestCreateOutputIsNotADeviceNode` covers the nodes that fail
    *before* the flush -- a FIFO refuses the `ftruncate` or the guest's
    first write -- so it never reaches this code. `/dev/null` accepts
    both and is the only node on a stock host that gets this far.
    """

    def run_instar_create(self, *args, cwd=None, timeout=120):
        cmd = [str(self.get_instar_binary()), 'create', *[str(a) for a in args]]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd)
        return r.stdout, r.stderr, r.returncode

    def assert_device_create_succeeds(self, *create_args):
        with tempfile.TemporaryDirectory() as td:
            _, stderr, rc = self.run_instar_create(
                *create_args, Path('/dev/null'), '1M', cwd=td)
            self.assertEqual(rc, 0, f'a device-node output was refused: {stderr}')
            self.assertNotIn('to flush it failed', stderr)

    def test_qcow2_create_to_a_character_device(self):
        """A structured create reaches the flush, so /dev/null must not fail it."""
        self.assert_device_create_succeeds('-f', 'qcow2')

    def test_vmdk_create_to_a_character_device(self):
        """The guest-written VMDK path takes the same flush."""
        self.assert_device_create_succeeds('-f', 'vmdk')
