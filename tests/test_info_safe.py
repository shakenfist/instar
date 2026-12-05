"""
Integration tests verifying instar info output matches stored baselines.

These tests iterate over all known output profiles (qemu-img version groups) and
verify that instar produces correct output when given the --qemu-version flag.
This ensures instar can correctly emulate any supported qemu-img version.

Tests compare against pre-generated baselines stored in instar-testdata, so
qemu-img does not need to be installed.
"""

import json
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Optional

import testscenarios

from base import InstarTestBase
from helpers import load_manifest_images
from helpers.comparators import get_disk_size


def _get_safe_images_from_manifest():
    """Load safe image IDs from the manifest file."""
    return [
        img['id']
        for img in load_manifest_images()
        if img.get('safety') == 'safe'
    ]


def _generate_scenarios():
    """Generate test scenarios for all profile/image combinations.

    This function is called at module load time to populate scenarios
    before testscenarios performs test multiplication.
    """
    scenarios = []

    tests_dir = Path(__file__).parent

    # Resolve testdata root - can be overridden by environment variable
    testdata_env = os.environ.get('INSTAR_TESTDATA_PATH')
    if testdata_env:
        testdata_root = Path(testdata_env)
    else:
        testdata_root = tests_dir.parent.parent / 'instar-testdata'

    if not testdata_root.exists():
        # Return empty scenarios if testdata not available
        # Tests will be skipped appropriately
        return scenarios

    # Test both human and json output formats
    for output_type in ['human', 'json']:
        output_type_dir = f'qemu-img-{output_type}'
        version_map_path = (
            testdata_root / 'expected-outputs' /
            output_type_dir / 'version-map.json'
        )

        if not version_map_path.exists():
            continue

        with open(version_map_path) as f:
            version_map = json.load(f)

        profiles = version_map.get('profiles', {})

        for profile_name in sorted(profiles.keys()):
            for image_id in _get_safe_images_from_manifest():
                # Check if baseline exists for this image/profile
                baseline_path = (
                    testdata_root / 'expected-outputs' /
                    output_type_dir / 'profiles' / profile_name /
                    f'{image_id}.stdout.txt'
                )
                if baseline_path.exists():
                    # Skip profiles where qemu-img itself refused the image
                    # (baseline meta records a non-zero return code): there is
                    # no output parity to assert, and instar may deliberately
                    # diverge. First case: parallels-bat-past-eof, which qemu
                    # 8.1.0-8.1.5 refuse at open while every other version
                    # (and instar, uniformly) zero-fills — see
                    # "A profile where qemu-img itself refused the image" in
                    # docs/testing.md.
                    meta_path = baseline_path.with_name(f'{image_id}.meta.json')
                    if meta_path.exists():
                        with open(meta_path) as mf:
                            if json.load(mf).get('return_code', 0) != 0:
                                continue
                    scenario_name = f'{output_type}-{profile_name}-{image_id}'
                    scenarios.append((scenario_name, {
                        'profile': profile_name,
                        'image_id': image_id,
                        'output_type': output_type,
                    }))

    return scenarios


class TestInfoSafe(testscenarios.WithScenarios, InstarTestBase):
    """Test instar info output against stored baselines for all profiles."""

    # Scenarios must be populated at class definition time for testscenarios
    scenarios = _generate_scenarios()

    def test_output_matches_baseline(self):
        """Test that instar output matches the stored baseline for this profile."""
        image = self.get_image(self.image_id)

        # Skip if image file doesn't exist
        if not image.path.exists():
            self.skipTest(f'Image file not found: {image.path}')

        # Skip if image hash doesn't match (indicates baselines need regeneration)
        self.skip_if_hash_mismatch(image)

        # Get the qemu version string for this profile
        qemu_version = self.get_qemu_version_for_profile(self.profile)

        # Map output_type to instar --output flag value
        output_format = self.output_type if self.output_type != 'human' else None

        # Run instar with explicit --qemu-version and output format
        # Use --unsafe-quirks for images that require it (e.g., raw files without
        # partition tables that qemu-img would accept but instar rejects by default)
        instar_stdout, instar_stderr, instar_rc = self.run_instar_info(
            image.path,
            qemu_version=qemu_version,
            output_format=output_format,
            unsafe_quirks=image.requires_unsafe_quirks
        )

        # Should succeed
        self.assertEqual(
            0, instar_rc,
            f'instar failed for {self.image_id} with --qemu-version {qemu_version}: '
            f'{instar_stderr}'
        )

        # Load expected output from baseline
        expected = self.get_expected_output(
            self.image_id,
            self.profile,
            self.output_type
        )

        # Outputs should match (with actual disk size substituted from filesystem)
        self.assert_outputs_match(
            self.image_id, instar_stdout, expected, image_path=image.path
        )


class TestInfoChainJsonOutput(InstarTestBase):
    """`info --chain --output json` for a chain of more than one image.

    `info --chain` has always discovered and printed a backing chain in
    human form. Its `--output json` flag used to be accepted and then
    silently ignored: the command printed the same human text and still
    exited 0, so a script asking for JSON got prose with no signal that
    anything was wrong. These tests pin the JSON array this flag now
    produces, and that the human form printed without the flag is
    untouched by adding it.
    """

    def _chain_image(self, image_id):
        """Resolve a manifest image by id, skipping if it is absent."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')
        return image.path

    def test_chain_json_has_one_element_per_chain_member(self):
        """The JSON array has one element per chain member.

        Covers a differencing VHD child, a differencing VHDX child and
        a qcow2 chain: every format `discover_backing_chain` walks, not
        only the two differencing formats whose parent comes from a
        parent locator.
        """
        # The qcow2 case needs both members present. A qcow2 chain is
        # not fail-soft, so a tree holding only the top image gives a
        # non-zero exit rather than the skip a partial checkout should
        # get; the VHD and VHDX children are self-describing and need
        # no companion entry here because their parents sit beside them
        # under the same manifest id prefix.
        cases = (
            ('vhd-diff-child-aligned', ()),
            ('vhdx-diff-child', ()),
            ('sf-vda', ('sf-vda-backing',)),
        )
        for image_id, companions in cases:
            with self.subTest(image=image_id):
                source = self._chain_image(image_id)
                for companion in companions:
                    self._chain_image(companion)
                stdout, stderr, rc = self.run_instar_info(
                    source, chain=True, output_format='json'
                )
                self.assertEqual(
                    0, rc,
                    f'{image_id}: info --chain --output json must not error; '
                    f'stderr={stderr!r}'
                )
                chain = json.loads(stdout)
                self.assertIsInstance(
                    chain, list, f'{image_id}: expected a JSON array, got {chain!r}'
                )
                self.assertEqual(
                    2, len(chain),
                    f'{image_id}: expected a two-element chain; got {chain!r}'
                )
                # Chain discovery canonicalises, so the manifest path is
                # only equal to the reported one where no component of it
                # is a symlink. `test_chain_human_output_is_unchanged`
                # resolves for the same reason.
                self.assertEqual(str(Path(source).resolve()), chain[0]['filename'])
                for member in chain:
                    for key in ('filename', 'format', 'virtual-size', 'actual-size'):
                        self.assertIn(
                            key, member,
                            f'{image_id}: missing {key!r} in {member!r}'
                        )

    def test_chain_json_child_names_its_parent_as_backing_filename(self):
        """The child's `backing-filename` is the unresolved reference.

        It is the same key the non-chain `info --output json` path uses
        for a single image's own backing reference, reused here rather
        than invented. The parent element, which has nothing left to
        resolve, carries no `backing-filename` key at all.
        """
        source = self._chain_image('vhd-diff-child-aligned')
        stdout, stderr, rc = self.run_instar_info(
            source, chain=True, output_format='json'
        )
        self.assertEqual(0, rc, f'stderr={stderr!r}')
        chain = json.loads(stdout)
        self.assertEqual('vhd-diff-parent.vhd', chain[0]['backing-filename'])
        self.assertNotIn('backing-filename', chain[1])

    def test_chain_json_truncated_listing_keeps_backing_filename(self):
        """A truncated chain's last element still names its parent.

        The key is what tells a complete listing from a truncated one.
        A chain that ran to its end finishes on a member whose header
        names no parent, so that member has no `backing-filename`; a
        walk that stopped early leaves the unresolved reference on the
        last element it did list. A reader that assumed the last
        element is always resolved would take this one-element array
        for a standalone image rather than an orphaned child, which is
        the opposite conclusion.
        """
        source = self._chain_image('vhd-diff-child-aligned')
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        orphan = Path(tmp) / Path(source).name
        shutil.copy2(source, orphan)

        stdout, stderr, rc = self.run_instar_info(
            orphan, chain=True, output_format='json'
        )
        self.assertEqual(0, rc, f'a missing parent must not error; stderr={stderr!r}')
        chain = json.loads(stdout)
        self.assertEqual(1, len(chain), f'expected a truncated one-element chain; got {chain!r}')
        self.assertEqual(
            'vhd-diff-parent.vhd', chain[0]['backing-filename'],
            f'the unresolved reference must survive on the last element: {chain!r}'
        )
        self.assertIn(
            'was not found', stderr,
            f'a truncated listing must say why on stderr; stderr={stderr!r}'
        )

    def test_chain_json_is_valid_for_a_hostile_parent_reference(self):
        """A hostile reference round-trips as JSON, escaped not rewritten.

        `vhd-diff-locator-unc` names a UNC path. Its backslashes are the
        characters most likely to produce invalid JSON if the reference
        were interpolated rather than escaped, so this asserts the array
        parses at all and that the value survives byte for byte --
        neither mangled by escaping nor rewritten into a POSIX path,
        which is what makes the reported value usable as evidence about
        the image.
        """
        source = self._chain_image('vhd-diff-locator-unc')
        stdout, stderr, rc = self.run_instar_info(
            source, chain=True, output_format='json'
        )
        self.assertEqual(0, rc, f'info must not refuse; stderr={stderr!r}')
        chain = json.loads(stdout)
        self.assertEqual(1, len(chain), f'the walk must not follow it; got {chain!r}')
        self.assertEqual(
            '\\\\attacker\\share\\probe', chain[0]['backing-filename'],
            f'the UNC reference must round-trip verbatim: {chain!r}'
        )

    def test_chain_human_output_is_unchanged(self):
        """`info --chain` with no `--output` renders the pinned human text.

        `--output json` selects a separate printer (`print_backing_chain_json`)
        chosen in `run_info` alongside the existing `print_backing_chain`;
        this pins that adding it left the default human form byte for
        byte the same.

        The disk size numbers below are not read off this host's
        filesystem: `info` reports a size computed from the VHD's own
        sparse block bitmap, not from `stat`, so it is stable across
        checkouts the same way the fixture's own bytes are (git-LFS
        content addressing). Hard-coding it here is pinning that
        computed value, not the filesystem's.
        """
        source = self._chain_image('vhd-diff-child-aligned')
        parent = self._chain_image('vhd-diff-parent')
        stdout, stderr, rc = self.run_instar_info(source, chain=True)
        self.assertEqual(0, rc, f'stderr={stderr!r}')

        # Chain discovery canonicalises every path it reports, so the
        # expected text must too. Comparing against the manifest path
        # would pass here and fail on any checkout reached through a
        # symlink, for a reason that has nothing to do with the output.
        source = Path(source).resolve()
        parent = Path(parent).resolve()

        expected = (
            'Chain: 2 image(s)\n'
            f'  [0] {source} (vpc) -> vhd-diff-parent.vhd\n'
            '      virtual size: 16 MiB (16777216 bytes)\n'
            '      disk size: 4 MiB (4198912 bytes)\n'
            '      cluster size: 2097152 bytes\n'
            f'  [1] {parent} (vpc)\n'
            '      virtual size: 16 MiB (16777216 bytes)\n'
            '      disk size: 6 MiB (6295552 bytes)\n'
            '      cluster size: 2097152 bytes\n'
        )
        self.assertEqual(expected, stdout)

    def test_chain_reports_a_split_sparse_descriptors_cluster_size(self):
        """A split-sparse descriptor's chain entry carries its grain size.

        qemu-img reports 65536 for this image whether it is asked for
        one image or for the chain, and the grain size is in the extent
        files rather than in the descriptor, so a chain listing that
        read only what chain discovery recorded for the descriptor
        would omit the field here while the non-chain listing reported
        it -- two answers for one image.
        """
        source = self._chain_image('vmdk-split-sparse-5g')
        stdout, stderr, rc = self.run_instar_info(
            source, chain=True, output_format='json'
        )
        self.assertEqual(0, rc, f'stderr={stderr!r}')
        chain = json.loads(stdout)
        self.assertEqual(1, len(chain), f'expected a one-image chain; got {chain!r}')
        self.assertEqual(65536, chain[0]['cluster-size'])

        stdout, stderr, rc = self.run_instar_info(source, chain=True)
        self.assertEqual(0, rc, f'stderr={stderr!r}')
        self.assertIn('      cluster size: 65536 bytes\n', stdout)

    def test_chain_reports_no_cluster_size_for_a_flat_descriptor(self):
        """A flat descriptor's chain entry carries no cluster size.

        A flat extent has no grain size, and qemu-img reports no
        cluster size for either member of this chain. The figure is
        read from the extents, so an implementation that reported
        something for a file whose first bytes happened to look like a
        sparse header would show it here.
        """
        source = self._chain_image('vmdk-flat-with-parent')
        self._chain_image('vmdk-flat-parent')
        stdout, stderr, rc = self.run_instar_info(
            source, chain=True, output_format='json'
        )
        self.assertEqual(0, rc, f'stderr={stderr!r}')
        chain = json.loads(stdout)
        self.assertEqual(2, len(chain), f'expected a two-image chain; got {chain!r}')
        for member in chain:
            self.assertNotIn('cluster-size', member)


# VHDX region table at 192 KiB: a 16-byte header ('regi', checksum,
# entry count, reserved) then 32-byte entries of (GUID, file offset
# u64, length u32, required u32). The metadata table at the start of
# the metadata region: a 32-byte header ('metadata', reserved, entry
# count u16 at +10) then 32-byte entries of (item GUID, offset u32
# relative to the region, length u32, flags u32, reserved).
_VHDX_REGION_TABLE_OFFSET = 192 * 1024
_VHDX_TABLE_HEADER_SIZE = 16
_VHDX_METADATA_TABLE_HEADER_SIZE = 32
_VHDX_TABLE_ENTRY_SIZE = 32
# GUIDs stored mixed-endian: the first three groups little-endian, the
# last eight bytes as written.
_VHDX_METADATA_REGION_GUID = (struct.pack('<IHH', 0x8B7CA206, 0x4790, 0x4B9A)
                              + bytes.fromhex('B8FE575F050F886E'))
_VHDX_FILE_PARAMETERS_GUID = (struct.pack('<IHH', 0xCAA16737, 0xFA36, 0x4D43)
                              + bytes.fromhex('B3B633F0AA44E76B'))
_VHDX_VIRTUAL_DISK_SIZE_GUID = (struct.pack('<IHH', 0x2FA54224, 0xCD1B, 0x4876)
                                + bytes.fromhex('B2115DBED83BF4B8'))


def _vhdx_swap_file_parameters_and_virtual_disk_size(path):
    """Swap where the File Parameters and Virtual Disk Size items live.

    Both items are 8 bytes, so swapping their contents and the offsets
    their metadata table entries give leaves a valid image: SPEC(VHDX)
    2.6.1.2 places no order on metadata items, and the metadata table
    carries no checksum. A reader that walks the table sees the same
    image as before; one that assumes File Parameters sits first, with
    Virtual Disk Size straight after it, reads each item as the other.
    """
    data = bytearray(Path(path).read_bytes())

    table = _VHDX_REGION_TABLE_OFFSET
    if data[table:table + 4] != b'regi':
        raise AssertionError('no VHDX region table')
    region = None
    for i in range(struct.unpack_from('<I', data, table + 8)[0]):
        at = table + _VHDX_TABLE_HEADER_SIZE + i * _VHDX_TABLE_ENTRY_SIZE
        if data[at:at + 16] == _VHDX_METADATA_REGION_GUID:
            region = struct.unpack_from('<Q', data, at + 16)[0]
            break
    if region is None:
        raise AssertionError('no metadata region entry in the region table')
    if data[region:region + 8] != b'metadata':
        raise AssertionError('no VHDX metadata table')

    entries = {}
    for i in range(struct.unpack_from('<H', data, region + 10)[0]):
        at = region + _VHDX_METADATA_TABLE_HEADER_SIZE + i * _VHDX_TABLE_ENTRY_SIZE
        entries[bytes(data[at:at + 16])] = at
    fp_entry = entries[_VHDX_FILE_PARAMETERS_GUID]
    vds_entry = entries[_VHDX_VIRTUAL_DISK_SIZE_GUID]

    fp_offset = struct.unpack_from('<I', data, fp_entry + 16)[0]
    vds_offset = struct.unpack_from('<I', data, vds_entry + 16)[0]
    fp_item = bytes(data[region + fp_offset:region + fp_offset + 8])
    vds_item = bytes(data[region + vds_offset:region + vds_offset + 8])

    data[region + fp_offset:region + fp_offset + 8] = vds_item
    data[region + vds_offset:region + vds_offset + 8] = fp_item
    struct.pack_into('<I', data, fp_entry + 16, vds_offset)
    struct.pack_into('<I', data, vds_entry + 16, fp_offset)
    Path(path).write_bytes(bytes(data))


class TestInfoVhdxMetadataLayout(InstarTestBase):
    """`info` finds VHDX metadata items through the metadata table.

    SPEC(VHDX) 2.6.1.2 gives metadata items no fixed order or position.
    qemu and instar's own `create` both put File Parameters first with
    Virtual Disk Size straight after it, which is why reading them at
    those fixed offsets went unnoticed: every fixture uses that layout.
    These tests move the items, so a fixed-offset reader reports the
    block size as the virtual size and the other way round, and exits 0.
    """

    VIRTUAL_SIZE = 100 * 1024 * 1024

    def _create(self, *args, cwd):
        instar = self.get_instar_binary()
        r = subprocess.run([str(instar), 'create', *args], capture_output=True,
                           text=True, timeout=60, cwd=cwd)
        self.assertEqual(0, r.returncode, f'create {args} failed: {r.stderr}')

    def _info_json(self, path):
        stdout, stderr, rc = self.run_instar_info(path, output_format='json')
        self.assertEqual(0, rc, f'info on {path} failed: stderr={stderr!r}')
        return json.loads(stdout)

    def test_moved_items_report_the_same_sizes(self):
        """Swapping the two items changes nothing `info` reports."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'moved.vhdx'
            self._create('-f', 'vhdx', str(path), str(self.VIRTUAL_SIZE), cwd=td)
            before = self._info_json(path)
            self.assertEqual(self.VIRTUAL_SIZE, before['virtual-size'])

            _vhdx_swap_file_parameters_and_virtual_disk_size(path)
            after = self._info_json(path)
            self.assertEqual(self.VIRTUAL_SIZE, after['virtual-size'])
            self.assertEqual(before['cluster-size'], after['cluster-size'])

    def test_moved_items_match_qemu_img(self):
        """qemu-img walks the metadata table too, and agrees."""
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'moved.vhdx'
            self._create('-f', 'vhdx', str(path), str(self.VIRTUAL_SIZE), cwd=td)
            _vhdx_swap_file_parameters_and_virtual_disk_size(path)

            r = subprocess.run(['qemu-img', 'info', '--output', 'json', str(path)],
                               capture_output=True, text=True, timeout=30)
            self.assertEqual(0, r.returncode, f'qemu-img info failed: {r.stderr}')
            qemu = json.loads(r.stdout)
            ours = self._info_json(path)
            for key in ('virtual-size', 'cluster-size'):
                self.assertEqual(qemu[key], ours[key], f'{key} differs from qemu-img')

    def test_moved_items_in_a_differencing_child(self):
        """A child with moved items still reports its size and parent.

        The parent reference and the sizes come from one metadata parse,
        so this pins that moving the items breaks neither.
        """
        with tempfile.TemporaryDirectory() as td:
            self._create('-f', 'vhdx', 'parent.vhdx', str(self.VIRTUAL_SIZE), cwd=td)
            self._create('-f', 'vhdx', '-b', 'parent.vhdx', '-F', 'vhdx',
                         'child.vhdx', cwd=td)
            child = Path(td) / 'child.vhdx'
            _vhdx_swap_file_parameters_and_virtual_disk_size(child)

            info = self._info_json(child)
            self.assertEqual(self.VIRTUAL_SIZE, info['virtual-size'])
            self.assertEqual('parent.vhdx', info.get('backing-filename'))


# The static qemu-img builds the multi-file VMDK tests below compare
# against. qemu reports a multi-file image's children only from 8.0, so
# these bracket that boundary with two builds either side of it.
MULTI_FILE_VMDK_VERSIONS = ('6.0.0', '7.2.0', '8.0.0', '10.2.0')

# The children array a qemu build of 8.0 or later emits for each image,
# in order: the extents from last to first, each keeping its own index,
# and the descriptor afterwards.
MULTI_FILE_VMDK_CHILDREN = {
    'vmdk-flat-1m': ['extents.0', 'file'],
    'vmdk-multi-flat': ['extents.2', 'extents.1', 'extents.0', 'file'],
}


def _qemu_version_flag(version: str) -> str:
    """The `--qemu-version` argument that selects a build's profile."""
    return '.'.join(version.split('.')[:2])


class TestInfoMultiFileVmdk(InstarTestBase):
    """`info` on a VMDK whose descriptor resolves to separate extent files.

    These compare instar against the static qemu-img builds in
    instar-testdata directly, rather than against a stored baseline. Both
    programs read the allocation figures involved off the filesystem as
    they run, and those figures are not reproducible: git-LFS stores a
    sparse file's holes as bytes, so a fresh clone's block counts differ
    from the machine a baseline was generated on. Running the two
    programs on the same file needs neither a baseline nor the
    substitution a baseline comparison requires -- which is what lets
    these cover the multi-extent image, the one shape a flat-descriptor
    reader gets wrong that monolithicFlat cannot show. See issue #922.
    """

    def _qemu_img(self, version: str) -> Path:
        """The pinned qemu-img build for `version`."""
        binary = (
            self._testdata_root / 'qemu-img-binaries' / 'x86_64' /
            version / 'qemu-img'
        )
        if not (binary.is_file() and os.access(binary, os.X_OK)):
            self.skipTest(f'no executable pinned qemu-img build at {binary}')
        return binary

    def _image_path(self, image_id: str) -> Path:
        """The resolved path of a manifest image, skipping if it is absent."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(f'Image file not found: {image.path}')
        # instar canonicalises the path it reports and qemu-img echoes
        # the one it was given, so both are given a resolved path.
        return image.path.resolve()

    def _qemu_info(self, version: str, image_path: Path,
                   output_format: Optional[str] = None) -> str:
        """`qemu-img info` from the pinned build, as text."""
        cmd = [str(self._qemu_img(version)), 'info']
        if output_format:
            cmd.extend(['--output', output_format])
        cmd.append(str(image_path))
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        self.assertEqual(
            0, result.returncode,
            f'qemu-img {version} info failed: {result.stderr}'
        )
        return result.stdout

    def _instar_info(self, version: str, image_path: Path,
                     output_format: Optional[str] = None) -> str:
        """`instar info` emulating `version`, as text."""
        stdout, stderr, rc = self.run_instar_info(
            image_path,
            qemu_version=_qemu_version_flag(version),
            output_format=output_format,
        )
        self.assertEqual(
            0, rc,
            f'instar info --qemu-version {_qemu_version_flag(version)} failed '
            f'for {image_path}: {stderr}'
        )
        return stdout

    def test_human_output_matches_qemu_img(self):
        """The human text is qemu-img's, byte for byte, at every version."""
        for version in MULTI_FILE_VMDK_VERSIONS:
            for image_id in MULTI_FILE_VMDK_CHILDREN:
                with self.subTest(version=version, image=image_id):
                    path = self._image_path(image_id)
                    self.assertEqual(
                        self._qemu_info(version, path),
                        self._instar_info(version, path),
                        f'{image_id}: human info differs from qemu-img {version}'
                    )

    def test_json_output_matches_qemu_img(self):
        """The JSON is qemu-img's at every version, key for key.

        Parsed rather than compared as text: the two programs lay out an
        empty array or object differently, which the baseline comparator
        normalises the same way by parsing and re-serialising.
        """
        for version in MULTI_FILE_VMDK_VERSIONS:
            for image_id in MULTI_FILE_VMDK_CHILDREN:
                with self.subTest(version=version, image=image_id):
                    path = self._image_path(image_id)
                    self.assertEqual(
                        json.loads(self._qemu_info(version, path, 'json')),
                        json.loads(self._instar_info(version, path, 'json')),
                        f'{image_id}: JSON info differs from qemu-img {version}'
                    )

    def test_json_children_are_reversed_and_only_from_qemu_8(self):
        """The children array's order, and the versions that have one.

        qemu walks the extents from last to first and prints the
        descriptor afterwards, and emits no children array at all below
        8.0. Asserted apart from the comparison above so that a failure
        says which of the two is wrong.
        """
        for image_id, expected in MULTI_FILE_VMDK_CHILDREN.items():
            path = self._image_path(image_id)
            for version in ('6.0.0', '7.2.0'):
                with self.subTest(version=version, image=image_id):
                    info = json.loads(self._instar_info(version, path, 'json'))
                    self.assertNotIn(
                        'children', info,
                        f'{image_id}: qemu-img {version} emits no children '
                        f'array for a multi-file VMDK, so neither may instar'
                    )
            for version in ('8.0.0', '10.2.0'):
                with self.subTest(version=version, image=image_id):
                    info = json.loads(self._instar_info(version, path, 'json'))
                    self.assertEqual(
                        expected,
                        [child['name'] for child in info['children']],
                        f'{image_id}: children are in qemu {version}\'s order'
                    )

    def test_allocation_is_the_sum_over_the_files_the_output_names(self):
        """The image's allocation sums the descriptor and every extent.

        Each protocol child still reports the allocation of its own file,
        so the two figures are asserted together: reporting the
        descriptor's few blocks as the image's allocation understated a
        fully-written multi-extent image by three orders of magnitude.
        """
        for image_id in MULTI_FILE_VMDK_CHILDREN:
            with self.subTest(image=image_id):
                path = self._image_path(image_id)
                info = json.loads(self._instar_info('10.2.0', path, 'json'))
                for child in info['children']:
                    self.assertEqual(
                        get_disk_size(child['info']['filename']),
                        child['info']['actual-size'],
                        f'{image_id}: child {child["name"]} must report its '
                        f'own file\'s allocation'
                    )
                self.assertEqual(
                    sum(child['info']['actual-size']
                        for child in info['children']),
                    info['actual-size'],
                    f'{image_id}: the image\'s allocation is the sum over '
                    f'the descriptor and every extent'
                )


# One safe image per format for the file-URL comparison below. A URL's
# bytes reach the guest over a socket from a separate process, while a
# path's are read from a descriptor the privileged process opened
# itself, so the spread is across formats rather than across sizes:
# every format parses its own headers in the guest and so asks for a
# different set of reads. `vmdk-flat-1m` is here for a second reason --
# its descriptor is resolved on the host, which is a read of the input
# that does not go through the socket at all.
FILE_URL_FIXTURES = (
    'cirros-qcow2',
    'hyperv-dynamic-vhd',
    'qemu-vhdx',
    'vmdk-flat-1m',
    'vdi-simple',
    'raw-mbr-partitioned',
)

# Every scheme instar recognises and does not serve, plus one it does
# not recognise at all. Each must be refused by name: until a scheme is
# served, an input naming it would otherwise be opened as a path and
# reported as a missing file, which tells the user their file is gone
# rather than that the feature is not built.
REFUSED_SCHEMES = ('https', 'http', 's3', 'nbd', 'ftp')

# What `--verbose` says of each confinement layer once its policy is in
# force on the fetcher. Keyed by the layer's name, which is also what the
# privileged side calls it on the fetcher's command line.
CONFINEMENT_APPLIED = {
    'landlock': 'has left itself no reachable path',
    'seccomp': 'has left itself only the syscalls it serves with',
}

# What it says instead on a kernel that cannot provide the layer. Such a
# run goes ahead with one layer fewer rather than failing, so a test here
# has to accept either sentence -- but accepting the weaker one silently
# would mean a machine whose kernel quietly provides nothing passes every
# confinement test it has. Setting INSTAR_REQUIRE_LANDLOCK or
# INSTAR_REQUIRE_SECCOMP turns that substitution into a failure, which is
# the arrangement the fetcher's own unit tests and the strace oracle use.
CONFINEMENT_UNAVAILABLE = {
    'landlock': 'runs without a filesystem policy',
    'seccomp': 'runs without a syscall policy',
}


class TestInfoZeroLengthSource(InstarTestBase):
    """`instar info` answers for a source with no bytes.

    A zero-length file and a character device both reach the guest as a
    device with no capacity, and the sector-zero read every operation
    starts with failed on them, so `info` exited 1 with "No info result
    received from guest" where `qemu-img info` prints a virtual size of
    0 and exits 0 (#1030). There is no sector to read and nothing to
    fail at.

    The format name stays `unknown` in secure mode, as it does for
    every source whose format instar does not recognise -- a 1 MiB file
    of plain bytes included -- and becomes `raw` under
    `--unsafe-quirks`, which is where instar matches qemu-img's naming.
    That is the existing rule, applied to a source that has no header
    to recognise.
    """

    def test_an_empty_file_reports_a_zero_virtual_size(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'empty.raw'
            src.write_bytes(b'')
            stdout, stderr, rc = self.run_instar_info(src)
            self.assertEqual(rc, 0, f'stderr: {stderr}')
            self.assertIn('virtual size: 0 B (0 bytes)', stdout)
            self.assertIn('disk size: 0 B', stdout)

    def test_an_empty_file_is_named_raw_under_unsafe_quirks(self):
        """With the quirks flag, the name matches qemu-img's."""
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'empty.raw'
            src.write_bytes(b'')
            stdout, stderr, rc = self.run_instar_info(
                src, unsafe_quirks=True)
            self.assertEqual(rc, 0, f'stderr: {stderr}')
            self.assertIn('file format: raw', stdout)
            self.assertIn('virtual size: 0 B (0 bytes)', stdout)
            qemu_stdout, _, qemu_rc = self.run_qemu_img_info(src)
            self.assertEqual(0, qemu_rc)
            self.assertIn('virtual size: 0 B (0 bytes)', qemu_stdout)

    def test_a_character_device_reports_a_zero_virtual_size(self):
        """`/dev/null` has no length of its own, as qemu-img reports.

        A character device seeks to zero, which is what qemu-img's own
        `lseek` answers for one. A block device's real length comes
        from the same seek on the host side, but no block device is
        reachable from the test environment to assert that end of it.
        """
        if not Path('/dev/null').exists():
            self.skipTest('/dev/null is not present')
        stdout, stderr, rc = self.run_instar_info('/dev/null')
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        self.assertIn('virtual size: 0 B (0 bytes)', stdout)


class TestInfoFileUrl(InstarTestBase):
    """`instar info` over a `file://` URL rather than a path.

    A URL is served by a fetcher process holding the image open, which
    answers reads over a socket; a path is read directly by the
    privileged process. These pin that the two routes produce the same
    bytes on stdout for the same file, and that the schemes instar does
    not serve are refused by name instead of being opened as paths.
    """

    def _fixture(self, image_id):
        """Resolve a manifest image, skipping if it is not on disk."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')
        return image

    def _info(self, target, image=None, output_format=None, chain=False, verbose=False):
        """Run `info` on a path or URL, as the fixture requires it to be run."""
        return self.run_instar_info(
            target,
            timeout=120,
            output_format=output_format,
            unsafe_quirks=bool(image is not None and image.requires_unsafe_quirks),
            chain=chain,
            verbose=verbose,
        )

    def _assert_every_layer_is_accounted_for(self, stderr, context):
        """Assert the verbose stream says what became of every layer.

        Searched as substrings of the whole stream rather than compared as
        lines. The fetcher's stderr is instar's own, and the fetcher writes
        a diagnostic in several pieces, so a piece of one of its lines can
        arrive between these sentences or in the middle of one. What
        interleaving cannot do is remove a sentence the privileged side
        wrote, so presence is what is asserted and order is not.
        """
        for layer, applied in CONFINEMENT_APPLIED.items():
            if applied in stderr:
                continue
            required = f'INSTAR_REQUIRE_{layer.upper()}'
            if os.environ.get(required):
                self.fail(
                    f'{context}: {required} is set, so the fetcher applying {layer} is '
                    f'required rather than hoped for, and --verbose does not say it did: '
                    f'{stderr!r}'
                )
            self.assertIn(
                CONFINEMENT_UNAVAILABLE[layer], stderr,
                f'{context}: --verbose accounts for {layer} neither as applied nor as '
                f'missing from this kernel: {stderr!r}'
            )

    @staticmethod
    def _targets(path):
        """The three spellings of one local image: the path and two URL forms."""
        return (str(path), f'file://{path}', f'file://localhost{path}')

    def test_a_file_url_prints_what_the_path_prints(self):
        """The path and both `file://` spellings print identical stdout.

        The exit status and the output's length are part of the
        comparison, not separate checks made somewhere else: two failed
        runs produce two empty streams that compare equal, so a
        comparison that cannot tell success from failure proves
        nothing.
        """
        for image_id in FILE_URL_FIXTURES:
            image = self._fixture(image_id)
            path = image.path.resolve()
            for output_format in (None, 'json'):
                with self.subTest(image=image_id, output=output_format or 'human'):
                    expected = None
                    for target in self._targets(path):
                        stdout, stderr, rc = self._info(target, image, output_format)
                        self.assertEqual(
                            0, rc,
                            f'{image_id}: info {target} exited {rc}; stderr={stderr!r}'
                        )
                        self.assertNotEqual(
                            '', stdout,
                            f'{image_id}: info {target} exited 0 and printed nothing'
                        )
                        if expected is None:
                            expected = stdout
                        else:
                            self.assertEqual(
                                expected, stdout,
                                f'{image_id}: info {target} printed something other than '
                                f'what the plain path printed'
                            )

    def test_a_default_run_is_silent_on_stderr_either_way(self):
        """Neither spelling writes anything to stderr by default.

        The fetcher says two things on a run that goes well -- what it
        is serving, and that its peer closed the socket -- and its
        stderr is only inherited when the caller asked to be verbose.
        Reading a local file says nothing at all, so a URL saying two
        lines would be internal chatter on a successful run that the
        same command on a path does not print. The two streams are kept
        apart for this reason: a comparison of the two combined would
        hide it, and under `--verbose` the diagnostics are there by
        design.

        The silence now carries a second meaning. A fetcher that dies on
        a signal is reported whatever the caller asked for, because by
        then the run has failed and a diagnosis nobody sees is no
        diagnosis -- so an empty stderr here is also the assertion that
        nothing killed the fetcher, a sandbox policy included.
        """
        for image_id in FILE_URL_FIXTURES:
            image = self._fixture(image_id)
            path = image.path.resolve()
            for target in self._targets(path):
                with self.subTest(image=image_id, target=target):
                    stdout, stderr, rc = self._info(target, image)
                    self.assertEqual(0, rc, f'{image_id}: info {target} exited {rc}')
                    self.assertNotEqual('', stdout, f'{image_id}: info {target} printed nothing')
                    self.assertEqual(
                        '', stderr,
                        f'{image_id}: info {target} wrote to stderr without --verbose'
                    )

    def test_a_confined_fetcher_prints_what_the_path_prints(self):
        """The sandbox is accounted for and the bytes are unchanged.

        One test rather than two on purpose. A comparison of the bytes
        on its own stays green if the fetcher quietly stops being
        confined, which is the failure a sandbox is most likely to have
        and the hardest to see; an assertion about the sandbox lines on
        its own stays green if a confined fetcher starts serving
        different bytes. Together they say that these bytes came out of
        a fetcher with the policies on.

        Three runs per fixture and format, because `--verbose` is what
        makes the sandbox visible and it also appends this run's VMM
        statistics -- its own timings, which no two runs of anything
        share -- to stdout. So the oracle is the pair of default runs,
        compared byte for byte, and the verbose run is held to printing
        the image report those two agreed on before its statistics. The
        exit status and the output's length are inside each comparison
        rather than checked somewhere else: two failed runs print two
        empty streams that compare equal.
        """
        for image_id in FILE_URL_FIXTURES:
            image = self._fixture(image_id)
            path = image.path.resolve()
            target = f'file://{path}'
            for output_format in (None, 'json'):
                with self.subTest(image=image_id, output=output_format or 'human'):
                    expected, path_stderr, path_rc = self._info(
                        str(path), image, output_format
                    )
                    self.assertEqual(
                        0, path_rc,
                        f'{image_id}: info on the path exited {path_rc}; '
                        f'stderr={path_stderr!r}'
                    )
                    self.assertNotEqual(
                        '', expected,
                        f'{image_id}: info on the path exited 0 and printed nothing'
                    )

                    stdout, stderr, rc = self._info(target, image, output_format)
                    self.assertEqual(
                        0, rc,
                        f'{image_id}: info {target} exited {rc}; stderr={stderr!r}'
                    )
                    self.assertNotEqual(
                        '', stdout,
                        f'{image_id}: info {target} exited 0 and printed nothing'
                    )
                    self.assertEqual(
                        expected, stdout,
                        f'{image_id}: a fetcher printed something other than what the plain '
                        f'path printed'
                    )

                    stdout, stderr, rc = self._info(
                        target, image, output_format, verbose=True
                    )
                    self.assertEqual(
                        0, rc,
                        f'{image_id}: info --verbose {target} exited {rc}; stderr={stderr!r}'
                    )
                    self.assertTrue(
                        stdout.startswith(expected),
                        f'{image_id}: info --verbose {target} printed an image report other '
                        f'than the one the plain path printed: {stdout!r}'
                    )
                    self._assert_every_layer_is_accounted_for(stderr, f'{image_id} {target}')

    def test_a_path_reports_no_sandbox_because_it_has_no_fetcher(self):
        """A path says nothing about a layer, however verbose the run.

        What ties the sandbox lines to the fetcher rather than to the
        operation: the same image, the same flag, and a route that reads
        the file in the privileged process has nothing to confine and
        nothing to say about confining it.
        """
        image = self._fixture('cirros-qcow2')
        stdout, stderr, rc = self._info(str(image.path.resolve()), image, verbose=True)
        self.assertEqual(0, rc, f'info --verbose on the path exited {rc}; stderr={stderr!r}')
        self.assertNotEqual('', stdout, 'info --verbose on the path printed nothing')
        for layer in CONFINEMENT_APPLIED:
            self.assertNotIn(
                layer, stderr,
                f'a plain path reported {layer}, so the sandbox lines are not the '
                f'fetcher\'s: {stderr!r}'
            )

    def test_a_scheme_instar_does_not_serve_is_refused_by_name(self):
        """Every unserved scheme exits non-zero and names itself."""
        for scheme in REFUSED_SCHEMES:
            with self.subTest(scheme=scheme):
                target = f'{scheme}://example.com/disk.qcow2'
                stdout, stderr, rc = self._info(target)
                self.assertNotEqual(
                    0, rc, f'{target} must not succeed; stdout={stdout!r}'
                )
                self.assertEqual('', stdout, f'{target} printed an image report')
                self.assertIn(
                    f'{scheme}://', stderr,
                    f'the refusal of {target} does not name the scheme: {stderr!r}'
                )
                self.assertNotIn(
                    'No such file', stderr,
                    f'{target} was resolved as a path rather than refused: {stderr!r}'
                )

    def test_a_file_url_naming_another_host_is_refused(self):
        """A `file://` URL with a foreign authority is refused, not read.

        The file is the one the rest of this class reads successfully,
        so what is refused here is the authority and nothing else.
        """
        path = self._fixture('cirros-qcow2').path.resolve()
        stdout, stderr, rc = self._info(f'file://evil.example{path}')
        self.assertNotEqual(0, rc, f'a foreign host must not be served; stdout={stdout!r}')
        self.assertEqual('', stdout, 'a foreign host must print no image report')
        self.assertIn(
            'localhost', stderr,
            f'the refusal does not say which hosts are supported: {stderr!r}'
        )

    def test_chain_over_a_file_url_is_refused_rather_than_resolved(self):
        """`--chain` with a URL is refused with its own sentence.

        Chain discovery opens every member on the privileged side, so
        over a URL naming a local file it would succeed without reading
        a byte through the fetcher: a feature that looks supported and
        is not. The refusal has to be its own sentence rather than a
        path error, which is what would happen if the URL string
        reached the filesystem.
        """
        image = self._fixture('cirros-qcow2')
        path = image.path.resolve()
        stdout, stderr, rc = self._info(f'file://{path}', image, chain=True)
        self.assertNotEqual(0, rc, f'--chain over a URL must not succeed; stdout={stdout!r}')
        self.assertIn(
            'backing chain', stderr,
            f'--chain over a URL was refused for the wrong reason: {stderr!r}'
        )
        self.assertNotIn(
            'No such file', stderr,
            f'the URL reached the filesystem as a path: {stderr!r}'
        )

        # And the same image without the flag still works, so the
        # refusal is the flag's and not the URL's.
        stdout, stderr, rc = self._info(f'file://{path}', image)
        self.assertEqual(0, rc, f'info over the same URL must still work; stderr={stderr!r}')
        self.assertNotEqual('', stdout, 'info over the same URL printed nothing')
