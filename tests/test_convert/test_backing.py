"""Converting from a backing chain or a snapshot."""

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase
from helpers.scratch import ScratchFile


class TestConvertBackingChain(InstarTestBase):
    """Test conversion of QCOW2 images with backing chains."""

    def test_convert_with_raw_backing(self):
        """Convert QCOW2 overlay with raw backing to flat raw."""
        with tempfile.TemporaryDirectory() as tmpdir:
            base_path = Path(tmpdir) / 'base.raw'
            overlay_path = Path(tmpdir) / 'overlay.qcow2'
            output_path = Path(tmpdir) / 'output.raw'
            qemu_path = Path(tmpdir) / 'qemu.raw'

            # Create base with data
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 str(base_path), '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0xBB 0 4096', str(base_path)],
                capture_output=True
            )
            # Create overlay
            subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2',
                 '-b', str(base_path), '-F', 'raw',
                 str(overlay_path)],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'qcow2', '-c',
                 'write -P 0xAA 65536 4096',
                 str(overlay_path)],
                capture_output=True
            )

            # Convert with instar
            stdout, stderr, rc = self.run_instar_convert(
                overlay_path, output_path
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # Convert with qemu-img for cross-validation
            self.run_qemu_img_convert(
                overlay_path, qemu_path
            )
            cmp_out, _, cmp_rc = self.run_instar_compare(
                output_path, qemu_path
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Output differs from qemu-img: {cmp_out}'
            )

    def test_convert_deep_chain(self):
        """Convert QCOW2 with multiple backing layers."""
        with tempfile.TemporaryDirectory() as tmpdir:
            base_path = Path(tmpdir) / 'base.raw'
            mid_path = Path(tmpdir) / 'mid.qcow2'
            top_path = Path(tmpdir) / 'top.qcow2'
            output_path = Path(tmpdir) / 'output.raw'
            qemu_path = Path(tmpdir) / 'qemu.raw'

            # base: raw with data at offset 0
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 str(base_path), '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0x11 0 4096', str(base_path)],
                capture_output=True
            )
            # mid: qcow2 overlay on base, writes at offset 64K
            subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2',
                 '-b', str(base_path), '-F', 'raw',
                 str(mid_path)],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'qcow2', '-c',
                 'write -P 0x22 65536 4096', str(mid_path)],
                capture_output=True
            )
            # top: qcow2 overlay on mid, writes at offset 128K
            subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2',
                 '-b', str(mid_path), '-F', 'qcow2',
                 str(top_path)],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'qcow2', '-c',
                 'write -P 0x33 131072 4096', str(top_path)],
                capture_output=True
            )

            # Convert
            stdout, stderr, rc = self.run_instar_convert(
                top_path, output_path
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # Cross-validate
            subprocess.run(
                ['qemu-img', 'convert', '-f', 'qcow2',
                 '-O', 'raw', str(top_path), str(qemu_path)],
                capture_output=True
            )
            cmp_out, _, cmp_rc = self.run_instar_compare(
                output_path, qemu_path
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Output differs from qemu-img: {cmp_out}'
            )


class TestConvertZeroFlagChain(InstarTestBase):
    """Regression for #432: classic (non-extended) qcow2 v3 L2 entries
    with the all-zeroes flag (``QCOW_OFLAG_ZERO``, bit 0) set must read
    as zeros through the chain reader, regardless of the host-offset
    field.

    Before the 7z read-path fix instar's ``cluster_lookup`` ignored the
    flag: a ``host_offset == 0`` zero-flag cluster fell through to the
    backing (returning its data), and a ``host_offset != 0`` one read
    the stale host bytes. Both are silent active-view corruption. These
    tests build the exact fixtures from the #432 report and assert the
    ``[1M, 1M+64k)`` range converts to all zeros and matches qemu-img.
    They fail on the pre-fix binary (reading 0xEE / 0xDD respectively).
    """

    CLUSTER = '65536'

    def _qemu_io(self, fmt, cmd, path):
        subprocess.run(
            ['qemu-io', '-f', fmt, '-c', cmd, str(path)],
            capture_output=True, check=True,
        )

    def _assert_zero_and_parity(self, overlay_path, tmpdir):
        """Convert ``overlay_path`` with instar and qemu-img; assert the
        [1M, 1M+64k) window is all zeros and the whole image matches."""
        output_path = Path(tmpdir) / 'instar.raw'
        qemu_path = Path(tmpdir) / 'qemu.raw'

        stdout, stderr, rc = self.run_instar_convert(overlay_path, output_path)
        self.assertEqual(rc, 0, f'stderr: {stderr}')

        self.run_qemu_img_convert(overlay_path, qemu_path)

        with open(output_path, 'rb') as f:
            f.seek(1024 * 1024)
            window = f.read(65536)
        self.assertEqual(
            window, b'\x00' * 65536,
            'zero-flag cluster at [1M, 1M+64k) did not convert to zeros '
            '(pre-fix #432 read stale/backing bytes here)',
        )

        cmp_out, _, cmp_rc = self.run_instar_compare(output_path, qemu_path)
        self.assertEqual(cmp_rc, 0, f'Output differs from qemu-img: {cmp_out}')

    def test_convert_zero_flag_host_zero_over_backing(self):
        """Case A: host_offset==0 zero-flag cluster masks a LOWER backing
        holding 0xEE. Correct read is zeros; the pre-fix bug recursed to
        the backing and returned 0xEE."""
        with tempfile.TemporaryDirectory() as tmpdir:
            base2 = Path(tmpdir) / 'base2.qcow2'
            backing = Path(tmpdir) / 'backing.qcow2'
            overlay = Path(tmpdir) / 'overlay.qcow2'

            subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2', '-o',
                 f'cluster_size={self.CLUSTER}', str(base2), '4M'],
                capture_output=True, check=True,
            )
            self._qemu_io('qcow2', 'write -P 0xEE 1M 64k', base2)
            subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2', '-o',
                 f'cluster_size={self.CLUSTER}', '-b', str(base2),
                 '-F', 'qcow2', str(backing)],
                capture_output=True, check=True,
            )
            # write -z on an unallocated cluster -> host==0, zero flag set.
            self._qemu_io('qcow2', 'write -z 1M 64k', backing)
            subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2', '-o',
                 f'cluster_size={self.CLUSTER}', '-b', str(backing),
                 '-F', 'qcow2', str(overlay)],
                capture_output=True, check=True,
            )

            self._assert_zero_and_parity(overlay, tmpdir)

    def test_convert_zero_flag_host_nonzero_over_data(self):
        """Case B: host_offset!=0 zero-flag cluster over previously-written
        0xDD data. Correct read is zeros; the pre-fix bug returned the
        stale 0xDD host bytes."""
        with tempfile.TemporaryDirectory() as tmpdir:
            backing = Path(tmpdir) / 'backing.qcow2'
            overlay = Path(tmpdir) / 'overlay.qcow2'

            subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2', '-o',
                 f'cluster_size={self.CLUSTER}', str(backing), '4M'],
                capture_output=True, check=True,
            )
            # Allocate the cluster with data, then zero-flag it in place
            # (no -u), so the L2 entry keeps its host offset AND bit 0.
            self._qemu_io('qcow2', 'write -P 0xDD 1M 64k', backing)
            self._qemu_io('qcow2', 'write -z 1M 64k', backing)
            subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2', '-o',
                 f'cluster_size={self.CLUSTER}', '-b', str(backing),
                 '-F', 'qcow2', str(overlay)],
                capture_output=True, check=True,
            )

            self._assert_zero_and_parity(overlay, tmpdir)


class TestConvertToQcow2BackingChain(InstarTestBase):
    """Test flattening backing chains to standalone QCOW2."""

    def test_chain_to_qcow2(self):
        """Flatten a backing chain to standalone QCOW2."""
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir) / 'base.raw'
            overlay = Path(tmpdir) / 'overlay.qcow2'
            output = Path(tmpdir) / 'output.qcow2'
            raw1 = Path(tmpdir) / 'raw1.raw'
            raw2 = Path(tmpdir) / 'raw2.raw'

            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 str(base), '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0xBB 0 4096', str(base)],
                capture_output=True
            )
            subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2',
                 '-b', str(base), '-F', 'raw',
                 str(overlay)],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'qcow2', '-c',
                 'write -P 0xAA 65536 4096',
                 str(overlay)],
                capture_output=True
            )

            # Flatten to standalone QCOW2
            stdout, stderr, rc = self.run_instar_convert(
                overlay, output, output_format='qcow2'
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # Validate structural integrity
            result = subprocess.run(
                ['qemu-img', 'check', str(output)],
                capture_output=True, text=True
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img check failed: {result.stderr}'
            )

            # Verify no backing file reference
            result = subprocess.run(
                ['qemu-img', 'info', '--output=json',
                 str(output)],
                capture_output=True, text=True
            )
            info = json.loads(result.stdout)
            self.assertNotIn('backing-filename', info)

            # Compare virtual content
            self.run_instar_convert(overlay, raw1)
            self.run_instar_convert(output, raw2)
            cmp_out, _, cmp_rc = self.run_instar_compare(
                raw1, raw2
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Flattened differs: {cmp_out}'
            )


class TestConvertSnapshot(InstarTestBase):
    """Test conversion of specific QCOW2 snapshots."""

    def test_convert_snap1(self):
        """Convert snap1 and verify 0xAA pattern."""
        image = self.get_image('qcow2-snapshots')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out, \
                ScratchFile(
                suffix='.raw') as qemu_raw:
            # Convert snap1 with instar
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                snapshot='snap1'
            )
            self.assertEqual(
                rc, 0,
                f'Snapshot convert failed: {stderr}'
            )

            # Convert snap1 with qemu-img
            subprocess.run(
                [
                    'qemu-img', 'convert',
                    '-l', 'snap1',
                    '-f', 'qcow2', '-O', 'raw',
                    str(image.path),
                    qemu_raw.name,
                ],
                capture_output=True, text=True,
                timeout=30, check=True
            )

            # Compare outputs
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(raw_out.name),
                Path(qemu_raw.name)
            )
            self.assertEqual(
                cmp_rc, 0,
                f'snap1 differs from qemu-img: '
                f'{cmp_out}'
            )

    def test_convert_snap2(self):
        """Convert snap2 and verify 0xBB pattern."""
        image = self.get_image('qcow2-snapshots')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out, \
                ScratchFile(
                suffix='.raw') as qemu_raw:
            # Convert snap2 with instar
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                snapshot='snap2'
            )
            self.assertEqual(
                rc, 0,
                f'Snapshot convert failed: {stderr}'
            )

            # Convert snap2 with qemu-img
            subprocess.run(
                [
                    'qemu-img', 'convert',
                    '-l', 'snap2',
                    '-f', 'qcow2', '-O', 'raw',
                    str(image.path),
                    qemu_raw.name,
                ],
                capture_output=True, text=True,
                timeout=30, check=True
            )

            # Compare outputs
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(raw_out.name),
                Path(qemu_raw.name)
            )
            self.assertEqual(
                cmp_rc, 0,
                f'snap2 differs from qemu-img: '
                f'{cmp_out}'
            )

    def test_convert_by_snapshot_id(self):
        """Convert by numeric snapshot ID (1) instead of
        name."""
        image = self.get_image('qcow2-snapshots')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out, \
                ScratchFile(
                suffix='.raw') as qemu_raw:
            # Convert snapshot ID "1" with instar
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                snapshot='1'
            )
            self.assertEqual(
                rc, 0,
                f'Snapshot ID convert failed: '
                f'{stderr}'
            )

            # Convert snap1 with qemu-img
            subprocess.run(
                [
                    'qemu-img', 'convert',
                    '-l', 'snapshot.name=snap1',
                    '-f', 'qcow2', '-O', 'raw',
                    str(image.path),
                    qemu_raw.name,
                ],
                capture_output=True, text=True,
                timeout=30, check=True
            )

            # Compare outputs — ID "1" should match snap1
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(raw_out.name),
                Path(qemu_raw.name)
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Snapshot ID 1 differs from snap1: '
                f'{cmp_out}'
            )

    def test_convert_snapshot_id_name_collision(self):
        """``--snapshot 2`` resolves ID 2 on a collision image.

        qemu's convert ``-l`` resolver
        (``find_snapshot_by_id_or_name``) makes one full pass over
        the table comparing IDs, then a second pass comparing
        names: a later entry matching by ID beats an earlier entry
        matching by name. Build an image with id=1 name="2"
        (content 0xAA) and id=2 name="x" (content 0xBB);
        extracting snapshot "2" must yield ID 2's 0xBB content,
        matching ``qemu-img convert -l 2``. Regression test for
        a single-pass ``find_snapshot`` that returned the first
        ID-or-name match and so picked ID 1 here.
        """
        if shutil.which('qemu-io') is None:
            self.skipTest('qemu-io not available')

        with tempfile.TemporaryDirectory() as td:
            image = Path(td) / 'collision.qcow2'
            subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2',
                 str(image), '1M'],
                capture_output=True, text=True,
                timeout=30, check=True
            )
            # Content 0xAA, then a snapshot named "2"
            # (auto-assigned ID 1).
            subprocess.run(
                ['qemu-io', '-c', 'write -P 0xaa 0 64k',
                 str(image)],
                capture_output=True, text=True,
                timeout=30, check=True
            )
            subprocess.run(
                ['qemu-img', 'snapshot', '-c', '2',
                 str(image)],
                capture_output=True, text=True,
                timeout=30, check=True
            )
            # Content 0xBB, then a snapshot named "x"
            # (auto-assigned ID 2).
            subprocess.run(
                ['qemu-io', '-c', 'write -P 0xbb 0 64k',
                 str(image)],
                capture_output=True, text=True,
                timeout=30, check=True
            )
            subprocess.run(
                ['qemu-img', 'snapshot', '-c', 'x',
                 str(image)],
                capture_output=True, text=True,
                timeout=30, check=True
            )

            raw_out = Path(td) / 'instar.raw'
            qemu_raw = Path(td) / 'qemu.raw'

            stdout, stderr, rc = self.run_instar_convert(
                image, raw_out, snapshot='2'
            )
            self.assertEqual(
                rc, 0,
                f'Collision convert failed: {stderr}'
            )

            subprocess.run(
                [
                    'qemu-img', 'convert',
                    '-l', '2',
                    '-f', 'qcow2', '-O', 'raw',
                    str(image), str(qemu_raw),
                ],
                capture_output=True, text=True,
                timeout=30, check=True
            )

            # Byte-compare against qemu-img's extraction.
            cmp_out, _, cmp_rc = self.run_instar_compare(
                raw_out, qemu_raw
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Collision snapshot differs from qemu-img: '
                f'{cmp_out}'
            )

            # Direction-explicit: the extracted bytes are the
            # 0xBB pattern captured by ID 2, not the 0xAA
            # pattern of the snapshot *named* "2".
            with open(raw_out, 'rb') as f:
                first = f.read(1)
            self.assertEqual(
                first, b'\xbb',
                'Expected ID-2 content (0xBB); the ID pass '
                'must beat the earlier name match'
            )

    def test_convert_nonexistent_snapshot(self):
        """Converting a nonexistent snapshot should fail."""
        image = self.get_image('qcow2-snapshots')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                snapshot='nonexistent'
            )
            self.assertNotEqual(
                rc, 0,
                'Should fail for nonexistent snapshot'
            )
