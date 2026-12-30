"""Tests for convert operation."""

import errno
import json
import os
import resource
import shutil
import signal
import subprocess
import tempfile
from pathlib import Path

from base import QEMU_TOOL_TIMEOUT, InstarTestBase
from helpers import qemu_pins
from helpers import vhdx_structure
from helpers.scratch import ScratchFile
from test_create import (VHDX_FIXED_TOO_LARGE_FOR_EXT4,
                         VHDX_FIXED_TOO_LARGE_FOR_EXT4_FILE_LENGTH)
from test_vhdx_fixed_fixtures import (PARTIAL_PAST_FIRST_CHUNK, QEMU_CANNOT_OPEN,
                                      RUNTIME_CREATE_IMAGES)


class TestConvertBasicQcow2ToRaw(InstarTestBase):
    """Test basic QCOW2 to raw conversion."""

    def test_convert_empty_qcow2(self):
        """Convert an empty QCOW2 image to raw."""
        with ScratchFile(suffix='.qcow2') as qcow2, \
                ScratchFile(suffix='.raw') as raw:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2',
                 qcow2.name, '1M'],
                capture_output=True
            )
            stdout, stderr, rc = self.run_instar_convert(
                Path(qcow2.name), Path(raw.name)
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')
            self.assertEqual(stdout, '')

            # Verify output matches qemu-img convert
            with ScratchFile(suffix='.raw') as qemu_raw:
                self.run_qemu_img_convert(
                    Path(qcow2.name), Path(qemu_raw.name)
                )
                cmp_out, cmp_err, cmp_rc = self.run_instar_compare(
                    Path(raw.name), Path(qemu_raw.name)
                )
                self.assertEqual(
                    cmp_rc, 0,
                    f'Output differs from qemu-img: {cmp_out}'
                )

    def test_convert_qcow2_with_data(self):
        """Convert QCOW2 with written data to raw."""
        with ScratchFile(suffix='.qcow2') as qcow2, \
                ScratchFile(suffix='.raw') as raw:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2',
                 qcow2.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'qcow2', '-c',
                 'write -P 0x42 0 4096', qcow2.name],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'qcow2', '-c',
                 'write -P 0xAB 524288 8192', qcow2.name],
                capture_output=True
            )
            stdout, stderr, rc = self.run_instar_convert(
                Path(qcow2.name), Path(raw.name)
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # Cross-validate with qemu-img
            with ScratchFile(suffix='.raw') as qemu_raw:
                self.run_qemu_img_convert(
                    Path(qcow2.name), Path(qemu_raw.name)
                )
                cmp_out, _, cmp_rc = self.run_instar_compare(
                    Path(raw.name), Path(qemu_raw.name)
                )
                self.assertEqual(
                    cmp_rc, 0,
                    f'Output differs from qemu-img: {cmp_out}'
                )

    def test_convert_output_size_matches_virtual_size(self):
        """Converted raw output has the correct size."""
        with ScratchFile(suffix='.qcow2') as qcow2, \
                ScratchFile(suffix='.raw') as raw:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2',
                 qcow2.name, '2M'],
                capture_output=True
            )
            self.run_instar_convert(
                Path(qcow2.name), Path(raw.name)
            )
            raw_size = os.path.getsize(raw.name)
            self.assertEqual(raw_size, 2 * 1024 * 1024)


class TestConvertCompressed(InstarTestBase):
    """Test conversion of compressed QCOW2 images."""

    def test_convert_compressed_qcow2(self):
        """Convert a compressed QCOW2 image to raw."""
        with ScratchFile(suffix='.raw') as base, \
                ScratchFile(suffix='.qcow2') as comp, \
                ScratchFile(suffix='.raw') as output:
            # Create a raw base with data
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 base.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0xCC 0 65536', base.name],
                capture_output=True
            )
            # Compress it
            subprocess.run(
                ['qemu-img', 'convert', '-c', '-f', 'raw',
                 '-O', 'qcow2', base.name, comp.name],
                capture_output=True
            )
            # Convert back to raw
            stdout, stderr, rc = self.run_instar_convert(
                Path(comp.name), Path(output.name)
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # Compare with original raw
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(base.name), Path(output.name)
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Decompressed output differs: {cmp_out}'
            )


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


class TestConvertRawToRaw(InstarTestBase):
    """Test raw-to-raw passthrough conversion."""

    def test_convert_raw_passthrough(self):
        """Converting a raw image to raw is an identity operation."""
        with ScratchFile(suffix='.raw') as src, \
                ScratchFile(suffix='.raw') as dst:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 src.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0x77 0 4096', src.name],
                capture_output=True
            )
            stdout, stderr, rc = self.run_instar_convert(
                Path(src.name), Path(dst.name)
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(src.name), Path(dst.name)
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Raw passthrough differs: {cmp_out}'
            )


class TestConvertSourceVirtualSize(InstarTestBase):
    """The output is as big as the source, not as big as the sandbox's view of it.

    A raw image has no header to state a virtual size, so the guest
    reports the capacity of the virtio device it was given, which is
    the file padded up to the 64 KiB input sector. convert sized its
    output from that, so a 1536-byte raw source produced a 65536-byte
    image, while `instar info` reported 1536 for the same file.
    qemu-img reports a raw image's own length rounded up to a 512-byte
    sector and converts it to exactly that.
    """

    # Source lengths and the virtual size qemu-img gives them, measured
    # with qemu-img 10.0.13: the length rounded up to a 512-byte sector.
    SIZES = ((100, 512), (1536, 1536), (66048, 66048), (753664, 753664))

    def _make_source(self, path, length):
        with open(path, 'wb') as f:
            f.write(b'\xa5' * length)

    def test_raw_source_length_survives_convert_to_raw(self):
        for length, expected in self.SIZES:
            with self.subTest(length=length):
                with tempfile.TemporaryDirectory() as td:
                    src = Path(td) / 'src.raw'
                    ours = Path(td) / 'ours.raw'
                    theirs = Path(td) / 'theirs.raw'
                    self._make_source(src, length)
                    _, stderr, rc = self.run_instar_convert(src, ours)
                    self.assertEqual(rc, 0, f'convert failed: {stderr}')
                    r = subprocess.run(
                        ['qemu-img', 'convert', '-O', 'raw', str(src), str(theirs)],
                        capture_output=True, text=True, timeout=120)
                    self.assertEqual(r.returncode, 0, f'qemu-img convert: {r.stderr}')
                    self.assertEqual(ours.stat().st_size, expected)
                    self.assertEqual(theirs.stat().st_size, ours.stat().st_size)
                    self.assertEqual(ours.read_bytes()[:length], src.read_bytes())

    def test_raw_source_length_survives_convert_to_qcow2(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'src.raw'
            out = Path(td) / 'out.qcow2'
            self._make_source(src, 1536)
            _, stderr, rc = self.run_instar_convert(src, out, output_format='qcow2')
            self.assertEqual(rc, 0, f'convert failed: {stderr}')
            r = subprocess.run(['qemu-img', 'info', '--output=json', str(out)],
                               capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 0, f'qemu-img info: {r.stderr}')
            self.assertEqual(json.loads(r.stdout)['virtual-size'], 1536)

    def test_info_and_convert_agree_about_the_source(self):
        """The two used to disagree: info said 1536 and convert said 65536."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'src.raw'
            out = Path(td) / 'out.raw'
            self._make_source(src, 1536)
            info_out, info_err, info_rc = self.run_instar_info(src, output_format='json')
            self.assertEqual(info_rc, 0, f'info failed: {info_err}')
            _, stderr, rc = self.run_instar_convert(src, out)
            self.assertEqual(rc, 0, f'convert failed: {stderr}')
            self.assertEqual(json.loads(info_out)['virtual-size'], out.stat().st_size)


class TestConvertErrors(InstarTestBase):
    """Test error handling in convert."""

    def test_convert_unsupported_output_format(self):
        """Converting to unsupported format returns an error."""
        with ScratchFile(suffix='.raw') as src, \
                ScratchFile(suffix='.vdi') as dst:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 src.name, '1M'],
                capture_output=True
            )
            stdout, stderr, rc = self.run_instar_convert(
                Path(src.name), Path(dst.name),
                output_format='vdi'
            )
            self.assertNotEqual(rc, 0)
            self.assertIn('unsupported', stderr.lower())

    def test_convert_nonexistent_input(self):
        """Converting a nonexistent file returns an error."""
        with ScratchFile(suffix='.raw') as dst:
            stdout, stderr, rc = self.run_instar_convert(
                Path('/nonexistent/image.qcow2'),
                Path(dst.name)
            )
            self.assertNotEqual(rc, 0)


class TestConvertManifestImages(InstarTestBase):
    """Test convert against manifest QCOW2 images.

    For each safe standalone QCOW2 image in the manifest,
    convert to raw and cross-validate against qemu-img convert.

    Images with cluster_size > 64KB or < 64KB are skipped
    (unsupported — the guest binary uses 64KB sectors).
    Images whose virtual_size exceeds available temp space
    are skipped to avoid disk-full failures.
    """

    # Large clusters (up to 2MB) are supported; I/O uses 64KB chunks
    MAX_CLUSTER_SIZE = 2097152
    # Clusters smaller than sector size (64KB) can't be converted
    MIN_CLUSTER_SIZE = 65536

    # QCOW2 images that are safe standalone (no external backing
    # chain dependencies)
    STANDALONE_QCOW2_IDS = [
        'cirros-qcow2',
        'qcow2-v2',
        'qcow2-lazy-refcounts',
        'qcow2-min-cluster',
        'qcow2-refcount-bits-1',
        'qcow2-max-cluster',
        'debian-12-sfagent',
        'aurel32-debian-etch-sparc',
        'aurel32-debian-squeeze-armel',
        'aurel32-debian-squeeze-i386',
        'aurel32-debian-wheezy-powerpc',
    ]

    def _get_qcow2_info(self, image_path):
        """Get virtual_size and cluster_size via qemu-img info."""
        result = subprocess.run(
            [
                'qemu-img', 'info', '--output=json',
                str(image_path),
            ],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode != 0:
            return None, None
        info = json.loads(result.stdout)
        return (
            info.get('virtual-size'),
            info.get('cluster-size'),
        )

    def _timeout_for_vsize(self, vsize):
        """Compute a per-operation timeout based on virtual size.

        Returns a timeout in seconds that scales with image
        virtual size. Uses 120s as minimum and adds 15s per
        GiB of virtual size to accommodate CI I/O variance.
        """
        if not vsize:
            return 120
        gib = vsize / (1024 ** 3)
        return max(120, int(120 + gib * 15))

    # Max cluster size for compressed cluster decompression. Both the
    # decompression staging buffer and the compressed input buffer now
    # support clusters up to MAX_CLUSTER_SIZE (2MB).
    MAX_DECOMPRESS_CLUSTER = 2097152

    def _skip_if_unsupported(self, image_id, image_path):
        """Skip test if image has unsupported features."""
        vsize, csize = self._get_qcow2_info(image_path)
        if csize and csize > self.MAX_CLUSTER_SIZE:
            self.skipTest(
                f'{image_id}: cluster_size {csize} > '
                f'{self.MAX_CLUSTER_SIZE} (unsupported)'
            )
        if csize and csize < self.MIN_CLUSTER_SIZE:
            self.skipTest(
                f'{image_id}: cluster_size {csize} < '
                f'{self.MIN_CLUSTER_SIZE} (unsupported)'
            )

        # Compressed clusters with cluster sizes exceeding the
        # decompression limit cannot be handled.
        if csize and csize > self.MAX_DECOMPRESS_CLUSTER:
            result = subprocess.run(
                [
                    'qemu-img', 'check', '--output=json',
                    '-f', 'qcow2', str(image_path),
                ],
                capture_output=True, text=True, timeout=60,
            )
            if result.returncode in (0, 3):
                info = json.loads(result.stdout)
                comp = info.get('compressed-clusters', 0)
                if comp > 0:
                    self.skipTest(
                        f'{image_id}: {comp} compressed '
                        f'clusters with cluster_size '
                        f'{csize} (unsupported)'
                    )

    def _test_manifest_convert(self, image_id):
        """Convert a manifest image and cross-validate."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        self.skip_if_hash_mismatch(image)
        self._skip_if_unsupported(image_id, image.path)

        vsize, _ = self._get_qcow2_info(image.path)
        timeout = self._timeout_for_vsize(vsize)

        with ScratchFile(suffix='.raw') \
                as instar_raw, \
                ScratchFile(suffix='.raw') \
                as qemu_raw:
            # Convert with instar
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(instar_raw.name),
                timeout=timeout
            )
            self.assertEqual(
                rc, 0,
                f'instar convert failed for {image_id}: '
                f'{stderr}'
            )

            # Convert with qemu-img
            q_stdout, q_stderr, q_rc = \
                self.run_qemu_img_convert(
                    image.path, Path(qemu_raw.name),
                    timeout=timeout
                )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert failed for '
                f'{image_id}: {q_stderr}'
            )

            # Compare outputs. The compare reads both raw outputs, so it
            # performs roughly twice the sequential I/O of a single convert;
            # under parallel-worker disk contention the per-convert budget is
            # too tight for the largest images. Give it double the headroom.
            cmp_out, cmp_err, cmp_rc = self.run_instar_compare(
                Path(instar_raw.name),
                Path(qemu_raw.name),
                timeout=timeout * 2
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Convert output for {image_id} differs '
                f'from qemu-img (rc={cmp_rc}): {cmp_out or cmp_err}'
            )

    def test_convert_cirros_qcow2(self):
        """Convert cirros QCOW2 image."""
        self._test_manifest_convert('cirros-qcow2')

    def test_convert_qcow2_v2(self):
        """Convert QCOW2 v2 format image."""
        self._test_manifest_convert('qcow2-v2')

    def test_convert_qcow2_lazy_refcounts(self):
        """Convert QCOW2 with lazy refcounts."""
        self._test_manifest_convert('qcow2-lazy-refcounts')

    def test_convert_qcow2_min_cluster(self):
        """Convert QCOW2 with minimum cluster size."""
        self._test_manifest_convert('qcow2-min-cluster')

    def test_convert_qcow2_refcount_bits_1(self):
        """Convert QCOW2 with 1-bit refcounts."""
        self._test_manifest_convert('qcow2-refcount-bits-1')

    def test_convert_debian_12_sfagent(self):
        """Convert Debian 12 sfagent QCOW2 image."""
        self._test_manifest_convert('debian-12-sfagent')

    def test_convert_aurel32_sparc(self):
        """Convert Aurel32 Debian Etch SPARC image."""
        self._test_manifest_convert(
            'aurel32-debian-etch-sparc'
        )

    def test_convert_aurel32_armel(self):
        """Convert Aurel32 Debian Squeeze ARMEL image."""
        self._test_manifest_convert(
            'aurel32-debian-squeeze-armel'
        )

    def test_convert_aurel32_i386(self):
        """Convert Aurel32 Debian Squeeze i386 image."""
        self._test_manifest_convert(
            'aurel32-debian-squeeze-i386'
        )

    def test_convert_aurel32_powerpc(self):
        """Convert Aurel32 Debian Wheezy PowerPC image."""
        self._test_manifest_convert(
            'aurel32-debian-wheezy-powerpc'
        )

    def test_convert_qcow2_max_cluster(self):
        """Convert QCOW2 with maximum 2MB cluster size."""
        self._test_manifest_convert('qcow2-max-cluster')


class TestConvertRawToQcow2(InstarTestBase):
    """Test raw to QCOW2 conversion."""

    def test_convert_empty_raw_to_qcow2(self):
        """Convert an empty raw image to QCOW2."""
        with ScratchFile(suffix='.raw') as raw, \
                ScratchFile(suffix='.qcow2') as qcow2:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw.name, '1M'],
                capture_output=True
            )
            stdout, stderr, rc = self.run_instar_convert(
                Path(raw.name), Path(qcow2.name),
                output_format='qcow2'
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # Validate with qemu-img check
            result = subprocess.run(
                ['qemu-img', 'check', qcow2.name],
                capture_output=True, text=True
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img check failed: {result.stderr}'
            )

    def test_convert_raw_with_data_to_qcow2(self):
        """Convert raw with written data to QCOW2."""
        with ScratchFile(suffix='.raw') as raw, \
                ScratchFile(suffix='.qcow2') as qcow2:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0x42 0 4096', raw.name],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0xAB 524288 8192', raw.name],
                capture_output=True
            )
            stdout, stderr, rc = self.run_instar_convert(
                Path(raw.name), Path(qcow2.name),
                output_format='qcow2'
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            result = subprocess.run(
                ['qemu-img', 'check', qcow2.name],
                capture_output=True, text=True
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img check failed: {result.stderr}'
            )

    def test_convert_qcow2_output_correct_virtual_size(self):
        """QCOW2 output has correct virtual size."""
        with ScratchFile(suffix='.raw') as raw, \
                ScratchFile(suffix='.qcow2') as qcow2:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw.name, '2M'],
                capture_output=True
            )
            self.run_instar_convert(
                Path(raw.name), Path(qcow2.name),
                output_format='qcow2'
            )
            result = subprocess.run(
                ['qemu-img', 'info', '--output=json',
                 qcow2.name],
                capture_output=True, text=True
            )
            info = json.loads(result.stdout)
            self.assertEqual(
                info['virtual-size'], 2 * 1024 * 1024
            )

    def test_convert_qcow2_output_smaller_than_virtual(self):
        """QCOW2 output file is smaller than virtual size."""
        with ScratchFile(suffix='.raw') as raw, \
                ScratchFile(suffix='.qcow2') as qcow2:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw.name, '10M'],
                capture_output=True
            )
            # Write just a little data
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0x42 0 4096', raw.name],
                capture_output=True
            )
            self.run_instar_convert(
                Path(raw.name), Path(qcow2.name),
                output_format='qcow2', skip_zeros=True
            )
            qcow2_size = os.path.getsize(qcow2.name)
            # QCOW2 with skip_zeros should be much smaller
            # than the 10M virtual size
            self.assertLess(
                qcow2_size, 5 * 1024 * 1024,
                f'QCOW2 output ({qcow2_size}) not smaller '
                f'than virtual size'
            )


class TestConvertRoundTrip(InstarTestBase):
    """Test round-trip conversions."""

    def test_roundtrip_empty(self):
        """Round-trip: raw -> qcow2 -> raw."""
        with ScratchFile(suffix='.raw') as src, \
                ScratchFile(
                    suffix='.qcow2') as mid, \
                ScratchFile(suffix='.raw') as dst:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 src.name, '1M'],
                capture_output=True
            )
            # raw -> qcow2
            stdout, stderr, rc = self.run_instar_convert(
                Path(src.name), Path(mid.name),
                output_format='qcow2'
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # qcow2 -> raw
            stdout, stderr, rc = self.run_instar_convert(
                Path(mid.name), Path(dst.name)
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # Compare
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(src.name), Path(dst.name)
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Round-trip differs: {cmp_out}'
            )

    def test_roundtrip_with_data(self):
        """Round-trip with data: raw -> qcow2 -> raw."""
        with ScratchFile(suffix='.raw') as src, \
                ScratchFile(
                    suffix='.qcow2') as mid, \
                ScratchFile(suffix='.raw') as dst:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 src.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0x42 0 4096', src.name],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0xAB 524288 8192', src.name],
                capture_output=True
            )

            self.run_instar_convert(
                Path(src.name), Path(mid.name),
                output_format='qcow2'
            )
            self.run_instar_convert(
                Path(mid.name), Path(dst.name)
            )

            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(src.name), Path(dst.name)
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Round-trip differs: {cmp_out}'
            )

    def test_roundtrip_with_skip_zeros(self):
        """Round-trip with skip_zeros: raw -> qcow2 -> raw."""
        with ScratchFile(suffix='.raw') as src, \
                ScratchFile(
                    suffix='.qcow2') as mid, \
                ScratchFile(suffix='.raw') as dst:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 src.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0x42 0 4096', src.name],
                capture_output=True
            )

            self.run_instar_convert(
                Path(src.name), Path(mid.name),
                output_format='qcow2', skip_zeros=True
            )
            self.run_instar_convert(
                Path(mid.name), Path(dst.name)
            )

            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(src.name), Path(dst.name)
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Round-trip differs: {cmp_out}'
            )

    def test_roundtrip_qcow2_to_qcow2(self):
        """Round-trip: qcow2 -> qcow2 (re-encode)."""
        with ScratchFile(
                    suffix='.qcow2') as src, \
                ScratchFile(
                    suffix='.qcow2') as mid, \
                ScratchFile(suffix='.raw') as r1, \
                ScratchFile(suffix='.raw') as r2:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2',
                 src.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'qcow2', '-c',
                 'write -P 0x42 0 4096', src.name],
                capture_output=True
            )

            # Re-encode qcow2 -> qcow2
            stdout, stderr, rc = self.run_instar_convert(
                Path(src.name), Path(mid.name),
                output_format='qcow2'
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # Validate re-encoded image
            result = subprocess.run(
                ['qemu-img', 'check', mid.name],
                capture_output=True, text=True
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img check failed: {result.stderr}'
            )

            # Convert both to raw and compare
            self.run_instar_convert(
                Path(src.name), Path(r1.name)
            )
            self.run_instar_convert(
                Path(mid.name), Path(r2.name)
            )
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(r1.name), Path(r2.name)
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Re-encoded differs: {cmp_out}'
            )


class TestConvertToQcow2CrossValidation(InstarTestBase):
    """Cross-validate QCOW2 output with qemu-img."""

    def test_qemu_img_check_passes(self):
        """qemu-img check passes on instar QCOW2 output."""
        with ScratchFile(suffix='.raw') as raw, \
                ScratchFile(suffix='.qcow2') as q:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0x42 0 65536', raw.name],
                capture_output=True
            )
            self.run_instar_convert(
                Path(raw.name), Path(q.name),
                output_format='qcow2'
            )
            result = subprocess.run(
                ['qemu-img', 'check', q.name],
                capture_output=True, text=True
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img check failed: {result.stderr}'
            )

    def test_qemu_img_can_read_output(self):
        """qemu-img can convert instar QCOW2 output back."""
        with ScratchFile(suffix='.raw') as src, \
                ScratchFile(
                    suffix='.qcow2') as mid, \
                ScratchFile(
                    suffix='.raw') as instar_raw, \
                ScratchFile(
                    suffix='.raw') as qemu_raw:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 src.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0x42 0 4096', src.name],
                capture_output=True
            )

            # instar raw -> qcow2
            self.run_instar_convert(
                Path(src.name), Path(mid.name),
                output_format='qcow2'
            )
            # instar qcow2 -> raw
            self.run_instar_convert(
                Path(mid.name), Path(instar_raw.name)
            )
            # qemu-img qcow2 -> raw
            self.run_qemu_img_convert(
                Path(mid.name), Path(qemu_raw.name)
            )
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(instar_raw.name), Path(qemu_raw.name)
            )
            self.assertEqual(
                cmp_rc, 0,
                f'qemu-img read differs: {cmp_out}'
            )

    def test_instar_check_passes(self):
        """instar check passes on instar QCOW2 output."""
        with ScratchFile(suffix='.raw') as raw, \
                ScratchFile(suffix='.qcow2') as q:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0x42 0 4096', raw.name],
                capture_output=True
            )
            self.run_instar_convert(
                Path(raw.name), Path(q.name),
                output_format='qcow2'
            )
            stdout, stderr, rc = self.run_instar_check(
                Path(q.name)
            )
            self.assertEqual(
                rc, 0,
                f'instar check failed: {stderr}'
            )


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


class TestConvertToQcow2ManifestRaw(InstarTestBase):
    """Convert manifest raw images to QCOW2.

    For each raw image in the manifest, convert to QCOW2,
    validate with qemu-img check, and round-trip back to raw
    to verify content preservation.
    """

    # Images with QCOW2 magic bytes (raw-misleading-header) are
    # excluded because instar's format detection interprets them
    # as QCOW2, resulting in zero virtual size.
    RAW_IMAGE_IDS = [
        'raw-mbr-partitioned',
        'raw-gpt-partitioned',
        'raw-fat-no-partition',
        'raw-sparse-empty',
        'raw-zeros-1mb',
        'raw-mbr-truncated',
        'raw-gpt-truncated',
        'raw-mbr-corrupted',
        'raw-random-garbage',
        'raw-minimal-1byte',
        'raw-qcow2-magic-wrong-offset',
    ]

    _compress = False

    def _test_raw_to_qcow2(self, image_id):
        """Convert a raw manifest image to QCOW2."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        self.skip_if_hash_mismatch(image)

        with ScratchFile(
                    suffix='.qcow2') as qcow2, \
                ScratchFile(
                    suffix='.raw') as roundtrip:
            # Convert raw -> qcow2
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(qcow2.name),
                output_format='qcow2',
                compress=self._compress,
                timeout=120
            )
            self.assertEqual(
                rc, 0,
                f'instar convert failed for {image_id}: '
                f'{stderr}'
            )

            # Validate with qemu-img check
            result = subprocess.run(
                ['qemu-img', 'check', qcow2.name],
                capture_output=True, text=True,
                timeout=30
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img check failed for {image_id}: '
                f'{result.stderr}'
            )

            # Round-trip: qcow2 -> raw
            stdout, stderr, rc = self.run_instar_convert(
                Path(qcow2.name), Path(roundtrip.name),
                timeout=120
            )
            self.assertEqual(
                rc, 0,
                f'Round-trip convert failed for '
                f'{image_id}: {stderr}'
            )

            # Compare with original
            cmp_out, _, cmp_rc = self.run_instar_compare(
                image.path, Path(roundtrip.name),
                timeout=120
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Round-trip differs for {image_id}: '
                f'{cmp_out}'
            )

    def test_raw_mbr_partitioned(self):
        """Convert raw-mbr-partitioned to QCOW2."""
        self._test_raw_to_qcow2('raw-mbr-partitioned')

    def test_raw_gpt_partitioned(self):
        """Convert raw-gpt-partitioned to QCOW2."""
        self._test_raw_to_qcow2('raw-gpt-partitioned')

    def test_raw_fat_no_partition(self):
        """Convert raw-fat-no-partition to QCOW2."""
        self._test_raw_to_qcow2('raw-fat-no-partition')

    def test_raw_sparse_empty(self):
        """Convert raw-sparse-empty to QCOW2."""
        self._test_raw_to_qcow2('raw-sparse-empty')

    def test_raw_zeros_1mb(self):
        """Convert raw-zeros-1mb to QCOW2."""
        self._test_raw_to_qcow2('raw-zeros-1mb')

    def test_raw_mbr_truncated(self):
        """Convert raw-mbr-truncated to QCOW2."""
        self._test_raw_to_qcow2('raw-mbr-truncated')

    def test_raw_gpt_truncated(self):
        """Convert raw-gpt-truncated to QCOW2."""
        self._test_raw_to_qcow2('raw-gpt-truncated')

    def test_raw_mbr_corrupted(self):
        """Convert raw-mbr-corrupted to QCOW2."""
        self._test_raw_to_qcow2('raw-mbr-corrupted')

    def test_raw_random_garbage(self):
        """Convert raw-random-garbage to QCOW2."""
        self._test_raw_to_qcow2('raw-random-garbage')

    def test_raw_minimal_1byte(self):
        """Convert raw-minimal-1byte to QCOW2."""
        self._test_raw_to_qcow2('raw-minimal-1byte')

    def test_raw_qcow2_magic_wrong_offset(self):
        """Convert raw-qcow2-magic-wrong-offset to QCOW2."""
        self._test_raw_to_qcow2(
            'raw-qcow2-magic-wrong-offset'
        )


class TestConvertCompressedOutput(InstarTestBase):
    """Test compressed QCOW2 output (-c flag)."""

    def test_compress_raw_to_qcow2(self):
        """Convert raw with data to compressed QCOW2."""
        with ScratchFile(suffix='.raw') as raw, \
                ScratchFile(
                    suffix='.qcow2') as qcow2:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0x42 0 65536', raw.name],
                capture_output=True
            )
            stdout, stderr, rc = self.run_instar_convert(
                Path(raw.name), Path(qcow2.name),
                output_format='qcow2', compress=True
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # Validate with qemu-img check
            result = subprocess.run(
                ['qemu-img', 'check', qcow2.name],
                capture_output=True, text=True
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img check failed: {result.stderr}'
            )

    def test_compress_round_trip(self):
        """Round-trip: raw -> compressed qcow2 -> raw."""
        with ScratchFile(suffix='.raw') as src, \
                ScratchFile(
                    suffix='.qcow2') as mid, \
                ScratchFile(
                    suffix='.raw') as dst:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 src.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0x42 0 4096', src.name],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0xAB 524288 8192', src.name],
                capture_output=True
            )

            # raw -> compressed qcow2
            stdout, stderr, rc = self.run_instar_convert(
                Path(src.name), Path(mid.name),
                output_format='qcow2', compress=True
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # compressed qcow2 -> raw
            stdout, stderr, rc = self.run_instar_convert(
                Path(mid.name), Path(dst.name)
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # Compare with original
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(src.name), Path(dst.name)
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Round-trip differs: {cmp_out}'
            )

    def test_compress_output_smaller(self):
        """Compressed QCOW2 is smaller than uncompressed."""
        with ScratchFile(suffix='.raw') as raw, \
                ScratchFile(
                    suffix='.qcow2') as uncomp, \
                ScratchFile(
                    suffix='.qcow2') as comp:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw.name, '1M'],
                capture_output=True
            )
            # Write compressible pattern (repeated bytes)
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0x42 0 1048576', raw.name],
                capture_output=True
            )

            # Uncompressed qcow2
            self.run_instar_convert(
                Path(raw.name), Path(uncomp.name),
                output_format='qcow2'
            )
            # Compressed qcow2
            self.run_instar_convert(
                Path(raw.name), Path(comp.name),
                output_format='qcow2', compress=True
            )

            uncomp_size = os.path.getsize(uncomp.name)
            comp_size = os.path.getsize(comp.name)
            self.assertLess(
                comp_size, uncomp_size,
                f'Compressed ({comp_size}) not smaller '
                f'than uncompressed ({uncomp_size})'
            )

    def test_compress_qcow2_to_compressed_qcow2(self):
        """Re-encode QCOW2 input as compressed QCOW2."""
        with ScratchFile(
                    suffix='.qcow2') as src, \
                ScratchFile(
                    suffix='.qcow2') as comp, \
                ScratchFile(
                    suffix='.raw') as r1, \
                ScratchFile(
                    suffix='.raw') as r2:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2',
                 src.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'qcow2', '-c',
                 'write -P 0x42 0 4096', src.name],
                capture_output=True
            )

            # Re-encode with compression
            stdout, stderr, rc = self.run_instar_convert(
                Path(src.name), Path(comp.name),
                output_format='qcow2', compress=True
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # Validate
            result = subprocess.run(
                ['qemu-img', 'check', comp.name],
                capture_output=True, text=True
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img check failed: {result.stderr}'
            )

            # Compare virtual content via raw
            self.run_instar_convert(
                Path(src.name), Path(r1.name)
            )
            self.run_instar_convert(
                Path(comp.name), Path(r2.name)
            )
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(r1.name), Path(r2.name)
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Re-encoded differs: {cmp_out}'
            )

    def test_compress_with_backing_chain(self):
        """Flatten backing chain to compressed QCOW2."""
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

            # Flatten to compressed QCOW2
            stdout, stderr, rc = self.run_instar_convert(
                overlay, output,
                output_format='qcow2', compress=True
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # Validate
            result = subprocess.run(
                ['qemu-img', 'check', str(output)],
                capture_output=True, text=True
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img check failed: {result.stderr}'
            )

            # No backing file reference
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

    def test_compress_incompressible_data(self):
        """Compress random (incompressible) data."""
        with ScratchFile(suffix='.raw') as raw, \
                ScratchFile(
                    suffix='.qcow2') as qcow2, \
                ScratchFile(
                    suffix='.raw') as roundtrip:
            # Create raw with random data
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw.name, '1M'],
                capture_output=True
            )
            # Write random data via dd from /dev/urandom
            subprocess.run(
                ['dd', 'if=/dev/urandom',
                 f'of={raw.name}',
                 'bs=65536', 'count=16',
                 'conv=notrunc'],
                capture_output=True
            )

            stdout, stderr, rc = self.run_instar_convert(
                Path(raw.name), Path(qcow2.name),
                output_format='qcow2', compress=True
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # Must still be valid
            result = subprocess.run(
                ['qemu-img', 'check', qcow2.name],
                capture_output=True, text=True
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img check failed: {result.stderr}'
            )

            # Round-trip must preserve data
            self.run_instar_convert(
                Path(qcow2.name), Path(roundtrip.name)
            )
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(raw.name), Path(roundtrip.name)
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Round-trip differs: {cmp_out}'
            )

    def test_compress_empty_image(self):
        """Compress an all-zero image."""
        with ScratchFile(suffix='.raw') as raw, \
                ScratchFile(
                    suffix='.qcow2') as qcow2:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw.name, '1M'],
                capture_output=True
            )

            stdout, stderr, rc = self.run_instar_convert(
                Path(raw.name), Path(qcow2.name),
                output_format='qcow2', compress=True
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            result = subprocess.run(
                ['qemu-img', 'check', qcow2.name],
                capture_output=True, text=True
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img check failed: {result.stderr}'
            )

    def test_compress_cross_validate_with_qemu(self):
        """Cross-validate instar compressed output with qemu."""
        with ScratchFile(suffix='.raw') as src, \
                ScratchFile(
                    suffix='.qcow2') as mid, \
                ScratchFile(
                    suffix='.raw') as instar_raw, \
                ScratchFile(
                    suffix='.raw') as qemu_raw:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 src.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0x42 0 65536', src.name],
                capture_output=True
            )

            # instar raw -> compressed qcow2
            self.run_instar_convert(
                Path(src.name), Path(mid.name),
                output_format='qcow2', compress=True
            )
            # instar compressed qcow2 -> raw
            self.run_instar_convert(
                Path(mid.name), Path(instar_raw.name)
            )
            # qemu-img compressed qcow2 -> raw
            self.run_qemu_img_convert(
                Path(mid.name), Path(qemu_raw.name)
            )
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(instar_raw.name), Path(qemu_raw.name)
            )
            self.assertEqual(
                cmp_rc, 0,
                f'qemu-img read differs: {cmp_out}'
            )


class TestConvertCompressedManifestRaw(
    TestConvertToQcow2ManifestRaw
):
    """Convert manifest raw images to compressed QCOW2.

    Inherits all test cases from TestConvertToQcow2ManifestRaw
    but runs them with compression enabled.
    """

    _compress = True


class TestConvertToQcow2ManifestQcow2(InstarTestBase):
    """Re-encode manifest QCOW2 images to fresh QCOW2.

    For each standalone QCOW2 in the manifest, re-encode to
    a fresh QCOW2, validate with qemu-img check, and
    round-trip both through raw to verify identical virtual
    content.
    """

    _compress = False

    STANDALONE_QCOW2_IDS = [
        'cirros-qcow2',
        'qcow2-v2',
        'qcow2-lazy-refcounts',
        'qcow2-min-cluster',
        'qcow2-refcount-bits-1',
        'qcow2-max-cluster',
        'debian-12-sfagent',
        'aurel32-debian-etch-sparc',
        'aurel32-debian-squeeze-armel',
        'aurel32-debian-squeeze-i386',
        'aurel32-debian-wheezy-powerpc',
    ]

    MAX_CLUSTER_SIZE = 2097152
    MIN_CLUSTER_SIZE = 65536

    def _get_qcow2_info(self, image_path):
        """Get virtual_size and cluster_size via qemu-img."""
        result = subprocess.run(
            ['qemu-img', 'info', '--output=json',
             str(image_path)],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode != 0:
            return None, None
        info = json.loads(result.stdout)
        return (
            info.get('virtual-size'),
            info.get('cluster-size'),
        )

    def _timeout_for_vsize(self, vsize):
        """Compute a per-operation timeout based on virtual size.

        Returns a timeout in seconds that scales with image
        virtual size. Uses 120s as minimum and adds 15s per
        GiB of virtual size to accommodate CI I/O variance.
        """
        if not vsize:
            return 120
        gib = vsize / (1024 ** 3)
        return max(120, int(120 + gib * 15))

    # Max cluster size for compressed cluster decompression
    MAX_DECOMPRESS_CLUSTER = 2097152

    def _skip_if_unsupported(self, image_id, image_path):
        """Skip if image has unsupported features."""
        vsize, csize = self._get_qcow2_info(image_path)
        if csize and csize > self.MAX_CLUSTER_SIZE:
            self.skipTest(
                f'{image_id}: cluster_size {csize} > '
                f'{self.MAX_CLUSTER_SIZE}'
            )
        if csize and csize < self.MIN_CLUSTER_SIZE:
            self.skipTest(
                f'{image_id}: cluster_size {csize} < '
                f'{self.MIN_CLUSTER_SIZE}'
            )

        # Compressed clusters exceeding the decompression
        # limit cannot be handled.
        if csize and csize > self.MAX_DECOMPRESS_CLUSTER:
            result = subprocess.run(
                [
                    'qemu-img', 'check', '--output=json',
                    '-f', 'qcow2', str(image_path),
                ],
                capture_output=True, text=True, timeout=60,
            )
            if result.returncode in (0, 3):
                info = json.loads(result.stdout)
                comp = info.get(
                    'compressed-clusters', 0
                )
                if comp > 0:
                    self.skipTest(
                        f'{image_id}: {comp} compressed '
                        f'clusters with cluster_size '
                        f'{csize} (unsupported)'
                    )

    def _test_reencode_qcow2(self, image_id):
        """Re-encode a QCOW2 image and validate."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        self.skip_if_hash_mismatch(image)
        self._skip_if_unsupported(image_id, image.path)

        vsize, _ = self._get_qcow2_info(image.path)
        timeout = self._timeout_for_vsize(vsize)
        # Compressed output is significantly slower due to
        # zlib compression of every cluster.
        if self._compress:
            timeout *= 3

        with ScratchFile(
                    suffix='.qcow2') as reenc, \
                ScratchFile(
                    suffix='.raw') as raw_orig, \
                ScratchFile(
                    suffix='.raw') as raw_reenc:
            # Re-encode: qcow2 -> qcow2
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(reenc.name),
                output_format='qcow2',
                compress=self._compress,
                timeout=timeout
            )
            self.assertEqual(
                rc, 0,
                f'Re-encode failed for {image_id}: '
                f'{stderr}'
            )

            # Validate with qemu-img check
            result = subprocess.run(
                ['qemu-img', 'check', reenc.name],
                capture_output=True, text=True,
                timeout=30
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img check failed for {image_id}: '
                f'{result.stderr}'
            )

            # Convert both to raw via qemu-img. A convert that fails or times
            # out leaves a short raw file behind, and the compare below would
            # then report a difference that is not in the re-encode.
            for source, target in (
                    (image.path, Path(raw_orig.name)),
                    (Path(reenc.name), Path(raw_reenc.name))):
                _, q_stderr, q_rc = self.run_qemu_img_convert(
                    source, target, timeout=timeout
                )
                self.assertEqual(
                    q_rc, 0,
                    f'qemu-img convert of {source.name} failed for '
                    f'{image_id}: {q_stderr}'
                )

            # The compare reads both raw files in full, about twice the I/O
            # of one convert, and under the matrix job's parallel workers
            # the per-convert budget is too tight for the largest images.
            # The helpers return rc -1 on a timeout with the reason in
            # stderr, so the message must carry stderr as well as stdout.
            cmp_out, cmp_err, cmp_rc = self.run_instar_compare(
                Path(raw_orig.name),
                Path(raw_reenc.name),
                timeout=timeout * 2
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Re-encoded {image_id} differs (rc={cmp_rc}): '
                f'{cmp_out or cmp_err}'
            )

    def test_reencode_cirros(self):
        """Re-encode cirros QCOW2."""
        self._test_reencode_qcow2('cirros-qcow2')

    def test_reencode_v2(self):
        """Re-encode QCOW2 v2."""
        self._test_reencode_qcow2('qcow2-v2')

    def test_reencode_lazy_refcounts(self):
        """Re-encode QCOW2 with lazy refcounts."""
        self._test_reencode_qcow2('qcow2-lazy-refcounts')

    def test_reencode_min_cluster(self):
        """Re-encode QCOW2 with minimum cluster size."""
        self._test_reencode_qcow2('qcow2-min-cluster')

    def test_reencode_refcount_bits_1(self):
        """Re-encode QCOW2 with 1-bit refcounts."""
        self._test_reencode_qcow2('qcow2-refcount-bits-1')

    def test_reencode_debian_12(self):
        """Re-encode Debian 12 sfagent QCOW2."""
        self._test_reencode_qcow2('debian-12-sfagent')

    def test_reencode_sparc(self):
        """Re-encode Aurel32 SPARC QCOW2."""
        self._test_reencode_qcow2(
            'aurel32-debian-etch-sparc'
        )

    def test_reencode_armel(self):
        """Re-encode Aurel32 ARMEL QCOW2."""
        self._test_reencode_qcow2(
            'aurel32-debian-squeeze-armel'
        )

    def test_reencode_i386(self):
        """Re-encode Aurel32 i386 QCOW2."""
        self._test_reencode_qcow2(
            'aurel32-debian-squeeze-i386'
        )

    def test_reencode_powerpc(self):
        """Re-encode Aurel32 PowerPC QCOW2."""
        self._test_reencode_qcow2(
            'aurel32-debian-wheezy-powerpc'
        )

    def test_reencode_max_cluster(self):
        """Re-encode QCOW2 with maximum 2MB cluster size."""
        self._test_reencode_qcow2('qcow2-max-cluster')


class TestConvertCompressedManifestQcow2(
    TestConvertToQcow2ManifestQcow2
):
    """Re-encode manifest QCOW2 images to compressed QCOW2.

    Inherits all test cases from TestConvertToQcow2ManifestQcow2
    but runs them with compression enabled.
    """

    _compress = True


class TestConvertLargeCluster(InstarTestBase):
    """Test convert and compare with cluster sizes > 64KB.

    Verifies that large-cluster QCOW2 images can be converted to
    raw and that the output matches qemu-img conversion.
    """

    def test_convert_2mb_cluster_to_raw(self):
        """Convert a 2MB-cluster QCOW2 to raw, cross-validate."""
        with ScratchFile(
            suffix='.qcow2', delete=False
        ) as f:
            qcow2_path = f.name
        try:
            subprocess.run(
                [
                    'qemu-img', 'create', '-f', 'qcow2',
                    '-o', 'cluster_size=2M',
                    qcow2_path, '64M',
                ],
                check=True, capture_output=True, timeout=30,
            )
            # Write data at various offsets
            for offset in ['0', '4M', '32M', '60M']:
                subprocess.run(
                    [
                        'qemu-io', '-f', 'qcow2', '-c',
                        f'write -P 0xAB {offset} 64K',
                        qcow2_path,
                    ],
                    check=True, capture_output=True,
                    timeout=30,
                )

            with ScratchFile(
                suffix='.raw', delete=False
            ) as instar_f, ScratchFile(
                suffix='.raw', delete=False
            ) as qemu_f:
                instar_raw = instar_f.name
                qemu_raw = qemu_f.name
                try:
                    # Convert with instar
                    stdout, stderr, rc = \
                        self.run_instar_convert(
                            Path(qcow2_path),
                            Path(instar_raw),
                        )
                    self.assertEqual(
                        rc, 0,
                        f'instar convert failed: {stderr}'
                    )

                    # Convert with qemu-img
                    subprocess.run(
                        [
                            'qemu-img', 'convert',
                            '-f', 'qcow2', '-O', 'raw',
                            qcow2_path, qemu_raw,
                        ],
                        check=True, capture_output=True,
                        timeout=120,
                    )

                    # Compare outputs
                    cmp_out, _, cmp_rc = \
                        self.run_instar_compare(
                            Path(instar_raw),
                            Path(qemu_raw),
                        )
                    self.assertEqual(
                        cmp_rc, 0,
                        f'Convert output differs from '
                        f'qemu-img: {cmp_out}'
                    )
                finally:
                    os.unlink(instar_raw)
                    os.unlink(qemu_raw)
        finally:
            os.unlink(qcow2_path)

    def test_compare_2mb_cluster_vs_raw(self):
        """Compare a 2MB-cluster QCOW2 against its raw equivalent."""
        with ScratchFile(
            suffix='.qcow2', delete=False
        ) as qf, ScratchFile(
            suffix='.raw', delete=False
        ) as rf:
            qcow2_path = qf.name
            raw_path = rf.name
        try:
            # Create raw with known content
            subprocess.run(
                [
                    'qemu-img', 'create', '-f', 'raw',
                    raw_path, '16M',
                ],
                check=True, capture_output=True, timeout=30,
            )
            subprocess.run(
                [
                    'qemu-io', '-f', 'raw', '-c',
                    'write -P 0xBE 0 1M',
                    raw_path,
                ],
                check=True, capture_output=True, timeout=30,
            )

            # Convert raw to 2MB-cluster QCOW2 via qemu-img
            subprocess.run(
                [
                    'qemu-img', 'convert',
                    '-f', 'raw', '-O', 'qcow2',
                    '-o', 'cluster_size=2M',
                    raw_path, qcow2_path,
                ],
                check=True, capture_output=True, timeout=30,
            )

            # Compare QCOW2 against raw with instar
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(qcow2_path), Path(raw_path),
            )
            self.assertEqual(
                cmp_rc, 0,
                f'2MB-cluster QCOW2 differs from raw: '
                f'{cmp_out}'
            )
        finally:
            os.unlink(qcow2_path)
            os.unlink(raw_path)


class TestConvertLargeClusterOutput(InstarTestBase):
    """Test QCOW2 output with large cluster sizes (>64KB).

    Verifies that instar can produce valid QCOW2 images with
    cluster sizes of 128KB and 2MB, both uncompressed and
    compressed, and that round-trip fidelity is preserved.
    """

    def _roundtrip_large_cluster(
        self, cluster_size, compress=False, image_size='64M'
    ):
        """Helper: raw -> qcow2 (large cluster) -> raw, compare."""
        with ScratchFile(
            suffix='.raw', delete=False
        ) as src_f, ScratchFile(
            suffix='.qcow2', delete=False
        ) as mid_f, ScratchFile(
            suffix='.raw', delete=False
        ) as dst_f:
            src = src_f.name
            mid = mid_f.name
            dst = dst_f.name
        try:
            # Create raw with data at multiple offsets
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 src, image_size],
                check=True, capture_output=True, timeout=30,
            )
            for offset in ['0', '4M', '32M']:
                subprocess.run(
                    ['qemu-io', '-f', 'raw', '-c',
                     f'write -P 0xAB {offset} 64K', src],
                    check=True, capture_output=True,
                    timeout=30,
                )

            # raw -> qcow2 with large cluster
            stdout, stderr, rc = self.run_instar_convert(
                Path(src), Path(mid),
                output_format='qcow2',
                cluster_size=cluster_size,
                compress=compress,
                timeout=120,
            )
            self.assertEqual(
                rc, 0,
                f'raw -> qcow2 (cluster={cluster_size}, '
                f'compress={compress}) failed: {stderr}'
            )

            # Validate with qemu-img check
            result = subprocess.run(
                ['qemu-img', 'check', mid],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img check failed: {result.stderr}'
            )

            # Verify cluster size and format in qemu-img info
            info_result = subprocess.run(
                ['qemu-img', 'info', '--output=json', mid],
                capture_output=True, text=True, timeout=30,
            )
            info = json.loads(info_result.stdout)
            self.assertEqual(info['format'], 'qcow2')
            self.assertEqual(
                info['cluster-size'], cluster_size,
                f'Expected cluster-size {cluster_size}, '
                f'got {info["cluster-size"]}'
            )

            # qcow2 -> raw
            stdout, stderr, rc = self.run_instar_convert(
                Path(mid), Path(dst), timeout=120,
            )
            self.assertEqual(
                rc, 0,
                f'qcow2 -> raw failed: {stderr}'
            )

            # Compare round-trip
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(src), Path(dst),
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Round-trip differs (cluster={cluster_size},'
                f' compress={compress}): {cmp_out}'
            )
        finally:
            for p in [src, mid, dst]:
                if os.path.exists(p):
                    os.unlink(p)

    def test_roundtrip_128k_cluster(self):
        """Round-trip raw -> qcow2 (128KB cluster) -> raw."""
        self._roundtrip_large_cluster(131072)

    def test_roundtrip_2m_cluster(self):
        """Round-trip raw -> qcow2 (2MB cluster) -> raw."""
        self._roundtrip_large_cluster(2097152)

    def test_roundtrip_128k_cluster_compressed(self):
        """Round-trip raw -> compressed qcow2 (128KB) -> raw."""
        self._roundtrip_large_cluster(131072, compress=True)

    def test_roundtrip_2m_cluster_compressed(self):
        """Round-trip raw -> compressed qcow2 (2MB) -> raw."""
        self._roundtrip_large_cluster(2097152, compress=True)

    def test_qcow2_to_qcow2_large_cluster(self):
        """Convert QCOW2 (default cluster) -> QCOW2 (128KB)."""
        with ScratchFile(
            suffix='.raw', delete=False
        ) as raw_f, ScratchFile(
            suffix='.qcow2', delete=False
        ) as src_f, ScratchFile(
            suffix='.qcow2', delete=False
        ) as dst_f:
            raw = raw_f.name
            src = src_f.name
            dst = dst_f.name
        try:
            # Create a small QCOW2 with default cluster size
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw, '16M'],
                check=True, capture_output=True, timeout=30,
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0xCD 0 64K', raw],
                check=True, capture_output=True, timeout=30,
            )
            subprocess.run(
                ['qemu-img', 'convert', '-f', 'raw',
                 '-O', 'qcow2', raw, src],
                check=True, capture_output=True, timeout=30,
            )

            # Convert QCOW2 -> QCOW2 with 128KB clusters
            stdout, stderr, rc = self.run_instar_convert(
                Path(src), Path(dst),
                output_format='qcow2',
                cluster_size=131072,
                timeout=120,
            )
            self.assertEqual(
                rc, 0,
                f'qcow2 -> qcow2 (128KB) failed: {stderr}'
            )

            # Validate
            result = subprocess.run(
                ['qemu-img', 'check', dst],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img check failed: {result.stderr}'
            )

            # Verify cluster size
            info_result = subprocess.run(
                ['qemu-img', 'info', '--output=json', dst],
                capture_output=True, text=True, timeout=30,
            )
            info = json.loads(info_result.stdout)
            self.assertEqual(info['cluster-size'], 131072)

            # Compare content against original raw
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(raw), Path(dst),
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Content differs: {cmp_out}'
            )
        finally:
            for p in [raw, src, dst]:
                if os.path.exists(p):
                    os.unlink(p)

    def test_2m_cluster_preserves_size(self):
        """2MB cluster output -> convert back preserves data."""
        with ScratchFile(
            suffix='.qcow2', delete=False
        ) as src_f, ScratchFile(
            suffix='.qcow2', delete=False
        ) as dst_f:
            src = src_f.name
            dst = dst_f.name
        try:
            # Create 2MB-cluster QCOW2 with qemu-img
            subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2',
                 '-o', 'cluster_size=2M', src, '64M'],
                check=True, capture_output=True, timeout=30,
            )
            subprocess.run(
                ['qemu-io', '-f', 'qcow2', '-c',
                 'write -P 0xEF 0 1M', src],
                check=True, capture_output=True, timeout=30,
            )

            # Convert with instar, preserving 2MB cluster size
            stdout, stderr, rc = self.run_instar_convert(
                Path(src), Path(dst),
                output_format='qcow2',
                cluster_size=2097152,
                timeout=120,
            )
            self.assertEqual(
                rc, 0,
                f'2MB re-encode failed: {stderr}'
            )

            # Validate
            result = subprocess.run(
                ['qemu-img', 'check', dst],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img check failed: {result.stderr}'
            )

            # Verify cluster size preserved
            info_result = subprocess.run(
                ['qemu-img', 'info', '--output=json', dst],
                capture_output=True, text=True, timeout=30,
            )
            info = json.loads(info_result.stdout)
            self.assertEqual(info['cluster-size'], 2097152)

            # Compare content
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(src), Path(dst),
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Content differs: {cmp_out}'
            )
        finally:
            for p in [src, dst]:
                if os.path.exists(p):
                    os.unlink(p)


class TestConvertVmdkToRaw(InstarTestBase):
    """Test VMDK monolithicSparse to raw conversion.

    Converts monolithicSparse VMDK images to raw and
    cross-validates against qemu-img convert output.
    """

    VMDK_SPARSE_IDS = [
        'plaso-vmdk',
        'vmdk-multi-partition',
        'chain-base-vmdk',
    ]

    def _get_vmdk_info(self, image_path):
        """Get virtual_size via qemu-img info."""
        result = subprocess.run(
            [
                'qemu-img', 'info', '--output=json',
                str(image_path),
            ],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode != 0:
            return None
        info = json.loads(result.stdout)
        return info.get('virtual-size')

    def _timeout_for_vsize(self, vsize):
        """Compute timeout based on virtual size."""
        if not vsize:
            return 120
        gib = vsize / (1024 ** 3)
        return max(120, int(120 + gib * 15))

    def _test_vmdk_convert(self, image_id):
        """Convert a VMDK image to raw and cross-validate."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        self.skip_if_hash_mismatch(image)

        vsize = self._get_vmdk_info(image.path)
        timeout = self._timeout_for_vsize(vsize)

        with ScratchFile(suffix='.raw') \
                as instar_raw, \
                ScratchFile(suffix='.raw') \
                as qemu_raw:
            # Convert with instar
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(instar_raw.name),
                timeout=timeout
            )
            self.assertEqual(
                rc, 0,
                f'instar convert failed for {image_id}: '
                f'{stderr}'
            )

            # Convert with qemu-img
            q_stdout, q_stderr, q_rc = \
                self.run_qemu_img_convert(
                    image.path, Path(qemu_raw.name),
                    timeout=timeout
                )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert failed for '
                f'{image_id}: {q_stderr}'
            )

            # Compare outputs. The compare reads both raw outputs, so it
            # performs roughly twice the sequential I/O of a single convert;
            # under parallel-worker disk contention the per-convert budget is
            # too tight for the largest images. Give it double the headroom.
            cmp_out, cmp_err, cmp_rc = self.run_instar_compare(
                Path(instar_raw.name),
                Path(qemu_raw.name),
                timeout=timeout * 2
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Convert output for {image_id} differs '
                f'from qemu-img (rc={cmp_rc}): {cmp_out or cmp_err}'
            )

    def test_convert_plaso_vmdk(self):
        """Convert plaso monolithicSparse VMDK to raw."""
        self._test_vmdk_convert('plaso-vmdk')

    def test_convert_vmdk_multi_partition(self):
        """Convert multi-partition VMDK to raw."""
        self._test_vmdk_convert('vmdk-multi-partition')

    def test_convert_chain_base_vmdk(self):
        """Convert backing chain base VMDK to raw."""
        self._test_vmdk_convert('chain-base-vmdk')

    def test_convert_vmdk_flat_1m(self):
        """Convert 1 MiB monolithicFlat VMDK to raw."""
        self._test_vmdk_convert('vmdk-flat-1m')

    def test_convert_vmdk_flat_10m(self):
        """Convert 10 MiB monolithicFlat VMDK to raw."""
        self._test_vmdk_convert('vmdk-flat-10m')


class TestConvertVmdkFlatRejection(InstarTestBase):
    """VMDK flat variants fail when referenced files are missing."""

    def test_reject_twogb_max_extent_flat_missing_files(self):
        """twoGbMaxExtentFlat extent files are missing."""
        image = self.get_image('vmdk-twogb-flat')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        with ScratchFile(suffix='.raw') as out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(out.name), timeout=60
            )
            self.assertNotEqual(
                rc, 0,
                f'Expected convert to fail, got rc={rc}'
            )
            combined = (stdout or '') + (stderr or '')
            self.assertIn(
                'not found', combined,
                f'Expected "not found", got: {combined}'
            )


class TestConvertVmdkFlatChain(InstarTestBase):
    """monolithicFlat in backing chains.

    The child descriptor has parentFileNameHint pointing at a
    parent monolithicFlat. Chain discovery follows the hint,
    validates the parent path, and wires both images as
    devices. Because the child's flat extent is fully
    allocated, the conversion output should match the child's
    content (0xEE), not the parent's (0xDD).
    """

    def test_convert_flat_with_parent_chain(self):
        """Convert flat-with-parent chain to raw."""
        image = self.get_image('vmdk-flat-with-parent')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')

        with ScratchFile(suffix='.raw') as out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(out.name), timeout=120
            )
            self.assertEqual(
                rc, 0,
                f'Convert failed: rc={rc} stderr={stderr}'
            )

            data = Path(out.name).read_bytes()
            expected_size = 2048 * 512  # 1 MiB
            self.assertEqual(
                len(data), expected_size,
                f'Expected {expected_size} bytes, '
                f'got {len(data)}'
            )
            # Child flat extent is filled with 0xEE; parent
            # is 0xDD. Conversion should produce child data.
            self.assertTrue(
                all(b == 0xEE for b in data),
                f'Expected all 0xEE (child data), first '
                f'mismatch at byte '
                f'{next((i for i, b in enumerate(data) if b != 0xEE), -1)}'
            )

    def test_info_chain_flat_with_parent(self):
        """Info --chain discovers the flat parent chain."""
        image = self.get_image('vmdk-flat-with-parent')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')

        stdout, stderr, rc = self.run_instar_info(
            image.path, chain=True
        )
        self.assertEqual(
            rc, 0,
            f'Info --chain failed: rc={rc} stderr={stderr}'
        )
        # Chain output should mention both images
        self.assertIn(
            '2 image', stdout,
            f'Expected 2-image chain, got: {stdout}'
        )


class TestConvertVmdkMultiExtent(InstarTestBase):
    """twoGbMaxExtentFlat multi-extent input."""

    def test_convert_multi_extent_flat_to_raw(self):
        """Convert 3-extent flat VMDK to raw and verify content."""
        image = self.get_image('vmdk-multi-flat')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')

        with ScratchFile(suffix='.raw') as out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(out.name), timeout=60
            )
            self.assertEqual(
                rc, 0,
                f'Convert failed: rc={rc} stderr={stderr}'
            )

            # Verify content: 3 × 512 KiB with fill patterns
            data = Path(out.name).read_bytes()
            expected_size = 3 * 1024 * 512
            self.assertEqual(
                len(data), expected_size,
                f'Expected {expected_size} bytes, '
                f'got {len(data)}'
            )
            # Check fill patterns without comparing huge byte
            # strings (subunit can't serialise large mismatches).
            extent_size = 524288
            for i, (offset, pattern) in enumerate([
                (0, 0xAA),
                (extent_size, 0xBB),
                (2 * extent_size, 0xCC),
            ]):
                chunk = data[offset:offset + extent_size]
                self.assertTrue(
                    all(b == pattern for b in chunk),
                    f'Extent {i} at offset {offset} should '
                    f'be 0x{pattern:02X}, first mismatch at '
                    f'byte {next((j for j, b in enumerate(chunk) if b != pattern), -1)}'
                )

    def test_info_multi_extent_flat(self):
        """Info reports correct virtual size for multi-extent."""
        image = self.get_image('vmdk-multi-flat')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')

        stdout, stderr, rc = self.run_instar_info(
            image.path, output_format='json'
        )
        self.assertEqual(
            rc, 0,
            f'Info failed: rc={rc} stderr={stderr}'
        )

        info = json.loads(stdout)
        # 3 × 1024 sectors × 512 bytes = 1572864
        expected_vsize = 3 * 1024 * 512
        self.assertEqual(
            info.get('virtual-size'), expected_vsize,
            f'Expected virtual-size {expected_vsize}, '
            f'got {info.get("virtual-size")}'
        )


class TestConvertVmdkFlatOutput(InstarTestBase):
    """monolithicFlat VMDK output."""

    def test_convert_raw_to_vmdk_flat(self):
        """Convert raw input to monolithicFlat VMDK output."""
        # Use vmdk-flat-1m as input (convert to raw, then to flat)
        image = self.get_image('vmdk-flat-1m')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')

        with tempfile.TemporaryDirectory() as tmpdir:
            # First convert to raw
            raw_path = Path(tmpdir) / 'input.raw'
            stdout, stderr, rc = self.run_instar_convert(
                image.path, raw_path, timeout=60
            )
            self.assertEqual(
                rc, 0,
                f'Raw convert failed: rc={rc} stderr={stderr}'
            )

            # Now convert raw to monolithicFlat
            flat_desc = Path(tmpdir) / 'output.vmdk'
            flat_data = Path(tmpdir) / 'output-flat.vmdk'
            stdout, stderr, rc = self.run_instar_convert(
                raw_path, flat_desc,
                output_format='vmdk',
                subformat='monolithicFlat',
                timeout=60,
            )
            self.assertEqual(
                rc, 0,
                f'Flat convert failed: rc={rc} stderr={stderr}'
            )

            # Verify descriptor exists and is text
            self.assertTrue(
                flat_desc.exists(),
                'Descriptor file should exist'
            )
            desc_text = flat_desc.read_text()
            self.assertIn(
                'monolithicFlat', desc_text,
                'Descriptor should mention monolithicFlat'
            )
            self.assertIn(
                'output-flat.vmdk', desc_text,
                'Descriptor should reference flat extent file'
            )

            # Verify flat extent exists with correct size
            self.assertTrue(
                flat_data.exists(),
                'Flat extent file should exist'
            )
            self.assertEqual(
                flat_data.stat().st_size, 1048576,
                'Flat extent should be 1 MiB'
            )

            # Verify content matches raw input
            raw_data = raw_path.read_bytes()
            flat_bytes = flat_data.read_bytes()
            self.assert_bytes_identical(
                raw_data, flat_bytes,
                'Flat extent content should match raw input'
            )

    def test_convert_flat_to_vmdk_flat(self):
        """Convert flat VMDK input to monolithicFlat VMDK output."""
        image = self.get_image('vmdk-flat-1m')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')

        with tempfile.TemporaryDirectory() as tmpdir:
            flat_desc = Path(tmpdir) / 'out.vmdk'
            flat_data = Path(tmpdir) / 'out-flat.vmdk'
            stdout, stderr, rc = self.run_instar_convert(
                image.path, flat_desc,
                output_format='vmdk',
                subformat='monolithicFlat',
                timeout=120,
            )
            self.assertEqual(
                rc, 0,
                f'Flat convert failed: rc={rc} stderr={stderr}'
            )

            self.assertTrue(flat_desc.exists())
            self.assertTrue(flat_data.exists())

            # Verify round-trip: the output flat should have
            # same content as the original flat extent
            orig_flat = image.path.parent / 'vmdk-flat-1m-flat.vmdk'
            if orig_flat.exists():
                orig_data = orig_flat.read_bytes()
                flat_bytes = flat_data.read_bytes()
                self.assertEqual(
                    orig_data, flat_bytes,
                    'Round-trip content mismatch'
                )

    def test_convert_vmdk_flat_roundtrip(self):
        """monolithicFlat -> raw -> monolithicFlat roundtrip."""
        image = self.get_image('vmdk-flat-1m')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')

        with tempfile.TemporaryDirectory() as tmpdir:
            # Step 1: flat -> raw
            raw_path = Path(tmpdir) / 'step1.raw'
            stdout, stderr, rc = self.run_instar_convert(
                image.path, raw_path, timeout=60
            )
            self.assertEqual(rc, 0, f'Step 1 failed: {stderr}')

            # Step 2: raw -> flat
            flat2_desc = Path(tmpdir) / 'step2.vmdk'
            stdout, stderr, rc = self.run_instar_convert(
                raw_path, flat2_desc,
                output_format='vmdk',
                subformat='monolithicFlat',
                timeout=60,
            )
            self.assertEqual(rc, 0, f'Step 2 failed: {stderr}')

            # Step 3: flat -> raw again
            raw2_path = Path(tmpdir) / 'step3.raw'
            stdout, stderr, rc = self.run_instar_convert(
                flat2_desc, raw2_path, timeout=60
            )
            self.assertEqual(rc, 0, f'Step 3 failed: {stderr}')

            # Verify: step1.raw == step3.raw
            raw1 = raw_path.read_bytes()
            raw2 = raw2_path.read_bytes()
            self.assert_bytes_identical(
                raw1, raw2,
                'Round-trip content mismatch'
            )


# Output name -> extent name, as qemu-img writes them (block/vmdk.c
# filename_decompose and the "%s-flat%s" format): split the basename at
# its last dot and keep the postfix. See #820.
FLAT_EXTENT_NAMES = (
    ('out.vmdk', 'out-flat.vmdk'),
    ('out.img', 'out-flat.img'),
    ('out', 'out-flat'),
    ('.hid', '-flat.hid'),
    ('a.b.c', 'a.b-flat.c'),
    ('sub.d/x.y', 'sub.d/x-flat.y'),
    ('sub.d/noext', 'sub.d/noext-flat'),
)


class TestConvertVmdkFlatExtentName(InstarTestBase):
    """The monolithicFlat extent is named the way qemu-img names it."""

    def _source(self, tmpdir):
        src = Path(tmpdir) / 'src.raw'
        src.write_bytes(((b'instar flat naming ' * 64 + bytes(range(256))) * 1024)[:1048576])
        return src

    def _written(self, root):
        return sorted(
            str(p.relative_to(root)) for p in Path(root).rglob('*')
            if p.is_file() and p.name != 'src.raw')

    def _instar_convert_flat(self, root, name):
        src = self._source(root)
        out = Path(root) / name
        out.parent.mkdir(parents=True, exist_ok=True)
        stdout, stderr, rc = self.run_instar_convert(
            src, out, output_format='vmdk', subformat='monolithicFlat',
            timeout=60)
        self.assertEqual(rc, 0, f'convert to {name} failed: {stderr}')
        return src, out

    def test_extent_name_follows_the_output_extension(self):
        """The extent keeps the output's extension and the descriptor names it."""
        for name, extent_name in FLAT_EXTENT_NAMES:
            with self.subTest(output=name), tempfile.TemporaryDirectory() as tmpdir:
                src, out = self._instar_convert_flat(tmpdir, name)
                extent = Path(tmpdir) / extent_name

                self.assertEqual(
                    self._written(tmpdir), sorted([name, extent_name]),
                    'unexpected files written')
                self.assertIn(
                    f'FLAT "{Path(extent_name).name}"', out.read_text(),
                    'descriptor should name the extent that was written')
                self.assertEqual(extent.read_bytes(), src.read_bytes())

                # The image reads back through its descriptor.
                back = Path(tmpdir) / 'back.raw'
                stdout, stderr, rc = self.run_instar_convert(
                    out, back, timeout=60)
                self.assertEqual(rc, 0, f'read back failed: {stderr}')
                self.assertEqual(back.read_bytes(), src.read_bytes())

    def test_extent_name_matches_qemu_img(self):
        """instar and qemu-img write the same files and FLAT line."""
        if shutil.which('qemu-img') is None:
            self.skipTest('qemu-img not available')

        for name, _ in FLAT_EXTENT_NAMES:
            with self.subTest(output=name), \
                    tempfile.TemporaryDirectory() as itmp, \
                    tempfile.TemporaryDirectory() as qtmp:
                src, out = self._instar_convert_flat(itmp, name)

                qsrc = self._source(qtmp)
                qout = Path(qtmp) / name
                qout.parent.mkdir(parents=True, exist_ok=True)
                proc = subprocess.run(
                    ['qemu-img', 'convert', '-O', 'vmdk', '-o',
                     'subformat=monolithicFlat', str(qsrc), str(qout)],
                    capture_output=True, text=True, timeout=60)
                self.assertEqual(
                    proc.returncode, 0, f'qemu-img failed: {proc.stderr}')

                self.assertEqual(
                    self._written(itmp), self._written(qtmp),
                    'instar and qemu-img disagree on the files written')

                def flat_line(path):
                    return [line.split(None, 2)[2:]
                            for line in path.read_text().splitlines()
                            if ' FLAT ' in line]

                self.assertEqual(flat_line(out), flat_line(qout))

    def test_unrecordable_extent_names_write_nothing(self):
        """An extent name the descriptor cannot record is refused before any output is written."""
        # Argument parsing already refuses a non-UTF-8 name.
        cases = (
            ('a"b.vmdk', 'convert: vmdk monolithicFlat cannot record the extent name'),
            ('a\nb.vmdk', 'convert: vmdk monolithicFlat cannot record the extent name'),
            ('a\rb.vmdk', 'convert: vmdk monolithicFlat cannot record the extent name'),
            (os.fsdecode(b'\xff.vmdk'), 'invalid UTF-8 was detected in one or more arguments'),
        )
        for name, message in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmpdir:
                src = self._source(tmpdir)
                stdout, stderr, rc = self.run_instar_convert(
                    src, Path(tmpdir) / name, output_format='vmdk',
                    subformat='monolithicFlat', timeout=60)
                self.assertNotEqual(rc, 0, stdout)
                self.assertIn(message, stderr)
                self.assertEqual(self._written(tmpdir), [])


class TestConvertVmdkCompare(InstarTestBase):
    """Test comparing VMDK images against raw equivalents.

    Uses instar compare to verify VMDK virtual content matches
    the qemu-img-converted raw baseline.
    """

    def _compare_vmdk_vs_raw(self, image_id):
        """Compare VMDK against its qemu-img-converted raw."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        self.skip_if_hash_mismatch(image)

        with ScratchFile(suffix='.raw') \
                as qemu_raw:
            # Convert with qemu-img as baseline
            q_stdout, q_stderr, q_rc = \
                self.run_qemu_img_convert(
                    image.path, Path(qemu_raw.name),
                    timeout=120
                )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert failed for '
                f'{image_id}: {q_stderr}'
            )

            # Compare VMDK directly against raw
            cmp_out, _, cmp_rc = self.run_instar_compare(
                image.path, Path(qemu_raw.name),
                timeout=120
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Sparse VMDK {image_id} content '
                f'differs from raw: {cmp_out}'
            )

    def test_compare_plaso_vmdk_vs_raw(self):
        """Compare plaso VMDK against qemu-img raw."""
        self._compare_vmdk_vs_raw('plaso-vmdk')

    def test_compare_vmdk_multi_partition_vs_raw(self):
        """Compare multi-partition VMDK against raw."""
        self._compare_vmdk_vs_raw('vmdk-multi-partition')

    def test_compare_chain_base_vmdk_vs_raw(self):
        """Compare chain base VMDK against raw."""
        self._compare_vmdk_vs_raw('chain-base-vmdk')


class TestConvertVmdkStreamOptimized(InstarTestBase):
    """Test streamOptimized VMDK conversion and comparison.

    streamOptimized VMDKs use DEFLATE-compressed grains with
    grain markers, and store the grain directory at the end of
    the file (GD_AT_END). This tests decompression and footer
    reading.
    """

    STREAM_OPT_IDS = [
        'vmdk-streamoptimized',
        'vmdk-v3',
    ]

    def _get_vmdk_info(self, image_path):
        """Get virtual_size via qemu-img info."""
        result = subprocess.run(
            [
                'qemu-img', 'info', '--output=json',
                str(image_path),
            ],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode != 0:
            return None
        info = json.loads(result.stdout)
        return info.get('virtual-size')

    def _test_streamopt_convert(self, image_id):
        """Convert streamOptimized VMDK to raw, validate."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        self.skip_if_hash_mismatch(image)

        vsize = self._get_vmdk_info(image.path)
        timeout = max(120, int(120 + (vsize or 0)
                               / (1024 ** 3) * 10))

        with ScratchFile(suffix='.raw') \
                as instar_raw, \
                ScratchFile(suffix='.raw') \
                as qemu_raw:
            # Convert with instar
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(instar_raw.name),
                timeout=timeout
            )
            self.assertEqual(
                rc, 0,
                f'instar convert failed for {image_id}: '
                f'{stderr}'
            )

            # Convert with qemu-img
            q_stdout, q_stderr, q_rc = \
                self.run_qemu_img_convert(
                    image.path, Path(qemu_raw.name),
                    timeout=timeout
                )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert failed for '
                f'{image_id}: {q_stderr}'
            )

            # Compare outputs. The compare reads both raw outputs, so it
            # performs roughly twice the sequential I/O of a single convert;
            # under parallel-worker disk contention the per-convert budget is
            # too tight for the largest images. Give it double the headroom.
            cmp_out, cmp_err, cmp_rc = self.run_instar_compare(
                Path(instar_raw.name),
                Path(qemu_raw.name),
                timeout=timeout * 2
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Convert output for {image_id} differs '
                f'from qemu-img (rc={cmp_rc}): {cmp_out or cmp_err}'
            )

    def test_convert_vmdk_streamoptimized(self):
        """Convert streamOptimized VMDK to raw."""
        self._test_streamopt_convert(
            'vmdk-streamoptimized'
        )

    def test_convert_vmdk_v3(self):
        """Convert VMDK v3 (streamOptimized) to raw."""
        self._test_streamopt_convert('vmdk-v3')

    def _compare_streamopt_vs_raw(self, image_id):
        """Compare streamOptimized VMDK vs raw baseline."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        self.skip_if_hash_mismatch(image)

        vsize = self._get_vmdk_info(image.path)

        timeout = max(120, int(120 + (vsize or 0)
                               / (1024 ** 3) * 10))

        with ScratchFile(suffix='.raw') \
                as qemu_raw:
            q_stdout, q_stderr, q_rc = \
                self.run_qemu_img_convert(
                    image.path, Path(qemu_raw.name),
                    timeout=timeout
                )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert failed for '
                f'{image_id}: {q_stderr}'
            )

            cmp_out, _, cmp_rc = self.run_instar_compare(
                image.path, Path(qemu_raw.name),
                timeout=timeout
            )
            self.assertEqual(
                cmp_rc, 0,
                f'StreamOpt VMDK {image_id} differs '
                f'from raw: {cmp_out}'
            )

    def test_compare_vmdk_streamoptimized_vs_raw(self):
        """Compare streamOptimized VMDK against raw."""
        self._compare_streamopt_vs_raw(
            'vmdk-streamoptimized'
        )

    def test_compare_vmdk_v3_vs_raw(self):
        """Compare VMDK v3 (streamOptimized) vs raw."""
        self._compare_streamopt_vs_raw('vmdk-v3')


class TestConvertToVmdk(InstarTestBase):
    """Test converting images to VMDK monolithicSparse output.

    Converts images to VMDK with instar, then verifies the output
    by converting back to raw and comparing against qemu-img.
    """

    def _test_to_vmdk_roundtrip(self, image_id):
        """Convert image to VMDK, then back to raw, compare."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        self.skip_if_hash_mismatch(image)

        with ScratchFile(
                suffix='.vmdk') as vmdk_out, \
                ScratchFile(
                suffix='.raw') as rt_raw, \
                ScratchFile(
                suffix='.raw') as qemu_raw:
            # Convert to VMDK with instar
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(vmdk_out.name),
                output_format='vmdk',
                timeout=120
            )
            self.assertEqual(
                rc, 0,
                f'instar convert to vmdk failed for '
                f'{image_id}: {stderr}'
            )

            # Verify qemu-img can read the VMDK
            result = subprocess.run(
                [
                    'qemu-img', 'info', '--output=json',
                    vmdk_out.name,
                ],
                capture_output=True, text=True,
                timeout=30
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img info failed on instar VMDK: '
                f'{result.stderr}'
            )
            info = json.loads(result.stdout)
            self.assertEqual(
                info.get('format'), 'vmdk',
                f'Output is not VMDK format: '
                f'{info.get("format")}'
            )

            # Round-trip: convert VMDK back to raw
            rt_stdout, rt_stderr, rt_rc = \
                self.run_instar_convert(
                    Path(vmdk_out.name),
                    Path(rt_raw.name),
                    timeout=120
                )
            self.assertEqual(
                rt_rc, 0,
                f'Round-trip convert failed for '
                f'{image_id}: {rt_stderr}'
            )

            # Convert original to raw with qemu-img
            q_stdout, q_stderr, q_rc = \
                self.run_qemu_img_convert(
                    image.path, Path(qemu_raw.name),
                    timeout=120
                )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert failed: {q_stderr}'
            )

            # Compare round-tripped raw vs qemu-img raw
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(rt_raw.name),
                Path(qemu_raw.name),
                timeout=120
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Round-trip mismatch for {image_id}: '
                f'{cmp_out}'
            )

    def test_raw_to_vmdk_roundtrip(self):
        """Round-trip: raw -> vmdk -> raw."""
        self._test_to_vmdk_roundtrip('raw-mbr-partitioned')

    def test_qcow2_to_vmdk_roundtrip(self):
        """Round-trip: qcow2 -> vmdk -> raw."""
        self._test_to_vmdk_roundtrip('cirros-qcow2')

    def test_vmdk_to_vmdk_roundtrip(self):
        """Round-trip: vmdk -> vmdk -> raw."""
        self._test_to_vmdk_roundtrip('plaso-vmdk')


class TestConvertToVmdkCompressed(InstarTestBase):
    """Test converting images to streamOptimized VMDK output.

    Uses -O vmdk -c to produce compressed streamOptimized VMDKs,
    then verifies by converting back to raw and comparing.
    """

    def _test_to_vmdk_compressed_roundtrip(
        self, image_id, timeout=120
    ):
        """Convert to streamOptimized VMDK, round-trip, compare."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        self.skip_if_hash_mismatch(image)

        with ScratchFile(
                suffix='.vmdk') as vmdk_out, \
                ScratchFile(
                suffix='.raw') as rt_raw, \
                ScratchFile(
                suffix='.raw') as qemu_raw:
            # Convert to streamOptimized VMDK
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(vmdk_out.name),
                output_format='vmdk',
                compress=True,
                timeout=timeout
            )
            self.assertEqual(
                rc, 0,
                f'instar convert to streamOptimized vmdk '
                f'failed for {image_id}: {stderr}'
            )

            # Verify qemu-img can read and reports
            # streamOptimized format
            result = subprocess.run(
                [
                    'qemu-img', 'info', '--output=json',
                    vmdk_out.name,
                ],
                capture_output=True, text=True,
                timeout=30
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img info failed: {result.stderr}'
            )
            info = json.loads(result.stdout)
            self.assertEqual(
                info.get('format'), 'vmdk',
                f'Not VMDK: {info.get("format")}'
            )

            # Round-trip: streamOptimized VMDK -> raw
            rt_stdout, rt_stderr, rt_rc = \
                self.run_instar_convert(
                    Path(vmdk_out.name),
                    Path(rt_raw.name),
                    timeout=timeout
                )
            self.assertEqual(
                rt_rc, 0,
                f'Round-trip convert failed for '
                f'{image_id}: {rt_stderr}'
            )

            # Convert original to raw with qemu-img
            q_stdout, q_stderr, q_rc = \
                self.run_qemu_img_convert(
                    image.path, Path(qemu_raw.name),
                    timeout=timeout
                )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert failed: {q_stderr}'
            )

            # Compare round-tripped raw vs qemu-img raw
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(rt_raw.name),
                Path(qemu_raw.name),
                timeout=timeout
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Round-trip mismatch for {image_id}: '
                f'{cmp_out}'
            )

    def test_raw_to_streamoptimized_vmdk(self):
        """Round-trip: raw -> streamOptimized vmdk -> raw."""
        self._test_to_vmdk_compressed_roundtrip(
            'raw-mbr-partitioned'
        )

    def test_qcow2_to_streamoptimized_vmdk(self):
        """Round-trip: qcow2 -> streamOptimized vmdk -> raw."""
        self._test_to_vmdk_compressed_roundtrip(
            'cirros-qcow2'
        )

    def test_vmdk_to_streamoptimized_vmdk(self):
        """Round-trip: vmdk -> streamOptimized vmdk -> raw."""
        self._test_to_vmdk_compressed_roundtrip('plaso-vmdk')


class TestConvertVmdkToQcow2Roundtrip(InstarTestBase):
    """Test VMDK -> QCOW2 -> raw roundtrip conversions.

    Converts VMDK images to QCOW2 with instar, then back to raw,
    and cross-validates against qemu-img.
    """

    def _test_vmdk_to_qcow2_roundtrip(self, image_id):
        """Convert VMDK to QCOW2, then to raw, compare."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        self.skip_if_hash_mismatch(image)

        with ScratchFile(
                suffix='.qcow2') as qcow2_out, \
                ScratchFile(
                suffix='.raw') as rt_raw, \
                ScratchFile(
                suffix='.raw') as qemu_raw:
            # Convert VMDK to QCOW2
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(qcow2_out.name),
                output_format='qcow2',
                timeout=120
            )
            self.assertEqual(
                rc, 0,
                f'instar convert vmdk->qcow2 failed for '
                f'{image_id}: {stderr}'
            )

            # Round-trip: QCOW2 -> raw
            rt_stdout, rt_stderr, rt_rc = \
                self.run_instar_convert(
                    Path(qcow2_out.name),
                    Path(rt_raw.name),
                    timeout=120
                )
            self.assertEqual(
                rt_rc, 0,
                f'Round-trip qcow2->raw failed for '
                f'{image_id}: {rt_stderr}'
            )

            # Convert original to raw with qemu-img
            q_stdout, q_stderr, q_rc = \
                self.run_qemu_img_convert(
                    image.path, Path(qemu_raw.name),
                    timeout=120
                )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert failed: {q_stderr}'
            )

            # Compare round-tripped raw vs qemu-img raw
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(rt_raw.name),
                Path(qemu_raw.name),
                timeout=120
            )
            self.assertEqual(
                cmp_rc, 0,
                f'VMDK->QCOW2->raw mismatch for '
                f'{image_id}: {cmp_out}'
            )

    def test_plaso_vmdk_to_qcow2(self):
        """Round-trip: monolithicSparse vmdk -> qcow2 -> raw."""
        self._test_vmdk_to_qcow2_roundtrip('plaso-vmdk')

    def test_streamoptimized_vmdk_to_qcow2(self):
        """Round-trip: streamOptimized vmdk -> qcow2 -> raw."""
        self._test_vmdk_to_qcow2_roundtrip(
            'vmdk-streamoptimized'
        )

    def test_vmdk_multi_partition_to_qcow2(self):
        """Round-trip: multi-partition vmdk -> qcow2 -> raw."""
        self._test_vmdk_to_qcow2_roundtrip(
            'vmdk-multi-partition'
        )


class TestConvertVmdkCheckOutput(InstarTestBase):
    """Test that instar-produced VMDK output passes check.

    Converts images to VMDK, then runs instar check to verify
    structural integrity of our own output.
    """

    def _test_vmdk_output_check(
        self, image_id, compress=False
    ):
        """Convert to VMDK, then check the output."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        self.skip_if_hash_mismatch(image)

        with ScratchFile(
                suffix='.vmdk') as vmdk_out:
            # Convert to VMDK
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(vmdk_out.name),
                output_format='vmdk',
                compress=compress,
                timeout=120
            )
            self.assertEqual(
                rc, 0,
                f'instar convert to vmdk failed for '
                f'{image_id}: {stderr}'
            )

            # Check the output VMDK
            chk_stdout, chk_stderr, chk_rc = \
                self.run_instar_check(
                    Path(vmdk_out.name),
                    output_format='json'
                )
            result = json.loads(chk_stdout)

            self.assertEqual(
                result.get('format', '').lower(), 'vmdk',
                'Output should be detected as vmdk'
            )
            self.assertEqual(
                result.get('check-errors', -1), 0,
                f'instar VMDK output should have 0 errors: '
                f'{chk_stdout}'
            )

    def test_check_monolithic_sparse_output(self):
        """Check instar monolithicSparse VMDK output."""
        self._test_vmdk_output_check(
            'raw-mbr-partitioned'
        )

    def test_check_streamoptimized_output(self):
        """Check instar streamOptimized VMDK output."""
        self._test_vmdk_output_check(
            'raw-mbr-partitioned', compress=True
        )

    def test_check_qcow2_to_vmdk_output(self):
        """Check instar VMDK output from QCOW2 input."""
        self._test_vmdk_output_check('cirros-qcow2')

    def test_check_vmdk_to_vmdk_output(self):
        """Check instar VMDK output from VMDK input."""
        self._test_vmdk_output_check('plaso-vmdk')


class TestConvertVhdxToRaw(InstarTestBase):
    """Test VHDX to raw conversion.

    Converts VHDX images to raw and cross-validates against
    qemu-img convert output.
    """

    VHDX_IDS = [
        'qemu-vhdx',
        'vhdx-disk2vhd',
    ]

    def _get_vhdx_info(self, image_path):
        """Get virtual_size via qemu-img info."""
        result = subprocess.run(
            [
                'qemu-img', 'info', '--output=json',
                str(image_path),
            ],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode != 0:
            return None
        info = json.loads(result.stdout)
        return info.get('virtual-size')

    def _timeout_for_vsize(self, vsize):
        """Compute timeout based on virtual size."""
        if not vsize:
            return 120
        gib = vsize / (1024 ** 3)
        return max(120, int(120 + gib * 15))

    def _test_vhdx_convert(self, image_id):
        """Convert a VHDX image to raw and cross-validate."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        self.skip_if_hash_mismatch(image)

        vsize = self._get_vhdx_info(image.path)
        timeout = self._timeout_for_vsize(vsize)

        with ScratchFile(suffix='.raw') \
                as instar_raw, \
                ScratchFile(suffix='.raw') \
                as qemu_raw:
            # Convert with instar
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(instar_raw.name),
                timeout=timeout
            )
            self.assertEqual(
                rc, 0,
                f'instar convert failed for {image_id}: '
                f'{stderr}'
            )

            # Convert with qemu-img
            q_stdout, q_stderr, q_rc = \
                self.run_qemu_img_convert(
                    image.path, Path(qemu_raw.name),
                    timeout=timeout
                )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert failed for '
                f'{image_id}: {q_stderr}'
            )

            # Compare outputs. The compare reads both raw outputs, so it
            # performs roughly twice the sequential I/O of a single convert;
            # under parallel-worker disk contention the per-convert budget is
            # too tight for the largest images. Give it double the headroom.
            cmp_out, cmp_err, cmp_rc = self.run_instar_compare(
                Path(instar_raw.name),
                Path(qemu_raw.name),
                timeout=timeout * 2
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Convert output for {image_id} differs '
                f'from qemu-img (rc={cmp_rc}): {cmp_out or cmp_err}'
            )

    def test_convert_qemu_vhdx(self):
        """Convert QEMU iotest VHDX to raw."""
        self._test_vhdx_convert('qemu-vhdx')

    def test_convert_vhdx_disk2vhd(self):
        """Convert Disk2VHD VHDX to raw."""
        self._test_vhdx_convert('vhdx-disk2vhd')


class TestConvertVhdxCompare(InstarTestBase):
    """Test comparing VHDX images against raw equivalents.

    Uses instar compare to verify VHDX virtual content matches
    the qemu-img-converted raw baseline.
    """

    def _compare_vhdx_vs_raw(self, image_id):
        """Compare VHDX against its qemu-img-converted raw."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        self.skip_if_hash_mismatch(image)

        with ScratchFile(suffix='.raw') \
                as qemu_raw:
            # Convert with qemu-img as baseline
            q_stdout, q_stderr, q_rc = \
                self.run_qemu_img_convert(
                    image.path, Path(qemu_raw.name),
                    timeout=120
                )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert failed for '
                f'{image_id}: {q_stderr}'
            )

            # Compare VHDX directly against raw
            cmp_out, _, cmp_rc = self.run_instar_compare(
                image.path, Path(qemu_raw.name),
                timeout=120
            )
            self.assertEqual(
                cmp_rc, 0,
                f'VHDX {image_id} content '
                f'differs from raw: {cmp_out}'
            )

    def test_compare_qemu_vhdx_vs_raw(self):
        """Compare QEMU iotest VHDX against raw."""
        self._compare_vhdx_vs_raw('qemu-vhdx')

    def test_compare_vhdx_disk2vhd_vs_raw(self):
        """Compare Disk2VHD VHDX against raw."""
        self._compare_vhdx_vs_raw('vhdx-disk2vhd')


class TestConvertToVhdx(InstarTestBase):
    """Test converting images to VHDX output.

    Converts images to VHDX with instar, then verifies the output
    by converting back to raw and comparing against qemu-img.
    """

    def _test_to_vhdx_roundtrip(self, image_id):
        """Convert image to VHDX, then back to raw, compare."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        self.skip_if_hash_mismatch(image)

        with ScratchFile(
                suffix='.vhdx') as vhdx_out, \
                ScratchFile(
                suffix='.raw') as rt_raw, \
                ScratchFile(
                suffix='.raw') as qemu_raw:
            # Convert to VHDX with instar
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(vhdx_out.name),
                output_format='vhdx',
                timeout=120
            )
            self.assertEqual(
                rc, 0,
                f'instar convert to vhdx failed for '
                f'{image_id}: {stderr}'
            )

            # Verify qemu-img can read the VHDX
            result = subprocess.run(
                [
                    'qemu-img', 'info', '--output=json',
                    vhdx_out.name,
                ],
                capture_output=True, text=True,
                timeout=30
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img info failed on instar VHDX: '
                f'{result.stderr}'
            )
            info = json.loads(result.stdout)
            self.assertEqual(
                info.get('format'), 'vhdx',
                f'Output is not VHDX format: '
                f'{info.get("format")}'
            )

            # Round-trip: convert VHDX back to raw
            rt_stdout, rt_stderr, rt_rc = \
                self.run_instar_convert(
                    Path(vhdx_out.name),
                    Path(rt_raw.name),
                    timeout=120
                )
            self.assertEqual(
                rt_rc, 0,
                f'Round-trip convert failed for '
                f'{image_id}: {rt_stderr}'
            )

            # Convert original to raw with qemu-img
            q_stdout, q_stderr, q_rc = \
                self.run_qemu_img_convert(
                    image.path, Path(qemu_raw.name),
                    timeout=120
                )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert failed: {q_stderr}'
            )

            # Compare round-tripped raw vs qemu-img raw
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(rt_raw.name),
                Path(qemu_raw.name),
                timeout=120
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Round-trip mismatch for {image_id}: '
                f'{cmp_out}'
            )

    def test_raw_to_vhdx_roundtrip(self):
        """Round-trip: raw -> vhdx -> raw."""
        self._test_to_vhdx_roundtrip('raw-mbr-partitioned')

    def test_qcow2_to_vhdx_roundtrip(self):
        """Round-trip: qcow2 -> vhdx -> raw."""
        self._test_to_vhdx_roundtrip('cirros-qcow2')

    def test_vhdx_to_vhdx_roundtrip(self):
        """Round-trip: vhdx -> vhdx -> raw."""
        self._test_to_vhdx_roundtrip('qemu-vhdx')


class TestConvertVhdxFixed(InstarTestBase):
    """`convert -O vhdx --subformat fixed` writes qemu's fixed layout.

    instar's fixed convert is qemu-img's `-o
    subformat=fixed,block_state_zero=off`: every payload BAT entry
    FULLY_PRESENT at its own fixed offset, each non-zero block written in
    place, zero blocks left as holes. Each case converts the same source
    with instar and with a live qemu-img and requires their VHDX structure
    to be identical field for field (through `helpers.vhdx_structure`,
    never `qemu-img info`), `qemu-img compare` to call them identical, and
    both `instar check` and `qemu-img check` to exit 0.

    Sources are built here rather than taken from the manifest so the
    block layout is known: at a 1 MiB block size a few blocks past the
    first carry data and the rest are holes, which makes a payload written
    anywhere but its own fixed slot visible to `qemu-img compare`. Every
    image is sparse; none allocates a data region.
    """

    BLOCK_SIZE = 1024 * 1024
    IMAGE_SIZE = 16 * 1024 * 1024
    # Block indices (at BLOCK_SIZE) that carry data. The first is not 0, so
    # a packed writer that drops the holes before it lands this block at
    # the wrong offset.
    DATA_BLOCKS = (1, 5, 15)

    def _build_raw_source(self, path):
        """Write a raw image with DATA_BLOCKS non-zero and the rest holes."""
        data = bytearray(self.IMAGE_SIZE)
        for block in self.DATA_BLOCKS:
            start = block * self.BLOCK_SIZE
            data[start:start + self.BLOCK_SIZE] = bytes(
                (block * 7 + i) % 256 for i in range(self.BLOCK_SIZE))
        with open(path, 'wb') as f:
            f.write(data)

    def _qemu_fixed_convert(self, src, src_format, out, block_size=-1):
        """`qemu-img convert -O vhdx -o subformat=fixed,block_state_zero=off` of src.

        `block_size` is BLOCK_SIZE by default; `None` leaves the option off so qemu-img picks
        its size-scaled default.
        """
        bs = self.BLOCK_SIZE if block_size == -1 else block_size
        options = 'subformat=fixed,block_state_zero=off'
        if bs is not None:
            options += f',block_size={bs}'
        r = subprocess.run(
            ['qemu-img', 'convert', '-f', src_format, '-O', 'vhdx', '-o', options,
             str(src), str(out)],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(0, r.returncode, f'qemu-img fixed convert: {r.stdout}{r.stderr}')

    def _assert_matches_qemu(self, src, src_format, label, block_size=-1):
        bs = self.BLOCK_SIZE if block_size == -1 else block_size
        with tempfile.TemporaryDirectory() as td:
            ours = Path(td) / 'instar.vhdx'
            theirs = Path(td) / 'qemu.vhdx'
            _, stderr, rc = self.run_instar_convert(
                Path(src), ours, output_format='vhdx', subformat='fixed',
                block_size=bs, timeout=120)
            self.assertEqual(0, rc, f'{label}: instar fixed convert: {stderr}')
            self._qemu_fixed_convert(src, src_format, theirs, bs)

            differences = vhdx_structure.structural_diff(
                vhdx_structure.parse_vhdx(ours), vhdx_structure.parse_vhdx(theirs))
            self.assertEqual([], differences,
                             f'{label}: instar != qemu-img:\n' + '\n'.join(differences))

            cmp = subprocess.run(
                ['qemu-img', 'compare', '-f', 'vhdx', '-F', 'vhdx', str(ours), str(theirs)],
                capture_output=True, text=True, timeout=120)
            self.assertEqual(0, cmp.returncode, f'{label}: qemu-img compare: {cmp.stdout}{cmp.stderr}')
            self.assertIn('Images are identical', cmp.stdout)

            _, chk_stderr, chk_rc = self.run_instar_check(ours, timeout=120)
            self.assertEqual(0, chk_rc, f'{label}: instar check: {chk_stderr}')

            qchk = subprocess.run(
                ['qemu-img', 'check', '-f', 'vhdx', str(ours)],
                capture_output=True, text=True, timeout=120)
            self.assertEqual(0, qchk.returncode, f'{label}: qemu-img check: {qchk.stdout}{qchk.stderr}')

    def test_raw_source_matches_qemu(self):
        """A raw source's fixed convert equals qemu-img's, and both tools check it clean."""
        self._require_qemu_img()
        self.skip_unless_qemu_supports('vhdx')
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'src.raw'
            self._build_raw_source(src)
            self._assert_matches_qemu(src, 'raw', 'raw source')

    def test_qcow2_source_matches_qemu(self):
        """A qcow2 source's fixed convert equals qemu-img's, and both tools check it clean."""
        self._require_qemu_img()
        self.skip_unless_qemu_supports('vhdx')
        with tempfile.TemporaryDirectory() as td:
            raw = Path(td) / 'src.raw'
            self._build_raw_source(raw)
            qcow2 = Path(td) / 'src.qcow2'
            r = subprocess.run(
                ['qemu-img', 'convert', '-f', 'raw', '-O', 'qcow2', str(raw), str(qcow2)],
                capture_output=True, text=True, timeout=120)
            self.assertEqual(0, r.returncode, f'build qcow2 source: {r.stderr}')
            self._assert_matches_qemu(qcow2, 'qcow2', 'qcow2 source')

    def test_default_block_size_matches_qemu(self):
        """With no --block-size, a fixed convert uses qemu's size-scaled default block and matches it.

        The other cases all pin a 1 MiB block. Omitting --block-size takes qemu's default for the
        size (8 MiB for this 16 MiB source, a different chunk ratio), so this proves the default-block
        layout end to end rather than only through the host capacity math.
        """
        self._require_qemu_img()
        self.skip_unless_qemu_supports('vhdx')
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'src.raw'
            self._build_raw_source(src)
            self._assert_matches_qemu(src, 'raw', 'raw source, default block size', block_size=None)

    def _build_partial_last_block_raw(self, path):
        """Write a sparse raw image whose virtual size is not a block multiple and whose last block holds data.

        41944576 bytes is five whole 8 MiB blocks (qemu's default for the size) plus 1536 bytes, and all of the
        data is in those 1536 bytes.
        """
        tail = 1536
        size = 5 * 8 * 1024 * 1024 + tail
        with open(path, 'wb') as f:
            f.truncate(size)
            f.seek(size - tail)
            f.write(bytes((i % 250) + 1 for i in range(tail)))

    def test_partial_last_block_holding_data_matches_qemu(self):
        """A fixed convert of a source with data only in a partial last block equals qemu-img's (#879).

        The virtual size is not a multiple of the block size, so the last payload block is cut short by the
        end of the image, and it is the only block with data. The fixed file ends inside that block, so the
        last write has to stop at the file's end.
        """
        self._require_qemu_img()
        self.skip_unless_qemu_supports('vhdx')
        for source_format in ('raw', 'qcow2'):
            with self.subTest(source=source_format), tempfile.TemporaryDirectory() as td:
                raw = Path(td) / 'src.raw'
                self._build_partial_last_block_raw(raw)
                src = raw
                if source_format == 'qcow2':
                    src = Path(td) / 'src.qcow2'
                    r = subprocess.run(
                        ['qemu-img', 'convert', '-f', 'raw', '-O', 'qcow2', str(raw), str(src)],
                        capture_output=True, text=True, timeout=120)
                    self.assertEqual(0, r.returncode, f'build qcow2 source: {r.stderr}')
                self._assert_matches_qemu(src, source_format, f'{source_format} source, partial last block',
                                          block_size=None)

    def test_fixed_is_refused_on_non_vhdx_targets(self):
        """`--subformat fixed` is vhdx-only: a raw, qcow2 or vpc target refuses it, and names why."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'src.raw'
            self._build_raw_source(src)
            for fmt in ('raw', 'qcow2', 'vpc'):
                with self.subTest(target=fmt):
                    _, stderr, rc = self.run_instar_convert(
                        src, Path(td) / f'out.{fmt}', output_format=fmt, subformat='fixed')
                    self.assertEqual(1, rc, stderr)
                    self.assertIn(
                        '--subformat is only supported with VMDK (-O vmdk) or VHDX (-O vhdx) output',
                        stderr)

    def test_unknown_subformat_is_refused(self):
        """A `--subformat` value neither target knows is refused and leaves no image."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'src.raw'
            self._build_raw_source(src)
            out = Path(td) / 'out.vhdx'
            _, stderr, rc = self.run_instar_convert(
                src, out, output_format='vhdx', subformat='bogus')
            self.assertEqual(1, rc, stderr)
            self.assertFalse(out.exists(), 'a refused convert left an image behind')


# How instar refuses a fixed VHDX convert whose output the filesystem cannot store, up to the OS error that follows
# it. The create path carries the same wording (test_create.VHDX_FIXED_FILE_TOO_LARGE_MESSAGE) under a 'create:'
# prefix; convert sizes its output from the same vhdx::layout, so the file length it names for a given source is the
# one create names for an image of that size.
VHDX_FIXED_CONVERT_FILE_TOO_LARGE_MESSAGE = ("convert: a fixed VHDX of {size} bytes needs a {length}-byte file, "
                                             "which the filesystem holding '{path}' cannot store: ")

# Convert reads every block of its source, so its cost scales with the source's virtual size, not with the data in it
# (an all-hole source does the same read work). A 2 TiB fixed convert takes about fifteen minutes on an idle host,
# where a 2 TiB fixed *create* -- which writes only structure -- takes under a second. That full 2 TiB convert was
# verified once (about fifteen minutes; its output equalled qemu-img's and both tools checked it clean) and is
# recorded in the phase plan, rather than kept as a gate test. The permanent large case below uses 256 GiB, which
# still streams a many-slot BAT and places a data block past 128 GiB but finishes in about two minutes. Its timeout
# is a hang guard above the default, not a performance assertion.
VHDX_FIXED_LARGE_CONVERT_SIZE = 256 * 1024 * 1024 * 1024
VHDX_FIXED_LARGE_CONVERT_TIMEOUT = 600


class TestConvertVhdxFixedLarge(InstarTestBase):
    """Fixed VHDX convert at sizes the small cases do not reach, and against the filesystem.

    `TestConvertVhdxFixed` covers the small cases byte for byte. Here the output is large, awkward, or larger than the
    filesystem can hold. Convert exposes no `block_state_zero`, so there is one mode: instar's output is qemu-img's
    `-o subformat=fixed,block_state_zero=off`. Every source is a sparse qcow2 with a handful of non-zero blocks and the
    rest holes, built from a sparse raw file; no test allocates a data region, and the fixed VHDX each produces is
    sparse too.
    """

    BLOCK_SIZE = 1024 * 1024

    def _run_instar_convert(self, src, out, *extra, preexec_fn=None, timeout=QEMU_TOOL_TIMEOUT):
        """`instar convert -O vhdx <extra> src out`, run directly so a preexec_fn can set a resource limit."""
        cmd = [str(self.get_instar_binary()), 'convert', '-O', 'vhdx', *[str(a) for a in extra], str(src), str(out)]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, preexec_fn=preexec_fn)
        return r.stdout, r.stderr, r.returncode

    def _build_sparse_qcow2(self, td, virtual_size, data_blocks):
        """A sparse qcow2 of `virtual_size`, with the `data_blocks` BLOCK_SIZE blocks written and the rest holes.

        The raw is laid down with seeks and holes so nothing allocates the whole image, then converted to qcow2 by the
        host qemu-img (which only copies the data blocks), and removed. The first data block is not block 0, so a
        writer that packed the non-zero blocks instead of placing each at its own offset would land them wrong.
        """
        raw = Path(td) / 'src.raw'
        with open(raw, 'wb') as f:
            f.truncate(virtual_size)
            for block in data_blocks:
                f.seek(block * self.BLOCK_SIZE)
                f.write(bytes((block * 7 + i) % 256 for i in range(self.BLOCK_SIZE)))
        qcow2 = Path(td) / 'src.qcow2'
        self._run_tool(['qemu-img', 'convert', '-f', 'raw', '-O', 'qcow2', str(raw), str(qcow2)], td)
        raw.unlink()
        return qcow2

    def _assert_same_structure(self, ours, theirs, label):
        differences = vhdx_structure.structural_diff(vhdx_structure.parse_vhdx(ours),
                                                     vhdx_structure.parse_vhdx(theirs))
        self.assertEqual([], differences, f'{label}: instar != qemu-img:\n' + '\n'.join(differences))

    def test_large_source_matches_qemu_img(self):
        """At 256 GiB with 1 MiB blocks, instar's fixed convert equals qemu-img's, and both tools check it clean.

        256 GiB streams a BAT of many 64 KiB slots and places a data block past 128 GiB, so it exercises the
        streaming path and the in-place placement the small cases cannot, without the fifteen-minute cost of the
        full 2 TiB convert (which is O(source size); verified once and recorded in the phase plan).
        """
        self._require_qemu_img()
        self.skip_unless_qemu_supports('vhdx')
        size = VHDX_FIXED_LARGE_CONVERT_SIZE
        last_block = size // self.BLOCK_SIZE - 1
        # Block 200000 (at 1 MiB) sits past 128 GiB (131072 blocks), so the BAT and payload reach beyond the guest
        # budget; the first data block is not block 0, so a packed writer would place these at the wrong offset.
        with tempfile.TemporaryDirectory() as td:
            src = self._build_sparse_qcow2(td, size, (1, 5, 200000, last_block))
            ours = Path(td) / 'instar.vhdx'
            _, stderr, rc = self._run_instar_convert(src, ours, '--subformat', 'fixed',
                                                     '--block-size', self.BLOCK_SIZE,
                                                     timeout=VHDX_FIXED_LARGE_CONVERT_TIMEOUT)
            self.assertEqual(0, rc, f'instar fixed convert of 256 GiB: {stderr}')
            self.assertEqual(size, vhdx_structure.parse_vhdx(ours).virtual_disk_size)

            theirs = Path(td) / 'qemu.vhdx'
            options = f'subformat=fixed,block_state_zero=off,block_size={self.BLOCK_SIZE}'
            self._run_tool(['qemu-img', 'convert', '-f', 'qcow2', '-O', 'vhdx', '-o', options, str(src), str(theirs)],
                           td)
            self._assert_same_structure(ours, theirs, '256 GiB fixed convert')

            _, chk_stderr, chk_rc = self.run_instar_check(ours, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(0, chk_rc, f'instar check of 256 GiB fixed convert: {chk_stderr}')
            r = subprocess.run(['qemu-img', 'check', '-f', 'vhdx', str(ours)], capture_output=True, text=True,
                               timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(0, r.returncode, f'qemu-img check of 256 GiB fixed convert: {r.stdout}{r.stderr}')

    def test_partial_last_block_past_the_first_chunk_matches_qemu_img(self):
        """The size qemu-img creates but cannot reopen converts to qemu-img's structure, and instar checks it clean.

        Its last payload block is partial, FULLY_PRESENT and past the first chunk, so qemu's open-time BAT check demands
        a whole block the file does not hold ("VHDX partial last block past the first chunk" in
        docs/quirks/image-structure.md). `qemu-img convert` cannot finalise its own output here -- it reopens it and
        fails the same way -- so the oracle is `qemu-img create` of the same virtual size, which writes the identical
        fixed structure (block_state_zero=off, every payload entry FULLY_PRESENT, a function of size and block size
        alone). Neither `qemu-img check` nor `info` can read instar's output, so the structure is compared instead.
        """
        self._require_qemu_img()
        self.skip_unless_qemu_supports('vhdx')
        options, create_size = RUNTIME_CREATE_IMAGES[PARTIAL_PAST_FIRST_CHUNK]
        virtual_size = QEMU_CANNOT_OPEN[PARTIAL_PAST_FIRST_CHUNK]
        with tempfile.TemporaryDirectory() as td:
            src = self._build_sparse_qcow2(td, virtual_size, (1, 5, 100))
            ours = Path(td) / 'instar.vhdx'
            _, stderr, rc = self._run_instar_convert(src, ours, '--subformat', 'fixed',
                                                     '--block-size', self.BLOCK_SIZE)
            self.assertEqual(0, rc, f'instar fixed convert of {PARTIAL_PAST_FIRST_CHUNK}: {stderr}')

            theirs = Path(td) / 'qemu.vhdx'
            self._run_tool(['qemu-img', 'create', '-q', '-f', 'vhdx', '-o', options, str(theirs), create_size], td)
            self._assert_same_structure(ours, theirs, PARTIAL_PAST_FIRST_CHUNK)

            _, chk_stderr, chk_rc = self.run_instar_check(ours, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(0, chk_rc, f'instar check of {PARTIAL_PAST_FIRST_CHUNK}: {chk_stderr}')

    def test_file_too_large_for_the_filesystem_is_refused(self):
        """A 16 TiB fixed convert is refused, naming the file length the filesystem cannot store, and leaves no file.

        Only a filesystem with a file-size ceiling below the fixed file length can refuse it, ext4 among them. The
        test first asks the directory's filesystem for a sparse file of that length, and skips if it is given one (as
        on XFS). The source is a tiny sparse qcow2 of the refused virtual size.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            probe = Path(td) / 'probe'
            try:
                with open(probe, 'wb') as f:
                    f.truncate(VHDX_FIXED_TOO_LARGE_FOR_EXT4_FILE_LENGTH)
            except OSError as e:
                if e.errno != errno.EFBIG:
                    raise
            else:
                self.skipTest(f'the filesystem holding {td} stores a sparse file of '
                              f'{VHDX_FIXED_TOO_LARGE_FOR_EXT4_FILE_LENGTH} bytes, so it has no ceiling to refuse')
            finally:
                probe.unlink(missing_ok=True)

            src = Path(td) / 'src.qcow2'
            self._run_tool(['qemu-img', 'create', '-q', '-f', 'qcow2', str(src), str(VHDX_FIXED_TOO_LARGE_FOR_EXT4)],
                           td)
            out = Path(td) / 'big.vhdx'
            _, stderr, rc = self._run_instar_convert(src, out, '--subformat', 'fixed')
            self.assertEqual(1, rc, stderr)
            self.assertIn(VHDX_FIXED_CONVERT_FILE_TOO_LARGE_MESSAGE.format(
                size=VHDX_FIXED_TOO_LARGE_FOR_EXT4, length=VHDX_FIXED_TOO_LARGE_FOR_EXT4_FILE_LENGTH, path=out)
                + os.strerror(errno.EFBIG), stderr)
            self.assertFalse(out.exists(), 'a refused convert left a file behind')

    def test_file_size_limit_is_refused_like_a_filesystem_ceiling(self):
        """A process file-size limit fails the same way as a filesystem ceiling, so the refusal is seen everywhere.

        Extending a file past RLIMIT_FSIZE fails with EFBIG, as extending it past ext4's ceiling does, on any
        filesystem. The source is a 16 MiB qcow2, whose fixed convert is the `vhdx-fixed-16M` pin's length, so the
        message names qemu-img's length for that image.
        """
        def limit_file_size():
            # The signal that comes with EFBIG is ignored, so the error is seen.
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (1024 * 1024, 1024 * 1024))

        self._require_qemu_img()
        want = qemu_pins.expected('vhdx-fixed-16M')['summary']
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'src.qcow2'
            self._run_tool(['qemu-img', 'create', '-q', '-f', 'qcow2', str(src), '16M'], td)
            out = Path(td) / 'limited.vhdx'
            _, stderr, rc = self._run_instar_convert(src, out, '--subformat', 'fixed', preexec_fn=limit_file_size)
            self.assertEqual(1, rc, stderr)
            self.assertIn(VHDX_FIXED_CONVERT_FILE_TOO_LARGE_MESSAGE.format(
                size=want['virtual_disk_size'], length=want['file_length'], path=out) + os.strerror(errno.EFBIG),
                stderr)
            self.assertFalse(out.exists(), 'a refused convert left a file behind')


class TestConvertVhdxCheckOutput(InstarTestBase):
    """Test that instar-produced VHDX output passes check.

    Converts images to VHDX, then runs instar check to verify
    structural integrity of our own output.
    """

    def _test_vhdx_output_check(self, image_id):
        """Convert to VHDX, then check the output."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        self.skip_if_hash_mismatch(image)

        with ScratchFile(
                suffix='.vhdx') as vhdx_out:
            # Convert to VHDX
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(vhdx_out.name),
                output_format='vhdx',
                timeout=120
            )
            self.assertEqual(
                rc, 0,
                f'instar convert to vhdx failed for '
                f'{image_id}: {stderr}'
            )

            # Check the output VHDX
            chk_stdout, chk_stderr, chk_rc = \
                self.run_instar_check(
                    Path(vhdx_out.name),
                    output_format='json'
                )
            result = json.loads(chk_stdout)

            self.assertEqual(
                result.get('format', '').lower(),
                'vhdx',
                'Output should be detected as vhdx'
            )
            self.assertEqual(
                result.get('check-errors', -1), 0,
                f'instar VHDX output should have 0 '
                f'errors: {chk_stdout}'
            )

    def test_check_raw_to_vhdx_output(self):
        """Check instar VHDX output from raw input."""
        self._test_vhdx_output_check(
            'raw-mbr-partitioned'
        )

    def test_check_qcow2_to_vhdx_output(self):
        """Check instar VHDX output from QCOW2 input."""
        self._test_vhdx_output_check('cirros-qcow2')

    def test_check_vhdx_to_vhdx_output(self):
        """Check instar VHDX output from VHDX input."""
        self._test_vhdx_output_check('qemu-vhdx')


class TestConvertVhdxQemuStructure(InstarTestBase):
    """convert writes the VHDX region tables and metadata qemu-img's create does.

    convert builds its metadata table and its item data in two separate
    buffers, so it is checked on its own rather than trusted to agree with
    create. The comparison is with the pinned dynamic 64 MiB create
    (`vhdx-dynamic-64M-bsz-off`): every field that does not depend on the
    data written. The file length and the BAT follow the source's data, so
    they are left out.
    """

    PIN_CASE = 'vhdx-dynamic-64M-bsz-off'
    FIELDS = ('region_table_1', 'region_table_2', 'region_tables_agree', 'log_offset', 'log_length',
              'metadata_items', 'block_size', 'logical_sector_size', 'physical_sector_size', 'virtual_disk_size',
              'leave_blocks_allocated', 'has_parent', 'chunk_ratio', 'bat_capacity', 'bat_entry_count')

    def test_raw_to_vhdx_region_and_metadata_structure(self):
        want = qemu_pins.expected(self.PIN_CASE)['summary']
        with tempfile.TemporaryDirectory() as td:
            # 64 MiB of raw with three 8 MiB blocks of data, the source
            # qemu-img's convert pins are taken from.
            source = Path(td) / 'source.raw'
            qemu_pins.write_convert_source(source)
            out = Path(td) / 'out.vhdx'
            _, stderr, rc = self.run_instar_convert(source, out, output_format='vhdx', timeout=120)
            self.assertEqual(rc, 0, stderr)
            summary = vhdx_structure.summarise(vhdx_structure.parse_vhdx(out))
        self.assertEqual({field: want[field] for field in self.FIELDS},
                         {field: summary[field] for field in self.FIELDS})
        # Spelled out, since these are the fields most easily lost: qemu's
        # Required bit, item flags and physical sector size.
        for table in ('region_table_1', 'region_table_2'):
            self.assertEqual([0, 0], [entry['required'] for entry in summary[table]], table)
        self.assertEqual(4, summary['metadata_items']['file_parameters']['flags'])
        for item in ('virtual_disk_size', 'page83', 'logical_sector_size', 'physical_sector_size'):
            self.assertEqual(6, summary['metadata_items'][item]['flags'], item)
        self.assertEqual(512, summary['physical_sector_size'])


class TestConvertVhdToRaw(InstarTestBase):
    """Test VHD to raw conversion.

    Converts dynamic VHD images to raw and cross-validates
    against qemu-img convert output.
    """

    VHD_IDS = [
        'hyperv-dynamic-vhd',
        'virtualpc-vhd',
        'vhd-d2v-zerofilled',
    ]

    def _get_vhd_info(self, image_path):
        """Get virtual_size via qemu-img info."""
        result = subprocess.run(
            [
                'qemu-img', 'info', '--output=json',
                str(image_path),
            ],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode != 0:
            return None
        info = json.loads(result.stdout)
        return info.get('virtual-size')

    def _test_vhd_convert(self, image_id):
        """Convert a VHD image to raw and cross-validate."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        self.skip_if_hash_mismatch(image)

        vsize = self._get_vhd_info(image.path)

        # Convert is fast with sparse output, but compare
        # reads the full virtual range even for sparse files.
        # Timeout scales with virtual size for the compare.
        if vsize:
            gib = vsize / (1024 ** 3)
            timeout = max(120, int(120 + gib * 15))
        else:
            timeout = 120

        with ScratchFile(suffix='.raw') \
                as instar_raw, \
                ScratchFile(suffix='.raw') \
                as qemu_raw:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(instar_raw.name),
                timeout=timeout
            )
            self.assertEqual(
                rc, 0,
                f'instar convert failed for {image_id}: '
                f'{stderr}'
            )

            q_stdout, q_stderr, q_rc = \
                self.run_qemu_img_convert(
                    image.path, Path(qemu_raw.name),
                    timeout=timeout
                )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert failed for '
                f'{image_id}: {q_stderr}'
            )

            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(instar_raw.name),
                Path(qemu_raw.name),
                timeout=timeout
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Convert output for {image_id} differs '
                f'from qemu-img: {cmp_out}'
            )

    def test_convert_hyperv_dynamic_vhd(self):
        """Convert Hyper-V 2012 R2 dynamic VHD to raw."""
        self._test_vhd_convert('hyperv-dynamic-vhd')

    def test_convert_virtualpc_vhd(self):
        """Convert Virtual PC dynamic VHD to raw."""
        self._test_vhd_convert('virtualpc-vhd')

    def test_convert_vhd_d2v_zerofilled(self):
        """Convert Disk2VHD zerofilled VHD to raw."""
        self._test_vhd_convert('vhd-d2v-zerofilled')

    def test_convert_vhd_fixed(self):
        """Convert fixed VHD (disk_type=2) to raw.

        qemu-img doesn't auto-detect fixed VHD, so we validate
        the conversion output independently rather than
        cross-validating against qemu-img.
        """
        image = self.get_image('vhd-fixed')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')

        with ScratchFile(suffix='.raw') as out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(out.name), timeout=60
            )
            self.assertEqual(
                rc, 0,
                f'instar convert failed for vhd-fixed: {stderr}'
            )

            # Output should be 10 MiB (no footer)
            out_size = Path(out.name).stat().st_size
            self.assertEqual(
                out_size, 10 * 1024 * 1024,
                f'Expected 10 MiB output, got {out_size}'
            )

            # Check 0xBE pattern at 1 MiB offset
            out.seek(1024 * 1024)
            data = out.read(512)
            self.assertEqual(
                data, bytes([0xBE] * 512),
                'Expected 0xBE pattern at 1 MiB offset'
            )


class TestConvertParallelsToRaw(InstarTestBase):
    """Parallels to raw conversion parity.

    Pins Parallels as a real read format rather than a detect-only
    refusal: converting the parallels-v1 ('WithoutFreeSpace') and
    parallels-v2 ('WithouFreSpacExt') fixtures to raw with instar must be
    byte-identical to qemu-img convert.  Both magics are covered so the
    per-magic off_multiplier path is exercised; the rest of the class is
    the full safe-fixture matrix (data-v1/v2, cluster-4k, inuse,
    past-eof) plus parity through non-raw output formats.
    """

    def setUp(self):
        super().setUp()
        # This class compares instar against qemu-img for parallels; without
        # that driver the host qemu cannot act as the oracle at all.
        self.skip_unless_qemu_supports('parallels')

    def _assert_convert_parity(self, image_id):
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        with ScratchFile(suffix='.raw') \
                as instar_raw, \
                ScratchFile(suffix='.raw') \
                as qemu_raw:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(instar_raw.name), timeout=120
            )
            self.assertEqual(
                rc, 0,
                f'instar convert failed for {image_id}: {stderr}'
            )

            q_stdout, q_stderr, q_rc = self.run_qemu_img_convert(
                image.path, Path(qemu_raw.name), timeout=120
            )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert failed for {image_id}: {q_stderr}'
            )

            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(instar_raw.name),
                Path(qemu_raw.name),
                timeout=120
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Convert output for {image_id} differs from '
                f'qemu-img: {cmp_out}'
            )

    def test_convert_parallels_v1(self):
        """Convert the v1 'WithoutFreeSpace' fixture to raw (off_multiplier=1)."""
        self._assert_convert_parity('parallels-v1')

    def test_convert_parallels_v2(self):
        """Convert the v2 'WithouFreSpacExt' fixture to raw (off_multiplier=tracks)."""
        self._assert_convert_parity('parallels-v2')

    # ------------------------------------------------------------------
    # Full safe-fixture convert matrix (five more ids; v1/v2 are pinned
    # by the smoke tests above).  Each fixture pins a verified
    # Parallels read semantic and must be byte-identical to qemu-img
    # convert (using the suite's own qemu-img, so the qemu 8.1.x
    # past-EOF-open regression window is not in play):
    #   parallels-data-v2   non-contiguous / swapped BAT decode
    #   parallels-data-v1   sector-valued BAT + legacy magic (mask)
    #   parallels-inuse     opened-dirty header, readable RO
    #   parallels-bat-past-eof  past-EOF cluster zero-fill
    #   parallels-cluster-4k    4 KiB clusters, chunk-boundary pin
    # ------------------------------------------------------------------

    def test_convert_parallels_data_v2(self):
        """Convert the non-contiguous (swapped-BAT) v2 fixture to raw.

        parallels-data-v2 has two BAT entries (and their physical data
        clusters) swapped, so a correct read must decode each entry
        individually rather than assuming a monotonic layout.
        """
        self._assert_convert_parity('parallels-data-v2')

    def test_convert_parallels_data_v1(self):
        """Convert the v1-magic, sector-valued-BAT fixture to raw.

        parallels-data-v1 is the pre-swap base rewritten to the
        'WithoutFreeSpace' magic with every BAT entry multiplied by
        tracks, pinning off_multiplier == 1 and the v1 32-bit
        nb_sectors mask.
        """
        self._assert_convert_parity('parallels-data-v1')

    def test_convert_parallels_inuse(self):
        """Convert the opened-dirty fixture; output equals its clean twin.

        parallels-inuse is parallels-data-v2 with the inuse field set to
        0x746f6e59.  instar always opens read-only, so the dirty flag
        must never cause a refusal and the raw output must be identical
        to the clean twin (parallels-data-v2), which the parity check
        against qemu-img confirms.
        """
        self._assert_convert_parity('parallels-inuse')

    def test_convert_parallels_bat_past_eof(self):
        """Convert a fixture whose BAT points a cluster far past EOF.

        qemu (10.x, the suite's qemu-img) zero-fills the out-of-image
        cluster and exits 0; instar must replicate byte-for-byte.  (qemu
        8.1.x refuses this at open, a regression window that the suite's
        newer qemu-img avoids.)
        """
        self._assert_convert_parity('parallels-bat-past-eof')

    def test_convert_parallels_cluster_4k(self):
        """Convert a 4 KiB-cluster (tracks=8) fixture to raw.

        parallels-cluster-4k pins small-cluster chunk-boundary handling
        end-to-end: scattered 4 KiB clusters must decode without any
        chunk crossing a Parallels cluster boundary.
        """
        self._assert_convert_parity('parallels-cluster-4k')

    # ------------------------------------------------------------------
    # Parallels read validated through non-raw output formats.
    #
    # Convert parallels-data-v2 with instar to qcow2 / vpc, flatten the
    # instar output back to raw with qemu-img, and compare against the
    # canonical qemu-img raw conversion.  This isolates the Parallels
    # read path from output-format geometry quirks: qemu's vpc writer
    # rounds the virtual size up to CHS geometry, so the flattened raws
    # are compared on their common prefix with any tail required to be
    # zero padding.
    # ------------------------------------------------------------------

    def _test_parallels_output_format(self, fmt):
        """Convert parallels-data-v2 to ``fmt`` and validate the read path."""
        image = self.get_image('parallels-data-v2')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        with ScratchFile(suffix='.raw') as ref_raw, \
                ScratchFile(suffix=f'.{fmt}') as instar_out, \
                ScratchFile(suffix='.raw') as flat_raw:
            # Canonical raw view of the Parallels image, via qemu-img.
            q_stdout, q_stderr, q_rc = self.run_qemu_img_convert(
                image.path, Path(ref_raw.name), timeout=120
            )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert to raw failed for parallels-data-v2: '
                f'{q_stderr}'
            )

            # instar: Parallels -> fmt.
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(instar_out.name),
                output_format=fmt, timeout=120
            )
            self.assertEqual(
                rc, 0,
                f'instar convert parallels-data-v2 -> {fmt} failed: {stderr}'
            )

            # Flatten instar's structured output back to raw with qemu-img.
            result = subprocess.run(
                ['qemu-img', 'convert', '-O', 'raw',
                 instar_out.name, flat_raw.name],
                capture_output=True, text=True, timeout=120
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img flatten of instar {fmt} output failed: '
                f'{result.stderr}'
            )

            ref_bytes = Path(ref_raw.name).read_bytes()
            flat_bytes = Path(flat_raw.name).read_bytes()
            n = min(len(ref_bytes), len(flat_bytes))
            self.assert_bytes_identical(
                ref_bytes[:n], flat_bytes[:n],
                f'instar {fmt} output (flattened) differs from qemu raw '
                f'for parallels-data-v2 in the common prefix'
            )
            self.assertFalse(
                any(ref_bytes[n:]) or any(flat_bytes[n:]),
                f'non-zero tail beyond common prefix for {fmt} '
                f'(ref={len(ref_bytes)} flat={len(flat_bytes)})'
            )

    def test_convert_parallels_to_qcow2(self):
        """Convert parallels-data-v2 to qcow2 and validate the read path."""
        self._test_parallels_output_format('qcow2')

    def test_convert_parallels_to_vpc(self):
        """Convert parallels-data-v2 to vpc and validate the read path."""
        self._test_parallels_output_format('vpc')

    def test_convert_parallels_backing_chain(self):
        """Convert a qcow2 overlay backed by a Parallels image; match qemu-img.

        Builds ``overlay.qcow2`` with ``qemu-img create -b <parallels>
        -F parallels`` in the test tmpdir (the Parallels file is copied
        in first because instar only reads backing files inside the
        overlay's directory), writes a 64 KiB overlay pattern over guest
        cluster 2 -- a hole in the backing image (data lives in clusters
        1/3/5/7) -- then asserts instar and qemu-img produce identical
        raw output for the composed chain.  Pins mid-chain Parallels
        reads.  Skipped if the tested qemu refuses ``-F parallels``.
        """
        image = self.get_image('parallels-data-v2')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        if not shutil.which('qemu-io'):
            self.skipTest('qemu-io not available')

        tmpdir = tempfile.mkdtemp()
        try:
            backing = os.path.join(tmpdir, 'backing.parallels')
            overlay = os.path.join(tmpdir, 'overlay.qcow2')
            shutil.copyfile(str(image.path), backing)

            # Verify the tested qemu accepts -F parallels before relying on it.
            create = subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2',
                 '-b', 'backing.parallels', '-F', 'parallels', 'overlay.qcow2'],
                capture_output=True, text=True, timeout=60, cwd=tmpdir
            )
            if create.returncode != 0:
                self.skipTest(
                    f'qemu-img does not accept -F parallels backing format: '
                    f'{create.stderr}'
                )

            # Write a 64 KiB overlay pattern at guest 128 KiB (cluster 2),
            # a hole in the backing image, so the composed view mixes
            # overlay and backing data.
            io = subprocess.run(
                ['qemu-io', '-c', 'write -P 0xAB 131072 65536', overlay],
                capture_output=True, text=True, timeout=60
            )
            self.assertEqual(
                io.returncode, 0,
                f'qemu-io overlay write failed: {io.stderr}'
            )

            instar_raw = os.path.join(tmpdir, 'instar.raw')
            qemu_raw = os.path.join(tmpdir, 'qemu.raw')

            stdout, stderr, rc = self.run_instar_convert(
                Path(overlay), Path(instar_raw), timeout=120
            )
            self.assertEqual(
                rc, 0,
                f'instar convert of qcow2-over-parallels chain failed: '
                f'{stderr}'
            )

            q_stdout, q_stderr, q_rc = self.run_qemu_img_convert(
                Path(overlay), Path(qemu_raw), timeout=120
            )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert of qcow2-over-parallels chain failed: '
                f'{q_stderr}'
            )

            self.assert_bytes_identical(
                Path(instar_raw).read_bytes(),
                Path(qemu_raw).read_bytes(),
                'instar convert of qcow2-over-parallels chain differs from '
                'qemu-img'
            )
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


class TestConvertQcow1ToRaw(InstarTestBase):
    """Full QCOW1 ('qcow' v1) convert matrix.

    Pins the graduation of qcow1 from a misdetect-as-qcow2 refusal to a
    real read format: every safe fixture must convert byte-identically to
    qemu-img convert (the suite's own qemu-img 10.x, which zero-fills
    every truncation shape -- there is no qcow1 open-time regression
    window on any version).  Each test names the read semantic it pins:

      qcow1-data        two-level uncompressed L1/L2 lookup, scattered
                        clusters (0/5/17/100/300/511, 4 KiB clusters)
      qcow1-compressed  raw-DEFLATE clusters decode to the same content
                        as qcow1-data (and byte-identically to it)
      qcow1-backing     512-byte-cluster overlay reading through a base
      qcow1-past-eof    a data cluster redirected past EOF zero-fills
      qcow1-odd-size    header size u64 = 1048577 truncates DOWN to
                        1048576 (contrast VDI's round-UP)
      qcow1-encrypted   AES (crypt_method=1) is refused cleanly

    The qcow2/vpc output-format and backing-chain read paths are pinned
    separately below.
    """

    def setUp(self):
        super().setUp()
        # This class compares instar against qemu-img for qcow; without
        # that driver the host qemu cannot act as the oracle at all.
        self.skip_unless_qemu_supports('qcow')

    def _assert_convert_parity(self, image_id):
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        with ScratchFile(suffix='.raw') as instar_raw, \
                ScratchFile(suffix='.raw') as qemu_raw:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(instar_raw.name), timeout=120
            )
            self.assertEqual(
                rc, 0,
                f'instar convert failed for {image_id}: {stderr}'
            )

            q_stdout, q_stderr, q_rc = self.run_qemu_img_convert(
                image.path, Path(qemu_raw.name), timeout=120
            )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert failed for {image_id}: {q_stderr}'
            )

            self.assert_bytes_identical(
                Path(instar_raw.name).read_bytes(),
                Path(qemu_raw.name).read_bytes(),
                f'convert output for {image_id} differs from qemu-img'
            )

    def test_convert_qcow1_data(self):
        """Convert qcow1-data to raw (two-level uncompressed L1/L2 lookup)."""
        self._assert_convert_parity('qcow1-data')

    def test_convert_qcow1_compressed(self):
        """Convert qcow1-compressed to raw (raw-DEFLATE clusters)."""
        self._assert_convert_parity('qcow1-compressed')

    def test_convert_qcow1_backing_base(self):
        """Convert the standalone qcow1-backing-base to raw."""
        self._assert_convert_parity('qcow1-backing-base')

    def test_convert_qcow1_backing(self):
        """Convert the 512-byte-cluster overlay reading through its base.

        The base (qcow1-backing-base.qcow) lives in the same directory as
        the overlay in the testdata tree, so the relative backing name
        resolves inside the overlay's directory (the backing-path
        allowlist restriction) without any staging.
        """
        self._assert_convert_parity('qcow1-backing')

    def test_convert_qcow1_past_eof(self):
        """Convert qcow1-past-eof: the past-EOF cluster zero-fills.

        qemu zero-fills the out-of-image cluster (guest cluster 300) on
        every version and exits 0; instar must match byte-for-byte.
        """
        self._assert_convert_parity('qcow1-past-eof')

    def test_convert_qcow1_odd_size(self):
        """Convert qcow1-odd-size: header size 1048577 truncates DOWN.

        qemu computes total_sectors = size / 512 and produces
        total_sectors * 512 = 1048576 bytes of output -- a truncate-DOWN
        (contrast VDI's round-UP of an odd disk_size).  The byte-parity
        check against qemu-img pins the 1048576-byte output.
        """
        image = self.get_image('qcow1-odd-size')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        with ScratchFile(suffix='.raw') as instar_raw, \
                ScratchFile(suffix='.raw') as qemu_raw:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(instar_raw.name), timeout=120
            )
            self.assertEqual(
                rc, 0, f'instar convert failed for qcow1-odd-size: {stderr}')

            instar_bytes = Path(instar_raw.name).read_bytes()
            self.assertEqual(
                len(instar_bytes), 1048576,
                f'qcow1-odd-size should truncate DOWN to 1048576 bytes, '
                f'got {len(instar_bytes)}')

            self.run_qemu_img_convert(
                image.path, Path(qemu_raw.name), timeout=120)
            self.assert_bytes_identical(
                instar_bytes, Path(qemu_raw.name).read_bytes(),
                'qcow1-odd-size convert output differs from qemu-img')

    def test_convert_qcow1_compressed_matches_data(self):
        """qcow1-compressed converts byte-identically to qcow1-data's output.

        The compressed fixture is a `convert -c` twin of qcow1-data with
        the same raw content; the raw-DEFLATE decode must reproduce the
        uncompressed image's bytes exactly (the compressed-decode
        equivalence pin, complementing the compare-identical test).
        """
        data = self.get_image('qcow1-data')
        comp = self.get_image('qcow1-compressed')
        for img in (data, comp):
            if not img.path.exists():
                self.skipTest(f'Image not found: {img.path}')
            self.skip_if_hash_mismatch(img)

        with ScratchFile(suffix='.raw') as data_raw, \
                ScratchFile(suffix='.raw') as comp_raw:
            _, d_err, d_rc = self.run_instar_convert(
                data.path, Path(data_raw.name), timeout=120)
            self.assertEqual(d_rc, 0, f'convert qcow1-data failed: {d_err}')
            _, c_err, c_rc = self.run_instar_convert(
                comp.path, Path(comp_raw.name), timeout=120)
            self.assertEqual(
                c_rc, 0, f'convert qcow1-compressed failed: {c_err}')

            self.assert_bytes_identical(
                Path(comp_raw.name).read_bytes(),
                Path(data_raw.name).read_bytes(),
                'qcow1-compressed convert output differs from qcow1-data')

    def test_convert_qcow1_encrypted_refused(self):
        """convert of an AES qcow1 (crypt_method=1) refuses cleanly.

        Keyless qemu likewise refuses to read encrypted data, so this is
        behavioural parity; instar surfaces "convert operation failed"
        with a non-zero exit and no hang.
        """
        image = self.get_image('qcow1-encrypted')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        with ScratchFile(suffix='.raw') as out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(out.name), timeout=60)
            self.assertNotEqual(
                rc, 0,
                f'convert of encrypted qcow1 should refuse: '
                f'{stdout!r} {stderr!r}')
            self.assertIn(
                'convert operation failed', stdout + stderr,
                f'unexpected refusal message: {stdout!r} {stderr!r}')

    # ------------------------------------------------------------------
    # qcow1 read validated through non-raw output formats.
    #
    # Convert qcow1-data with instar to qcow2 / vpc, flatten the instar
    # output back to raw with qemu-img, and compare against the canonical
    # qemu-img raw view.  This isolates the qcow1 read path from output
    # geometry quirks: qemu's vpc writer rounds up to CHS geometry, so the
    # flattened raws are compared on their common prefix with any tail
    # required to be zero padding.
    # ------------------------------------------------------------------

    def _test_qcow1_output_format(self, fmt):
        image = self.get_image('qcow1-data')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        with ScratchFile(suffix='.raw') as ref_raw, \
                ScratchFile(suffix=f'.{fmt}') as instar_out, \
                ScratchFile(suffix='.raw') as flat_raw:
            _, q_stderr, q_rc = self.run_qemu_img_convert(
                image.path, Path(ref_raw.name), timeout=120)
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert to raw failed for qcow1-data: {q_stderr}')

            _, stderr, rc = self.run_instar_convert(
                image.path, Path(instar_out.name),
                output_format=fmt, timeout=120)
            self.assertEqual(
                rc, 0, f'instar convert qcow1-data -> {fmt} failed: {stderr}')

            result = subprocess.run(
                ['qemu-img', 'convert', '-O', 'raw',
                 instar_out.name, flat_raw.name],
                capture_output=True, text=True, timeout=120)
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img flatten of instar {fmt} output failed: '
                f'{result.stderr}')

            ref_bytes = Path(ref_raw.name).read_bytes()
            flat_bytes = Path(flat_raw.name).read_bytes()
            n = min(len(ref_bytes), len(flat_bytes))
            self.assert_bytes_identical(
                ref_bytes[:n], flat_bytes[:n],
                f'instar {fmt} output (flattened) differs from qemu raw '
                f'for qcow1-data in the common prefix')
            self.assertFalse(
                any(ref_bytes[n:]) or any(flat_bytes[n:]),
                f'non-zero tail beyond common prefix for {fmt} '
                f'(ref={len(ref_bytes)} flat={len(flat_bytes)})')

    def test_convert_qcow1_to_qcow2(self):
        """Convert qcow1-data to qcow2 and validate the read path."""
        self._test_qcow1_output_format('qcow2')

    def test_convert_qcow1_to_vpc(self):
        """Convert qcow1-data to vpc and validate the read path."""
        self._test_qcow1_output_format('vpc')

    def test_convert_qcow2_over_qcow1_backing_chain(self):
        """Convert a qcow2 overlay backed by a qcow1 image; match qemu-img.

        Builds ``overlay.qcow2`` with ``qemu-img create -b <qcow1> -F
        qcow`` in the test tmpdir (the qcow1 fixture is copied in first
        because instar only reads backing files inside the overlay's
        directory), writes a 64 KiB overlay pattern into a backing hole,
        then asserts instar and qemu-img produce identical raw output for
        the composed cross-format chain.  Pins mid-chain qcow1 reads
        (qcow1 is the first non-qcow2 backing format).  Skipped if the
        tested qemu refuses ``-F qcow``.
        """
        image = self.get_image('qcow1-data')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        self.skip_if_hash_mismatch(image)
        if not shutil.which('qemu-io'):
            self.skipTest('qemu-io not available')

        tmpdir = tempfile.mkdtemp()
        try:
            backing = os.path.join(tmpdir, 'backing.qcow')
            overlay = os.path.join(tmpdir, 'overlay.qcow2')
            shutil.copyfile(str(image.path), backing)

            create = subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2',
                 '-b', 'backing.qcow', '-F', 'qcow', 'overlay.qcow2'],
                capture_output=True, text=True, timeout=60, cwd=tmpdir)
            if create.returncode != 0:
                self.skipTest(
                    f'qemu-img does not accept -F qcow backing format: '
                    f'{create.stderr}')

            # Guest clusters 1/2/3/4 (offset 4096..) are holes in
            # qcow1-data (data lives at 0/5/17/...); write the overlay at
            # 128 KiB so the composed view mixes overlay and backing data.
            io = subprocess.run(
                ['qemu-io', '-c', 'write -P 0xEE 131072 65536', overlay],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(
                io.returncode, 0, f'qemu-io overlay write failed: {io.stderr}')

            instar_raw = os.path.join(tmpdir, 'instar.raw')
            qemu_raw = os.path.join(tmpdir, 'qemu.raw')

            _, stderr, rc = self.run_instar_convert(
                Path(overlay), Path(instar_raw), timeout=120)
            self.assertEqual(
                rc, 0,
                f'instar convert of qcow2-over-qcow1 chain failed: {stderr}')

            _, q_stderr, q_rc = self.run_qemu_img_convert(
                Path(overlay), Path(qemu_raw), timeout=120)
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert of qcow2-over-qcow1 chain failed: '
                f'{q_stderr}')

            self.assert_bytes_identical(
                Path(instar_raw).read_bytes(),
                Path(qemu_raw).read_bytes(),
                'instar convert of qcow2-over-qcow1 chain differs from '
                'qemu-img')
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_convert_qcow1_over_raw_backing_chain(self):
        """Convert a qcow1 overlay backed by a raw base; match qemu-img.

        Empirically verified that qemu accepts ``qemu-img create -f qcow
        -b <raw> -F raw``.  Builds a raw base with data at offset 0 and a
        qcow1 overlay masking a different offset in the test tmpdir, then
        asserts instar and qemu-img produce identical raw output for the
        composed chain.  Skipped if the tested qemu refuses the qcow
        overlay creation.
        """
        if not shutil.which('qemu-io'):
            self.skipTest('qemu-io not available')

        tmpdir = tempfile.mkdtemp()
        try:
            base = os.path.join(tmpdir, 'base.raw')
            overlay = os.path.join(tmpdir, 'overlay.qcow')

            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw', base, '1M'],
                capture_output=True, check=True, timeout=60)
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c', 'write -P 0xBB 0 4096', base],
                capture_output=True, check=True, timeout=60)

            create = subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow',
                 '-b', 'base.raw', '-F', 'raw', 'overlay.qcow'],
                capture_output=True, text=True, timeout=60, cwd=tmpdir)
            if create.returncode != 0:
                self.skipTest(
                    f'qemu-img does not support a qcow overlay over raw: '
                    f'{create.stderr}')

            io = subprocess.run(
                ['qemu-io', '-f', 'qcow', '-c', 'write -P 0xAA 65536 4096',
                 overlay],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(
                io.returncode, 0, f'qemu-io overlay write failed: {io.stderr}')

            instar_raw = os.path.join(tmpdir, 'instar.raw')
            qemu_raw = os.path.join(tmpdir, 'qemu.raw')

            _, stderr, rc = self.run_instar_convert(
                Path(overlay), Path(instar_raw), timeout=120)
            self.assertEqual(
                rc, 0,
                f'instar convert of qcow-over-raw chain failed: {stderr}')

            _, q_stderr, q_rc = self.run_qemu_img_convert(
                Path(overlay), Path(qemu_raw), timeout=120)
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert of qcow-over-raw chain failed: {q_stderr}')

            self.assert_bytes_identical(
                Path(instar_raw).read_bytes(),
                Path(qemu_raw).read_bytes(),
                'instar convert of qcow-over-raw chain differs from qemu-img')
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


class TestConvertVdiToRaw(InstarTestBase):
    """VDI to raw conversion parity.

    Pins VDI as a real read format rather than a detect-only refusal:
    converting the aligned vdi-simple fixture to raw with instar must be
    byte-identical to qemu-img convert.  The rest of the class is the
    full safe-fixture matrix (data/static/odd-size/past-eof) plus parity
    through non-raw output formats.
    """

    def test_convert_vdi_simple(self):
        """Convert the empty dynamic vdi-simple fixture to raw."""
        image = self.get_image('vdi-simple')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        with ScratchFile(suffix='.raw') \
                as instar_raw, \
                ScratchFile(suffix='.raw') \
                as qemu_raw:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(instar_raw.name), timeout=120
            )
            self.assertEqual(
                rc, 0,
                f'instar convert failed for vdi-simple: {stderr}'
            )

            q_stdout, q_stderr, q_rc = self.run_qemu_img_convert(
                image.path, Path(qemu_raw.name), timeout=120
            )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert failed for vdi-simple: {q_stderr}'
            )

            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(instar_raw.name),
                Path(qemu_raw.name),
                timeout=120
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Convert output for vdi-simple differs from '
                f'qemu-img: {cmp_out}'
            )

    # ------------------------------------------------------------------
    # Full safe-fixture convert matrix.
    #
    # vdi-data-dynamic pins the non-identity block map plus a
    # discarded-block zero-fill; vdi-static-data pins the static
    # (identity-map) path; vdi-odd-size pins the disk_size round-up to
    # 512 (qemu vdi_open parity); vdi-bmap-past-eof pins the past-EOF
    # zero-fill rule.  All must be byte-identical to qemu-img convert.
    # ------------------------------------------------------------------

    def _test_vdi_convert(self, image_id):
        """Convert a VDI image to raw and cross-validate against qemu-img."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        with ScratchFile(suffix='.raw') \
                as instar_raw, \
                ScratchFile(suffix='.raw') \
                as qemu_raw:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(instar_raw.name), timeout=120
            )
            self.assertEqual(
                rc, 0,
                f'instar convert failed for {image_id}: {stderr}'
            )

            q_stdout, q_stderr, q_rc = self.run_qemu_img_convert(
                image.path, Path(qemu_raw.name), timeout=120
            )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert failed for {image_id}: {q_stderr}'
            )

            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(instar_raw.name),
                Path(qemu_raw.name),
                timeout=120
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Convert output for {image_id} differs from '
                f'qemu-img: {cmp_out}'
            )

    def test_convert_vdi_data_dynamic(self):
        """Convert dynamic VDI with a non-identity block map to raw.

        Pins the discarded-block (0xfffffffe) zero-fill: one allocated
        entry is patched to the discarded sentinel and must read back as
        zeros exactly like a hole.
        """
        self._test_vdi_convert('vdi-data-dynamic')

    def test_convert_vdi_static_data(self):
        """Convert a static (identity-map) VDI to raw."""
        self._test_vdi_convert('vdi-static-data')

    def test_convert_vdi_odd_size(self):
        """Convert a VDI whose disk_size is not a 512 multiple.

        qemu rounds disk_size up to the next 512 boundary at open; the
        rounded virtual size drives the read, so the raw output length
        must match qemu-img byte-for-byte.
        """
        self._test_vdi_convert('vdi-odd-size')

    def test_convert_vdi_bmap_past_eof(self):
        """Convert a VDI with a block-map entry pointing past EOF.

        qemu never validates the file length and zero-fills reads past
        EOF; instar must replicate, exiting 0 with that block all-zero.
        """
        self._test_vdi_convert('vdi-bmap-past-eof')

    # ------------------------------------------------------------------
    # VDI read validated through non-raw output formats.
    #
    # Convert vdi-data-dynamic with instar to qcow2 / vpc, flatten the
    # instar output back to raw with qemu-img, and compare against the
    # canonical qemu-img raw conversion of the VDI.  This isolates the
    # VDI read path from output-format geometry quirks: qemu's vpc
    # writer rounds the virtual size up to CHS geometry, so the flattened
    # raws are compared on their common prefix with any tail required to
    # be zero padding.
    # ------------------------------------------------------------------

    def _test_vdi_output_format(self, fmt):
        """Convert vdi-data-dynamic to ``fmt`` and validate the read path."""
        image = self.get_image('vdi-data-dynamic')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        with ScratchFile(suffix='.raw') as ref_raw, \
                ScratchFile(suffix=f'.{fmt}') as instar_out, \
                ScratchFile(suffix='.raw') as flat_raw:
            # Canonical raw view of the VDI, produced by qemu-img.
            q_stdout, q_stderr, q_rc = self.run_qemu_img_convert(
                image.path, Path(ref_raw.name), timeout=120
            )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert to raw failed for vdi-data-dynamic: '
                f'{q_stderr}'
            )

            # instar: VDI -> fmt.
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(instar_out.name),
                output_format=fmt, timeout=120
            )
            self.assertEqual(
                rc, 0,
                f'instar convert vdi-data-dynamic -> {fmt} failed: {stderr}'
            )

            # Flatten instar's structured output back to raw with qemu-img.
            result = subprocess.run(
                ['qemu-img', 'convert', '-O', 'raw',
                 instar_out.name, flat_raw.name],
                capture_output=True, text=True, timeout=120
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img flatten of instar {fmt} output failed: '
                f'{result.stderr}'
            )

            ref_bytes = Path(ref_raw.name).read_bytes()
            flat_bytes = Path(flat_raw.name).read_bytes()
            n = min(len(ref_bytes), len(flat_bytes))
            self.assert_bytes_identical(
                ref_bytes[:n], flat_bytes[:n],
                f'instar {fmt} output (flattened) differs from qemu raw '
                f'for vdi-data-dynamic in the common prefix'
            )
            self.assertFalse(
                any(ref_bytes[n:]) or any(flat_bytes[n:]),
                f'non-zero tail beyond common prefix for {fmt} '
                f'(ref={len(ref_bytes)} flat={len(flat_bytes)})'
            )

    def test_convert_vdi_to_qcow2(self):
        """Convert vdi-data-dynamic to qcow2 and validate the VDI read path."""
        self._test_vdi_output_format('qcow2')

    def test_convert_vdi_to_vpc(self):
        """Convert vdi-data-dynamic to vpc and validate the VDI read path."""
        self._test_vdi_output_format('vpc')

    def test_convert_vdi_backing_chain(self):
        """Convert a qcow2 overlay backed by a VDI and match qemu-img.

        Builds ``overlay.qcow2`` with ``qemu-img create -b <vdi> -F vdi``
        in the test tmpdir (the VDI is copied in first because instar
        only reads backing files inside the overlay's directory), writes
        a small overlay pattern over a region that is a hole in the
        backing VDI, then asserts instar and qemu-img produce identical
        raw output for the composed chain.
        """
        image = self.get_image('vdi-data-dynamic')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        if not shutil.which('qemu-io'):
            self.skipTest('qemu-io not available')

        tmpdir = tempfile.mkdtemp()
        try:
            backing = os.path.join(tmpdir, 'backing.vdi')
            overlay = os.path.join(tmpdir, 'overlay.qcow2')
            shutil.copyfile(str(image.path), backing)

            # Verify the tested qemu accepts -F vdi before relying on it.
            create = subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2',
                 '-b', 'backing.vdi', '-F', 'vdi', 'overlay.qcow2'],
                capture_output=True, text=True, timeout=60, cwd=tmpdir
            )
            if create.returncode != 0:
                self.skipTest(
                    f'qemu-img does not accept -F vdi backing format: '
                    f'{create.stderr}'
                )

            # Write a 64 KiB overlay pattern at guest 5 MiB, which is a
            # hole in the backing VDI (data lives at 2 MiB), so the
            # composed view mixes overlay and backing data.
            io = subprocess.run(
                ['qemu-io', '-c', 'write -P 0xAB 5242880 65536', overlay],
                capture_output=True, text=True, timeout=60
            )
            self.assertEqual(
                io.returncode, 0,
                f'qemu-io overlay write failed: {io.stderr}'
            )

            instar_raw = os.path.join(tmpdir, 'instar.raw')
            qemu_raw = os.path.join(tmpdir, 'qemu.raw')

            stdout, stderr, rc = self.run_instar_convert(
                Path(overlay), Path(instar_raw), timeout=120
            )
            self.assertEqual(
                rc, 0,
                f'instar convert of qcow2-over-vdi chain failed: {stderr}'
            )

            q_stdout, q_stderr, q_rc = self.run_qemu_img_convert(
                Path(overlay), Path(qemu_raw), timeout=120
            )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert of qcow2-over-vdi chain failed: '
                f'{q_stderr}'
            )

            self.assert_bytes_identical(
                Path(instar_raw).read_bytes(),
                Path(qemu_raw).read_bytes(),
                'instar convert of qcow2-over-vdi chain differs from '
                'qemu-img'
            )
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


class TestConvertVhdCompare(InstarTestBase):
    """Test comparing VHD images against raw equivalents.

    Uses instar compare to verify VHD virtual content matches
    the qemu-img-converted raw baseline.
    """

    def _compare_vhd_vs_raw(self, image_id):
        """Compare VHD against its qemu-img-converted raw."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        self.skip_if_hash_mismatch(image)

        # qemu-img produces sparse raw output by default,
        # so disk usage is small regardless of virtual size.
        vsize = 0
        result = subprocess.run(
            [
                'qemu-img', 'info', '--output=json',
                str(image.path),
            ],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode == 0:
            vsize = json.loads(
                result.stdout
            ).get('virtual-size', 0)

        if vsize:
            gib = vsize / (1024 ** 3)
            timeout = max(120, int(120 + gib * 15))
        else:
            timeout = 120

        with ScratchFile(
                suffix='.raw') as qemu_raw:
            q_stdout, q_stderr, q_rc = \
                self.run_qemu_img_convert(
                    image.path, Path(qemu_raw.name),
                    timeout=timeout
                )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert failed: {q_stderr}'
            )

            cmp_out, _, cmp_rc = self.run_instar_compare(
                image.path, Path(qemu_raw.name),
                timeout=timeout
            )
            self.assertEqual(
                cmp_rc, 0,
                f'VHD {image_id} content '
                f'differs from raw: {cmp_out}'
            )

    def test_compare_hyperv_vhd_vs_raw(self):
        """Compare Hyper-V dynamic VHD against raw."""
        self._compare_vhd_vs_raw('hyperv-dynamic-vhd')

    def test_compare_virtualpc_vhd_vs_raw(self):
        """Compare Virtual PC dynamic VHD against raw."""
        self._compare_vhd_vs_raw('virtualpc-vhd')

    def test_compare_vhd_d2v_zerofilled_vs_raw(self):
        """Compare Disk2VHD zerofilled VHD against raw."""
        self._compare_vhd_vs_raw('vhd-d2v-zerofilled')


class TestConvertToVhd(InstarTestBase):
    """Test converting images to VHD output.

    Converts images to VHD with instar, then verifies the output
    by converting back to raw and comparing against qemu-img.
    """

    def _test_to_vhd_roundtrip(self, image_id):
        """Convert image to VHD, then back to raw, compare."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        self.skip_if_hash_mismatch(image)

        # With sparse output (default), disk usage is small
        # regardless of virtual size.
        vsize = 0
        result = subprocess.run(
            [
                'qemu-img', 'info', '--output=json',
                str(image.path),
            ],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode == 0:
            vsize = json.loads(
                result.stdout
            ).get('virtual-size', 0)

        if vsize:
            gib = vsize / (1024 ** 3)
            timeout = max(120, int(120 + gib * 15))
        else:
            timeout = 120

        with ScratchFile(
                suffix='.vhd') as vhd_out, \
                ScratchFile(
                suffix='.raw') as rt_raw, \
                ScratchFile(
                suffix='.raw') as qemu_raw:
            # Convert to VHD with instar
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(vhd_out.name),
                output_format='vpc',
                timeout=timeout
            )
            self.assertEqual(
                rc, 0,
                f'instar convert to vpc failed for '
                f'{image_id}: {stderr}'
            )

            # Verify qemu-img can read the VHD
            result = subprocess.run(
                [
                    'qemu-img', 'info', '--output=json',
                    vhd_out.name,
                ],
                capture_output=True, text=True,
                timeout=30
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img info failed on instar VHD: '
                f'{result.stderr}'
            )
            info = json.loads(result.stdout)
            self.assertEqual(
                info.get('format'), 'vpc',
                f'Output is not VHD format: '
                f'{info.get("format")}'
            )

            # Round-trip: convert VHD back to raw
            rt_stdout, rt_stderr, rt_rc = \
                self.run_instar_convert(
                    Path(vhd_out.name),
                    Path(rt_raw.name),
                    timeout=timeout
                )
            self.assertEqual(
                rt_rc, 0,
                f'Round-trip raw conversion failed '
                f'for {image_id}: {rt_stderr}'
            )

            # Convert original to raw with qemu-img
            q_stdout, q_stderr, q_rc = \
                self.run_qemu_img_convert(
                    image.path, Path(qemu_raw.name),
                    timeout=timeout
                )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img baseline failed for '
                f'{image_id}: {q_stderr}'
            )

            # Compare round-trip against baseline
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(rt_raw.name),
                Path(qemu_raw.name),
                timeout=timeout
            )
            self.assertEqual(
                cmp_rc, 0,
                f'VHD round-trip differs for '
                f'{image_id}: {cmp_out}'
            )

    def test_raw_to_vhd_roundtrip(self):
        """Round-trip: raw -> VHD -> raw."""
        self._test_to_vhd_roundtrip(
            'raw-mbr-partitioned'
        )

    def test_qcow2_to_vhd_roundtrip(self):
        """Round-trip: qcow2 -> VHD -> raw."""
        self._test_to_vhd_roundtrip('cirros-qcow2')

    def test_vhd_to_vhd_roundtrip(self):
        """Round-trip: VHD -> VHD -> raw."""
        self._test_to_vhd_roundtrip(
            'vhd-d2v-zerofilled'
        )


class TestConvertVhdCheckOutput(InstarTestBase):
    """Test that instar-produced VHD output passes check.

    Converts images to VHD, then runs instar check to verify
    structural integrity of our own output.
    """

    def _test_vhd_output_check(self, image_id):
        """Convert to VHD, then check the output."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        self.skip_if_hash_mismatch(image)

        with ScratchFile(
                suffix='.vhd') as vhd_out:
            # Convert to VHD
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(vhd_out.name),
                output_format='vpc',
                timeout=120
            )
            self.assertEqual(
                rc, 0,
                f'instar convert to vpc failed for '
                f'{image_id}: {stderr}'
            )

            # Check the output VHD
            chk_stdout, chk_stderr, chk_rc = \
                self.run_instar_check(
                    Path(vhd_out.name),
                    output_format='json'
                )
            result = json.loads(chk_stdout)
            self.assertEqual(
                result.get('format', '').lower(),
                'vhd',
                'Output should be detected as vhd'
            )
            self.assertEqual(
                result.get('check-errors', -1), 0,
                f'instar VHD output should have 0 '
                f'errors: {chk_stdout}'
            )

    def test_check_raw_to_vhd_output(self):
        """Check instar VHD output from raw input."""
        self._test_vhd_output_check(
            'raw-mbr-partitioned'
        )

    def test_check_qcow2_to_vhd_output(self):
        """Check instar VHD output from QCOW2 input."""
        self._test_vhd_output_check('cirros-qcow2')

    def test_check_vhd_to_vhd_output(self):
        """Check instar VHD output from VHD input."""
        self._test_vhd_output_check(
            'vhd-d2v-zerofilled'
        )


class TestConvertVhdToQcow2Roundtrip(InstarTestBase):
    """Test VHD -> QCOW2 -> raw round-trip conversion.

    Converts VHD to QCOW2, then to raw, and compares
    against qemu-img VHD -> raw baseline.
    """

    def _test_vhd_qcow2_roundtrip(self, image_id):
        """VHD -> QCOW2 -> raw, compare against baseline."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        self.skip_if_hash_mismatch(image)

        # With sparse output (default), all intermediate and
        # output files are small regardless of virtual size.
        vsize = 0
        result = subprocess.run(
            [
                'qemu-img', 'info', '--output=json',
                str(image.path),
            ],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode == 0:
            vsize = json.loads(
                result.stdout
            ).get('virtual-size', 0)

        if vsize:
            gib = vsize / (1024 ** 3)
            timeout = max(120, int(120 + gib * 15))
        else:
            timeout = 120

        with ScratchFile(
                suffix='.qcow2') as qcow2_out, \
                ScratchFile(
                suffix='.raw') as rt_raw, \
                ScratchFile(
                suffix='.raw') as qemu_raw:
            # VHD -> QCOW2
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(qcow2_out.name),
                output_format='qcow2',
                timeout=timeout
            )
            self.assertEqual(
                rc, 0,
                f'VHD->QCOW2 failed for '
                f'{image_id}: {stderr}'
            )

            # QCOW2 -> raw
            rt_stdout, rt_stderr, rt_rc = \
                self.run_instar_convert(
                    Path(qcow2_out.name),
                    Path(rt_raw.name),
                    timeout=timeout
                )
            self.assertEqual(
                rt_rc, 0,
                f'QCOW2->raw failed for '
                f'{image_id}: {rt_stderr}'
            )

            # Baseline: VHD -> raw with qemu-img
            q_stdout, q_stderr, q_rc = \
                self.run_qemu_img_convert(
                    image.path, Path(qemu_raw.name),
                    timeout=timeout
                )
            self.assertEqual(
                q_rc, 0,
                f'qemu-img baseline failed for '
                f'{image_id}: {q_stderr}'
            )

            # Compare round-trip against baseline
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(rt_raw.name),
                Path(qemu_raw.name),
                timeout=timeout
            )
            self.assertEqual(
                cmp_rc, 0,
                f'VHD->QCOW2->raw differs for '
                f'{image_id}: {cmp_out}'
            )

    def test_hyperv_vhd_qcow2_roundtrip(self):
        """VHD (Hyper-V) -> QCOW2 -> raw round-trip."""
        self._test_vhd_qcow2_roundtrip(
            'hyperv-dynamic-vhd'
        )

    def test_virtualpc_vhd_qcow2_roundtrip(self):
        """VHD (Virtual PC) -> QCOW2 -> raw round-trip."""
        self._test_vhd_qcow2_roundtrip('virtualpc-vhd')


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


class TestConvertEncryptedQcow2(InstarTestBase):
    """Test conversion of AES-encrypted QCOW2 images."""

    def test_convert_encrypted_aes_to_raw(self):
        """Convert AES-encrypted QCOW2 to raw with password."""
        image = self.get_image('qcow2-encrypted-aes')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out, \
                ScratchFile(
                suffix='.raw') as qemu_raw:
            # Convert with instar using password
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                qcow2_password='testpass'
            )
            self.assertEqual(
                rc, 0,
                f'Encrypted convert failed: {stderr}'
            )

            # Convert with qemu-img for baseline
            subprocess.run(
                [
                    'qemu-img', 'convert',
                    '--object',
                    'secret,id=sec0,data=testpass',
                    '--image-opts',
                    'driver=qcow2,encrypt.key-secret=sec0,'
                    'file.driver=file,'
                    f'file.filename={image.path}',
                    '-O', 'raw',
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
                f'Output differs from qemu-img: '
                f'{cmp_out}'
            )

    def test_convert_encrypted_without_password(self):
        """Converting encrypted QCOW2 without password
        should fail or produce wrong output."""
        image = self.get_image('qcow2-encrypted-aes')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            # Convert without password - should still
            # produce output but data will be encrypted
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name)
            )
            # The conversion may succeed (data is just
            # not decrypted) or fail - either is acceptable
            # as long as it doesn't crash
            self.assertIn(
                rc, [0, 1],
                f'Unexpected crash: {stderr}'
            )

    def test_convert_encrypted_wrong_password(self):
        """Converting with wrong password should produce
        different output than correct password."""
        image = self.get_image('qcow2-encrypted-aes')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as correct_raw, \
                ScratchFile(
                suffix='.raw') as wrong_raw:
            # Convert with correct password
            _, _, rc1 = self.run_instar_convert(
                image.path, Path(correct_raw.name),
                qcow2_password='testpass'
            )
            self.assertEqual(rc1, 0)

            # Convert with wrong password
            _, _, rc2 = self.run_instar_convert(
                image.path, Path(wrong_raw.name),
                qcow2_password='wrongpass'
            )
            self.assertEqual(rc2, 0)

            # Outputs should differ
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(correct_raw.name),
                Path(wrong_raw.name)
            )
            self.assertNotEqual(
                cmp_rc, 0,
                'Wrong password produced same output '
                'as correct password'
            )


class TestConvertLuksQcow2(InstarTestBase):
    """Test conversion of LUKS-encrypted QCOW2 images
    (crypt_method=2)."""

    def test_convert_luks_qcow2_to_raw(self):
        """Convert LUKS-in-QCOW2 to raw with passphrase."""
        image = self.get_image('qcow2-luks')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out, \
                ScratchFile(
                suffix='.raw') as qemu_raw:
            # Convert with instar using LUKS passphrase
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                luks_passphrase='test-passphrase'
            )
            self.assertEqual(
                rc, 0,
                f'LUKS-QCOW2 convert failed: {stderr}'
            )

            # Convert with qemu-img for baseline
            subprocess.run(
                [
                    'qemu-img', 'convert',
                    '--object',
                    'secret,id=sec0,data=test-passphrase',
                    '--image-opts',
                    'driver=qcow2,'
                    'encrypt.key-secret=sec0,'
                    'file.driver=file,'
                    f'file.filename={image.path}',
                    '-O', 'raw',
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
                f'Output differs from qemu-img: '
                f'{cmp_out}'
            )

    def test_convert_luks_qcow2_without_passphrase(self):
        """Converting LUKS-QCOW2 without passphrase should
        fail gracefully."""
        image = self.get_image('qcow2-luks')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name)
            )
            # Should fail or produce encrypted data
            self.assertIn(
                rc, [0, 1],
                f'Unexpected crash: {stderr}'
            )

    def test_convert_luks_qcow2_wrong_passphrase(self):
        """Converting with wrong passphrase should fail."""
        image = self.get_image('qcow2-luks')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                luks_passphrase='wrong-passphrase'
            )
            # Key derivation should fail verification
            self.assertNotEqual(
                rc, 0,
                'Wrong passphrase should fail'
            )


class TestConvertNativeLuks(InstarTestBase):
    """Test conversion of native LUKS containers (not wrapped in
    QCOW2)."""

    def test_convert_native_luks_to_raw(self):
        """Convert native LUKS v1 container to raw."""
        image = self.get_image('luks-v1-aes-xts')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        # The expected inner content was created alongside the
        # LUKS image by create-native-luks-testdata.py
        expected_raw = image.path.parent / 'luks-v1-aes-xts-inner.raw'
        if not expected_raw.exists():
            self.skipTest(
                f'Expected raw not found: {expected_raw}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                luks_passphrase='test-passphrase'
            )
            self.assertEqual(
                rc, 0,
                f'Native LUKS convert failed: {stderr}'
            )

            # Compare against known expected content
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(raw_out.name),
                expected_raw
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Output differs from expected: '
                f'{cmp_out}'
            )

    def test_convert_native_luks_without_passphrase(self):
        """Converting native LUKS without passphrase should
        fail gracefully."""
        image = self.get_image('luks-v1-aes-xts')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name)
            )
            # Should fail because no passphrase provided
            self.assertNotEqual(
                rc, 0,
                'Missing passphrase should fail'
            )

    def test_convert_native_luks_wrong_passphrase(self):
        """Converting native LUKS with wrong passphrase should
        fail."""
        image = self.get_image('luks-v1-aes-xts')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                luks_passphrase='wrong-passphrase'
            )
            # Key derivation should fail verification
            self.assertNotEqual(
                rc, 0,
                'Wrong passphrase should fail (v1)'
            )

    def test_convert_native_luks_to_structured_target_is_refused(self):
        """A raw LUKS payload cannot be written as a structured target.

        The decrypted payload is written as raw sectors, so exiting 0
        would hand the caller a raw file under the name of the format
        they asked for.
        """
        image = self.get_image('luks-v1-aes-xts')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        for output_format in ('vmdk', 'qcow2', 'vpc', 'vhdx'):
            with self.subTest(output_format=output_format):
                with ScratchFile(suffix='.img') as out:
                    out_path = Path(out.name)
                    out_path.unlink()
                    stdout, stderr, rc = self.run_instar_convert(
                        image.path, out_path,
                        output_format=output_format,
                        luks_passphrase='test-passphrase'
                    )
                    self.assertNotEqual(
                        rc, 0,
                        f'LUKS to {output_format} exited 0: '
                        f'{stdout}{stderr}'
                    )
                    self.assertIn(
                        str(image.path), stderr,
                        'the refusal must name the LUKS input'
                    )
                    self.assertIn(
                        output_format, stderr,
                        'the refusal must name the requested format'
                    )
                    self.assertFalse(
                        out_path.exists(),
                        'a refused conversion must leave no output'
                    )


class TestConvertGuestMemorySize(InstarTestBase):
    """The size of the guest does not change what it converts."""

    def test_output_matches_input_at_every_guest_memory_size(self):
        """Above 256M the devices move, and the guest must still find them.

        A guest that could not find them wrote nothing, and convert exited
        0 over an output of zeroes (issue #1230).
        """
        with ScratchFile(suffix='.raw') as source:
            content = os.urandom(1024 * 1024)
            Path(source.name).write_bytes(content)
            for size in ('32M', '256M', '257M', '512M', '1G', '2G'):
                for output_format in ('raw', 'qcow2'):
                    with self.subTest(size=size, output_format=output_format):
                        with ScratchFile(suffix='.img') as out:
                            _, stderr, rc = self.run_instar_convert(
                                Path(source.name), Path(out.name),
                                output_format=output_format,
                                max_guest_memory=size,
                            )
                            self.assertEqual(rc, 0, stderr)
                            if output_format == 'raw':
                                self.assertEqual(content, Path(out.name).read_bytes())
                            else:
                                cmp_out, _, cmp_rc = self.run_instar_compare(
                                    Path(source.name), Path(out.name))
                                self.assertEqual(cmp_rc, 0, cmp_out)


class TestConvertNativeLuksV2(InstarTestBase):
    """Test conversion of native LUKS v2 containers (Argon2id
    KDF)."""

    def test_convert_native_luks_v2_to_raw(self):
        """Convert native LUKS v2 container to raw."""
        image = self.get_image('luks-v2-aes-xts')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        expected_raw = (
            image.path.parent / 'luks-v2-aes-xts-inner.raw'
        )
        if not expected_raw.exists():
            self.skipTest(
                f'Expected raw not found: {expected_raw}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                luks_passphrase='test-passphrase',
                max_guest_memory='64M',
            )
            self.assertEqual(
                rc, 0,
                f'Native LUKS v2 convert failed: {stderr}'
            )

            # Compare against known expected content
            cmp_out, _, cmp_rc = self.run_instar_compare(
                Path(raw_out.name),
                expected_raw
            )
            self.assertEqual(
                cmp_rc, 0,
                f'Output differs from expected: '
                f'{cmp_out}'
            )

    def test_convert_native_luks_v2_with_documented_memory(self):
        """The 1G that docs/convert.md recommends decrypts the same payload."""
        image = self.get_image('luks-v2-aes-xts')
        expected_raw = image.path.parent / 'luks-v2-aes-xts-inner.raw'
        for path in (image.path, expected_raw):
            if not path.exists():
                self.skipTest(f'Image not found: {path}')

        with ScratchFile(suffix='.raw') as raw_out:
            _, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                luks_passphrase='test-passphrase',
                max_guest_memory='1G',
            )
            self.assertEqual(rc, 0, f'Native LUKS v2 convert failed: {stderr}')

            cmp_out, _, cmp_rc = self.run_instar_compare(Path(raw_out.name), expected_raw)
            self.assertEqual(cmp_rc, 0, f'Output differs from expected: {cmp_out}')

    def test_convert_native_luks_v2_without_memory(self):
        """LUKS v2 without --max-guest-memory should fail."""
        image = self.get_image('luks-v2-aes-xts')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                luks_passphrase='test-passphrase',
            )
            self.assertNotEqual(
                rc, 0,
                'Should fail without --max-guest-memory'
            )

    def test_convert_native_luks_v2_wrong_passphrase(self):
        """Wrong passphrase for LUKS v2 should fail."""
        image = self.get_image('luks-v2-aes-xts')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                luks_passphrase='wrong-passphrase',
                max_guest_memory='64M',
            )
            self.assertNotEqual(
                rc, 0,
                'Wrong passphrase should fail (v2)'
            )


class TestConvertLuksWrappedQcow2(InstarTestBase):
    """Test conversion of LUKS containers wrapping QCOW2 images."""

    def test_convert_luks_wrapped_qcow2_to_raw(self):
        """Convert LUKS v1 wrapping QCOW2 to raw."""
        image = self.get_image('luks-v1-qcow2-inner')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        expected_raw = (
            image.path.parent
            / 'luks-v1-qcow2-inner-inner.raw'
        )
        if not expected_raw.exists():
            self.skipTest(
                f'Expected raw not found: {expected_raw}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
                luks_passphrase='test-passphrase',
            )
            self.assertEqual(
                rc, 0,
                f'LUKS-wrapped QCOW2 convert failed: '
                f'{stderr}'
            )

            # The output may be larger than the inner raw
            # (pre-allocated to LUKS payload size). Compare
            # only the expected number of bytes.
            expected_data = expected_raw.read_bytes()
            output_data = Path(raw_out.name).read_bytes()
            self.assertGreaterEqual(
                len(output_data), len(expected_data),
                f'Output too small: {len(output_data)} < '
                f'{len(expected_data)}'
            )
            self.assertEqual(
                output_data[:len(expected_data)],
                expected_data,
                'Output content does not match expected '
                'inner raw'
            )
            # Trailing bytes should be zero
            if len(output_data) > len(expected_data):
                trailing = output_data[len(expected_data):]
                self.assertEqual(
                    trailing,
                    b'\x00' * len(trailing),
                    'Trailing bytes are not zero'
                )

    def test_convert_luks_wrapped_qcow2_without_passphrase(
            self):
        """Missing passphrase should fail."""
        image = self.get_image('luks-v1-qcow2-inner')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        with ScratchFile(
                suffix='.raw') as raw_out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(raw_out.name),
            )
            self.assertNotEqual(
                rc, 0,
                'Should fail without passphrase'
            )


class TestConvertExtendedL2Output(InstarTestBase):
    """Test QCOW2 output with extended L2 entries."""

    def test_convert_extended_l2_raw_to_qcow2(self):
        """Convert raw to QCOW2 with --extended-l2."""
        with ScratchFile(suffix='.raw') as raw, \
                ScratchFile(suffix='.qcow2') as qcow2:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0x42 0 4096', raw.name],
                capture_output=True
            )
            stdout, stderr, rc = self.run_instar_convert(
                Path(raw.name), Path(qcow2.name),
                output_format='qcow2', extended_l2=True
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # Validate with qemu-img check
            result = subprocess.run(
                ['qemu-img', 'check', qcow2.name],
                capture_output=True, text=True
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img check failed: {result.stderr}'
            )

            # Verify extended L2 in info output
            result = subprocess.run(
                ['qemu-img', 'info', '--output=json',
                 qcow2.name],
                capture_output=True, text=True
            )
            info = json.loads(result.stdout)
            ext_l2 = info.get(
                'format-specific', {}
            ).get('data', {}).get('extended-l2', False)
            self.assertTrue(
                ext_l2,
                f'Expected extended-l2=true in info: '
                f'{info.get("format-specific", {})}'
            )

    def test_convert_extended_l2_roundtrip(self):
        """Round-trip: raw -> extended L2 QCOW2 -> raw."""
        with ScratchFile(suffix='.raw') as raw_in, \
                ScratchFile(suffix='.qcow2') as qcow2, \
                ScratchFile(suffix='.raw') as raw_out:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw_in.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0xAB 0 65536', raw_in.name],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0xCD 524288 8192',
                 raw_in.name],
                capture_output=True
            )

            # raw -> extended L2 QCOW2
            stdout, stderr, rc = self.run_instar_convert(
                Path(raw_in.name), Path(qcow2.name),
                output_format='qcow2', extended_l2=True
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # extended L2 QCOW2 -> raw
            stdout, stderr, rc = self.run_instar_convert(
                Path(qcow2.name), Path(raw_out.name),
                output_format='raw'
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # Compare original and round-tripped
            stdout, stderr, rc = self.run_instar_compare(
                Path(raw_in.name), Path(raw_out.name)
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

    def test_convert_extended_l2_qcow2_to_qcow2(self):
        """Re-encode standard QCOW2 as extended L2 QCOW2."""
        with ScratchFile(suffix='.qcow2') as q_in, \
                ScratchFile(suffix='.qcow2') as q_out, \
                ScratchFile(suffix='.raw') as raw1, \
                ScratchFile(suffix='.raw') as raw2:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2',
                 q_in.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'qcow2', '-c',
                 'write -P 0x55 0 4096', q_in.name],
                capture_output=True
            )

            # standard QCOW2 -> extended L2 QCOW2
            stdout, stderr, rc = self.run_instar_convert(
                Path(q_in.name), Path(q_out.name),
                output_format='qcow2', extended_l2=True
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # Validate output
            result = subprocess.run(
                ['qemu-img', 'check', q_out.name],
                capture_output=True, text=True
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img check failed: {result.stderr}'
            )

            # Both to raw, then compare
            self.run_instar_convert(
                Path(q_in.name), Path(raw1.name),
                output_format='raw'
            )
            self.run_instar_convert(
                Path(q_out.name), Path(raw2.name),
                output_format='raw'
            )
            stdout, stderr, rc = self.run_instar_compare(
                Path(raw1.name), Path(raw2.name)
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

    def test_convert_extended_l2_compressed(self):
        """Extended L2 with compression."""
        with ScratchFile(suffix='.raw') as raw_in, \
                ScratchFile(suffix='.qcow2') as qcow2, \
                ScratchFile(suffix='.raw') as raw_out:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw_in.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0x42 0 65536', raw_in.name],
                capture_output=True
            )

            # raw -> compressed extended L2 QCOW2
            stdout, stderr, rc = self.run_instar_convert(
                Path(raw_in.name), Path(qcow2.name),
                output_format='qcow2', compress=True,
                extended_l2=True
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # Validate
            result = subprocess.run(
                ['qemu-img', 'check', qcow2.name],
                capture_output=True, text=True
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img check failed: {result.stderr}'
            )

            # Round-trip to raw and compare
            stdout, stderr, rc = self.run_instar_convert(
                Path(qcow2.name), Path(raw_out.name),
                output_format='raw'
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')
            stdout, stderr, rc = self.run_instar_compare(
                Path(raw_in.name), Path(raw_out.name)
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

    def test_convert_extended_l2_non_qcow2_rejected(self):
        """--extended-l2 with non-QCOW2 output is rejected."""
        with ScratchFile(suffix='.raw') as raw_in, \
                ScratchFile(suffix='.raw') as raw_out:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw_in.name, '1M'],
                capture_output=True
            )
            stdout, stderr, rc = self.run_instar_convert(
                Path(raw_in.name), Path(raw_out.name),
                output_format='raw', extended_l2=True
            )
            self.assertNotEqual(
                rc, 0,
                'Should reject --extended-l2 with -O raw'
            )

    def test_convert_extended_l2_sparse(self):
        """Extended L2 with skip-zeros (sparse output)."""
        with ScratchFile(suffix='.raw') as raw_in, \
                ScratchFile(suffix='.qcow2') as qcow2, \
                ScratchFile(suffix='.raw') as raw_out:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw_in.name, '10M'],
                capture_output=True
            )
            # Write a small amount of data
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0x42 0 4096', raw_in.name],
                capture_output=True
            )

            # Convert with skip-zeros
            stdout, stderr, rc = self.run_instar_convert(
                Path(raw_in.name), Path(qcow2.name),
                output_format='qcow2', extended_l2=True,
                skip_zeros=True
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # Validate
            result = subprocess.run(
                ['qemu-img', 'check', qcow2.name],
                capture_output=True, text=True
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img check failed: {result.stderr}'
            )

            # Sparse output should be small
            qcow2_size = os.path.getsize(qcow2.name)
            self.assertLess(
                qcow2_size, 5 * 1024 * 1024,
                f'Extended L2 output ({qcow2_size}) not sparse'
            )

            # Round-trip and compare
            stdout, stderr, rc = self.run_instar_convert(
                Path(qcow2.name), Path(raw_out.name),
                output_format='raw'
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')
            stdout, stderr, rc = self.run_instar_compare(
                Path(raw_in.name), Path(raw_out.name)
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')


class TestExtendedL2SparseOutput(InstarTestBase):
    """Test instar's sparse subcluster bitmap output.

    When instar writes extended-L2 QCOW2, the subcluster
    bitmap should mark zero 2 KiB ranges as zero (not
    all-allocated). These tests convert with instar, then
    validate that qemu-img accepts the bitmap encoding and
    the logical content round-trips correctly.
    """

    def test_sparse_bitmap_roundtrip(self):
        """Raw with mixed zero/data at subcluster granularity
        round-trips through instar ext-l2 QCOW2."""
        with ScratchFile(suffix='.raw') as raw_in, \
                ScratchFile(suffix='.qcow2') as qcow2, \
                ScratchFile(suffix='.raw') as raw_out:
            # Create a 1M raw with mixed zero/data at 2KB
            # subcluster boundaries:
            # - subcluster 0 (0-2KB): 0xAA
            # - subclusters 1-15 (2KB-32KB): zeros
            # - subcluster 16 (32KB-34KB): 0xBB
            # - subclusters 17-31 (34KB-64KB): zeros
            # - cluster 1 (64KB-128KB): 0xCC
            # - rest: zeros
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw_in.name, '1M'],
                capture_output=True, check=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0xAA 0 2048', raw_in.name],
                capture_output=True, check=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0xBB 32768 2048', raw_in.name],
                capture_output=True, check=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0xCC 65536 65536', raw_in.name],
                capture_output=True, check=True
            )

            # Convert with instar (exercises
            # compute_subcluster_bitmap)
            stdout, stderr, rc = self.run_instar_convert(
                Path(raw_in.name), Path(qcow2.name),
                output_format='qcow2', extended_l2=True
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # qemu-img check must accept instar's bitmap
            result = subprocess.run(
                ['qemu-img', 'check', qcow2.name],
                capture_output=True, text=True
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img check failed on instar output: '
                f'{result.stderr}'
            )

            # Round-trip back to raw
            stdout, stderr, rc = self.run_instar_convert(
                Path(qcow2.name), Path(raw_out.name),
                output_format='raw'
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # Byte-compare original vs round-tripped
            stdout, stderr, rc = self.run_instar_compare(
                Path(raw_in.name), Path(raw_out.name)
            )
            self.assertEqual(
                rc, 0,
                f'sparse bitmap round-trip mismatch: {stderr}'
            )

    def test_sparse_bitmap_compare_vs_raw(self):
        """Ext-l2 QCOW2 with alternating zero/data subclusters
        compares identical to its raw equivalent."""
        with ScratchFile(suffix='.raw') as raw, \
                ScratchFile(suffix='.qcow2') as qcow2:
            # 128KB raw (2 clusters at 64KB): cluster 0 has
            # alternating 2KB data / 2KB zeros (even
            # subclusters get 0xDD, odd stay zero); cluster 1
            # is all zeros.
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw.name, '128K'],
                capture_output=True, check=True
            )
            for sc in range(0, 32, 2):
                offset = sc * 2048
                subprocess.run(
                    ['qemu-io', '-f', 'raw', '-c',
                     f'write -P 0xDD {offset} 2048',
                     raw.name],
                    capture_output=True, check=True
                )

            # Convert with instar
            stdout, stderr, rc = self.run_instar_convert(
                Path(raw.name), Path(qcow2.name),
                output_format='qcow2', extended_l2=True
            )
            self.assertEqual(rc, 0, f'stderr: {stderr}')

            # qemu-img check must accept
            result = subprocess.run(
                ['qemu-img', 'check', qcow2.name],
                capture_output=True, text=True
            )
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img check failed: {result.stderr}'
            )

            # instar compare: QCOW2 vs raw identical
            stdout, stderr, rc = self.run_instar_compare(
                Path(qcow2.name), Path(raw.name)
            )
            self.assertEqual(
                rc, 0,
                f'instar compare mismatch: {stderr}'
            )

            # qemu-img compare: QCOW2 vs raw identical
            stdout, stderr, rc = self.run_qemu_img_compare(
                Path(qcow2.name), Path(raw.name)
            )
            self.assertEqual(
                rc, 0,
                f'qemu-img compare mismatch: {stderr}'
            )


class TestExtendedL2NarrowIO(InstarTestBase):
    """Test the narrow I/O read path for extended-L2 subclusters.

    When sector_size <= subcluster_size, the read path
    issues per-run reads instead of reading the full
    cluster. The default sector size is 64KB which is larger
    than the 2KB subcluster size for 64KB clusters, so the
    narrow path is only exercised with an explicit small
    sector size.
    """

    def test_narrow_io_partial_subclusters(self):
        """Read partial subclusters via narrow I/O path
        (sector_size=512 <= sc_size=2048) and verify output
        matches qemu-img convert."""
        with ScratchFile(suffix='.qcow2') as img, \
                ScratchFile(suffix='.raw') \
                as instar_raw, \
                ScratchFile(suffix='.raw') \
                as qemu_raw:
            # Create extended-L2 image with mixed subclusters
            subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2',
                 '-o', 'extended_l2=on,cluster_size=65536',
                 img.name, '1M'],
                capture_output=True, check=True
            )
            # Subclusters 0-15 (first 32KB): 0xAA
            subprocess.run(
                ['qemu-io', '-c', 'write -P 0xAA 0 32768',
                 img.name],
                capture_output=True, check=True
            )
            # Subclusters 16-23 (32KB-48KB): explicit zeros
            subprocess.run(
                ['qemu-io', '-c', 'write -z 32768 16384',
                 img.name],
                capture_output=True, check=True
            )
            # Cluster 1: fully written 0xBB
            subprocess.run(
                ['qemu-io', '-c',
                 'write -P 0xBB 65536 65536', img.name],
                capture_output=True, check=True
            )

            # Convert with sector_size=512 to force narrow
            # I/O path (512 <= 2048)
            stdout, stderr, rc = self.run_instar_convert(
                Path(img.name), Path(instar_raw.name),
                sector_size=512
            )
            self.assertEqual(
                rc, 0,
                f'narrow I/O convert failed: {stderr}'
            )

            # Gold standard: qemu-img convert
            subprocess.run(
                ['qemu-img', 'convert', '-f', 'qcow2',
                 '-O', 'raw', img.name, qemu_raw.name],
                capture_output=True, check=True
            )

            # Byte-compare
            stdout, stderr, rc = self.run_instar_compare(
                Path(instar_raw.name), Path(qemu_raw.name)
            )
            self.assertEqual(
                rc, 0,
                f'narrow I/O output differs from qemu-img: '
                f'{stderr}'
            )

    def test_narrow_io_compare_vs_raw(self):
        """Compare extended-L2 QCOW2 against raw using
        sector_size=512 to exercise the narrow read path in
        the compare operation."""
        with ScratchFile(suffix='.qcow2') as img, \
                ScratchFile(suffix='.raw') \
                as raw:
            # Create extended-L2 image with partial data
            subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2',
                 '-o', 'extended_l2=on,cluster_size=65536',
                 img.name, '128K'],
                capture_output=True, check=True
            )
            # Write alternating subclusters in cluster 0
            for sc in range(0, 32, 2):
                offset = sc * 2048
                subprocess.run(
                    ['qemu-io', '-c',
                     f'write -P 0xEE {offset} 2048',
                     img.name],
                    capture_output=True, check=True
                )

            # Create matching raw via qemu-img
            subprocess.run(
                ['qemu-img', 'convert', '-f', 'qcow2',
                 '-O', 'raw', img.name, raw.name],
                capture_output=True, check=True
            )

            # Compare with sector_size=512 (narrow I/O)
            stdout, stderr, rc = self.run_instar_compare(
                Path(img.name), Path(raw.name),
                sector_size=512
            )
            self.assertEqual(
                rc, 0,
                f'narrow I/O compare mismatch: {stderr}'
            )


class TestConvertLuksEncryptOutput(InstarTestBase):
    """Test LUKS-encrypted QCOW2 output (crypt_method=2)."""

    def test_convert_luks_encrypt_raw_to_qcow2(self):
        """Convert raw to LUKS-encrypted QCOW2, decrypt back."""
        with ScratchFile(suffix='.raw') as raw_in, \
                ScratchFile(suffix='.qcow2') as qcow2, \
                ScratchFile(suffix='.raw') as raw_out:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw_in.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0x42 0 4096', raw_in.name],
                capture_output=True
            )

            # Encrypt
            stdout, stderr, rc = self.run_instar_convert(
                Path(raw_in.name), Path(qcow2.name),
                output_format='qcow2',
                luks_encrypt_passphrase='testpass123'
            )
            self.assertEqual(rc, 0, f'Encrypt failed: {stderr}')

            # Decrypt back to raw
            stdout, stderr, rc = self.run_instar_convert(
                Path(qcow2.name), Path(raw_out.name),
                output_format='raw',
                luks_passphrase='testpass123'
            )
            self.assertEqual(rc, 0, f'Decrypt failed: {stderr}')

            # Compare
            stdout, stderr, rc = self.run_instar_compare(
                Path(raw_in.name), Path(raw_out.name)
            )
            self.assertEqual(
                rc, 0,
                f'Round-trip mismatch: {stderr}'
            )

    def test_convert_luks_encrypt_roundtrip(self):
        """Encrypt with LUKS, decrypt, verify data at offsets."""
        with ScratchFile(suffix='.raw') as raw_in, \
                ScratchFile(suffix='.qcow2') as qcow2, \
                ScratchFile(suffix='.raw') as raw_out:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw_in.name, '2M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0xAB 0 65536', raw_in.name],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0xCD 1048576 8192',
                 raw_in.name],
                capture_output=True
            )

            stdout, stderr, rc = self.run_instar_convert(
                Path(raw_in.name), Path(qcow2.name),
                output_format='qcow2',
                luks_encrypt_passphrase='roundtrip'
            )
            self.assertEqual(rc, 0, f'Encrypt failed: {stderr}')

            stdout, stderr, rc = self.run_instar_convert(
                Path(qcow2.name), Path(raw_out.name),
                output_format='raw',
                luks_passphrase='roundtrip'
            )
            self.assertEqual(rc, 0, f'Decrypt failed: {stderr}')

            stdout, stderr, rc = self.run_instar_compare(
                Path(raw_in.name), Path(raw_out.name)
            )
            self.assertEqual(
                rc, 0, f'Round-trip mismatch: {stderr}'
            )

    def test_convert_luks_encrypt_wrong_passphrase(self):
        """Decryption with wrong passphrase should fail."""
        with ScratchFile(suffix='.raw') as raw_in, \
                ScratchFile(suffix='.qcow2') as qcow2, \
                ScratchFile(suffix='.raw') as raw_out:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw_in.name, '1M'],
                capture_output=True
            )
            subprocess.run(
                ['qemu-io', '-f', 'raw', '-c',
                 'write -P 0x42 0 4096', raw_in.name],
                capture_output=True
            )

            stdout, stderr, rc = self.run_instar_convert(
                Path(raw_in.name), Path(qcow2.name),
                output_format='qcow2',
                luks_encrypt_passphrase='correctpass'
            )
            self.assertEqual(rc, 0, f'Encrypt failed: {stderr}')

            stdout, stderr, rc = self.run_instar_convert(
                Path(qcow2.name), Path(raw_out.name),
                output_format='raw',
                luks_passphrase='wrongpass'
            )
            self.assertNotEqual(
                rc, 0,
                'Should fail with wrong passphrase'
            )

    def test_convert_luks_encrypt_compress_rejected(self):
        """LUKS encrypt + compress should be rejected."""
        with ScratchFile(suffix='.raw') as raw_in, \
                ScratchFile(suffix='.qcow2') as qcow2:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw_in.name, '1M'],
                capture_output=True
            )
            stdout, stderr, rc = self.run_instar_convert(
                Path(raw_in.name), Path(qcow2.name),
                output_format='qcow2', compress=True,
                luks_encrypt_passphrase='test'
            )
            self.assertNotEqual(
                rc, 0,
                'Should reject LUKS encrypt + compress'
            )

    def test_convert_luks_encrypt_non_qcow2_rejected(self):
        """LUKS encrypt with non-QCOW2 output is rejected."""
        with ScratchFile(suffix='.raw') as raw_in, \
                ScratchFile(suffix='.raw') as raw_out:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw_in.name, '1M'],
                capture_output=True
            )
            stdout, stderr, rc = self.run_instar_convert(
                Path(raw_in.name), Path(raw_out.name),
                output_format='raw',
                luks_encrypt_passphrase='test'
            )
            self.assertNotEqual(
                rc, 0,
                'Should reject LUKS encrypt with -O raw'
            )


class TestConvertVmdkGrainSize(InstarTestBase):
    """Test VMDK output with configurable grain sizes."""

    def test_vmdk_grain_4k(self):
        """VMDK with 4KB grain size."""
        self.assert_size_roundtrip(
            'raw-mbr-partitioned', 'vmdk', 'vmdk',
            '.vmdk', grain_size=4096
        )

    def test_vmdk_grain_8k(self):
        """VMDK with 8KB grain size."""
        self.assert_size_roundtrip(
            'raw-mbr-partitioned', 'vmdk', 'vmdk',
            '.vmdk', grain_size=8192
        )

    def test_vmdk_grain_16k(self):
        """VMDK with 16KB grain size."""
        self.assert_size_roundtrip(
            'raw-mbr-partitioned', 'vmdk', 'vmdk',
            '.vmdk', grain_size=16384
        )

    def test_vmdk_grain_32k(self):
        """VMDK with 32KB grain size."""
        self.assert_size_roundtrip(
            'raw-mbr-partitioned', 'vmdk', 'vmdk',
            '.vmdk', grain_size=32768
        )

    def test_vmdk_grain_default_explicit(self):
        """VMDK with explicit default 64KB grain size."""
        self.assert_size_roundtrip(
            'raw-mbr-partitioned', 'vmdk', 'vmdk',
            '.vmdk', grain_size=65536
        )

    def test_vmdk_compressed_grain_4k(self):
        """streamOptimized VMDK with 4KB grains."""
        self.assert_size_roundtrip(
            'raw-mbr-partitioned', 'vmdk', 'vmdk',
            '.vmdk', grain_size=4096, compress=True
        )

    def test_vmdk_compressed_grain_16k(self):
        """streamOptimized VMDK with 16KB grains."""
        self.assert_size_roundtrip(
            'raw-mbr-partitioned', 'vmdk', 'vmdk',
            '.vmdk', grain_size=16384, compress=True
        )

    def test_vmdk_grain_invalid_too_small(self):
        """Reject grain size smaller than 4096."""
        self.assert_convert_rejects(
            'vmdk', '.vmdk', grain_size=1024
        )

    def test_vmdk_grain_invalid_too_large(self):
        """Reject grain size larger than 65536."""
        self.assert_convert_rejects(
            'vmdk', '.vmdk', grain_size=131072
        )


class TestConvertVhdBlockSize(InstarTestBase):
    """Test VHD output with configurable block sizes."""

    def test_vhd_block_512k(self):
        """VHD with 512KB block size."""
        self.assert_size_roundtrip(
            'raw-mbr-partitioned', 'vpc', 'vpc',
            '.vhd', block_size=524288
        )

    def test_vhd_block_1m(self):
        """VHD with 1MB block size."""
        self.assert_size_roundtrip(
            'raw-mbr-partitioned', 'vpc', 'vpc',
            '.vhd', block_size=1048576
        )

    def test_vhd_block_default_explicit(self):
        """VHD with explicit default 2MB block size."""
        self.assert_size_roundtrip(
            'raw-mbr-partitioned', 'vpc', 'vpc',
            '.vhd', block_size=2097152
        )

    def test_vhd_block_8m(self):
        """VHD with 8MB block size."""
        self.assert_size_roundtrip(
            'raw-mbr-partitioned', 'vpc', 'vpc',
            '.vhd', block_size=8388608
        )

    def test_vhd_block_invalid_not_power_of_2(self):
        """Reject non-power-of-2 VHD block size."""
        self.assert_convert_rejects(
            'vpc', '.vhd', block_size=3000000
        )

    def test_vhd_block_invalid_too_large(self):
        """Reject VHD block size above 256MB."""
        self.assert_convert_rejects(
            'vpc', '.vhd', block_size=536870912
        )


class TestConvertVhdxBlockSize(InstarTestBase):
    """Test VHDX output with configurable block sizes."""

    def test_vhdx_block_1m(self):
        """VHDX with 1MB block size."""
        self.assert_size_roundtrip(
            'raw-mbr-partitioned', 'vhdx', 'vhdx',
            '.vhdx', block_size=1048576
        )

    def test_vhdx_block_4m(self):
        """VHDX with 4MB block size."""
        self.assert_size_roundtrip(
            'raw-mbr-partitioned', 'vhdx', 'vhdx',
            '.vhdx', block_size=4194304
        )

    def test_vhdx_block_default_explicit(self):
        """VHDX with an explicit 32MB block size, qemu-img's default from 100 GiB to 32 TiB."""
        self.assert_size_roundtrip(
            'raw-mbr-partitioned', 'vhdx', 'vhdx',
            '.vhdx', block_size=33554432
        )

    def test_vhdx_block_invalid_too_small(self):
        """Reject VHDX block size below 1MB."""
        self.assert_convert_rejects(
            'vhdx', '.vhdx', block_size=524288
        )

    def test_vhdx_block_invalid_too_large(self):
        """Reject VHDX block size above 256MB."""
        self.assert_convert_rejects(
            'vhdx', '.vhdx', block_size=536870912
        )

    def test_vhdx_default_block_size_scales_with_the_size(self):
        """With no --block-size, convert chooses qemu-img's default for the output's size.

        qemu-img uses 8 MiB up to 1 GiB and 16 MiB above it (a strict `>`,
        vhdx_co_create, qemu 7.0.0 block/vhdx.c), so one sector either side
        of 1 GiB chooses differently. The sources are sparse raw files.
        """
        self._require_qemu_img()
        for size, block_size in ((1 << 30, 8 * 1024 * 1024), ((1 << 30) + 512, 16 * 1024 * 1024)):
            with self.subTest(size=size), tempfile.TemporaryDirectory() as td:
                src = Path(td) / 'src.raw'
                with open(src, 'wb') as f:
                    f.truncate(size)
                out = Path(td) / 'out.vhdx'
                _, stderr, rc = self.run_instar_convert(src, out, output_format='vhdx', timeout=300)
                self.assertEqual(rc, 0, stderr)
                r = subprocess.run(['qemu-img', 'info', '--output=json', str(out)],
                                   capture_output=True, text=True, timeout=60)
                self.assertEqual(r.returncode, 0, r.stderr)
                # Only the block size: the virtual size of a raw source that is
                # not a multiple of 64 KiB is rounded up to one (#821), which
                # keeps 1 GiB + 512 above the threshold all the same.
                self.assertEqual(json.loads(r.stdout)['cluster-size'], block_size)


class TestConvertVhdxSizeLimit(InstarTestBase):
    """convert and dd refuse a VHDX output above 64 TiB before opening it.

    qemu-img refuses to create such a VHDX (vhdx_co_create, qemu 7.0.0
    block/vhdx.c). The 65 TiB source is a sparse qcow2, so nothing here
    allocates more than its metadata.
    """

    CEILING = f'exceeds the VHDX maximum of 64 TiB ({64 << 40} bytes)'
    SIZE = 65 << 40

    def _sparse_65_tib_qcow2(self, td):
        path = Path(td) / 'src.qcow2'
        r = subprocess.run([str(self.get_instar_binary()), 'create', '-f', 'qcow2', str(path), str(self.SIZE)],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return path

    def test_convert_refuses_without_creating_the_output(self):
        with tempfile.TemporaryDirectory() as td:
            src = self._sparse_65_tib_qcow2(td)
            out = Path(td) / 'out.vhdx'
            _, stderr, rc = self.run_instar_convert(src, out, output_format='vhdx')
            self.assertNotEqual(rc, 0)
            self.assertIn(f'convert: virtual size {self.SIZE} {self.CEILING}', stderr)
            self.assertFalse(out.exists(), 'a refused convert left an output file')

    def test_dd_refuses_without_creating_the_output(self):
        with tempfile.TemporaryDirectory() as td:
            src = self._sparse_65_tib_qcow2(td)
            out = Path(td) / 'out.vhdx'
            _, stderr, rc = self.run_instar_dd([f'if={src}', f'of={out}'], output_format='vhdx')
            self.assertNotEqual(rc, 0)
            self.assertIn(f'dd: virtual size {self.SIZE} {self.CEILING}', stderr)
            self.assertFalse(out.exists(), 'a refused dd left an output file')


class TestConvertDmgToRaw(InstarTestBase):
    """DMG (Apple UDIF) convert-to-raw byte parity.

    Pins dmg as a real read format rather than an issue-#444 detect-only
    refusal.  dmg-simple is a 4 MiB UDIF image with two
    zlib-wrapped UDZO chunks (chunk 0 covers [0, 2 MiB), chunk 1 covers
    [2 MiB, 4 MiB)); instar convert-to-raw must reproduce qemu-img
    convert byte-for-byte.  The fixture carries a ``.dmg`` extension so
    unforced qemu-img probes it as dmg (qemu's dmg probe is filename-only).
    Modelled on TestConvertQcow1ToRaw's parity
    smoke, but reads the manifest fixture directly since DMGs cannot be
    created locally (only the testdata generator builds them).
    """

    def setUp(self):
        super().setUp()
        # This class compares instar against qemu-img for dmg; without
        # that driver the host qemu cannot act as the oracle at all.
        self.skip_unless_qemu_supports('dmg')

    def test_convert_dmg_simple(self):
        """Convert dmg-simple to raw with byte parity vs qemu-img."""
        image = self.get_image('dmg-simple')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        with ScratchFile(suffix='.raw') as instar_raw, \
                ScratchFile(suffix='.raw') as qemu_raw:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(instar_raw.name), timeout=120
            )
            self.assertEqual(
                rc, 0, f'instar convert failed for dmg-simple: {stderr}'
            )

            q_stdout, q_stderr, q_rc = self.run_qemu_img_convert(
                image.path, Path(qemu_raw.name), timeout=120
            )
            self.assertEqual(
                q_rc, 0, f'qemu-img convert failed for dmg-simple: {q_stderr}'
            )

            self.assert_bytes_identical(
                Path(instar_raw.name).read_bytes(),
                Path(qemu_raw.name).read_bytes(),
                'convert output for dmg-simple differs from qemu-img'
            )

    # ------------------------------------------------------------------
    # Fixture matrix: byte parity for the three safe read-path
    # fixtures beyond dmg-simple (mixed chunk types, multipart mish
    # composition, the old resource-fork table path).
    # ------------------------------------------------------------------

    @staticmethod
    def _pattern_sectors(label, sector_count):
        """Mirror the testdata generator's ``pattern_sectors`` helper.

        A labelled ASCII line tiled to fill ``sector_count`` * 512 bytes,
        letting the multipart-concatenation test reconstruct the expected
        raw content without shelling out to the generator.
        """
        unit = ('%s\n' % label).encode('ascii')
        size = sector_count * 512
        reps = (size // len(unit)) + 1
        return (unit * reps)[:size]

    def _assert_convert_parity(self, image_id):
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        with ScratchFile(suffix='.raw') as instar_raw, \
                ScratchFile(suffix='.raw') as qemu_raw:
            _, stderr, rc = self.run_instar_convert(
                image.path, Path(instar_raw.name), timeout=120)
            self.assertEqual(
                rc, 0, f'instar convert failed for {image_id}: {stderr}')

            _, q_stderr, q_rc = self.run_qemu_img_convert(
                image.path, Path(qemu_raw.name), timeout=120)
            self.assertEqual(
                q_rc, 0, f'qemu-img convert failed for {image_id}: {q_stderr}')

            self.assert_bytes_identical(
                Path(instar_raw.name).read_bytes(),
                Path(qemu_raw.name).read_bytes(),
                f'convert output for {image_id} differs from qemu-img')

    def test_convert_dmg_mixed(self):
        """Convert dmg-mixed to raw (zero + raw + zlib + ignore chunks)."""
        self._assert_convert_parity('dmg-mixed')

    def test_convert_dmg_multipart(self):
        """Convert dmg-multipart to raw (two mish blocks at absolute sectors)."""
        self._assert_convert_parity('dmg-multipart')

    def test_convert_dmg_rsrc_fork(self):
        """Convert dmg-rsrc-fork to raw (the old resource-fork table path)."""
        self._assert_convert_parity('dmg-rsrc-fork')

    def test_convert_dmg_multipart_equals_concatenation(self):
        """dmg-multipart convert equals the concatenation of its two parts.

        The generator composes the disk from two mish blocks: part 0
        (label INSTAR-DMG-MULTIPART-0, 1024 sectors) at absolute sectors
        [0, 1024) and part 1 (INSTAR-DMG-MULTIPART-1, 1024 sectors) at
        [1024, 2048), each a zlib chunk whose compressed_offset is relative
        to DataForkOffset.  A correct absolute-sector (out_offset) walk
        must therefore reproduce part0-bytes ++ part1-bytes exactly.  We
        assert instar == qemu AND both == the reconstructed concatenation,
        the strongest honest form of the composition pin.
        """
        image = self.get_image('dmg-multipart')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        expected = (
            self._pattern_sectors('INSTAR-DMG-MULTIPART-0', 1024)
            + self._pattern_sectors('INSTAR-DMG-MULTIPART-1', 1024))

        with ScratchFile(suffix='.raw') as instar_raw, \
                ScratchFile(suffix='.raw') as qemu_raw:
            _, stderr, rc = self.run_instar_convert(
                image.path, Path(instar_raw.name), timeout=120)
            self.assertEqual(
                rc, 0, f'instar convert failed for dmg-multipart: {stderr}')
            _, q_stderr, q_rc = self.run_qemu_img_convert(
                image.path, Path(qemu_raw.name), timeout=120)
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert failed for dmg-multipart: {q_stderr}')

            instar_bytes = Path(instar_raw.name).read_bytes()
            self.assert_bytes_identical(
                instar_bytes, Path(qemu_raw.name).read_bytes(),
                'dmg-multipart convert output differs from qemu-img')
            self.assertEqual(
                instar_bytes, expected,
                'dmg-multipart convert output does not equal the '
                'concatenation of its two mish parts')

    # ------------------------------------------------------------------
    # DMG read validated through non-raw output formats.  Convert
    # dmg-mixed with instar to qcow2 / vpc, flatten the instar output back
    # to raw with qemu-img, and compare against the canonical qemu-img raw
    # view.  vpc's writer rounds up to CHS geometry, so the flattened raws
    # are compared on their common prefix with any tail required to be
    # zero padding (mirrors TestConvertQcow1ToRaw's output-format checks).
    # ------------------------------------------------------------------

    def _test_dmg_output_format(self, fmt):
        image = self.get_image('dmg-mixed')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        with ScratchFile(suffix='.raw') as ref_raw, \
                ScratchFile(suffix=f'.{fmt}') as instar_out, \
                ScratchFile(suffix='.raw') as flat_raw:
            _, q_stderr, q_rc = self.run_qemu_img_convert(
                image.path, Path(ref_raw.name), timeout=120)
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert to raw failed for dmg-mixed: {q_stderr}')

            _, stderr, rc = self.run_instar_convert(
                image.path, Path(instar_out.name),
                output_format=fmt, timeout=120)
            self.assertEqual(
                rc, 0, f'instar convert dmg-mixed -> {fmt} failed: {stderr}')

            result = subprocess.run(
                ['qemu-img', 'convert', '-O', 'raw',
                 instar_out.name, flat_raw.name],
                capture_output=True, text=True, timeout=120)
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img flatten of instar {fmt} output failed: '
                f'{result.stderr}')

            ref_bytes = Path(ref_raw.name).read_bytes()
            flat_bytes = Path(flat_raw.name).read_bytes()
            n = min(len(ref_bytes), len(flat_bytes))
            self.assert_bytes_identical(
                ref_bytes[:n], flat_bytes[:n],
                f'instar {fmt} output (flattened) differs from qemu raw '
                f'for dmg-mixed in the common prefix')
            self.assertFalse(
                any(ref_bytes[n:]) or any(flat_bytes[n:]),
                f'non-zero tail beyond common prefix for {fmt} '
                f'(ref={len(ref_bytes)} flat={len(flat_bytes)})')

    def test_convert_dmg_mixed_to_qcow2(self):
        """Convert dmg-mixed to qcow2 and validate the read path."""
        self._test_dmg_output_format('qcow2')

    def test_convert_dmg_mixed_to_vpc(self):
        """Convert dmg-mixed to vpc and validate the read path."""
        self._test_dmg_output_format('vpc')

    def test_convert_dmg_gap_error_parity(self):
        """dmg-gap convert fails non-zero cleanly on BOTH instar and qemu.

        The koly SectorCount (16) exceeds the mish coverage (8 sectors), so
        the tail is an uncovered gap.  DMG reads ERROR on a gap rather than
        zero-filling (instar deliberately matches qemu's EIO there), so
        convert fails on both sides -- but the messages differ: qemu emits ``error while
        reading ... Input/output error`` while instar surfaces the generic
        ``convert operation failed``.  This is an error-parity fixture, not
        a byte-parity one; only the non-zero exit and clean termination are
        pinned.  The fixture carries a ``.dmg`` extension so unforced qemu
        probes it as dmg.
        """
        image = self.get_image('dmg-gap')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        with ScratchFile(suffix='.raw') as instar_raw, \
                ScratchFile(suffix='.raw') as qemu_raw:
            i_out, i_err, i_rc = self.run_instar_convert(
                image.path, Path(instar_raw.name), timeout=60)
            self.assertNotEqual(
                i_rc, 0,
                f'instar convert of dmg-gap should fail cleanly; '
                f'stdout={i_out!r} stderr={i_err!r}')

            q_out, q_err, q_rc = self.run_qemu_img_convert(
                image.path, Path(qemu_raw.name), timeout=60)
            self.assertNotEqual(
                q_rc, 0,
                f'qemu-img convert of dmg-gap should fail (EIO on the '
                f'uncovered tail); stdout={q_out!r} stderr={q_err!r}')

    def test_convert_dmg_extensionless_divergence(self):
        """Extensionless DMG: qemu probes raw, instar detects via trailer.

        qemu's dmg probe is purely the ``.dmg`` filename extension: an
        extensionless copy of dmg-simple is probed as
        RAW by an unforced ``qemu-img convert`` -- its output is the whole
        container copied verbatim (11747 bytes, sector-rounded up to 11776),
        NOT the 4 MiB decoded disk.  instar's detection is trailer-based and
        strictly stronger: it finds the koly trailer regardless of filename
        and converts the real UDIF content, byte-identical to the
        extension-ful conversion.  Both behaviours are pinned; the
        divergence is intentional and documented.
        """
        image = self.get_image('dmg-simple')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        tmpdir = tempfile.mkdtemp()
        try:
            noext = os.path.join(tmpdir, 'dmg-simple-noext')
            shutil.copyfile(str(image.path), noext)

            instar_noext = os.path.join(tmpdir, 'instar-noext.raw')
            instar_ext = os.path.join(tmpdir, 'instar-ext.raw')
            qemu_noext = os.path.join(tmpdir, 'qemu-noext.raw')

            # instar: trailer detection ignores the missing extension.
            _, i_err, i_rc = self.run_instar_convert(
                Path(noext), Path(instar_noext), timeout=120)
            self.assertEqual(
                i_rc, 0,
                f'instar convert of extensionless dmg should succeed via '
                f'trailer detection: {i_err}')
            _, e_err, e_rc = self.run_instar_convert(
                image.path, Path(instar_ext), timeout=120)
            self.assertEqual(
                e_rc, 0, f'instar convert of dmg-simple failed: {e_err}')

            instar_noext_bytes = Path(instar_noext).read_bytes()
            self.assert_bytes_identical(
                instar_noext_bytes, Path(instar_ext).read_bytes(),
                'instar extensionless convert differs from the extension-ful '
                'conversion (trailer detection should be filename-agnostic)')
            self.assertEqual(
                len(instar_noext_bytes), 4 * 1024 * 1024,
                'instar should decode the full 4 MiB UDIF disk')

            # qemu (unforced): filename-only probe -> reads the container
            # bytes as raw, NOT the decoded disk.
            result = subprocess.run(
                ['qemu-img', 'convert', '-O', 'raw', noext, qemu_noext],
                capture_output=True, text=True, timeout=120)
            self.assertEqual(
                result.returncode, 0,
                f'qemu-img convert of extensionless dmg (as raw) failed: '
                f'{result.stderr}')
            qemu_noext_bytes = Path(qemu_noext).read_bytes()
            self.assertNotEqual(
                qemu_noext_bytes, instar_noext_bytes,
                'extensionless qemu (raw pass-through) must diverge from '
                'instar (trailer-decoded); this is the documented probe '
                'divergence')
            container_size = image.path.stat().st_size
            self.assertLess(
                len(qemu_noext_bytes), 4 * 1024 * 1024,
                'qemu raw pass-through of the container must be far smaller '
                'than the 4 MiB decoded disk')
            # qemu rounds the container up to the next sector.
            self.assertEqual(
                len(qemu_noext_bytes),
                ((container_size + 511) // 512) * 512,
                'qemu raw output should be the container size rounded up to '
                'a 512-byte sector')
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_convert_qcow2_over_dmg_backing_chain(self):
        """Convert a qcow2 overlay backed by a DMG image; match qemu-img.

        Empirically verified that qemu accepts ``qemu-img create
        -b <dmg> -F dmg`` for a qcow2 overlay and reads the composed chain.
        Builds ``overlay.qcow2`` over a copied dmg-simple in the test
        tmpdir (instar only reads backing files inside the overlay's
        directory), writes a 64 KiB overlay pattern over part of the
        backing, then asserts instar and qemu-img produce identical raw
        output.  This exercises the DMG reader arm in a mid-chain (backing)
        position rather than as the head.  Skipped only if the tested qemu
        refuses -F dmg (it does not on this host).
        """
        image = self.get_image('dmg-simple')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        self.skip_if_hash_mismatch(image)
        if not shutil.which('qemu-io'):
            self.skipTest('qemu-io not available')

        tmpdir = tempfile.mkdtemp()
        try:
            backing = os.path.join(tmpdir, 'backing.dmg')
            overlay = os.path.join(tmpdir, 'overlay.qcow2')
            shutil.copyfile(str(image.path), backing)

            create = subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2',
                 '-b', 'backing.dmg', '-F', 'dmg', 'overlay.qcow2'],
                capture_output=True, text=True, timeout=60, cwd=tmpdir)
            if create.returncode != 0:
                self.skipTest(
                    f'qemu-img does not accept -F dmg backing format: '
                    f'{create.stderr}')

            # Overwrite one 64 KiB region so the composed view mixes overlay
            # and backing (DMG-decoded) data.
            io = subprocess.run(
                ['qemu-io', '-c', 'write -P 0xEE 131072 65536', overlay],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(
                io.returncode, 0, f'qemu-io overlay write failed: {io.stderr}')

            instar_raw = os.path.join(tmpdir, 'instar.raw')
            qemu_raw = os.path.join(tmpdir, 'qemu.raw')

            _, stderr, rc = self.run_instar_convert(
                Path(overlay), Path(instar_raw), timeout=120)
            self.assertEqual(
                rc, 0,
                f'instar convert of qcow2-over-dmg chain failed: {stderr}')

            _, q_stderr, q_rc = self.run_qemu_img_convert(
                Path(overlay), Path(qemu_raw), timeout=120)
            self.assertEqual(
                q_rc, 0,
                f'qemu-img convert of qcow2-over-dmg chain failed: '
                f'{q_stderr}')

            self.assert_bytes_identical(
                Path(instar_raw).read_bytes(),
                Path(qemu_raw).read_bytes(),
                'instar convert of qcow2-over-dmg chain differs from '
                'qemu-img')
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


class TestConvertNoCreate(InstarTestBase):
    """`convert --no-create` writes into the target it was given.

    `-n` had never worked for any format: `execute_convert` opened the
    target through `BackingStore::open`, which is hard-wired to
    `create(true).truncate(true)`, so the target was emptied and its
    capacity then read from its now-zero length. Every run died at the
    first write "exceeds capacity 0" with the user's image already gone
    (#951). `docs/convert.md` promised the opposite: a target given with
    `--no-create` is "kept, whatever it holds".

    The oracle is `qemu-img convert -n`, measured on 10.0.13: it writes
    into the target, leaves the target's own length alone, and refuses a
    target smaller than the source rather than growing it.
    """

    #: Source size, and the target sizes either side of it.
    SOURCE_BYTES = 1024 * 1024
    LARGER_TARGET = 2 * 1024 * 1024
    SMALLER_TARGET = 512 * 1024

    def run_convert_n(self, source, target, *extra, cwd=None, preexec_fn=None, timeout=120):
        cmd = [str(self.get_instar_binary()), 'convert', '-n', '-O', 'raw',
               *[str(a) for a in extra], str(source), str(target)]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           cwd=cwd, preexec_fn=preexec_fn)
        return r.stdout, r.stderr, r.returncode

    def make_source(self, directory):
        """A source whose bytes are recognisable and not all zero."""
        source = Path(directory) / 'src.raw'
        source.write_bytes(bytes(range(256)) * (self.SOURCE_BYTES // 256))
        return source

    def test_no_create_writes_into_the_target(self):
        """A `-n` conversion succeeds and matches `qemu-img convert -n` byte for byte.

        Both tools are given an identically pre-filled target larger than
        the source, so the comparison covers what each leaves in the tail
        past the source's end as well as the converted bytes.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            filler = b'\xcd' * self.LARGER_TARGET
            targets = {}
            for tool in ('instar', 'qemu'):
                target = Path(td) / f'{tool}.raw'
                target.write_bytes(filler)
                if tool == 'instar':
                    _, stderr, rc = self.run_convert_n(source, target)
                else:
                    r = subprocess.run(
                        ['qemu-img', 'convert', '-n', '-O', 'raw', str(source), str(target)],
                        capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
                    stderr, rc = r.stderr, r.returncode
                self.assertEqual(rc, 0, f'{tool} convert -n failed: {stderr}')
                targets[tool] = target.read_bytes()
            self.assertEqual(len(targets['qemu']), self.LARGER_TARGET,
                             'the oracle changed: qemu-img resized the target')
            self.assertEqual(len(targets['instar']), len(targets['qemu']),
                             'instar changed the length of a target it was given')
            self.assert_bytes_identical(targets['instar'], targets['qemu'],
                                        'instar convert -n differs from qemu-img convert -n')

    def test_no_create_keeps_the_target_when_a_write_fails(self):
        """A `-n` run that fails part-way leaves the target holding bytes.

        The test #945's review asked for, which could not be written until
        this worked: before the fix the run died at capacity 0 having
        already emptied the target, so there was nothing to inject into.
        A file-size limit below the target's size fails the writes past
        it, so the run fails with the target still there.
        """
        def limit_file_size():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            half = TestConvertNoCreate.SOURCE_BYTES // 2
            resource.setrlimit(resource.RLIMIT_FSIZE, (half, half))

        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            target = Path(td) / 'tgt.raw'
            target.write_bytes(b'\xcd' * self.LARGER_TARGET)
            _, stderr, rc = self.run_convert_n(source, target, preexec_fn=limit_file_size)
            self.assertNotEqual(rc, 0, 'the injected write failure did not fail the run')
            # The injected failure is named, so this cannot pass on an
            # earlier unrelated one. A file-size limit applies to every
            # file the process writes, and a run that failed before
            # reaching the target leaves it present and the right length
            # for the wrong reason -- untouched rather than written into
            # and kept.
            self.assertIn(f'writing the output image, {target}, failed at offset', stderr)
            self.assertIn(os.strerror(errno.EFBIG), stderr)
            self.assertTrue(target.exists(), f'the target was removed: {stderr}')
            self.assertEqual(target.stat().st_size, self.LARGER_TARGET,
                             f'the target was resized: {stderr}')

    def test_no_create_grows_a_structured_target(self):
        """A qcow2 `-n` target grows past its own file length.

        The capacity a `-n` run exposes cannot come from the target's
        current length: a freshly created qcow2 is a couple of hundred
        kilobytes and the conversion has to write megabytes into it.
        qemu-img does the same -- measured on 10.0.13, a 196,616-byte
        target comes back 1,376,256 bytes -- so the capacity is the one a
        created target would get, floored at the file's own length.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            target = Path(td) / 'tgt.qcow2'
            create = subprocess.run(
                ['qemu-img', 'create', '-q', '-f', 'qcow2', str(target),
                 str(self.SOURCE_BYTES)],
                capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(create.returncode, 0, create.stderr)
            before = target.stat().st_size

            cmd = [str(self.get_instar_binary()), 'convert', '-n', '-O', 'qcow2',
                   str(source), str(target)]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 0, f'convert -n -O qcow2 failed: {r.stderr}')
            self.assertGreater(target.stat().st_size, before,
                               'the target did not grow, so the capacity was its old length')

            check = subprocess.run(['qemu-img', 'check', str(target)],
                                   capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)

            # The bytes, read back through qemu rather than through the
            # writer that just produced them.
            flat = Path(td) / 'readback.raw'
            back = subprocess.run(
                ['qemu-img', 'convert', '-O', 'raw', str(target), str(flat)],
                capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(back.returncode, 0, back.stderr)
            self.assert_bytes_identical(flat.read_bytes(), source.read_bytes(),
                                        'the qcow2 target does not read back as the source')

    #: A source whose virtual size is not a whole number of output
    #: sectors, so the guest writes a zero-padded final sector past the
    #: end of the image. Every `-n` case above it uses a 1 MiB source,
    #: which is a whole number of 64 KiB sectors and so never produced
    #: that padded write at all. It *is* a whole number of 512-byte
    #: units, so the image's virtual size is its file length; the one
    #: case below that needs those two to differ says so.
    NON_ALIGNED_BYTES = 1024 * 1024 + 512

    def make_non_aligned_source(self, directory, size=None):
        """A source whose virtual size is not a multiple of the output sector size."""
        size = self.NON_ALIGNED_BYTES if size is None else size
        source = Path(directory) / 'unaligned.raw'
        pattern = bytes(range(256)) * ((size // 256) + 1)
        source.write_bytes(pattern[:size])
        return source

    def assert_matches_qemu_no_create(self, source, target_bytes, *extra, filler=b'\xcd'):
        """Run both tools into identically pre-filled targets and require identical results.

        The oracle does the work here. `qemu-img convert -n` writes the
        image and nothing else, so every byte of the target past the
        source's virtual size is still the filler afterwards -- which
        makes "did instar touch bytes it had no business touching" a
        byte-for-byte comparison rather than a list of offsets this test
        has to derive for itself.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            written = {}
            for tool in ('instar', 'qemu'):
                target = Path(td) / f'{tool}.raw'
                target.write_bytes(filler * target_bytes)
                if tool == 'instar':
                    _, stderr, rc = self.run_convert_n(source, target, *extra, timeout=300)
                else:
                    r = subprocess.run(
                        ['qemu-img', 'convert', '-n', '-O', 'raw', str(source), str(target)],
                        capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
                    stderr, rc = r.stderr, r.returncode
                self.assertEqual(rc, 0, f'{tool} convert -n failed: {stderr}')
                written[tool] = target.read_bytes()
            self.assertEqual(len(written['qemu']), target_bytes,
                             'the oracle changed: qemu-img resized the target')
            self.assertEqual(len(written['instar']), len(written['qemu']),
                             'instar changed the length of a target it was given')
            self.assert_bytes_identical(
                written['instar'], written['qemu'],
                'instar convert -n differs from qemu-img convert -n')
            return written['instar']

    def test_no_create_keeps_the_bytes_under_the_padded_final_sector(self):
        """A target past the rounded capacity keeps every byte `qemu-img` leaves alone.

        The guest addresses the output in whole `--sector-size` sectors,
        so a source whose virtual size is not a multiple of one makes it
        write a final sector zero-padded out to the next boundary. For an
        output instar created that padding is discarded by the
        truncate-back. Under `-n` it lands on the user's own bytes, and
        holding the file to its original length does not put them back:
        a target longer than the rounded capacity never grew, so there
        was nothing to shorten.

        Measured on the shipping code with a 1 MiB + 512 source and a
        2 MiB target: 65,024 bytes of the target, zeroed and kept, where
        `qemu-img convert -n` leaves them untouched. The same class of
        damage as #951 and #985, arrived at by rounding instead.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_non_aligned_source(td)
            got = self.assert_matches_qemu_no_create(source, self.LARGER_TARGET)
        # The window is named rather than left to the comparison, so a
        # future oracle that also zeroed it could not make this pass.
        # The source is a whole number of 512-byte units, so it starts at
        # the end of the image.
        rounded = 1024 * 1024 + 65536
        self.assertTrue(
            all(b == 0xcd for b in got[self.NON_ALIGNED_BYTES:rounded]),
            'the guest padding was kept over the user\'s bytes past the image')

    def test_no_create_keeps_a_target_that_ends_inside_the_padded_sector(self):
        """A target between the image and the rounded capacity keeps its own bytes too.

        The instance the truncate-back pass hid: here the file does grow
        to the rounded capacity and is shortened again, so the length is
        right and the bytes below its own end are still zeroed. Four
        kilobytes of them, measured on the shipping code.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_non_aligned_source(td)
            got = self.assert_matches_qemu_no_create(source, self.NON_ALIGNED_BYTES + 4096)
        self.assertTrue(
            all(b == 0xcd for b in got[self.NON_ALIGNED_BYTES:]),
            'the guest padding was kept over the tail of a target inside the padded sector')

    def test_no_create_measures_the_window_from_the_virtual_size(self):
        """The window starts at the image's virtual size, not at the source file's length.

        The two differ, and only for a source whose length is not a
        multiple of 512: both tools round a declared virtual size up to
        512, measured on qemu-img 10.0.13, so a 1,048,676-byte raw file
        is an image of 1,049,088 bytes and the 412 bytes between are part
        of it, read as zeros. Writing them is what both tools do.

        So a window measured from the file's length instead would
        preserve the target's old bytes over 412 bytes of the image, and
        every other case here would still pass -- they all use sources
        whose length is already a whole number of 512-byte units.
        """
        unaligned = 1024 * 1024 + 100
        virtual_size = 1024 * 1024 + 512
        with tempfile.TemporaryDirectory() as td:
            source = self.make_non_aligned_source(td, unaligned)
            got = self.assert_matches_qemu_no_create(source, self.LARGER_TARGET)
        self.assertTrue(
            all(b == 0 for b in got[unaligned:virtual_size]),
            'the target\'s old bytes were preserved over part of the image itself')
        self.assertTrue(
            all(b == 0xcd for b in got[virtual_size:1024 * 1024 + 65536]),
            'the guest padding was kept over the user\'s bytes past the image')

    def test_no_create_keeps_the_window_at_a_smaller_sector_size(self):
        """The preserved window is a property of `--sector-size`, not a 64 KiB constant.

        `--sector-size 4096` with a 1 MiB + 512 source gives a
        3,584-byte window -- `[1 MiB + 512, 1 MiB + 4096)` -- rather than
        the 65,024 the default sector size gives. A fix that hard-coded
        the default would pass every other case here and leave these
        3,584 bytes zeroed.

        `--sector-size 512` is the other end of the same rule: the image
        is already a whole number of sectors, so there is no padded write
        and nothing to put back. Both are compared against the same
        oracle, which takes no sector size at all.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_non_aligned_source(td)
            got = self.assert_matches_qemu_no_create(
                source, self.LARGER_TARGET, '--sector-size', '4096')
            self.assertTrue(
                all(b == 0xcd for b in got[self.NON_ALIGNED_BYTES:1024 * 1024 + 4096]),
                'the window was measured against the default sector size '
                'rather than --sector-size')
            self.assert_matches_qemu_no_create(
                source, self.LARGER_TARGET, '--sector-size', '512')

    def test_no_create_into_an_aligned_target_is_unchanged(self):
        """A sector-aligned source has no window, and the earlier cases still hold.

        The guard on the other direction: a 1 MiB source is a whole
        number of 64 KiB sectors, so there is no padded write and nothing
        to put back. A preservation pass that wrote something anyway --
        a window computed with the wrong bound, or a read of the wrong
        offset -- would show up here as a difference from the oracle.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            self.assert_matches_qemu_no_create(source, self.LARGER_TARGET)

    def test_no_create_into_a_structured_target_holding_a_larger_image(self):
        """A `-n` qcow2 target far larger than the new image still reads back as the source.

        The case docs/convert.md's second divergence note describes, and
        the one `test_no_create_grows_a_structured_target` cannot reach:
        its target is a couple of hundred kilobytes that the new image
        immediately outgrows, so nothing of the old file survives to show
        through.

        The risk is specific. `BackingStore::open_rw_existing` neither
        creates nor truncates, so the target's existing bytes are exposed
        to the guest on *read* as well as write -- and a qcow2 writer
        reads back refcount and L1/L2 areas it has not written on the
        assumption that they read as zero. Against a file this run
        created that holds; against one the user supplied and this run
        has only partly overwritten, every such read returns the previous
        image's metadata. A fully allocated 32 MiB target is what makes
        those reads land on real data rather than on a hole.

        So the assertions are the ones the note promises: the file is
        still longer than the image (the documented stale tail), the
        image passes `qemu-img check`, and it reads back through qemu as
        the source byte for byte.

        One case per structured writer, below. All four take
        `open_rw_existing` and all four read back areas they have not
        written, so the risk is the same for each;
        `test_no_create_into_an_existing_vhdx_target` uses a freshly
        created, payload-free target, which reads as zero almost
        everywhere, so a writer assuming an unwritten region reads as
        zero would pass it. A fully allocated target is what makes the
        assumption fail. Separate methods rather than `subTest`, which
        stestr reports as a test that returned no status at all.
        """
        self.assert_no_create_into_an_allocated_target('qcow2')

    def test_no_create_into_a_structured_vmdk_target_holding_a_larger_image(self):
        """The monolithicSparse VMDK writer, against a fully allocated `-n` target."""
        self.assert_no_create_into_an_allocated_target('vmdk')

    def test_no_create_into_a_structured_vpc_target_holding_a_larger_image(self):
        """The VHD writer, against a fully allocated `-n` target."""
        self.assert_no_create_into_an_allocated_target('vpc')

    def test_no_create_into_a_structured_vhdx_target_holding_a_larger_image(self):
        """The dynamic VHDX writer, against a fully allocated `-n` target.

        The writer whose own metadata region is the subject of #883, and
        the one whose existing coverage uses a payload-free target.
        """
        self.assert_no_create_into_an_allocated_target('vhdx')

    def assert_no_create_into_an_allocated_target(self, fmt):
        """`-n` into a fully allocated `fmt` target of 32 MiB reads back as the source."""
        self._require_qemu_img()
        old_bytes = 32 * 1024 * 1024
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)

            # A target that is a real image of something else, allocated
            # across its whole length: a pre-filled raw file converted to
            # the same format, so every block is present and holds bytes
            # that are neither zero nor the source's.
            old_flat = Path(td) / 'old.raw'
            old_flat.write_bytes(b'\xcd' * old_bytes)
            target = Path(td) / f'tgt.{fmt}'
            made = subprocess.run(
                ['qemu-img', 'convert', '-O', fmt, str(old_flat), str(target)],
                capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(made.returncode, 0, made.stderr)
            before = target.stat().st_size
            self.assertGreater(before, old_bytes // 2,
                               'the pre-existing target is not allocated, so nothing can show through')

            cmd = [str(self.get_instar_binary()), 'convert', '-n', '-O', fmt,
                   str(source), str(target)]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            self.assertEqual(r.returncode, 0, f'convert -n -O {fmt} failed: {r.stderr}')

            # The documented divergence: the file keeps the old image's
            # tail, because instar writes from offset zero and never
            # truncates a structured target.
            self.assertEqual(target.stat().st_size, before,
                             'the target was resized, which --no-create promises not to do')

            check = subprocess.run(['qemu-img', 'check', str(target)],
                                   capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            # vpc has no check implementation in qemu (exit 63, "this
            # image format does not support checks"), which is the
            # oracle declining to answer rather than a finding. Named
            # rather than skipped by format, so a qemu that grows one
            # starts being believed here without an edit, and a vpc
            # image that fails a real check is still reported.
            if check.returncode != 0:
                self.assertIn('does not support checks', check.stdout + check.stderr,
                              check.stdout + check.stderr)

            info = subprocess.run(['qemu-img', 'info', '--output=json', str(target)],
                                  capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(info.returncode, 0, info.stderr)
            # vpc and vhdx round a virtual size up to their own geometry,
            # so the figure is the source's size or the next size that
            # format can express -- never the old image's 32 MiB, which
            # is what a header the new image failed to replace would
            # leave behind.
            virtual_size = json.loads(info.stdout)['virtual-size']
            self.assertGreaterEqual(virtual_size, self.SOURCE_BYTES,
                                    'the image declares less than the source it holds')
            self.assertLess(virtual_size, old_bytes,
                            'the new header did not replace the old image\'s virtual size')

            flat = Path(td) / 'readback.raw'
            back = subprocess.run(
                ['qemu-img', 'convert', '-O', 'raw', str(target), str(flat)],
                capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(back.returncode, 0, back.stderr)
            read_back = flat.read_bytes()
            self.assert_bytes_identical(read_back[:self.SOURCE_BYTES], source.read_bytes(),
                                        f'a -n {fmt} target holding an older image does not read '
                                        'back as the source')
            # Past the source, the geometry rounding reads as zero. The
            # old image's 0xcd showing through here is the defect this
            # case exists for, and it would not be caught above.
            self.assertTrue(
                all(b == 0 for b in read_back[self.SOURCE_BYTES:]),
                f'a -n {fmt} target reads back the previous image past the source\'s end')

    def test_no_create_refuses_a_monolithic_flat_target(self):
        """`-n` into a flat VMDK is refused up front, both files untouched.

        A flat VMDK is two files and only one of them is the path the user
        named. instar *derives* the extent's path from the descriptor's
        name rather than reading it out of the descriptor the target
        already has, so there is no way to write into the pair without
        rewriting the descriptor -- creating it where it was absent, and
        repointing it where it named a different extent.

        It used to do exactly that and exit 0: with a 2 MiB extent in
        place and no descriptor, `convert -n -O vmdk --subformat
        monolithicFlat` created the descriptor and shrank the extent to
        the source's virtual size. Both post-passes that finish an output
        skip the `-n` rules for a flat target -- the descriptor write is
        unconditional and the extent's `set_len` is not gated -- so the
        one output whose device file is not the path the user named was
        the one output `-n` did not protect.

        qemu-img 10.0.13 does support the case, because it opens the
        descriptor as an image and writes through the extent that
        descriptor itself names. The divergence is recorded in
        docs/convert.md.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            extent = Path(td) / 'tgt-flat.vmdk'
            extent.write_bytes(b'\xcd' * self.LARGER_TARGET)
            descriptor = Path(td) / 'tgt.vmdk'

            cmd = [str(self.get_instar_binary()), 'convert', '-n', '-O', 'vmdk',
                   '--subformat', 'monolithicFlat', str(source), str(descriptor)]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            self.assertNotEqual(r.returncode, 0, 'a flat VMDK -n target was accepted')
            self.assertIn('--no-create cannot write into the monolithicFlat VMDK target',
                          r.stderr)

            self.assertFalse(descriptor.exists(),
                             '--no-create created the descriptor it was not given')
            self.assertEqual(extent.stat().st_size, self.LARGER_TARGET,
                             '--no-create resized the extent it was given')
            self.assert_bytes_identical(extent.read_bytes(), b'\xcd' * self.LARGER_TARGET,
                                        'a refused run wrote into the extent')

    def test_no_create_refuses_a_flat_target_before_measuring_anything(self):
        """The refusal comes before the target is opened, so a missing extent is not the error.

        The refusal is about what `-n` into a flat VMDK means, not about
        what happens to be on disk: with neither file present it must
        still be the message the user gets, rather than an ENOENT from
        the extent or a short-target complaint quoting the extent's size
        under the descriptor's name.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            cmd = [str(self.get_instar_binary()), 'convert', '-n', '-O', 'vmdk',
                   '--subformat', 'monolithicFlat', str(source), str(Path(td) / 'absent.vmdk')]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn('--no-create cannot write into the monolithicFlat VMDK target',
                          r.stderr)
            self.assertNotIn('--no-create will not grow it', r.stderr)
            self.assertEqual(sorted(p.name for p in Path(td).iterdir()), ['src.raw'])

    def test_no_create_refuses_a_target_smaller_than_the_source(self):
        """A target too small is refused by name, not grown.

        qemu-img refuses the same case with "output file is smaller than
        input file" and leaves the target untouched.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            target = Path(td) / 'small.raw'
            target.write_bytes(b'\xcd' * self.SMALLER_TARGET)
            _, stderr, rc = self.run_convert_n(source, target)
            self.assertNotEqual(rc, 0, 'a short target was accepted')
            self.assertIn('--no-create will not grow it', stderr)
            self.assertIn(str(self.SMALLER_TARGET), stderr)
            self.assertEqual(target.stat().st_size, self.SMALLER_TARGET)
            self.assert_bytes_identical(target.read_bytes(), b'\xcd' * self.SMALLER_TARGET,
                                        'a refused run wrote to the target')

    def test_no_create_into_a_fixed_vpc_target_is_written(self):
        """A fixed VHD target whose length is not a multiple of the output sector size converts.

        Its only footer is in the file's last 512 bytes; probed at the
        output device's 64 KiB sector the footer is padded away and the
        target reads as `unknown`.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            target = Path(td) / 'tgt.vhd'
            subprocess.run(
                ['qemu-img', 'create', '-q', '-f', 'vpc', '-o', 'subformat=fixed',
                 str(target), str(self.SOURCE_BYTES)],
                capture_output=True, check=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertNotEqual(target.stat().st_size % 65536, 0)
            oracle = Path(td) / 'oracle.vhd'
            oracle.write_bytes(target.read_bytes())
            q = subprocess.run(
                ['qemu-img', 'convert', '-n', '-O', 'vpc', str(source), str(oracle)],
                capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(q.returncode, 0, q.stderr)

            cmd = [str(self.get_instar_binary()), 'convert', '-n', '-O', 'vpc',
                   str(source), str(target)]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 0, f'convert -n -O vpc failed: {r.stderr}')

            flat = Path(td) / 'readback.raw'
            back = subprocess.run(
                ['qemu-img', 'convert', '-O', 'raw', str(target), str(flat)],
                capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(back.returncode, 0, back.stderr)
            self.assert_bytes_identical(flat.read_bytes()[:self.SOURCE_BYTES], source.read_bytes(),
                                        'the fixed vpc target does not read back as the source')

    def assert_structured_target_refused(self, create_format, size, out_format, message):
        """A `-n` target qemu-img refuses is refused too, and left untouched (#995).

        instar writes a fresh image over a structured target, so it used
        to read nothing of it and convert into any file at all.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            target = Path(td) / 'tgt.img'
            subprocess.run(
                ['qemu-img', 'create', '-q', '-f', create_format, str(target), str(size)],
                capture_output=True, check=True, timeout=QEMU_TOOL_TIMEOUT)
            before = target.read_bytes()
            oracle = Path(td) / 'oracle.img'
            oracle.write_bytes(before)
            q = subprocess.run(
                ['qemu-img', 'convert', '-n', '-O', out_format, str(source), str(oracle)],
                capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertNotEqual(q.returncode, 0, 'the oracle accepts this target')

            cmd = [str(self.get_instar_binary()), 'convert', '-n', '-O', out_format,
                   str(source), str(target)]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            self.assertNotEqual(r.returncode, 0, f'converted into the target: {r.stdout!r}')
            self.assertIn(message, r.stderr)
            self.assert_bytes_identical(target.read_bytes(), before,
                                        'a refused run wrote to the target')

    def test_no_create_refuses_a_qcow2_target_declaring_less_than_the_source(self):
        self.assert_structured_target_refused(
            'qcow2', self.SMALLER_TARGET, 'qcow2', 'declares a virtual size of')

    def test_no_create_refuses_a_vpc_target_declaring_less_than_the_source(self):
        self.assert_structured_target_refused(
            'vpc', self.SMALLER_TARGET, 'vpc', 'declares a virtual size of')

    def test_no_create_refuses_a_target_not_in_the_output_format(self):
        self.assert_structured_target_refused(
            'raw', self.LARGER_TARGET, 'qcow2', 'is not a qcow2 image')

    def test_no_create_matches_qemu_on_a_source_with_interior_zeros(self):
        """A source with zero ranges leaves the target as qemu-img leaves it.

        The zero-skipping write path and a target that already holds
        bytes are the two halves of the question this test asks: a zero
        range the conversion declines to write leaves the target's old
        bytes showing through, where qemu-img may zero them. Every other
        `-n` case here uses a fully non-zero source, so the two paths
        never met.

        Both tools get an identically pre-filled target, so the
        comparison covers the interior zero range, the data either side
        of it, and the tail past the source's end.
        """
        self._require_qemu_img()
        source_bytes = (bytes(range(256)) * (256 * 1024 // 256)
                        + bytes(512 * 1024)
                        + bytes(range(255, -1, -1)) * (256 * 1024 // 256))
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / 'holes.raw'
            source.write_bytes(source_bytes)
            filler = b'\xcd' * (len(source_bytes) + 64 * 1024)
            results = {}
            for tool in ('instar', 'qemu'):
                target = Path(td) / f'{tool}.raw'
                target.write_bytes(filler)
                if tool == 'instar':
                    _, stderr, rc = self.run_convert_n(source, target)
                else:
                    r = subprocess.run(
                        ['qemu-img', 'convert', '-n', '-O', 'raw', str(source), str(target)],
                        capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
                    stderr, rc = r.stderr, r.returncode
                self.assertEqual(rc, 0, f'{tool} convert -n failed: {stderr}')
                results[tool] = target.read_bytes()
            self.assertEqual(len(results['instar']), len(results['qemu']),
                             'instar changed the length of a target it was given')
            self.assert_bytes_identical(results['instar'], results['qemu'],
                                        'a source with interior zeros left a different target')

    def test_no_create_accepts_a_target_of_exactly_the_source_size(self):
        """A target exactly the source's size is written into, not refused.

        `docs/convert.md` promises it, and the refusal measured the
        target against the sector-rounded capacity virtio exposes rather
        than against the source's virtual size. `--sector-size` defaults
        to 65536, so any source whose virtual size is not a multiple of
        64 KiB had its exactly-sized target refused.

        The length is checked as well: the guest writes whole sectors
        and the capacity is rounded up, so the same rounding could leave
        the target longer than the user set it.
        """
        self._require_qemu_img()
        exact = 1024 * 1024 + 512
        self.assertNotEqual(exact % 65536, 0,
                            'the default sector size has to round this size up')
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / 'src.raw'
            source.write_bytes((bytes(range(256)) * (exact // 256 + 1))[:exact])
            results = {}
            for tool in ('instar', 'qemu'):
                target = Path(td) / f'{tool}.raw'
                target.write_bytes(b'\xcd' * exact)
                if tool == 'instar':
                    _, stderr, rc = self.run_convert_n(source, target)
                else:
                    r = subprocess.run(
                        ['qemu-img', 'convert', '-n', '-O', 'raw', str(source), str(target)],
                        capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
                    stderr, rc = r.stderr, r.returncode
                self.assertEqual(rc, 0, f'{tool} convert -n refused an exactly-sized target: {stderr}')
                self.assertEqual(target.stat().st_size, exact,
                                 f'{tool} changed the length of an exactly-sized target')
                results[tool] = target.read_bytes()
            self.assert_bytes_identical(results['instar'], results['qemu'],
                                        'an exactly-sized target came back different')

    def test_no_create_follows_a_symlinked_target(self):
        """A symlink to a large enough target is written through, not refused.

        The refusal stat'ed the path without following the link, so it
        measured the length of the path the link holds -- a few bytes --
        and refused every symlinked target as short. qemu-img follows
        the link, and so does the open that writes the image.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            real = Path(td) / 'real.raw'
            real.write_bytes(b'\xcd' * self.LARGER_TARGET)
            link = Path(td) / 'link.raw'
            link.symlink_to(real)
            _, stderr, rc = self.run_convert_n(source, link)
            self.assertEqual(rc, 0, f'a symlinked target was refused: {stderr}')
            self.assertTrue(link.is_symlink(), 'the link was replaced with a file')
            self.assertEqual(real.stat().st_size, self.LARGER_TARGET,
                             'the length of the file behind the link changed')
            self.assert_bytes_identical(real.read_bytes()[:self.SOURCE_BYTES],
                                        source.read_bytes(),
                                        'the image was not written through the link')

    def test_no_create_refuses_a_symlink_to_a_short_target(self):
        """Following the link cuts both ways: a link to a short file is refused.

        This is the assertion that tells following the link from not
        measuring it at all. With `symlink_metadata` a symlinked target
        is not a regular file, so the refusal never looks at it and a
        link to a file far too small is accepted -- and then written
        past its end, growing the user's file. Measuring the file the
        link points at refuses it with the same message a direct target
        gets.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            real = Path(td) / 'real.raw'
            real.write_bytes(b'\xcd' * self.SMALLER_TARGET)
            link = Path(td) / 'link.raw'
            link.symlink_to(real)
            _, stderr, rc = self.run_convert_n(source, link)
            self.assertNotEqual(rc, 0, 'a link to a short target was accepted')
            self.assertIn('--no-create will not grow it', stderr)
            self.assertIn(str(self.SMALLER_TARGET), stderr)
            self.assertEqual(real.stat().st_size, self.SMALLER_TARGET,
                             'a refused run resized the file behind the link')

    def test_no_create_accepts_a_character_device_target(self):
        """A device node is not measured as a file, so `-n` into one works.

        A device's `st_size` is 0 and its capacity is not its `st_size`,
        so measuring it as a file refused `convert -n -O raw src
        /dev/sdX` -- the canonical use of `-n` -- as "0 bytes". A device
        is measured from the descriptor instead, with a seek to the end,
        and `/dev/null` answers 0 there as well: a zero from the seek is
        the absence of a capacity rather than a capacity of zero, so it
        is accepted. That fallback is what this pins, and it is what
        keeps the device measurement from reinstating the "0 bytes"
        refusal by the other route.

        `/dev/null` is the device every host has and no test can damage.
        A device with a real capacity takes the other half of the same
        branch -- refused when it is too small -- which needs a loop
        device and privileges this suite does not have; see
        `BackingStore::device_capacity`'s unit tests and the
        "Partly measured" note in docs/convert.md.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            _, stderr, rc = self.run_convert_n(source, Path('/dev/null'))
            self.assertEqual(rc, 0, f'a device-node target was refused: {stderr}')
            self.assertNotIn('--no-create will not grow it', stderr)

    def test_no_create_into_an_existing_vhdx_target(self):
        """A dynamic VHDX `-n` target comes back covering its own regions.

        The #883 extension runs on a `-n` target too, where the file
        being extended is the user's. Growing a structured target is
        documented and is what qemu-img does; ending inside a region the
        image declares is the defect, so both are pinned here.
        """
        self._require_qemu_img()
        self.skip_unless_qemu_supports('vhdx')
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / 'zero.raw'
            with open(source, 'wb') as f:
                f.truncate(64 * 1024 * 1024)
            target = Path(td) / 'tgt.vhdx'
            create = subprocess.run(
                ['qemu-img', 'create', '-q', '-f', 'vhdx', '-o', 'subformat=dynamic',
                 str(target), str(64 * 1024 * 1024)],
                capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(create.returncode, 0, create.stderr)

            cmd = [str(self.get_instar_binary()), 'convert', '-n', '-O', 'vhdx',
                   str(source), str(target)]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            self.assertEqual(r.returncode, 0, f'convert -n -O vhdx failed: {r.stderr}')

            structure = vhdx_structure.parse_vhdx(target)
            declared_end = max(region.offset + region.length
                               for region in structure.region_table_1)
            self.assertGreaterEqual(
                target.stat().st_size, declared_end,
                'the target ends inside a region its own region table declares')
            info = subprocess.run(['qemu-img', 'info', '--output=json', str(target)],
                                  capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(info.returncode, 0, info.stderr)

    def test_no_create_refuses_a_missing_target(self):
        """`-n` never creates: a target that is not there is refused."""
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            target = Path(td) / 'absent.raw'
            _, stderr, rc = self.run_convert_n(source, target)
            self.assertNotEqual(rc, 0, 'a missing target was created')
            self.assertIn('No such file or directory', stderr)
            self.assertFalse(target.exists(), '--no-create created the target')


class TestConvertDetectOnlyRefusal(InstarTestBase):
    """convert refuses detect-only input formats instead of reading raw.

    qed is detected and sized by `instar info` but has no read
    path; convert must refuse it with a typed error rather than silently
    reading the container bytes as raw (issue #444).  iso is deliberately
    exempt (its container bytes *are* its content; qemu-img converts ISOs
    as raw), so its raw pass-through is pinned here explicitly.
    """

    def _refusal_image(self, image_id):
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')
        return image

    def _assert_refused(self, image_id, fmt):
        image = self._refusal_image(image_id)
        with ScratchFile(suffix='.raw') as out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(out.name)
            )
        self.assertNotEqual(
            rc, 0,
            f'convert should refuse {fmt} input; stdout={stdout!r} '
            f'stderr={stderr!r}'
        )
        expected = (
            f"convert: input format '{fmt}' is detected but not supported "
            f'for reading (detection and info only)'
        )
        self.assertIn(
            expected, stdout + stderr,
            f'missing typed refusal for {fmt}: stderr={stderr!r}'
        )

    def test_convert_refuses_qed(self):
        """convert refuses a qed input with the typed message."""
        self._assert_refused('qed-simple', 'qed')

    def test_convert_refuses_bochs(self):
        """convert refuses a bochs-growing input with the typed message."""
        self._assert_refused('bochs-growing', 'bochs')

    def test_convert_refuses_cloop(self):
        """convert refuses a cloop-simple input with the typed message."""
        self._assert_refused('cloop-simple', 'cloop')

    # NOTE: dmg is not refused here.  DMG (Apple UDIF) is a real read
    # format: the chain discovery variant maps "dmg" to a reader arm, so
    # convert reads it byte-for-byte instead of gating it.  The convert
    # byte-parity smoke lives in TestConvertDmgToRaw below.

    def test_convert_refuses_midchain_qed(self):
        """convert refuses when a qcow2 overlay's backing file is qed.

        Proves the central chain-discovery gate covers mid-chain
        positions: the qcow2 head parses fine, but the qed backing layer
        is refused with the same typed message.
        """
        qed = self._refusal_image('qed-simple')
        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            backing = tmpdir / 'backing.qed'
            shutil.copy(qed.path, backing)
            overlay = tmpdir / 'overlay.qcow2'
            # Backing file in the same directory as the overlay keeps it
            # inside the default backing-path allowlist (image dir).
            # Building the overlay needs a qemu that knows qed; the
            # RHEL-family builds do not carry that driver.
            self.skip_unless_qemu_supports('qed')
            subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2',
                 '-b', 'backing.qed', '-F', 'qed', str(overlay), '10M'],
                capture_output=True, check=True,
            )
            out = tmpdir / 'out.raw'
            stdout, stderr, rc = self.run_instar_convert(overlay, out)
        self.assertNotEqual(
            rc, 0,
            f'convert should refuse qed backing layer; stderr={stderr!r}'
        )
        expected = (
            "convert: input format 'qed' is detected but not supported "
            'for reading (detection and info only)'
        )
        self.assertIn(expected, stdout + stderr, f'stderr={stderr!r}')

    def test_convert_iso_passthrough(self):
        """convert keeps reading iso as raw (deliberate qemu parity).

        Pins the raw pass-through: rc 0, output is the exact 376832-byte
        container length -- the file's own length rounded up to a sector,
        as qemu-img sizes a raw source -- not the 64 KiB-padded 393216
        the guest's virtio device reports (#821).
        """
        image = self._refusal_image('iso-simple')
        with ScratchFile(suffix='.raw') as out:
            stdout, stderr, rc = self.run_instar_convert(
                image.path, Path(out.name)
            )
            self.assertEqual(rc, 0, f'iso convert should succeed; stderr={stderr!r}')
            self.assertEqual(os.path.getsize(out.name), 376832)


class TestStructuredOutputToADeviceNode(InstarTestBase):
    """A structured conversion into a device node finishes instead of failing at the end.

    The two post-passes that finish an output -- extending a dynamic
    VHDX to the end of its declared metadata region (#883) and flushing
    a structured image before reporting success (#946) -- are both
    defined in terms of a file this run sized and dirtied. A device node
    is neither. `ftruncate` on a character device fails with `EINVAL`,
    and so does `fsync` on `/dev/null`, whose `null_fops` defines no
    `fsync` at all, so running either unconditionally failed the
    conversion at the very end, after the whole image had been written.

    That contradicted two tables this change added: `docs/convert.md`
    says a device target is "written into, not measured as a file", and
    the failed-conversion table treats a node as the user's to leave
    alone. `test_no_create_accepts_a_character_device_target` covers the
    same ground for `-O raw`, which takes neither post-pass, so these
    are the cases that reach them.

    `/dev/null` is the device every host has and no test can damage. A
    block device takes the flush branch for real -- it can be flushed,
    and is -- but needs a loop device and privileges this suite does not
    have.
    """

    DEVICE = Path('/dev/null')
    SOURCE_BYTES = 1024 * 1024

    def make_source(self, directory):
        """A source with recognisable, non-zero bytes."""
        source = Path(directory) / 'src.raw'
        source.write_bytes(bytes(range(256)) * (self.SOURCE_BYTES // 256))
        return source

    def convert_to_device(self, *args, timeout=120):
        cmd = [str(self.get_instar_binary()), 'convert', *[str(a) for a in args]]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout, r.stderr, r.returncode

    def assert_device_conversion_succeeds(self, *args):
        """Convert into /dev/null and require a clean exit."""
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            _, stderr, rc = self.convert_to_device(*args, source, self.DEVICE)
            self.assertEqual(rc, 0, f'a device-node target was refused: {stderr}')
            # The two failures this guards against are named, so a
            # future refusal for one of these reasons is reported as
            # itself rather than as a bare exit status.
            self.assertNotIn('to flush it failed', stderr)
            self.assertNotIn('end of its metadata region', stderr)

    def test_qcow2_to_a_character_device(self):
        """`convert -O qcow2` into /dev/null reaches the flush and survives it."""
        self.assert_device_conversion_succeeds('-O', 'qcow2')

    def test_vhdx_to_a_character_device(self):
        """`convert -O vhdx` takes the #883 extension branch as well as the flush."""
        self.assert_device_conversion_succeeds('-O', 'vhdx')

    def test_no_create_qcow2_to_a_character_device(self):
        """The `-n` path documents a device target as written into, so it must finish."""
        self.assert_device_conversion_succeeds('-n', '-O', 'qcow2')

    def test_no_create_vhdx_to_a_character_device(self):
        """`-n -O vhdx` is the case both post-passes and the `-n` docs meet."""
        self.assert_device_conversion_succeeds('-n', '-O', 'vhdx')
