"""Raw and qcow2 conversions, their errors, and the inputs convert refuses."""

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
from helpers import vhdx_structure
from helpers.scratch import ScratchFile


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
