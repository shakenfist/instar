"""qcow2 output: compression, large clusters and extended L2."""

import json
import os
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase
from helpers.scratch import ScratchFile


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
