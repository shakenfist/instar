"""VHD sources and output."""

import json
import subprocess
from pathlib import Path

from base import InstarTestBase
from helpers.scratch import ScratchFile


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
