"""Tests for check operation format detection and validation."""

import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from base import InstarTestBase
from helpers.scratch import ScratchFile


class TestCheckFormatDetection(InstarTestBase):
    """Test that check operation correctly detects and validates formats."""

    def test_check_qcow2_corrupt_detected(self):
        """The corrupt bit is reported as a flag, not counted as an error.

        qemu-img check opens a corrupt-flagged image and reports only what
        its walk finds, so a structurally sound one exits 0 (#1140).
        """
        image = self.get_image('qcow2-corrupt')
        stdout, stderr, rc = self.run_instar_check(
            image.path, output_format='json'
        )

        self.assertIn('qcow2', stdout.lower())
        result = json.loads(stdout)
        self.assertTrue(
            result.get('corrupt', False),
            'corrupt flag should be True for qcow2-corrupt.qcow2'
        )
        self.assertEqual(0, result['check-errors'], stdout)
        self.assertEqual(0, result['corruptions'], stdout)
        self.assertEqual(0, rc, f'stdout {stdout!r} stderr {stderr!r}')

    def test_check_vmdk_format_detected(self):
        """Check operation should detect VMDK format (not report as raw)."""
        # Use the plaso VMDK test image
        testdata_root = self._testdata_root
        vmdk_path = testdata_root / 'downloaded' / 'plaso' / 'image.vmdk'

        if not vmdk_path.exists():
            self.skipTest(f'VMDK test image not found: {vmdk_path}')

        stdout, stderr, rc = self.run_instar_check(
            vmdk_path, output_format='json'
        )

        # Parse JSON to check format
        result = json.loads(stdout)
        self.assertEqual(
            result.get('format', '').lower(), 'vmdk',
            'VMDK should be detected as vmdk, not raw'
        )

    def test_check_flat_vmdk_descriptor_is_clean(self):
        """A monolithicFlat VMDK checks clean, and is named vmdk.

        A flat extent is its sectors byte for byte: no grain directory,
        no grain table, nothing to walk. `qemu-img check` reports "No
        errors were found" and exits 0 for one. instar used to exit 63
        with "This image format (raw) does not support checks" -- raw,
        because the descriptor's device is its extent files laid end to
        end and the header read lands in the first extent's payload
        (#822).
        """
        image = self.get_image('vmdk-flat-1m')
        stdout, stderr, rc = self.run_instar_check(image.path)
        self.assertEqual(
            rc, 0,
            f'expected a clean check: rc={rc} stdout={stdout!r} '
            f'stderr={stderr!r}')
        self.assertIn('No errors were found', stdout)

        stdout, stderr, rc = self.run_instar_check(
            image.path, output_format='json')
        self.assertEqual(rc, 0, f'json check failed: stderr={stderr!r}')
        result = json.loads(stdout)
        self.assertEqual(result.get('format', '').lower(), 'vmdk')
        self.assertEqual(result.get('check-errors', -1), 0)
        self.assertEqual(result.get('corruptions', -1), 0)

    def test_check_flat_vmdk_descriptor_matches_qemu_img(self):
        """instar and qemu-img agree on a flat descriptor's verdict."""
        image = self.get_image('vmdk-flat-10m')
        _, _, instar_rc = self.run_instar_check(image.path)
        qemu_stdout, qemu_stderr, qemu_rc = self.run_qemu_img_check(
            image.path)
        self.assertEqual(
            instar_rc, qemu_rc,
            f'instar rc={instar_rc} qemu rc={qemu_rc} '
            f'qemu stdout={qemu_stdout!r} stderr={qemu_stderr!r}')
        self.assertEqual(instar_rc, 0)

    def test_check_flat_vmdk_descriptor_under_quirks_is_unchecked_raw(self):
        """`--unsafe-quirks` answers a flat descriptor as unchecked raw.

        The quirks mode detects the extent payload, not the descriptor,
        so it exits 63 naming `raw` where the default and qemu-img exit
        0. docs/check.md records this as the one place the quirks mode
        is further from qemu-img; this keeps that sentence true.
        """
        image = self.get_image('vmdk-flat-1m')
        stdout, stderr, rc = self.run_instar_check(
            image.path, unsafe_quirks=True)
        self.assertEqual(
            rc, 63, f'stdout={stdout!r} stderr={stderr!r}')
        self.assertIn('This image format (raw) does not support checks',
                      stdout + stderr)

    def test_check_multi_extent_flat_vmdk_is_clean(self):
        """A twoGbMaxExtentFlat descriptor checks clean too.

        Several flat extents are still only flat extents, which is what
        `docs/check.md` has always claimed for this subformat.
        """
        image = self.get_image('vmdk-multi-flat')
        stdout, stderr, rc = self.run_instar_check(image.path)
        self.assertEqual(
            rc, 0,
            f'expected a clean check: rc={rc} stdout={stdout!r} '
            f'stderr={stderr!r}')
        self.assertIn('No errors were found', stdout)

    def test_check_sparse_vmdk_descriptor_is_walked(self):
        """A twoGbMaxExtentSparse descriptor is walked, not refused.

        Its device starts with the first extent's own VMDK4 header, so
        detection names it vmdk and the grain directory behind it is
        validated, exiting 0 as `qemu-img check` does. Taking the
        format from the descriptor instead, as a flat-led one is, would
        turn that walk into "does not support checks" and exit 63 --
        which is what the flat-descriptor change briefly did to this
        subformat. Built here rather than taken from the manifest so
        the case needs no test data beyond qemu-img.
        """
        if shutil.which('qemu-img') is None:
            self.skipTest('qemu-img not available')
        with tempfile.TemporaryDirectory() as td:
            image = Path(td) / 'split.vmdk'
            r = subprocess.run(
                ['qemu-img', 'create', '-q', '-f', 'vmdk',
                 '-o', 'subformat=twoGbMaxExtentSparse', str(image),
                 '2049M'],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(0, r.returncode, r.stderr)

            stdout, stderr, rc = self.run_instar_check(
                image, output_format='json')
            qemu_stdout, qemu_stderr, qemu_rc = self.run_qemu_img_check(
                image)
            self.assertEqual(
                rc, 0,
                f'expected a walked, clean check: rc={rc} '
                f'stdout={stdout!r} stderr={stderr!r}')
            self.assertEqual(rc, qemu_rc, f'qemu said {qemu_stdout!r}')
            result = json.loads(stdout)
            self.assertEqual(result.get('format', '').lower(), 'vmdk')
            self.assertEqual(result.get('check-errors', -1), 0)
            # A walk counts clusters; a not-supported answer has none.
            self.assertGreater(result.get('total-clusters', 0), 0, stdout)

    def test_check_stream_optimized_incompressible_grain(self):
        """A grain that deflates to more than a grain is not a corruption.

        Deflate expands data it cannot compress, and qemu reads a
        compressed grain of up to two grains' length. check refused any
        longer than one, which is what failed the vyos image once its
        footer was found (#1141). The footer half of that issue is
        proven by the `vmdk-v3` and vyos baselines in
        test_check_report: qemu-img writes the grain directory's real
        offset into the header, so an image built here never reaches
        the footer.
        """
        if shutil.which('qemu-img') is None:
            self.skipTest('qemu-img not available')
        with tempfile.TemporaryDirectory() as td:
            raw = Path(td) / 'source.raw'
            with raw.open('wb') as f:
                f.truncate(4 * 1024 * 1024)
                f.seek(1024 * 1024)
                f.write(random.Random(7).randbytes(114688))
            image = Path(td) / 'stream.vmdk'
            r = subprocess.run(
                ['qemu-img', 'convert', '-q', '-f', 'raw', '-O', 'vmdk',
                 '-o', 'subformat=streamOptimized', str(raw), str(image)],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(0, r.returncode, r.stderr)

            stdout, stderr, rc = self.run_instar_check(
                image, output_format='json')
            qemu_stdout, qemu_stderr, qemu_rc = self.run_qemu_img_check(
                image)
            self.assertEqual(
                0, rc, f'stdout={stdout!r} stderr={stderr!r}')
            self.assertEqual(rc, qemu_rc, f'qemu said {qemu_stdout!r}')
            result = json.loads(stdout)
            self.assertEqual(0, result['check-errors'], stdout)
            self.assertGreater(result.get('total-clusters', 0), 0, stdout)

    def test_check_vmdk_unsafe_quirks_raw(self):
        """With --unsafe-quirks, VMDK should be reported as raw."""
        testdata_root = self._testdata_root
        vmdk_path = testdata_root / 'downloaded' / 'plaso' / 'image.vmdk'

        if not vmdk_path.exists():
            self.skipTest(f'VMDK test image not found: {vmdk_path}')

        stdout, stderr, rc = self.run_instar_check(
            vmdk_path, output_format='json', unsafe_quirks=True
        )

        # Parse JSON to check format
        result = json.loads(stdout)
        self.assertEqual(
            result.get('format', '').lower(), 'raw',
            'With --unsafe-quirks, VMDK should be reported as raw'
        )


class TestCheckCorruptImages(InstarTestBase):
    """Test check operation with deliberately corrupt images.

    TODO: These tests are placeholders pending creation of corrupt test images
    in instar-testdata/custom/format-coverage/. The required images are:
    - vmdk-corrupt-version.vmdk: VMDK with invalid version (255)
    - vhdx-corrupt-region.vhdx: VHDX with invalid region table signature
    - vhd-corrupt-disktype.vhd: VHD with invalid disk type (255)

    Tests will skip gracefully until images are created.
    See docs/quirks/detection.md "Test Images (Planned)" section for details.
    """

    def test_vmdk_corrupt_version(self):
        """VMDK with invalid version should report corruption."""
        testdata_root = self._testdata_root
        vmdk_path = (
            testdata_root / 'custom' / 'format-coverage' /
            'vmdk-corrupt-version.vmdk'
        )

        if not vmdk_path.exists():
            self.skipTest(f'Corrupt VMDK not found: {vmdk_path}')

        stdout, stderr, rc = self.run_instar_check(
            vmdk_path, output_format='json'
        )

        # Should detect VMDK format
        result = json.loads(stdout)
        self.assertIn(
            result.get('format', '').lower(), ['vmdk', 'vmdk4'],
            'Should detect as VMDK format'
        )

        # Should report corruption (check-errors > 0 or corruptions > 0)
        errors = result.get('check-errors', 0) + result.get('corruptions', 0)
        self.assertGreater(
            errors, 0,
            'Corrupt VMDK should report errors'
        )

    def test_vmdk_corrupt_descriptor(self):
        """VMDK with descriptor beyond file should report corruption."""
        testdata_root = self._testdata_root
        vmdk_path = (
            testdata_root / 'custom' / 'format-coverage' /
            'vmdk-corrupt-descriptor.vmdk'
        )

        if not vmdk_path.exists():
            self.skipTest(
                f'Corrupt VMDK not found: {vmdk_path}'
            )

        stdout, stderr, rc = self.run_instar_check(
            vmdk_path, output_format='json'
        )

        result = json.loads(stdout)
        self.assertIn(
            result.get('format', '').lower(),
            ['vmdk', 'vmdk4'],
            'Should detect as VMDK format'
        )

        self.assertGreater(
            result.get('corruptions', 0), 0,
            'VMDK with corrupt descriptor offset should '
            'report corruption'
        )

    def test_vhdx_corrupt_region(self):
        """VHDX with invalid region table should report corruption."""
        testdata_root = self._testdata_root
        vhdx_path = (
            testdata_root / 'custom' / 'format-coverage' /
            'vhdx-corrupt-region.vhdx'
        )

        if not vhdx_path.exists():
            self.skipTest(f'Corrupt VHDX not found: {vhdx_path}')

        stdout, stderr, rc = self.run_instar_check(
            vhdx_path, output_format='json'
        )

        # Should detect VHDX format
        result = json.loads(stdout)
        self.assertEqual(
            result.get('format', '').lower(), 'vhdx',
            'Should detect as VHDX format'
        )

        # Should report corruption
        errors = result.get('check-errors', 0) + result.get('corruptions', 0)
        self.assertGreater(
            errors, 0,
            'Corrupt VHDX should report errors'
        )

    def test_vhd_corrupt_disktype(self):
        """A checksum-consistent VHD with an invalid disk type faults.

        The fixture carries two defects at once: `disk_type` 255, and a
        checksum field left at zero, which no VHD writer produces.
        qemu-img refuses it for the checksum before it ever looks at
        the disk type ("Incorrect header checksum"), and so does every
        instar reader since #583. `check` is the deliberate exception:
        it decodes a footer without verifying it so that it can report
        the mismatch as a finding. The fixture's manifest entry sets
        `skip_qemu_img`, which is how the checksum went unnoticed.

        So the test states both halves. The fixture as shipped is a VHD
        `check` reports as corrupt, and a copy with its checksum made
        consistent -- corrupt in the one way its name claims -- is a VHD
        whose disk type `check` still faults.
        """
        testdata_root = self._testdata_root
        vhd_path = (
            testdata_root / 'custom' / 'format-coverage' /
            'vhd-corrupt-disktype.vhd'
        )

        if not vhd_path.exists():
            self.skipTest(f'Corrupt VHD not found: {vhd_path}')

        stdout, stderr, rc = self.run_instar_check(
            vhd_path, output_format='json'
        )
        result = json.loads(stdout)
        # A cookie at offset 0 is a VHD by probe, as qemu's is; calling it
        # anything else would hand the footer to another reader as data.
        self.assertIn(
            result.get('format', '').lower(), ['vhd', 'vpc'],
            'a VHD whose footer checksum fails was not diagnosed as a VHD'
        )
        self.assertGreater(
            result.get('check-errors', 0) + result.get('corruptions', 0), 0,
            'a VHD whose footer checksum fails was reported as clean'
        )

        with tempfile.TemporaryDirectory() as td:
            consistent = Path(td) / 'vhd-corrupt-disktype-consistent.vhd'
            footer = bytearray(vhd_path.read_bytes())
            self.assertEqual(
                struct.unpack_from('>I', footer, 60)[0], 255,
                'the fixture is meant to carry disk type 255')
            # The checksum is the ones' complement of the footer's
            # other 508 bytes, so it is computed with the field zeroed.
            struct.pack_into('>I', footer, 64, 0)
            struct.pack_into('>I', footer, 64, (~sum(footer[:512])) & 0xFFFFFFFF)
            consistent.write_bytes(bytes(footer))

            stdout, stderr, rc = self.run_instar_check(
                consistent, output_format='json'
            )
            result = json.loads(stdout)
            self.assertIn(
                result.get('format', '').lower(), ['vhd', 'vpc'],
                'Should detect as VHD/VPC format'
            )

            # Should report corruption
            errors = (result.get('check-errors', 0)
                      + result.get('corruptions', 0))
            self.assertGreater(
                errors, 0,
                'Corrupt VHD should report errors'
            )


class TestCheckQcow2Validation(InstarTestBase):
    """Test improved QCOW2 structural validation.

    Uses deliberately corrupt images from
    instar-testdata/custom/check-validation/ to verify overlap
    detection, refcount validation, and leak detection.
    """

    def _get_check_validation_path(self, filename):
        """Get path to a check-validation test image."""
        path = (
            self._testdata_root / 'custom' /
            'check-validation' / filename
        )
        if not path.exists():
            self.skipTest(
                f'Test image not found: {path}. '
                f'Run create-corrupt-images.py first.'
            )
        return path

    def test_clean_qcow2_no_errors(self):
        """Clean QCOW2 should report 0 errors across all fields."""
        path = self._get_check_validation_path(
            'qcow2-clean-with-data.qcow2'
        )
        stdout, stderr, rc = self.run_instar_check(
            path, output_format='json'
        )

        self.assertEqual(rc, 0, f'Clean image failed: {stderr}')
        result = json.loads(stdout)
        self.assertEqual(result['format'], 'qcow2')
        self.assertEqual(result['check-errors'], 0)
        self.assertEqual(result['corruptions'], 0)
        self.assertEqual(result['leaks'], 0)
        self.assertEqual(result['refcount-errors'], 0)

    def test_clean_qcow2_cluster_count(self):
        """Clean QCOW2 should report correct allocated clusters."""
        path = self._get_check_validation_path(
            'qcow2-clean-with-data.qcow2'
        )
        stdout, stderr, rc = self.run_instar_check(
            path, output_format='json'
        )

        result = json.loads(stdout)
        # 4 data clusters; the L2 table is metadata, not allocation.
        self.assertEqual(
            result['allocated-clusters'], 4,
            'Should report 4 allocated clusters, as qemu-img check does'
        )

    def test_overlapping_clusters_detected(self):
        """Overlapping L2 entries should be detected as corruption."""
        path = self._get_check_validation_path(
            'qcow2-overlapping-clusters.qcow2'
        )
        stdout, stderr, rc = self.run_instar_check(
            path, output_format='json'
        )

        self.assertNotEqual(rc, 0, 'Should exit non-zero')
        result = json.loads(stdout)
        self.assertGreater(
            result['corruptions'], 0,
            'Should detect overlapping cluster corruption'
        )

    def test_refcount_zero_detected(self):
        """Referenced cluster with refcount=0 should be detected."""
        path = self._get_check_validation_path(
            'qcow2-refcount-zero.qcow2'
        )
        stdout, stderr, rc = self.run_instar_check(
            path, output_format='json'
        )

        self.assertNotEqual(rc, 0, 'Should exit non-zero')
        result = json.loads(stdout)
        self.assertGreater(
            result['refcount-errors'], 0,
            'Should detect refcount=0 for referenced cluster'
        )

    def test_leaked_cluster_detected(self):
        """Cluster with refcount>0 but no L2 reference = leak."""
        path = self._get_check_validation_path(
            'qcow2-leaked-cluster.qcow2'
        )
        stdout, stderr, rc = self.run_instar_check(
            path, output_format='json'
        )

        self.assertNotEqual(rc, 0, 'Should exit non-zero')
        result = json.loads(stdout)
        self.assertGreater(
            result['leaks'], 0,
            'Should detect leaked cluster'
        )
        self.assertEqual(
            result['corruptions'], 0,
            'Leaked cluster should not be reported as corruption'
        )

    def test_clean_matches_qemu_img_end_offset(self):
        """image-end-offset should match qemu-img check."""
        path = self._get_check_validation_path(
            'qcow2-clean-with-data.qcow2'
        )

        # Run both tools
        instar_stdout, _, instar_rc = self.run_instar_check(
            path, output_format='json'
        )
        qemu_stdout, _, qemu_rc = self.run_qemu_img_check(
            path, output_format='json'
        )

        if qemu_rc != 0 and qemu_rc != 3:
            self.skipTest(
                f'qemu-img check failed unexpectedly: rc={qemu_rc}'
            )

        instar_result = json.loads(instar_stdout)
        qemu_result = json.loads(qemu_stdout)

        self.assertEqual(
            instar_result['image-end-offset'],
            qemu_result['image-end-offset'],
            'image-end-offset should match qemu-img check'
        )


class TestCheckUnsafeQuirksMode(InstarTestBase):
    """Test that unsafe_quirks mode matches qemu-img behavior.

    TODO: test_unsafe_quirks_skips_vmdk_validation depends on
    vmdk-corrupt-version.vmdk from TestCheckCorruptImages. See that class
    docstring for details on the pending test image creation.
    """

    def test_unsafe_quirks_skips_vmdk_validation(self):
        """With --unsafe-quirks, corrupt VMDK should not report errors."""
        testdata_root = self._testdata_root
        vmdk_path = (
            testdata_root / 'custom' / 'format-coverage' /
            'vmdk-corrupt-version.vmdk'
        )

        if not vmdk_path.exists():
            self.skipTest(f'Corrupt VMDK not found: {vmdk_path}')

        stdout, stderr, rc = self.run_instar_check(
            vmdk_path, output_format='json', unsafe_quirks=True
        )

        # With unsafe_quirks, should be detected as raw
        result = json.loads(stdout)
        self.assertEqual(
            result.get('format', '').lower(), 'raw',
            'With --unsafe-quirks, should be detected as raw'
        )

        # Should not report corruption (raw has no metadata to check)
        errors = result.get('check-errors', 0) + result.get('corruptions', 0)
        self.assertEqual(
            errors, 0,
            'With --unsafe-quirks, no errors should be reported'
        )


class TestIncompatibleFeatureBits(InstarTestBase):
    """Test that operations reject QCOW2 images with unsupported
    incompatible feature bits.

    Per the QCOW2 spec, unknown or unsupported incompatible feature
    bits MUST cause the reader to refuse to open the image. The info
    operation is exempt (it should always report what it can).
    """

    def _create_patched_qcow2(self, incompat_bits):
        """Create a v3 QCOW2 and patch incompatible_features.

        Returns a ScratchFile (caller must manage lifetime).
        The incompatible_features field is at offset 72, 8 bytes
        big-endian.
        """
        f = ScratchFile(suffix='.qcow2')
        subprocess.run(
            ['qemu-img', 'create', '-f', 'qcow2',
             '-o', 'compat=1.1', f.name, '1M'],
            capture_output=True, check=True
        )
        # Patch the incompatible_features field (offset 72, 8 bytes BE)
        with open(f.name, 'r+b') as fh:
            fh.seek(72)
            fh.write(struct.pack('>Q', incompat_bits))
        return f

    def test_check_rejects_unknown_feature_bit(self):
        """Check should reject images with unknown feature bit 5."""
        with self._create_patched_qcow2(1 << 5) as img:
            stdout, stderr, rc = self.run_instar_check(
                Path(img.name), output_format='json'
            )
            self.assertNotEqual(
                rc, 0,
                'check should reject unknown feature bit 5'
            )
            result = json.loads(stdout)
            self.assertGreater(result.get('corruptions', 0), 0)

    def test_check_accepts_external_data_bit(self):
        """Check should accept images with external data (bit 2).

        The external data incompatible feature bit is now supported.
        Check accepts the bit because structural validation (L1/L2
        tables, refcounts) works on the metadata file regardless of
        whether cluster data is in an external file.
        """
        with self._create_patched_qcow2(1 << 2) as img:
            stdout, stderr, rc = self.run_instar_check(
                Path(img.name), output_format='json'
            )
            result = json.loads(stdout)
            self.assertEqual(
                result.get('corruptions', 0), 0,
                'external data bit should not cause corruption'
            )

    def test_check_accepts_extended_l2_bit(self):
        """Check should accept images with extended L2 (bit 4)."""
        with self._create_patched_qcow2(1 << 4) as img:
            stdout, stderr, rc = self.run_instar_check(
                Path(img.name), output_format='json'
            )
            result = json.loads(stdout)
            self.assertEqual(
                result.get('corruptions', 0), 0,
                'extended L2 bit should not cause corruption'
            )

    def test_check_allows_dirty_bit(self):
        """Check should accept images with only the dirty bit set."""
        with self._create_patched_qcow2(1 << 0) as img:
            stdout, stderr, rc = self.run_instar_check(
                Path(img.name), output_format='json'
            )
            result = json.loads(stdout)
            self.assertTrue(
                result.get('dirty', False),
                'dirty flag should be reported'
            )

    def test_info_accepts_unknown_feature_bit(self):
        """Info should still work on images with unknown bits."""
        with self._create_patched_qcow2(1 << 5) as img:
            stdout, stderr, rc = self.run_instar_info(
                Path(img.name), output_format='json'
            )
            self.assertEqual(
                rc, 0,
                f'info should accept any image: {stderr}'
            )

    def test_compare_rejects_unknown_feature_bit(self):
        """Compare should reject images with unknown feature bits."""
        with self._create_patched_qcow2(1 << 5) as img, \
                ScratchFile(suffix='.raw') as raw:
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw.name, '1M'],
                capture_output=True, check=True
            )
            stdout, stderr, rc = self.run_instar_compare(
                Path(img.name), Path(raw.name)
            )
            # Refused, which is an error rather than a difference: exit
            # 2, never compare's exit 1 (issue #807).
            self.assertEqual(
                rc, 2,
                f'compare should reject unknown feature bits; '
                f'stdout={stdout!r} stderr={stderr!r}'
            )

    def test_convert_rejects_unknown_feature_bit(self):
        """Convert should reject images with unknown feature bits."""
        with self._create_patched_qcow2(1 << 5) as img, \
                ScratchFile(suffix='.raw') as raw:
            stdout, stderr, rc = self.run_instar_convert(
                Path(img.name), Path(raw.name)
            )
            self.assertNotEqual(
                rc, 0,
                'convert should reject unknown feature bits'
            )


class TestZstdCompression(InstarTestBase):
    """Test ZSTD-compressed QCOW2 image handling.

    QCOW2 v3 images with compression_type=zstd (1) and the
    INCOMPAT_COMPRESSION bit (3) set use ZSTD instead of zlib
    for compressed clusters. These are created by QEMU 5.1+.
    """

    def _create_zstd_qcow2(self, size='1M', data_pattern=None):
        """Create a ZSTD-compressed QCOW2 and optionally write data.

        Returns a ScratchFile (caller manages lifetime).
        """
        # Create base raw with data
        raw = ScratchFile(suffix='.raw')
        subprocess.run(
            ['qemu-img', 'create', '-f', 'raw',
             raw.name, size],
            capture_output=True, check=True
        )
        if data_pattern:
            with open(raw.name, 'r+b') as f:
                f.write(data_pattern)

        # Convert to ZSTD-compressed QCOW2
        zstd = ScratchFile(suffix='.qcow2')
        subprocess.run(
            ['qemu-img', 'convert', '-f', 'raw',
             '-O', 'qcow2', '-c',
             '-o', 'compression_type=zstd',
             raw.name, zstd.name],
            capture_output=True, check=True
        )
        raw.close()
        return zstd

    def test_check_accepts_zstd_feature_bits(self):
        """Check should not reject ZSTD images for unsupported features.

        Verifies the INCOMPAT_COMPRESSION bit is accepted by check
        and that compressed clusters are correctly tracked in the
        overlap bitmap (no false leak reports).
        """
        with self._create_zstd_qcow2(
            data_pattern=b'\xaa' * 4096
        ) as img:
            stdout, stderr, rc = self.run_instar_check(
                Path(img.name), output_format='json'
            )
            result = json.loads(stdout)
            self.assertEqual(
                result.get('corruptions', 0), 0,
                'ZSTD feature bits should not cause corruption'
            )
            self.assertEqual(
                result.get('leaks', 0), 0,
                f'Compressed clusters should not cause '
                f'false leaks: {stderr}'
            )
            self.assertEqual(
                result.get('check-errors', 0), 0,
                f'ZSTD image should have zero '
                f'check-errors: {stderr}'
            )

    def test_info_reports_zstd_image(self):
        """Info should report ZSTD-compressed images."""
        with self._create_zstd_qcow2(
            data_pattern=b'\xbb' * 4096
        ) as img:
            stdout, stderr, rc = self.run_instar_info(
                Path(img.name), output_format='json'
            )
            self.assertEqual(
                rc, 0,
                f'info should accept ZSTD image: {stderr}'
            )

    def test_convert_zstd_to_raw(self):
        """Convert a ZSTD-compressed QCOW2 to raw."""
        pattern = b'\xcc' * 65536  # One cluster of data
        with self._create_zstd_qcow2(
            data_pattern=pattern
        ) as img, \
                ScratchFile(suffix='.raw') \
                as instar_raw, \
                ScratchFile(suffix='.raw') \
                as qemu_raw:
            # Convert with instar
            stdout, stderr, rc = self.run_instar_convert(
                Path(img.name), Path(instar_raw.name)
            )
            self.assertEqual(
                rc, 0,
                f'convert should handle ZSTD: {stderr}'
            )

            # Convert with qemu-img for comparison
            subprocess.run(
                ['qemu-img', 'convert', '-f', 'qcow2',
                 '-O', 'raw', img.name, qemu_raw.name],
                capture_output=True, check=True
            )

            # Compare outputs
            stdout2, stderr2, rc2 = self.run_instar_compare(
                Path(instar_raw.name), Path(qemu_raw.name)
            )
            self.assertEqual(
                rc2, 0,
                'ZSTD convert output should match qemu-img'
            )

    def test_compare_zstd_vs_raw(self):
        """Compare a ZSTD-compressed QCOW2 against its raw equivalent."""
        pattern = b'\xdd' * 65536
        with self._create_zstd_qcow2(
            data_pattern=pattern
        ) as img, \
                ScratchFile(suffix='.raw') \
                as raw:
            # Create matching raw via qemu-img
            subprocess.run(
                ['qemu-img', 'convert', '-f', 'qcow2',
                 '-O', 'raw', img.name, raw.name],
                capture_output=True, check=True
            )

            # Compare ZSTD qcow2 vs raw
            stdout, stderr, rc = self.run_instar_compare(
                Path(img.name), Path(raw.name)
            )
            self.assertEqual(
                rc, 0,
                f'ZSTD image should match raw: {stderr}'
            )


class TestExtendedL2(InstarTestBase):
    """Test QCOW2 v3 extended L2 entry support.

    QCOW2 v3 images with INCOMPAT_EXTENDED_L2 (bit 4) use 16-byte
    L2 entries: the first 8 bytes are the standard L2 entry and the
    second 8 bytes are a subcluster allocation bitmap (32 subclusters
    per cluster). We treat the cluster as fully allocated if any
    subcluster is present (conservative but correct).
    """

    def _create_extended_l2_qcow2(
        self, size='1M', data_pattern=None
    ):
        """Create an extended L2 QCOW2 image.

        Returns a ScratchFile (caller manages lifetime).
        """
        img = ScratchFile(suffix='.qcow2')
        subprocess.run(
            ['qemu-img', 'create', '-f', 'qcow2',
             '-o', 'extended_l2=on',
             img.name, size],
            capture_output=True, check=True
        )
        if data_pattern:
            subprocess.run(
                ['qemu-io', '-c',
                 f'write -P {data_pattern} 0 65536',
                 img.name],
                capture_output=True, check=True
            )
        return img

    def test_check_extended_l2_clean(self):
        """Check should accept a clean extended L2 image."""
        with self._create_extended_l2_qcow2(
            data_pattern=0xAA
        ) as img:
            stdout, stderr, rc = self.run_instar_check(
                Path(img.name), output_format='json'
            )
            result = json.loads(stdout)
            self.assertEqual(
                result.get('corruptions', 0), 0,
                f'clean ext L2 should have no corruptions: '
                f'{stderr}'
            )

    def test_info_extended_l2(self):
        """Info should report extended L2 images correctly."""
        with self._create_extended_l2_qcow2(
            data_pattern=0xBB
        ) as img:
            stdout, stderr, rc = self.run_instar_info(
                Path(img.name), output_format='json'
            )
            self.assertEqual(
                rc, 0,
                f'info should accept ext L2 image: {stderr}'
            )
            result = json.loads(stdout)
            qcow2_data = (
                result.get('format-specific', {})
                .get('data', {})
            )
            self.assertTrue(
                qcow2_data.get('extended-l2', False),
                'info should report extended-l2: true'
            )

    def test_convert_extended_l2_to_raw(self):
        """Convert an extended L2 QCOW2 to raw."""
        with self._create_extended_l2_qcow2(
            data_pattern=0xCC
        ) as img, \
                ScratchFile(suffix='.raw') \
                as instar_raw, \
                ScratchFile(suffix='.raw') \
                as qemu_raw:
            # Convert with instar
            stdout, stderr, rc = self.run_instar_convert(
                Path(img.name), Path(instar_raw.name)
            )
            self.assertEqual(
                rc, 0,
                f'convert should handle ext L2: {stderr}'
            )

            # Convert with qemu-img for comparison
            subprocess.run(
                ['qemu-img', 'convert', '-f', 'qcow2',
                 '-O', 'raw', img.name, qemu_raw.name],
                capture_output=True, check=True
            )

            # Compare outputs
            stdout2, stderr2, rc2 = self.run_instar_compare(
                Path(instar_raw.name), Path(qemu_raw.name)
            )
            self.assertEqual(
                rc2, 0,
                'ext L2 convert output should match '
                f'qemu-img: {stderr2}'
            )

    def test_compare_extended_l2_vs_raw(self):
        """Compare an extended L2 QCOW2 against raw equivalent."""
        with self._create_extended_l2_qcow2(
            data_pattern=0xDD
        ) as img, \
                ScratchFile(suffix='.raw') \
                as raw:
            # Create matching raw via qemu-img
            subprocess.run(
                ['qemu-img', 'convert', '-f', 'qcow2',
                 '-O', 'raw', img.name, raw.name],
                capture_output=True, check=True
            )

            # Compare ext L2 qcow2 vs raw
            stdout, stderr, rc = self.run_instar_compare(
                Path(img.name), Path(raw.name)
            )
            self.assertEqual(
                rc, 0,
                f'ext L2 should match raw: {stderr}'
            )

    def test_convert_extended_l2_compressed_to_raw(self):
        """Convert a compressed extended L2 QCOW2 to raw.

        Tests the combination of extended L2 entries (16-byte stride)
        with compressed clusters (zlib). These are orthogonal features
        that both affect L2 table interpretation.
        """
        # Create extended L2 image with data
        with self._create_extended_l2_qcow2(
            data_pattern=0xEE
        ) as ext_img, \
                ScratchFile(
                    suffix='.qcow2'
                ) as compressed, \
                ScratchFile(
                    suffix='.raw'
                ) as instar_raw, \
                ScratchFile(
                    suffix='.raw'
                ) as qemu_raw:
            # Re-encode with compression
            subprocess.run(
                ['qemu-img', 'convert', '-f', 'qcow2',
                 '-O', 'qcow2', '-c',
                 '-o', 'extended_l2=on',
                 ext_img.name, compressed.name],
                capture_output=True, check=True
            )

            # Convert with instar
            stdout, stderr, rc = self.run_instar_convert(
                Path(compressed.name),
                Path(instar_raw.name)
            )
            self.assertEqual(
                rc, 0,
                'convert should handle compressed '
                f'ext L2: {stderr}'
            )

            # Convert with qemu-img for comparison
            subprocess.run(
                ['qemu-img', 'convert', '-f', 'qcow2',
                 '-O', 'raw',
                 compressed.name, qemu_raw.name],
                capture_output=True, check=True
            )

            # Compare outputs
            stdout2, stderr2, rc2 = self.run_instar_compare(
                Path(instar_raw.name),
                Path(qemu_raw.name)
            )
            self.assertEqual(
                rc2, 0,
                'compressed ext L2 convert output '
                f'should match qemu-img: {stderr2}'
            )


class TestExtendedL2Subclusters(InstarTestBase):
    """Test correct per-subcluster handling in extended L2 images.

    Creates QCOW2 images with partially-allocated subclusters and
    verifies that convert/compare produce correct output by comparing
    against qemu-img convert (the gold standard).
    """

    def _create_partial_subcluster_qcow2(self):
        """Create an extended L2 QCOW2 with mixed subcluster states.

        Layout (64KB cluster = 32 subclusters of 2KB each):
        - Cluster 0: first 32KB written (0xAA), next 16KB zeroed,
          last 16KB unallocated
        - Cluster 1: fully written (0xBB)
        - Rest: unallocated

        Returns a ScratchFile.
        """
        img = ScratchFile(suffix='.qcow2')
        subprocess.run(
            ['qemu-img', 'create', '-f', 'qcow2',
             '-o', 'extended_l2=on,cluster_size=65536',
             img.name, '1M'],
            capture_output=True, check=True
        )
        # Write first 32KB of cluster 0 (subclusters 0-15)
        subprocess.run(
            ['qemu-io', '-c', 'write -P 0xAA 0 32768',
             img.name],
            capture_output=True, check=True
        )
        # Zero next 16KB of cluster 0 (subclusters 16-23)
        subprocess.run(
            ['qemu-io', '-c', 'write -z 32768 16384',
             img.name],
            capture_output=True, check=True
        )
        # Write full cluster 1 (subclusters 0-31)
        subprocess.run(
            ['qemu-io', '-c', 'write -P 0xBB 65536 65536',
             img.name],
            capture_output=True, check=True
        )
        return img

    def test_convert_partial_subclusters(self):
        """Partially-allocated extended L2 cluster converts
        correctly when compared against qemu-img."""
        with self._create_partial_subcluster_qcow2() as img, \
                ScratchFile(suffix='.raw') \
                as instar_raw, \
                ScratchFile(suffix='.raw') \
                as qemu_raw:
            stdout, stderr, rc = self.run_instar_convert(
                Path(img.name), Path(instar_raw.name)
            )
            self.assertEqual(
                rc, 0,
                f'convert should handle partial subclusters: '
                f'{stderr}'
            )

            subprocess.run(
                ['qemu-img', 'convert', '-f', 'qcow2',
                 '-O', 'raw', img.name, qemu_raw.name],
                capture_output=True, check=True
            )

            stdout2, stderr2, rc2 = self.run_instar_compare(
                Path(instar_raw.name), Path(qemu_raw.name)
            )
            self.assertEqual(
                rc2, 0,
                'partial subcluster convert should match '
                f'qemu-img: {stderr2}'
            )

    def test_convert_zero_subclusters(self):
        """Zero subclusters produce zeros in output even though
        host data may exist at the cluster offset."""
        with self._create_partial_subcluster_qcow2() as img, \
                ScratchFile(suffix='.raw') \
                as instar_raw:
            stdout, stderr, rc = self.run_instar_convert(
                Path(img.name), Path(instar_raw.name)
            )
            self.assertEqual(rc, 0, f'convert failed: {stderr}')

            with open(instar_raw.name, 'rb') as f:
                data = f.read()

            # First 32KB should be 0xAA (allocated subclusters)
            self.assertEqual(
                data[:32768], b'\xAA' * 32768,
                'first 32KB should be 0xAA'
            )
            # Next 16KB should be zeros (zero subclusters)
            self.assertEqual(
                data[32768:49152], b'\x00' * 16384,
                'bytes 32KB-48KB should be zeros'
            )
            # Next 16KB should be zeros (unallocated subclusters)
            self.assertEqual(
                data[49152:65536], b'\x00' * 16384,
                'bytes 48KB-64KB should be zeros (unalloc)'
            )
            # Cluster 1 should be 0xBB
            self.assertEqual(
                data[65536:131072], b'\xBB' * 65536,
                'cluster 1 should be 0xBB'
            )

    def test_compare_partial_vs_raw(self):
        """Compare extended L2 with partial subclusters against
        qemu-img convert output."""
        with self._create_partial_subcluster_qcow2() as img, \
                ScratchFile(suffix='.raw') \
                as raw:
            subprocess.run(
                ['qemu-img', 'convert', '-f', 'qcow2',
                 '-O', 'raw', img.name, raw.name],
                capture_output=True, check=True
            )

            stdout, stderr, rc = self.run_instar_compare(
                Path(img.name), Path(raw.name)
            )
            self.assertEqual(
                rc, 0,
                'partial subcluster qcow2 should match '
                f'raw: {stderr}'
            )

    def test_check_partial_subclusters(self):
        """Check should accept extended L2 images with partial
        subcluster allocation without reporting corruptions."""
        with self._create_partial_subcluster_qcow2() as img:
            stdout, stderr, rc = self.run_instar_check(
                Path(img.name), output_format='json'
            )
            result = json.loads(stdout)
            self.assertEqual(
                result.get('corruptions', 0), 0,
                'partial subclusters should not be corrupt: '
                f'{stderr}'
            )


class TestExtendedL2BitmapValidation(InstarTestBase):
    """Check detects malformed extended-L2 subcluster bitmaps.

    Constructs QCOW2 images with valid structure, then patches the
    subcluster bitmap in the first L2 entry to trigger each invariant
    violation. Asserts that check reports corruption.
    """

    # QCOW2 header field offsets
    _L1_TABLE_OFFSET = 40   # 8 bytes, big-endian
    _L2_OFFSET_MASK = 0x00fffffffffffe00

    def _find_l2_entry_offset(self, path):
        """Find the file offset of the first L2 entry.

        Reads the L1 table offset from the header, then reads the
        first L1 entry to get the L2 table offset. Returns the byte
        offset of the first 16-byte extended L2 entry.
        """
        with open(path, 'rb') as fh:
            # Read L1 table offset from header
            fh.seek(self._L1_TABLE_OFFSET)
            l1_offset = struct.unpack('>Q', fh.read(8))[0]

            # Read first L1 entry (points to L2 table)
            fh.seek(l1_offset)
            l1e = struct.unpack('>Q', fh.read(8))[0]
            l2_offset = l1e & self._L2_OFFSET_MASK

        return l2_offset

    def _make_allocated_ext_l2(self):
        """Create an extended-L2 QCOW2 with one allocated cluster.

        Returns a ScratchFile with a clean image where cluster
        0 has data written (0xFF pattern). The first L2 entry will
        have a valid host offset and alloc_bits set by QEMU.
        """
        img = ScratchFile(suffix='.qcow2')
        subprocess.run(
            ['qemu-img', 'create', '-f', 'qcow2',
             '-o', 'extended_l2=on,cluster_size=65536',
             img.name, '1M'],
            capture_output=True, check=True
        )
        # Write full cluster 0 so the L2 entry has a host offset
        subprocess.run(
            ['qemu-io', '-c', 'write -P 0xFF 0 65536',
             img.name],
            capture_output=True, check=True
        )
        return img

    def _patch_l2_bitmap(self, path, sc_bitmap):
        """Patch the subcluster bitmap (bytes 8-15) of the first L2
        entry, leaving the L2 entry descriptor (bytes 0-7) intact."""
        l2_off = self._find_l2_entry_offset(path)
        with open(path, 'r+b') as fh:
            fh.seek(l2_off + 8)
            fh.write(struct.pack('>Q', sc_bitmap))

    def _patch_l2_entry_and_bitmap(self, path, l2e, sc_bitmap):
        """Patch both the L2 entry descriptor and bitmap."""
        l2_off = self._find_l2_entry_offset(path)
        with open(path, 'r+b') as fh:
            fh.seek(l2_off)
            fh.write(struct.pack('>Q', l2e))
            fh.write(struct.pack('>Q', sc_bitmap))

    def test_check_flags_alloc_and_zero_overlap(self):
        """I1: alloc_bits & zero_bits != 0 is corruption."""
        with self._make_allocated_ext_l2() as img:
            # Set subcluster 0 as both allocated and zero
            # alloc_bits = 0x00000001, zero_bits = 0x00000001
            bitmap = (1 << 32) | 1
            self._patch_l2_bitmap(img.name, bitmap)

            stdout, stderr, rc = self.run_instar_check(
                Path(img.name), output_format='json'
            )
            result = json.loads(stdout)
            self.assertGreater(
                result.get('corruptions', 0), 0,
                f'alloc+zero overlap should be corruption: '
                f'{stdout}'
            )
            self.assertGreater(
                result.get('subcluster-errors', 0), 0,
                f'should report subcluster-errors: {stdout}'
            )

    def test_check_flags_alloc_without_host(self):
        """I2: host_offset == 0 but alloc_bits != 0 is corruption."""
        with self._make_allocated_ext_l2() as img:
            # Clear the L2 entry (host offset = 0) but set alloc
            # bits in the bitmap
            bitmap = 0x0000FFFF  # alloc_bits for subclusters 0-15
            self._patch_l2_entry_and_bitmap(img.name, 0, bitmap)

            stdout, stderr, rc = self.run_instar_check(
                Path(img.name), output_format='json'
            )
            result = json.loads(stdout)
            self.assertGreater(
                result.get('corruptions', 0), 0,
                f'alloc without host should be corruption: '
                f'{stdout}'
            )
            self.assertGreater(
                result.get('subcluster-errors', 0), 0,
                f'should report subcluster-errors: {stdout}'
            )

    def test_check_accepts_host_without_ref(self):
        """A host offset with both bitmap halves 0 is not corruption.

        qemu reads such an entry as 32 UNALLOCATED_ALLOC subclusters,
        and qemu-img check 10.0.13 reports no error for it, so neither
        does instar.
        """
        with self._make_allocated_ext_l2() as img:
            # Keep the L2 entry (host offset present) but clear
            # both bitmap halves
            self._patch_l2_bitmap(img.name, 0)

            stdout, stderr, rc = self.run_instar_check(
                Path(img.name), output_format='json'
            )
            result = json.loads(stdout)
            self.assertEqual(
                result.get('subcluster-errors', 0), 0,
                f'host without ref should not be a subcluster '
                f'error: {stdout}'
            )
            self.assertEqual(
                result.get('corruptions', 0), 0,
                f'host without ref should not be corruption: '
                f'{stdout}'
            )

    def test_check_flags_compressed_nonzero_bitmap(self):
        """C1: compressed entry with any bitmap bit set is
        corruption."""
        with self._make_allocated_ext_l2() as img:
            # Create a compressed cluster first via qemu-io
            img2 = ScratchFile(suffix='.qcow2')
            subprocess.run(
                ['qemu-img', 'convert', '-f', 'qcow2',
                 '-O', 'qcow2',
                 '-o', 'extended_l2=on,cluster_size=65536,compression_type=zlib',
                 '-c', img.name, img2.name],
                capture_output=True, check=True
            )

            # Patch the bitmap of the compressed entry
            # (spec says all 64 bits must be 0)
            bitmap = 0x0000000F  # partial alloc bits
            self._patch_l2_bitmap(img2.name, bitmap)

            stdout, stderr, rc = self.run_instar_check(
                Path(img2.name), output_format='json'
            )
            result = json.loads(stdout)
            self.assertGreater(
                result.get('corruptions', 0), 0,
                f'compressed non-zero bitmap should be '
                f'corruption: {stdout}'
            )
            self.assertGreater(
                result.get('subcluster-errors', 0), 0,
                f'should report subcluster-errors: {stdout}'
            )
            img2.close()

    def test_check_accepts_zero_plain_only(self):
        """Ok: l2e==0 with zero_bits set and alloc_bits clear
        should NOT be reported as corruption."""
        with self._make_allocated_ext_l2() as img:
            # Set L2 entry to 0 (no host offset) and bitmap to
            # zero_bits only (zero-plain subclusters)
            bitmap = 0xFFFFFFFF_00000000  # all zero_bits set
            self._patch_l2_entry_and_bitmap(img.name, 0, bitmap)

            stdout, stderr, rc = self.run_instar_check(
                Path(img.name), output_format='json'
            )
            result = json.loads(stdout)
            # This entry is valid — not a corruption
            self.assertEqual(
                result.get('subcluster-errors', 0), 0,
                f'zero-plain entry should not be a subcluster '
                f'error: {stdout}'
            )

    def test_check_flags_compressed_all_alloc_bitmap(self):
        """A compressed entry with alloc_bits=0xFFFF_FFFF and
        zero_bits=0 is corruption.

        qemu-img check 10.0.13 reports any non-zero bitmap on a
        compressed entry, this pattern included, so instar does too.
        """
        with self._make_allocated_ext_l2() as img:
            img2 = ScratchFile(suffix='.qcow2')
            subprocess.run(
                ['qemu-img', 'convert', '-f', 'qcow2',
                 '-O', 'qcow2',
                 '-o', 'extended_l2=on,cluster_size=65536,compression_type=zlib',
                 '-c', img.name, img2.name],
                capture_output=True, check=True
            )

            bitmap = 0x00000000_FFFFFFFF
            self._patch_l2_bitmap(img2.name, bitmap)

            stdout, stderr, rc = self.run_instar_check(
                Path(img2.name), output_format='json'
            )
            result = json.loads(stdout)
            self.assertGreater(
                result.get('subcluster-errors', 0), 0,
                f'compressed all-alloc bitmap should be a '
                f'subcluster error: {stdout}'
            )
            img2.close()


class TestZstdBackingChain(InstarTestBase):
    """Test ZSTD-compressed QCOW2 images with backing chains.

    Verifies that ZSTD decompression works correctly when the input
    image is part of a backing chain that needs to be flattened.
    """

    # Set by CI in the job whose image supplies qemu-img and qemu-io.
    # See `_missing_zstd` below and .github/workflows/functional-tests.yml.
    REQUIRE_ZSTD_ENV = 'INSTAR_REQUIRE_ZSTD'

    def _missing_zstd(self, reason):
        """Skip because the ZSTD fixture cannot be built -- or fail.

        An honest probe that skips is still a probe whose failure looks
        exactly like a pass, which is the shape the rest of this change
        argues against: if a devcontainer base-image bump dropped ZSTD
        from qemu-img, or dropped qemu-io, these two tests would go back
        to skipping on every run with nothing turning red. So the skip
        is conditional, as `_require_vhdiinfo` makes it for libvhdi: an
        environment that sets `INSTAR_REQUIRE_ZSTD` has declared the
        fixture buildable, and anything missing there is a failure.
        """
        if os.environ.get(self.REQUIRE_ZSTD_ENV):
            self.fail(
                f'{self.REQUIRE_ZSTD_ENV} is set, so this environment has '
                f'declared the ZSTD fixture buildable, but {reason}. Either '
                f'restore the tool in the image or unset the variable -- do '
                f'not let these tests skip, because a skip reads as a pass.'
            )
        self.skipTest(reason)

    def _require_zstd(self, td):
        """Skip unless this host can really build the ZSTD fixture.

        Both halves, because either one missing skips the same two
        tests: qemu-img and qemu-io have to be installed (the fixture's
        differing cluster is written into a qcow2 before being
        compressed into the overlay), and qemu-img has to produce real
        ZSTD. Checked here rather than through `_require_qemu_tools`
        because that one skips unconditionally for every caller in the
        suite, and these tests have a CI environment that has declared
        the tools present.

        ZSTD is probed by creating an image in *td*: asking qemu-img to
        format /dev/null fails on every build, whatever it supports,
        because the result cannot then be read back as qcow2 -- which
        is how this class never ran at all until #813.

        The recorded compression type is checked as well as the exit
        code. A build that accepted the option and wrote a zlib image
        would otherwise look supported here, and the comparison that
        follows would prove nothing about ZSTD.

        What this probe deliberately does not do is rehearse every
        command the fixture runs. `convert -c` with `-B` and `-F` are
        separate capabilities, and a probe that ran them would be the
        fixture build twice over; `_zstd_cmd` declares a host that
        fails any of them instead.
        """
        for tool in ('qemu-img', 'qemu-io'):
            if shutil.which(tool) is None:
                self._missing_zstd(f'system {tool} is not installed')
        probe = Path(td) / 'zstd-probe.qcow2'
        r = subprocess.run(
            ['qemu-img', 'create', '-f', 'qcow2',
             '-o', 'compression_type=zstd', str(probe), '1M'],
            capture_output=True, text=True
        )
        if r.returncode != 0:
            self._missing_zstd(
                f'qemu-img cannot create a ZSTD image: {r.stderr.strip()!r}'
            )
        info = subprocess.run(
            ['qemu-img', 'info', '--output=json', str(probe)],
            capture_output=True, text=True, check=True
        )
        fmt = json.loads(info.stdout).get('format-specific', {})
        actual = fmt.get('data', {}).get('compression-type')
        if actual != 'zstd':
            self._missing_zstd(
                f'qemu-img accepted compression_type=zstd but recorded '
                f'{actual!r}, so it cannot build a ZSTD fixture'
            )

    def _zstd_cmd(self, argv, what, text=False):
        """Run a fixture command, declaring a host that cannot run it.

        `check=True` on the fixture build turned a host whose qemu-img
        lacks a capability into a CalledProcessError rather than a
        skip. The probe above proves `create -o compression_type=zstd`;
        the fixture also needs `convert -c` with `-B` and `-F`, which
        are separate, later capabilities a passing probe does not
        promise. An error is at least visible, unlike the invisible
        skip #813 was about, but it is still the host-dependent hard
        failure this class is structured to avoid -- and where it
        matters, under INSTAR_REQUIRE_ZSTD, `_missing_zstd` fails
        anyway, so nothing is hidden by routing through it.
        """
        try:
            return subprocess.run(argv, capture_output=True, text=text,
                                  check=True)
        except subprocess.CalledProcessError as exc:
            stderr = exc.stderr if exc.stderr else b''
            if isinstance(stderr, bytes):
                stderr = stderr.decode('utf-8', 'replace')
            self._missing_zstd(
                f'this host\'s qemu tools cannot {what}: '
                f'{stderr.strip()!r}'
            )

    def test_a_map_without_a_compressed_key_is_declared(self):
        """An old qemu-img's map shape skips rather than failing.

        The two halves asserted separately, because conflating them is
        the defect: entries with no `compressed` key anywhere mean the
        host cannot report compression, while entries that carry the
        key and say false mean the fixture built the wrong thing.
        """
        cannot_report = [{'start': 0, 'length': 65536, 'depth': 0,
                          'zero': False, 'data': True}]
        reports_none = [{'start': 0, 'length': 65536, 'depth': 0,
                         'zero': False, 'data': True, 'compressed': False}]
        with mock.patch.dict(os.environ):
            os.environ.pop(self.REQUIRE_ZSTD_ENV, None)
            with self.assertRaises(unittest.SkipTest) as caught:
                self._compressed_extents(cannot_report)
            self.assertIn('compressed', str(caught.exception))
            # The other shape is a fixture defect and must not skip.
            with self.assertRaises(self.failureException):
                self._compressed_extents(reports_none)
        with mock.patch.dict(os.environ, {self.REQUIRE_ZSTD_ENV: '1'}):
            with self.assertRaises(self.failureException):
                self._compressed_extents(cannot_report)

    def test_a_fixture_command_the_host_cannot_run_is_declared(self):
        """A failed fixture command skips, or fails where it is declared.

        Pins `_zstd_cmd`'s whole purpose: the two outcomes are a
        declared skip and a loud failure, and never the
        CalledProcessError the build raised before. Asserted on both
        branches rather than on the ambient environment, so it proves
        the same thing in CI and on a developer host.
        """
        argv = [sys.executable, '-c', 'import sys; sys.exit(1)']
        with mock.patch.dict(os.environ):
            os.environ.pop(self.REQUIRE_ZSTD_ENV, None)
            with self.assertRaises(unittest.SkipTest) as caught:
                self._zstd_cmd(argv, 'build the overlay')
            self.assertIn('build the overlay', str(caught.exception))
        with mock.patch.dict(os.environ, {self.REQUIRE_ZSTD_ENV: '1'}):
            with self.assertRaises(self.failureException):
                self._zstd_cmd(argv, 'build the overlay')

    def _compressed_extents(self, entries):
        """The overlay's own compressed extents, from a map's entries.

        Two different answers, which this used to conflate. A qemu-img
        that reports no `compressed` key at all cannot say whether
        anything is compressed: measured against instar-testdata's
        per-version builds, the key arrives in 8.2.0 and is absent at
        6.0.0, 6.1.0, 6.2.0, 7.2.22, 8.0.5 and 8.1.0, while the
        compression_type=zstd that `_require_zstd` probes has existed
        since 5.1. Such a host supports ZSTD, passes the probe, and
        then hard failed here -- the host-dependent failure every
        command in this class now declares instead. Declared the same
        way, so it skips on an old developer host and still fails
        under INSTAR_REQUIRE_ZSTD, where the image is supposed to be
        new enough. No CI leg is in that window today: the only job
        that runs this class is integration-core, in the devcontainer.

        A map that does carry the key and reports nothing compressed is
        the fixture having built the wrong thing, which is a failure
        wherever it happens.
        """
        if not any('compressed' in entry for entry in entries):
            self._missing_zstd(
                'this host\'s qemu-img map does not report compression '
                '(no entry carries a "compressed" key), so a compressed '
                'cluster of the overlay\'s own cannot be verified: '
                f'{entries!r}'
            )
        compressed = [entry for entry in entries
                      if entry.get('compressed') and entry.get('depth') == 0]
        self.assertTrue(
            compressed,
            f'fixture overlay holds no compressed cluster of its own, '
            f'so nothing in this test decompresses: {entries!r}'
        )
        return compressed

    def _build_zstd_overlay(self, td, base_fill, overlay_fill):
        """Build a ZSTD-compressed overlay over a qcow2 base in *td*.

        Returns (overlay, base). The overlay's own clusters are
        genuinely ZSTD-compressed: a plain `qemu-io write` into an
        image created with compression_type=zstd stores *uncompressed*
        clusters, so writing one and calling the result a ZSTD fixture
        exercises no decompression at all. Compressed clusters come
        from `qemu-img convert -c`, and that is asserted against
        `qemu-img map` rather than assumed.
        """
        td = Path(td)
        base_raw = td / 'base.raw'
        base = td / 'base.qcow2'
        src = td / 'src.qcow2'
        overlay = td / 'overlay.qcow2'

        self._zstd_cmd(
            ['qemu-img', 'create', '-f', 'raw', str(base_raw), '1M'],
            'create a raw image'
        )
        self._zstd_cmd(
            ['qemu-io', '-f', 'raw', '-c',
             f'write -P 0x{base_fill:02X} 0 1M', str(base_raw)],
            'write a pattern into a raw image'
        )
        self._zstd_cmd(
            ['qemu-img', 'convert', '-f', 'raw', '-O', 'qcow2',
             str(base_raw), str(base)],
            'convert raw to qcow2'
        )

        # The content the overlay should hold: the base, with one
        # cluster overwritten.
        self._zstd_cmd(
            ['qemu-img', 'create', '-f', 'qcow2',
             '-b', str(base), '-F', 'qcow2', str(src), '1M'],
            'create an overlay with -b and -F'
        )
        self._zstd_cmd(
            ['qemu-io', '-f', 'qcow2', '-c',
             f'write -P 0x{overlay_fill:02X} 65536 65536', str(src)],
            'write a pattern into a qcow2 overlay'
        )

        # -c compresses what convert writes; -B keeps the backing
        # reference, so only the differing cluster lands in the
        # overlay, compressed with the type -o asks for.
        self._zstd_cmd(
            ['qemu-img', 'convert', '-c', '-O', 'qcow2',
             '-o', 'compression_type=zstd',
             '-B', str(base), '-F', 'qcow2',
             str(src), str(overlay)],
            'compress a convert with -c, -B and -F'
        )

        info = self._zstd_cmd(
            ['qemu-img', 'info', '--output=json', str(overlay)],
            'report image info as JSON', text=True
        )
        parsed = json.loads(info.stdout)
        self.assertEqual(
            parsed.get('format-specific', {}).get(
                'data', {}).get('compression-type'),
            'zstd',
            'fixture overlay must record compression type zstd'
        )
        self.assertEqual(
            parsed.get('backing-filename'), str(base),
            'fixture overlay must keep its backing reference'
        )

        mapped = self._zstd_cmd(
            ['qemu-img', 'map', '--output=json', str(overlay)],
            'report an allocation map as JSON', text=True
        )
        self._compressed_extents(json.loads(mapped.stdout))

        return overlay, base

    def test_convert_zstd_with_backing_chain(self):
        """Convert a ZSTD image that has a backing chain."""
        # _require_zstd asks for qemu-io as well as qemu-img: the
        # fixture's differing cluster has to be written into a qcow2
        # before it can be compressed into the overlay. The class asked
        # for neither before, so a host without qemu-io failed in the
        # fixture rather than skipping.
        with tempfile.TemporaryDirectory() as td:
            self._require_zstd(td)
            overlay, _ = self._build_zstd_overlay(td, 0xAA, 0xBB)
            instar_raw = Path(td) / 'instar.raw'
            qemu_raw = Path(td) / 'qemu.raw'

            # Convert with instar (flattens chain)
            stdout, stderr, rc = self.run_instar_convert(
                overlay, instar_raw
            )
            self.assertEqual(
                rc, 0,
                'convert should handle ZSTD with '
                f'backing chain: {stderr}'
            )

            # Convert with qemu-img for comparison. Declared like
            # the fixture build: this is the oracle instar is checked
            # against, so a host whose qemu-img cannot flatten the
            # image has nothing to compare with and should say so.
            self._zstd_cmd(
                ['qemu-img', 'convert', '-f', 'qcow2',
                 '-O', 'raw', str(overlay), str(qemu_raw)],
                'flatten a ZSTD overlay to raw'
            )

            # Compare outputs
            stdout2, stderr2, rc2 = self.run_instar_compare(
                instar_raw, qemu_raw
            )
            self.assertEqual(
                rc2, 0,
                'ZSTD backing chain convert should '
                f'match qemu-img: {stderr2}'
            )

    def test_compare_zstd_backing_vs_flattened(self):
        """Compare a ZSTD overlay (with backing) against flat raw."""
        with tempfile.TemporaryDirectory() as td:
            self._require_zstd(td)
            overlay, _ = self._build_zstd_overlay(td, 0xCC, 0xDD)
            flat_raw = Path(td) / 'flat.raw'

            # Flatten with qemu-img for reference, declared for the
            # same reason as the oracle in the test above.
            self._zstd_cmd(
                ['qemu-img', 'convert', '-f', 'qcow2',
                 '-O', 'raw', str(overlay), str(flat_raw)],
                'flatten a ZSTD overlay to raw'
            )

            # Compare ZSTD overlay vs flattened raw
            stdout, stderr, rc = self.run_instar_compare(
                overlay, flat_raw
            )
            self.assertEqual(
                rc, 0,
                'ZSTD overlay should match flat '
                f'raw: {stderr}'
            )


class TestCheckCompressedLeaks(InstarTestBase):
    """Compressed clusters should not cause false leak reports."""

    def test_compressed_zlib_no_leaks(self):
        """Zlib-compressed QCOW2 should have zero leaks."""
        with ScratchFile(suffix='.raw') as raw, \
                ScratchFile(
                    suffix='.qcow2') as comp:
            # Create raw with data
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw.name, '1M'],
                capture_output=True, check=True
            )
            with open(raw.name, 'r+b') as f:
                f.write(b'\xAA' * 65536)

            # Convert to compressed QCOW2
            subprocess.run(
                ['qemu-img', 'convert', '-c',
                 '-f', 'raw', '-O', 'qcow2',
                 raw.name, comp.name],
                capture_output=True, check=True
            )

            stdout, stderr, rc = self.run_instar_check(
                Path(comp.name), output_format='json'
            )
            result = json.loads(stdout)
            self.assertEqual(
                result.get('corruptions', 0), 0,
                f'Unexpected corruptions: {stderr}'
            )
            self.assertEqual(
                result.get('leaks', 0), 0,
                f'Compressed clusters should not cause '
                f'false leaks: {stderr}'
            )
            self.assertEqual(
                result.get('check-errors', 0), 0,
                f'Unexpected check-errors: {stderr}'
            )

    def test_compressed_matches_qemu_img(self):
        """Compressed check results should match qemu-img."""
        with ScratchFile(suffix='.raw') as raw, \
                ScratchFile(
                    suffix='.qcow2') as comp:
            # Create raw with multiple data patterns
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw.name, '4M'],
                capture_output=True, check=True
            )
            with open(raw.name, 'r+b') as f:
                for i in range(4):
                    f.seek(i * 65536)
                    f.write(bytes([0xAA + i]) * 65536)

            # Convert to compressed QCOW2
            subprocess.run(
                ['qemu-img', 'convert', '-c',
                 '-f', 'raw', '-O', 'qcow2',
                 raw.name, comp.name],
                capture_output=True, check=True
            )

            # Run qemu-img check
            qemu_result = subprocess.run(
                ['qemu-img', 'check', '-f', 'qcow2',
                 '--output=json', comp.name],
                capture_output=True, text=True
            )
            qemu_data = json.loads(qemu_result.stdout)
            qemu_leaks = qemu_data.get('leaks', 0)
            qemu_corruptions = qemu_data.get('corruptions', 0)

            # Run instar check
            stdout, stderr, rc = self.run_instar_check(
                Path(comp.name), output_format='json'
            )
            instar_data = json.loads(stdout)

            self.assertEqual(
                instar_data.get('corruptions', 0),
                qemu_corruptions,
                f'Corruption count mismatch: {stderr}'
            )
            self.assertEqual(
                instar_data.get('leaks', 0),
                qemu_leaks,
                f'Leak count mismatch: {stderr}'
            )

    def test_compressed_multi_cluster_no_leaks(self):
        """Multi-cluster compressed image should have zero leaks."""
        with ScratchFile(suffix='.raw') as raw, \
                ScratchFile(
                    suffix='.qcow2') as comp:
            # Create larger image with many clusters
            subprocess.run(
                ['qemu-img', 'create', '-f', 'raw',
                 raw.name, '8M'],
                capture_output=True, check=True
            )
            with open(raw.name, 'r+b') as f:
                for i in range(128):
                    f.seek(i * 65536)
                    f.write(bytes([i & 0xFF]) * 65536)

            subprocess.run(
                ['qemu-img', 'convert', '-c',
                 '-f', 'raw', '-O', 'qcow2',
                 raw.name, comp.name],
                capture_output=True, check=True
            )

            stdout, stderr, rc = self.run_instar_check(
                Path(comp.name), output_format='json'
            )
            result = json.loads(stdout)
            self.assertEqual(
                result.get('corruptions', 0), 0,
                f'Unexpected corruptions: {stderr}'
            )
            self.assertEqual(
                result.get('leaks', 0), 0,
                f'Multi-cluster compressed should not '
                f'cause false leaks: {stderr}'
            )
            self.assertEqual(
                result.get('check-errors', 0), 0,
                f'Unexpected check-errors: {stderr}'
            )


class TestCheckRefcountWidths(InstarTestBase):
    """Test check with non-16-bit refcount widths."""

    def _create_refcount_qcow2(self, refcount_bits):
        """Create a QCOW2 v3 image with a specific refcount width."""
        f = ScratchFile(suffix='.qcow2')
        subprocess.run(
            ['qemu-img', 'create', '-f', 'qcow2',
             '-o', f'refcount_bits={refcount_bits}',
             f.name, '1M'],
            capture_output=True, check=True
        )
        # Write some data so there are allocated clusters
        subprocess.run(
            ['qemu-io', '-c',
             'write -P 0xAA 0 65536', f.name],
            capture_output=True, check=True
        )
        return f

    def _check_no_errors(self, refcount_bits):
        """Run check on an image with given refcount_bits."""
        with self._create_refcount_qcow2(refcount_bits) as img:
            # Cross-validate with qemu-img check first
            qemu_result = subprocess.run(
                ['qemu-img', 'check', '-f', 'qcow2',
                 '--output=json', img.name],
                capture_output=True, text=True
            )
            if qemu_result.returncode not in (0, 3):
                self.skipTest(
                    f'qemu-img check failed for '
                    f'refcount_bits={refcount_bits}: '
                    f'{qemu_result.stderr}'
                )

            stdout, stderr, rc = self.run_instar_check(
                Path(img.name), output_format='json'
            )
            result = json.loads(stdout)
            self.assertEqual(
                result.get('corruptions', 0), 0,
                f'refcount_bits={refcount_bits}: '
                f'unexpected corruptions: {stderr}'
            )
            self.assertEqual(
                result.get('leaks', 0), 0,
                f'refcount_bits={refcount_bits}: '
                f'unexpected leaks: {stderr}'
            )
            self.assertEqual(
                result.get('check-errors', 0), 0,
                f'refcount_bits={refcount_bits}: '
                f'unexpected check-errors: {stderr}'
            )

    def test_check_1bit_refcount(self):
        """Check should work with 1-bit refcounts."""
        self._check_no_errors(1)

    def test_check_2bit_refcount(self):
        """Check should work with 2-bit refcounts."""
        self._check_no_errors(2)

    def test_check_4bit_refcount(self):
        """Check should work with 4-bit refcounts."""
        self._check_no_errors(4)

    def test_check_8bit_refcount(self):
        """Check should work with 8-bit refcounts."""
        self._check_no_errors(8)

    def test_check_16bit_refcount(self):
        """Check should work with 16-bit refcounts (default)."""
        self._check_no_errors(16)

    def test_check_32bit_refcount(self):
        """Check should work with 32-bit refcounts."""
        self._check_no_errors(32)

    def test_check_64bit_refcount(self):
        """Check should work with 64-bit refcounts."""
        self._check_no_errors(64)

    def test_manifest_refcount_bits_1(self):
        """Manifest image with 1-bit refcounts should pass check."""
        image = self.get_image('qcow2-refcount-bits-1')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        stdout, stderr, rc = self.run_instar_check(
            image.path, output_format='json'
        )
        result = json.loads(stdout)
        self.assertEqual(
            result.get('corruptions', 0), 0,
            f'Unexpected corruptions: {stderr}'
        )
        self.assertEqual(
            result.get('leaks', 0), 0,
            f'Unexpected leaks: {stderr}'
        )

    def test_manifest_refcount_bits_64(self):
        """Manifest image with 64-bit refcounts should pass check."""
        image = self.get_image('qcow2-refcount-bits-64')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        stdout, stderr, rc = self.run_instar_check(
            image.path, output_format='json'
        )
        result = json.loads(stdout)
        self.assertEqual(
            result.get('corruptions', 0), 0,
            f'Unexpected corruptions: {stderr}'
        )
        self.assertEqual(
            result.get('leaks', 0), 0,
            f'Unexpected leaks: {stderr}'
        )


class TestCheckLargeCluster(InstarTestBase):
    """Test check operation with cluster sizes > 64KB.

    QCOW2 supports cluster_bits 9-21 (512B to 2MB). These tests
    verify that the check operation correctly handles large cluster
    sizes that exceed the I/O sector size.
    """

    def test_check_2mb_cluster_clean(self):
        """A clean 2MB-cluster QCOW2 should pass check."""
        with ScratchFile(
            suffix='.qcow2', delete=False
        ) as f:
            tmp = f.name
        try:
            subprocess.run(
                [
                    'qemu-img', 'create', '-f', 'qcow2',
                    '-o', 'cluster_size=2M',
                    tmp, '64M',
                ],
                check=True, capture_output=True, timeout=30,
            )
            # Write some data so it's not entirely empty
            subprocess.run(
                [
                    'qemu-io', '-f', 'qcow2', '-c',
                    'write -P 0xAB 0 4M',
                    tmp,
                ],
                check=True, capture_output=True, timeout=30,
            )

            # Verify qemu-img check passes
            qemu_result = subprocess.run(
                [
                    'qemu-img', 'check', '--output=json',
                    '-f', 'qcow2', tmp,
                ],
                capture_output=True, text=True, timeout=30,
            )
            self.assertIn(
                qemu_result.returncode, (0, 3),
                f'qemu-img check failed: {qemu_result.stderr}'
            )

            # Verify instar check passes
            stdout, stderr, rc = self.run_instar_check(
                tmp, output_format='json'
            )
            result = json.loads(stdout)
            self.assertEqual(
                result.get('corruptions', 0), 0,
                f'Unexpected corruptions: {stderr}'
            )
            self.assertEqual(
                result.get('leaks', 0), 0,
                f'Unexpected leaks: {stderr}'
            )
            self.assertEqual(
                result.get('check-errors', 0), 0,
                f'Unexpected check-errors: {stderr}'
            )
        finally:
            os.unlink(tmp)

    def test_check_256k_cluster_clean(self):
        """A clean 256K-cluster QCOW2 should pass check."""
        with ScratchFile(
            suffix='.qcow2', delete=False
        ) as f:
            tmp = f.name
        try:
            subprocess.run(
                [
                    'qemu-img', 'create', '-f', 'qcow2',
                    '-o', 'cluster_size=256K',
                    tmp, '32M',
                ],
                check=True, capture_output=True, timeout=30,
            )
            subprocess.run(
                [
                    'qemu-io', '-f', 'qcow2', '-c',
                    'write -P 0xCD 0 2M',
                    tmp,
                ],
                check=True, capture_output=True, timeout=30,
            )

            stdout, stderr, rc = self.run_instar_check(
                tmp, output_format='json'
            )
            result = json.loads(stdout)
            self.assertEqual(
                result.get('corruptions', 0), 0,
                f'Unexpected corruptions: {stderr}'
            )
            self.assertEqual(
                result.get('leaks', 0), 0,
                f'Unexpected leaks: {stderr}'
            )
            self.assertEqual(
                result.get('check-errors', 0), 0,
                f'Unexpected check-errors: {stderr}'
            )
        finally:
            os.unlink(tmp)

    def test_check_manifest_max_cluster(self):
        """Manifest image with 2MB clusters should pass check."""
        image = self.get_image('qcow2-max-cluster')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        stdout, stderr, rc = self.run_instar_check(
            image.path, output_format='json'
        )
        result = json.loads(stdout)
        self.assertEqual(
            result.get('corruptions', 0), 0,
            f'Unexpected corruptions: {stderr}'
        )
        self.assertEqual(
            result.get('leaks', 0), 0,
            f'Unexpected leaks: {stderr}'
        )

    def test_check_manifest_sf_vda_backing(self):
        """sf-vda-backing (2MB clusters) should pass check."""
        image = self.get_image('sf-vda-backing')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )
        stdout, stderr, rc = self.run_instar_check(
            image.path, output_format='json'
        )
        result = json.loads(stdout)
        self.assertEqual(
            result.get('corruptions', 0), 0,
            f'Unexpected corruptions: {stderr}'
        )
        self.assertEqual(
            result.get('leaks', 0), 0,
            f'Unexpected leaks: {stderr}'
        )


class TestCheckExternalDataFile(InstarTestBase):
    """Tests for check operation with QCOW2 external data files."""

    def test_check_external_data_no_errors_with_chain(self):
        """Check --chain on a well-formed external data file image.

        When the data file is available via --chain, check should
        report zero corruptions.
        """
        image = self.get_image('qcow2-external-data-raw')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        stdout, stderr, rc = self.run_instar_check(
            image.path, output_format='json', chain=True
        )
        self.assertEqual(
            0, rc,
            f'check --chain should succeed: {stderr}'
        )
        result = json.loads(stdout)
        self.assertEqual(
            result.get('corruptions', 0), 0,
            f'No corruptions expected with external data file: {stderr}'
        )

    def test_check_external_data_no_errors_without_chain(self):
        """Check without --chain on a QCOW2 with external data.

        When the external data bit is set, check should skip validation
        of standard cluster offsets (they point into the data file).
        Metadata validation (L1/L2 structure, refcounts) still works.
        """
        image = self.get_image('qcow2-external-data-raw')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        stdout, stderr, rc = self.run_instar_check(
            image.path, output_format='json'
        )
        self.assertEqual(
            0, rc,
            f'check should succeed for external data: {stderr}'
        )
        result = json.loads(stdout)
        self.assertEqual(
            result.get('corruptions', 0), 0,
            f'No corruptions expected (data offsets skipped): {stderr}'
        )


class TestCheckVhdFixed(InstarTestBase):
    """Tests for check operation with fixed VHD (disk_type=2)."""

    def test_check_vhd_fixed_detects_vpc(self):
        """Check detects fixed VHD as vpc format with no errors."""
        image = self.get_image('vhd-fixed')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        stdout, stderr, rc = self.run_instar_check(
            image.path, output_format='json'
        )
        self.assertEqual(
            0, rc,
            f'check should succeed for fixed VHD: {stderr}'
        )
        result = json.loads(stdout)
        self.assertEqual(
            result.get('corruptions', 0), 0,
            f'No corruptions expected for fixed VHD: {stdout}'
        )

    def test_info_vhd_fixed_format(self):
        """Info detects fixed VHD as vpc format."""
        image = self.get_image('vhd-fixed')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        stdout, stderr, rc = self.run_instar_info(image.path)
        self.assertEqual(
            0, rc,
            f'info should succeed for fixed VHD: {stderr}'
        )
        self.assertIn(
            'vpc', stdout.lower(),
            f'Expected vpc format for fixed VHD: {stdout}'
        )


class TestCheckVhdDifferencing(InstarTestBase):
    """Tests for check operation with differencing VHD (disk_type=4)."""

    def test_check_vhd_differencing_refused(self):
        """Check refuses a differencing VHD rather than reporting on it.

        This test previously asserted that check succeeded (exit 0,
        zero corruptions) on a differencing VHD. That answer was only
        correct because check was silently reading the child's
        parent-owned sectors as zeroes. It is now an explicit refusal:
        check exits 1 -- not 2, which is its corruption code, because
        a differencing image is incomplete rather than corrupt -- and
        says that it reads an image on its own rather than composing a
        parent into it. That wording matters: the operations that do
        compose such a chain read it successfully, so a message
        blaming the chain for a missing parent would contradict them.

        The policy is pinned in detail, across every operation and
        both formats, in tests/test_differencing.py; this test remains
        here so the check-format matrix records the change of answer
        at the point where the old answer lived.
        """
        image = self.get_image('vhd-differencing')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        stdout, stderr, rc = self.run_instar_check(
            image.path, output_format='json'
        )
        self.assertEqual(
            1, rc,
            f'check should refuse a differencing VHD with exit 1: '
            f'stdout={stdout!r} stderr={stderr!r}'
        )
        self.assertIn(
            'check: source is a differencing VHD image, and check reads an '
            'image on its own rather than composing a parent into it, so '
            'the sectors it leaves to its parent could not be composed',
            stderr,
            f'unexpected stderr: {stderr!r}'
        )

    def test_info_vhd_differencing_format(self):
        """Info detects differencing VHD as vpc format."""
        image = self.get_image('vhd-differencing')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        stdout, stderr, rc = self.run_instar_info(image.path)
        self.assertEqual(
            0, rc,
            f'info should succeed for differencing VHD: {stderr}'
        )
        self.assertIn(
            'vpc', stdout.lower(),
            f'Expected vpc format: {stdout}'
        )


class TestCheckSecurityExternalData(InstarTestBase):
    """Tests for check with external data file security images."""

    def test_check_security_image_external_data(self):
        """Check should succeed on the CVE-2024-32498 security test image.

        The malicious test image has the external data bit set. Check
        should accept it without reporting false corruptions from data
        cluster offsets.
        """
        image = self.get_image('qcow2-external-data-file')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        stdout, stderr, rc = self.run_instar_check(
            image.path, output_format='json'
        )
        self.assertEqual(
            0, rc,
            f'check should succeed for external data: {stderr}'
        )
        result = json.loads(stdout)
        self.assertEqual(
            result.get('corruptions', 0), 0,
            f'No corruptions expected: {stderr}'
        )


class TestCheckVmdkMultiExtent(InstarTestBase):
    """Tests for check operation with multi-extent VMDK."""

    def test_check_vmdk_multi_extent_detected(self):
        """Check detects multi-extent VMDK as vmdk format."""
        image = self.get_image('vmdk-multi-extent')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        stdout, stderr, rc = self.run_instar_check(
            image.path, output_format='json'
        )
        result = json.loads(stdout)
        self.assertEqual(
            result.get('format', '').lower(), 'vmdk',
            f'Expected vmdk format: {stdout}'
        )

    def test_check_vmdk_multi_extent_not_supported(self):
        """Check reports not-supported for multi-extent VMDK.

        Multi-extent VMDKs trigger FLAG_NOT_SUPPORTED in check, which
        causes early return with 0 clusters checked. In human output
        this prints "does not support checks".
        """
        image = self.get_image('vmdk-multi-extent')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        # JSON output: early bail means 0 clusters checked
        stdout, stderr, rc = self.run_instar_check(
            image.path, output_format='json'
        )
        result = json.loads(stdout)
        self.assertEqual(
            result.get('total-clusters', -1), 0,
            f'Multi-extent VMDK should bail early with 0 clusters: {stdout}'
        )

        # Human output: "does not support checks"
        stdout_h, stderr_h, rc_h = self.run_instar_check(
            image.path, output_format='human'
        )
        self.assertIn(
            'does not support checks', stdout_h.lower(),
            f'Expected not-supported message: {stdout_h}'
        )

    def test_info_vmdk_multi_extent_format(self):
        """Info detects multi-extent VMDK as vmdk format."""
        image = self.get_image('vmdk-multi-extent')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        stdout, stderr, rc = self.run_instar_info(image.path)
        self.assertEqual(
            0, rc,
            f'info should succeed for multi-extent VMDK: {stderr}'
        )
        self.assertIn(
            'vmdk', stdout.lower(),
            f'Expected vmdk format: {stdout}'
        )


class TestCheckQcow2Snapshots(InstarTestBase):
    """Test that info detects and reports QCOW2 snapshots."""

    def test_info_reports_snapshot_count(self):
        """Info should report snapshot count for images
        with snapshots."""
        image = self.get_image('qcow2-snapshots')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        stdout, stderr, rc = self.run_instar_info(
            image.path
        )
        self.assertEqual(
            0, rc,
            f'info failed: {stderr}'
        )
        self.assertIn(
            'Snapshot count: 2', stdout,
            f'Expected snapshot count: {stdout}'
        )

    def test_check_with_snapshots_matches_qemu_img(self):
        """A snapshot's clusters are referenced, not leaked.

        The snapshot table and each snapshot's L1, L2 and data clusters
        are marked before the leak scan, so the report is qemu-img's
        (#1143).
        """
        image = self.get_image('qcow2-snapshots')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        qemu_stdout, _qemu_stderr, qemu_rc = self.run_qemu_img_check(
            image.path)
        stdout, stderr, rc = self.run_instar_check(
            image.path
        )
        self.assertEqual(qemu_rc, rc, f'stdout {stdout!r} stderr {stderr!r}')
        self.assertEqual(qemu_stdout, stdout)

    def test_info_no_snapshots_for_normal_image(self):
        """Info should not report snapshot count for images
        without snapshots."""
        image = self.get_image('cirros-qcow2')
        if not image.path.exists():
            self.skipTest(
                f'Image not found: {image.path}'
            )

        stdout, stderr, rc = self.run_instar_info(
            image.path
        )
        self.assertEqual(
            0, rc,
            f'info failed: {stderr}'
        )
        self.assertNotIn(
            'Snapshot count', stdout,
            f'Should not report snapshots: {stdout}'
        )


class TestCheckVdiRefusal(InstarTestBase):
    """check has no VDI support and must refuse it cleanly.

    VDI is a real *read* format for convert/compare/dd/bench, so the
    host-side detect-only gate (issue #444) no longer refuses it for any
    op that discovers a backing chain -- including check.  But check
    does not link the chain reader; its own format dispatch has
    no VDI arm.  This pins that check fails cleanly (non-zero exit,
    "does not support checks" message) rather than silently reading the
    VDI container as raw or hanging.  Real qemu-img-style VDI check
    (bmap validation) is future work.
    """

    def test_check_refuses_vdi(self):
        """check on vdi-simple exits 63 with the not-supported message."""
        image = self.get_image('vdi-simple')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        stdout, stderr, rc = self.run_instar_check(
            image.path, output_format='human'
        )
        self.assertNotEqual(
            rc, 0,
            f'check should refuse vdi; stdout={stdout!r} stderr={stderr!r}'
        )
        self.assertEqual(
            rc, 63,
            f'check on vdi should report not-supported (exit 63); '
            f'got {rc}, stdout={stdout!r} stderr={stderr!r}'
        )
        self.assertIn(
            'does not support checks', (stdout + stderr).lower(),
            f'Expected not-supported message for vdi: '
            f'stdout={stdout!r} stderr={stderr!r}'
        )

    def test_check_vdi_json_reports_vdi_format(self):
        """check --output json on vdi still exits 63 and names vdi.

        The JSON envelope is emitted (format=vdi, zero errors) but the
        process still exits non-zero, so no caller mistakes the empty
        result for a successful raw read.
        """
        image = self.get_image('vdi-simple')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        stdout, stderr, rc = self.run_instar_check(
            image.path, output_format='json'
        )
        self.assertEqual(
            rc, 63,
            f'check --output json on vdi should exit 63; got {rc}, '
            f'stderr={stderr!r}'
        )
        result = json.loads(stdout)
        self.assertEqual(
            result.get('format', '').lower(), 'vdi',
            f'Expected vdi format in json: {stdout}'
        )


class TestCheckParallelsRefusal(InstarTestBase):
    """check has no Parallels support and must refuse it cleanly.

    Parallels is a real *read* format for convert/compare/dd/bench, so
    the host-side detect-only gate (issue #444) no longer refuses it for
    any op that discovers a backing chain -- including check.  But check
    does not link the chain reader; its own format dispatch has no
    Parallels arm.  This pins that check fails cleanly (exit 63, "does
    not support checks" message) rather than silently reading the
    Parallels container as raw or hanging.  qemu-img's own parallels
    check is deliberately not mirrored (it asserts on newer qemu for
    out-of-image BAT entries); refusal stays.
    """

    def test_check_refuses_parallels(self):
        """check on parallels-v2 exits 63 with the not-supported message."""
        image = self.get_image('parallels-v2')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        stdout, stderr, rc = self.run_instar_check(
            image.path, output_format='human'
        )
        self.assertNotEqual(
            rc, 0,
            f'check should refuse parallels; '
            f'stdout={stdout!r} stderr={stderr!r}'
        )
        self.assertEqual(
            rc, 63,
            f'check on parallels should report not-supported (exit 63); '
            f'got {rc}, stdout={stdout!r} stderr={stderr!r}'
        )
        self.assertIn(
            'does not support checks', (stdout + stderr).lower(),
            f'Expected not-supported message for parallels: '
            f'stdout={stdout!r} stderr={stderr!r}'
        )

    def test_check_parallels_json_reports_parallels_format(self):
        """check --output json on parallels still exits 63 and names it.

        The JSON envelope is emitted (format=parallels, zero errors) but
        the process still exits non-zero, so no caller mistakes the empty
        result for a successful raw read.
        """
        image = self.get_image('parallels-v2')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        stdout, stderr, rc = self.run_instar_check(
            image.path, output_format='json'
        )
        self.assertEqual(
            rc, 63,
            f'check --output json on parallels should exit 63; got {rc}, '
            f'stderr={stderr!r}'
        )
        result = json.loads(stdout)
        self.assertEqual(
            result.get('format', '').lower(), 'parallels',
            f'Expected parallels format in json: {stdout}'
        )


class TestCheckDmgRefusal(InstarTestBase):
    """check has no DMG support and must refuse it cleanly.

    DMG is a real *read* format for convert/compare/dd/bench, so the
    host-side detect-only gate (issue #444) no longer refuses it for any
    op that discovers a backing chain.  check is deliberately NOT one of
    those consumers: it does not link the chain reader, and its own
    format dispatch has no DMG arm, so there is no DMG check to run and
    exit 63 is the right answer.

    What it used to get wrong was the name.  A DMG's identity is a koly
    trailer, which the guest's header probe cannot see, so check named
    the container ``raw`` -- a refusal about a file it had
    misidentified, where instar's charter is to say what a file actually
    is.  The question is now put on the host, where the file's real
    length makes the trailer findable, and the refusal is rendered
    through the same printer the guest's answers go through, so the
    human line and the JSON envelope keep their shape and only the
    format name changes.

    qemu-img check on the same file is ALSO exit 63 ("does not support
    checks"); it names no format at all in that message, where instar
    names the one it found.  Real DMG check is future work.
    """

    def test_check_refuses_dmg(self):
        """check on dmg-simple exits 63 and names the format it found."""
        image = self.get_image('dmg-simple')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        stdout, stderr, rc = self.run_instar_check(
            image.path, output_format='human'
        )
        self.assertEqual(
            rc, 63,
            f'check on dmg should report not-supported (exit 63); '
            f'got {rc}, stdout={stdout!r} stderr={stderr!r}'
        )
        self.assertIn(
            'This image format (dmg) does not support checks',
            stdout + stderr,
            f'the refusal must name the format it found, not the raw '
            f'container it would be without the trailer probe: '
            f'stdout={stdout!r} stderr={stderr!r}'
        )

    def test_check_dmg_json_reports_dmg_format(self):
        """check --output json on dmg exits 63 with format=dmg.

        The JSON envelope is still emitted (zero errors) and the
        process still exits non-zero, so no caller mistakes the empty
        result for a successful check. The envelope is the assertion
        that matters beyond the name: the refusal is raised on the host
        now, and a host-side refusal that printed a sentence instead of
        JSON would break every caller parsing this output.
        """
        image = self.get_image('dmg-simple')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        stdout, stderr, rc = self.run_instar_check(
            image.path, output_format='json'
        )
        self.assertEqual(
            rc, 63,
            f'check --output json on dmg should exit 63; got {rc}, '
            f'stderr={stderr!r}'
        )
        result = json.loads(stdout)
        self.assertEqual(
            result.get('format', '').lower(), 'dmg',
            f'Expected the format the trailer probe found: {stdout}'
        )
        self.assertEqual(
            0, result.get('check-errors'),
            f'a refusal reports no errors: {stdout}'
        )


class TestCheckQedRefusal(InstarTestBase):
    """check has no QED support and must refuse it cleanly.

    QED is read-refused by deliberate policy -- there is no demand for
    it and oslo.utils bans it outright (see "QED read-refusal as policy"
    in docs/quirks/detection.md): QED keeps its info/detection path but has no
    reader.  check does not
    link the chain reader and its own format dispatch has no QED arm.
    Unlike DMG (a koly-trailer probe that check never sees, so check
    names the container "raw"), QED carries an offset-0 header magic
    that check's format probe DOES recognise -- so check names the
    format "qed" and refuses with exit 63 "This image format (qed) does
    not support checks".

    qemu-img check on the same file is deliberately NOT mirrored:
    qemu-img *can* check QED (a real driver, rc 0).  instar's refusal
    is the recorded scope divergence, pinned here so it cannot regress
    into a silent raw read.
    """

    def test_check_refuses_qed(self):
        """check on qed-simple exits 63 with the not-supported message."""
        image = self.get_image('qed-simple')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        stdout, stderr, rc = self.run_instar_check(
            image.path, output_format='human'
        )
        self.assertEqual(
            rc, 63,
            f'check on qed should report not-supported (exit 63); '
            f'got {rc}, stdout={stdout!r} stderr={stderr!r}'
        )
        # Exact wording (recorded empirically): QED's offset-0 magic is
        # recognised, so check names the format "qed" (not "raw").
        self.assertIn(
            'This image format (qed) does not support checks',
            stdout + stderr,
            f'Expected qed not-supported message: '
            f'stdout={stdout!r} stderr={stderr!r}'
        )

    def test_check_qed_json_reports_qed_format(self):
        """check --output json on qed exits 63; format is qed.

        The JSON envelope is emitted (format=qed, zero errors) but the
        process still exits non-zero, so no caller mistakes the empty
        result for a successful check.
        """
        image = self.get_image('qed-simple')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')
        self.skip_if_hash_mismatch(image)

        stdout, stderr, rc = self.run_instar_check(
            image.path, output_format='json'
        )
        self.assertEqual(
            rc, 63,
            f'check --output json on qed should exit 63; got {rc}, '
            f'stderr={stderr!r}'
        )
        result = json.loads(stdout)
        self.assertEqual(
            result.get('format', '').lower(), 'qed',
            f'Expected qed format in json: {stdout}'
        )
