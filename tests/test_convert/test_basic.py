"""Raw and qcow2 conversions, their errors, and the inputs convert refuses."""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase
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
    # byte-parity smoke lives in test_read_only_inputs.TestConvertDmgToRaw.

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
