"""VMDK sources and output."""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase
from helpers.scratch import ScratchFile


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
