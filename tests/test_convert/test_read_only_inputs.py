"""Sources instar reads but does not write: Parallels, QCOW1, VDI and DMG."""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase
from helpers.scratch import ScratchFile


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
