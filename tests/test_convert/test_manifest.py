"""The raw and qcow2 images in the manifest, converted and compared with qemu-img."""

import json
import subprocess
from pathlib import Path

from base import InstarTestBase
from helpers.scratch import ScratchFile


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
