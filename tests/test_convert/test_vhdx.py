"""VHDX sources and output."""

import errno
import json
import os
import resource
import signal
import subprocess
import tempfile
from pathlib import Path

from base import QEMU_TOOL_TIMEOUT, InstarTestBase
from helpers import qemu_pins
from helpers import vhdx_structure
from helpers.scratch import ScratchFile
from helpers.vhdx_fixed import (PARTIAL_PAST_FIRST_CHUNK, QEMU_CANNOT_OPEN, RUNTIME_CREATE_IMAGES,
                                VHDX_FIXED_TOO_LARGE_FOR_EXT4, VHDX_FIXED_TOO_LARGE_FOR_EXT4_FILE_LENGTH)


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
