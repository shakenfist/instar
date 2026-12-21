"""Operations given a source with no bytes, measured against qemu-img.

A zero-length file reaches the guest as a device with no capacity, so
there is no sector zero to read and no header to detect. qemu-img probes
such a file as raw. `info`, `map` and `measure` answer for it (#1030);
their tests live with their own modules. This module holds the
operations that refused it or failed on it.
"""

import json
import struct
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase


class TestCheckZeroLengthSource(InstarTestBase):
    """`check` answers an empty source as raw, which it does not check."""

    def test_an_empty_file_is_unchecked_raw(self):
        """Exit 63, as qemu-img's, in both detection modes.

        The guest once read sector zero regardless, failed, and sent no
        result, so the host reported a guest that never answered (#1041).
        The quirks mode detects through another function but reaches it
        past the same read, so both modes are asserted.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'empty.raw'
            src.write_bytes(b'')
            _, _, qemu_rc = self.run_qemu_img_check(src)
            self.assertEqual(qemu_rc, 63)
            for quirks in (False, True):
                stdout, stderr, rc = self.run_instar_check(
                    src, unsafe_quirks=quirks)
                self.assertEqual(
                    rc, 63,
                    f'quirks={quirks} stdout={stdout!r} stderr={stderr!r}')
                self.assertIn(
                    'This image format (raw) does not support checks',
                    stdout, f'quirks={quirks}')


def _qemu_img_info(path):
    """The format and virtual size qemu-img reads, or None if it cannot."""
    result = subprocess.run(
        ['qemu-img', 'info', '--output=json', str(path)],
        capture_output=True, text=True)
    if result.returncode != 0:
        return None
    info = json.loads(result.stdout)
    return info['format'], info['virtual-size']


class TestConvertZeroLengthSource(InstarTestBase):
    """`convert` and `dd` write an empty output, as qemu-img does (#1040).

    The host refused any source of zero virtual size, and the guest
    refused it again, and behind those the qcow2 and VHD chain readers
    refused the empty L1 table and BAT qemu-img writes for a zero-size
    image.
    """

    def setUp(self):
        super().setUp()
        self._require_qemu_img()
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.dir = Path(self._td.name)
        self.empty = self.dir / 'empty.raw'
        self.empty.write_bytes(b'')

    def _qemu_img_create(self, fmt, *options):
        path = self.dir / f'empty.{fmt}'
        subprocess.run(
            ['qemu-img', 'create', '-q', '-f', fmt, *options, str(path), '0'],
            check=True)
        return path

    def test_an_empty_file_converts_to_an_empty_image(self):
        """Every writable format that qemu-img can read back at size 0."""
        for fmt in ('raw', 'qcow2', 'vpc', 'vhdx'):
            out = self.dir / f'out.{fmt}'
            _, stderr, rc = self.run_instar_convert(
                self.empty, out, output_format=fmt)
            self.assertEqual(rc, 0, f'{fmt}: {stderr}')
            self.assertEqual(_qemu_img_info(out), (fmt, 0), fmt)
        self.assertEqual((self.dir / 'out.raw').stat().st_size, 0)

    def test_empty_images_convert_to_an_empty_file(self):
        """qemu-img's own zero-size images: an empty L1 table or BAT."""
        for fmt in ('qcow2', 'vpc', 'vhdx'):
            src = self._qemu_img_create(fmt)
            out = self.dir / f'{fmt}.raw'
            _, stderr, rc = self.run_instar_convert(src, out)
            self.assertEqual(rc, 0, f'{fmt}: {stderr}')
            self.assertEqual(out.stat().st_size, 0, fmt)

    def test_an_empty_sparse_vmdk_is_refused_by_name(self):
        """qemu-img cannot open its own empty sparse VMDK either."""
        src = self._qemu_img_create('vmdk')
        qemu = subprocess.run(
            ['qemu-img', 'convert', '-O', 'raw', str(src),
             str(self.dir / 'qemu.raw')], capture_output=True)
        self.assertEqual(qemu.returncode, 1)
        out = self.dir / 'vmdk.raw'
        _, stderr, rc = self.run_instar_convert(src, out)
        self.assertEqual(rc, 1)
        self.assertIn('empty sparse VMDK', stderr)
        self.assertFalse(out.exists())

    def test_an_empty_table_on_a_non_empty_disk_is_refused(self):
        """An empty table is accepted only for a disk of no blocks.

        Both images are qemu-img's empty ones with a 1 MiB size patched
        in. qemu refuses the VHD ("Page table too small"). It reads the
        qcow2's header as its L1 table, which instar has always refused:
        a table at offset 0 overlaps the header.
        """
        vhd = bytearray(self._qemu_img_create('vpc').read_bytes())
        for off in (0, len(vhd) - 512):
            vhd[off + 28:off + 32] = b'qem2'    # creator qemu sizes by current_size
            struct.pack_into('>QQ', vhd, off + 40, 1 << 20, 1 << 20)
            struct.pack_into('>I', vhd, off + 64, 0)
            struct.pack_into(
                '>I', vhd, off + 64, ~sum(vhd[off:off + 512]) & 0xffffffff)
        qcow2 = bytearray(self._qemu_img_create('qcow2').read_bytes())
        struct.pack_into('>Q', qcow2, 24, 1 << 20)   # size
        struct.pack_into('>I', qcow2, 36, 1)         # l1_size; offset stays 0
        for name, image in (('bad.vpc', vhd), ('bad.qcow2', qcow2)):
            src = self.dir / name
            src.write_bytes(bytes(image))
            _, stderr, rc = self.run_instar_convert(src, self.dir / 'bad.raw')
            self.assertEqual(rc, 1, f'{name}: {stderr}')
        qemu = subprocess.run(
            ['qemu-img', 'info', str(self.dir / 'bad.vpc')],
            capture_output=True, text=True)
        self.assertIn('Page table too small', qemu.stderr)

    def test_dd_copies_an_empty_file_to_an_empty_file(self):
        out = self.dir / 'dd.raw'
        _, stderr, rc = self.run_instar_dd(
            [f'if={self.empty}', f'of={out}'])
        self.assertEqual(rc, 0, stderr)
        self.assertEqual(out.stat().st_size, 0)
