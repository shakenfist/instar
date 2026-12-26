"""A VMDK records the size it was asked for, not the next grain (#904).

`create -f vmdk` and `resize` rounded the virtual size up to a grain
boundary and recorded the rounded figure in the header and the
descriptor's extent line, so an image could claim up to a grain less a
sector of address space the caller never asked for. qemu-img records
the size it was given.

The arithmetic is pinned in the `create` and `resize` crates. These
tests cover what a unit test cannot: that an image whose capacity is
no longer a whole number of grains is still one both tools read, and
that data in its final partial grain survives a round trip.
"""

import json
import struct
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase, QEMU_TOOL_TIMEOUT


class TestVmdkExactCapacity(InstarTestBase):
    """The recorded capacity is the requested size, and the image still reads."""

    # 16 MiB + 512: one 512-byte sector past a 64 KiB grain, so the grain
    # rounding used to add 64512 bytes.
    SIZE = (16 << 20) + 512

    def _recorded_capacity(self, path):
        """The capacity in the header and in the descriptor's extent line."""
        data = path.read_bytes()[:1536]
        header = struct.unpack_from('<Q', data, 12)[0]
        descriptor = data[512:1536].split(b'\x00')[0].decode('ascii', 'replace')
        extents = [
            line for line in descriptor.splitlines()
            if line.startswith(('RW ', 'RDONLY '))
        ]
        self.assertTrue(extents, f'no extent line in descriptor: {descriptor!r}')
        return header, int(extents[0].split()[1])

    def test_create_records_the_requested_size(self):
        """Both the header and the extent line carry the exact sector count."""
        instar = str(self.get_instar_binary())
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'exact.vmdk'
            result = subprocess.run(
                [instar, 'create', '-f', 'vmdk', str(path), str(self.SIZE)],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(0, result.returncode, result.stderr)
            header, extent = self._recorded_capacity(path)
            self.assertEqual(self.SIZE // 512, header, 'header capacity')
            self.assertEqual(self.SIZE // 512, extent, 'extent line')

    def test_qemu_img_agrees_on_the_size(self):
        """qemu-img reads back the size instar was asked for."""
        self._require_qemu_img()
        instar = str(self.get_instar_binary())
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'exact.vmdk'
            subprocess.run(
                [instar, 'create', '-f', 'vmdk', str(path), str(self.SIZE)],
                capture_output=True, check=True, timeout=60)
            probe = subprocess.run(
                ['qemu-img', 'info', '--output', 'json', str(path)],
                capture_output=True, text=True, check=True,
                timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(
                self.SIZE, json.loads(probe.stdout)['virtual-size'])

    def test_resize_records_the_requested_size(self):
        """A grow to a non-grain size records that size, not the next grain."""
        instar = str(self.get_instar_binary())
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'grow.vmdk'
            subprocess.run(
                [instar, 'create', '-f', 'vmdk', str(path), '1M'],
                capture_output=True, check=True, timeout=60)
            result = subprocess.run(
                [instar, 'resize', str(path), str(self.SIZE)],
                capture_output=True, text=True, timeout=120)
            self.assertEqual(0, result.returncode, result.stderr)
            header, extent = self._recorded_capacity(path)
            self.assertEqual(self.SIZE // 512, header, 'header capacity')
            self.assertEqual(self.SIZE // 512, extent, 'extent line')

    def test_the_final_partial_grain_round_trips(self):
        """Data in the grain the capacity stops inside survives the trip.

        This is what the exact capacity risks: the image's last sector is
        now inside a grain that is only partly addressed, so a reader or
        writer that assumed whole grains would lose the bytes there.
        """
        self._require_qemu_img()
        instar = str(self.get_instar_binary())
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / 'src.raw'
            # Non-zero bytes right at the end, inside the partial grain.
            payload = bytearray(self.SIZE)
            payload[-512:] = bytes(range(256)) * 2
            payload[:512] = bytes(reversed(range(256))) * 2
            source.write_bytes(bytes(payload))

            target = Path(td) / 'mid.vmdk'
            result = subprocess.run(
                [instar, 'convert', '-O', 'vmdk', str(source), str(target)],
                capture_output=True, text=True, timeout=180)
            self.assertEqual(0, result.returncode, result.stderr)
            header, _ = self._recorded_capacity(target)
            self.assertEqual(self.SIZE // 512, header)

            for reader, argv in (
                ('instar', [instar, 'convert', '-O', 'raw']),
                ('qemu-img', ['qemu-img', 'convert', '-O', 'raw']),
            ):
                with self.subTest(reader=reader):
                    back = Path(td) / f'back-{reader}.raw'
                    done = subprocess.run(
                        argv + [str(target), str(back)],
                        capture_output=True, text=True, timeout=180)
                    self.assertEqual(0, done.returncode, done.stderr)
                    self.assert_bytes_identical(
                        back.read_bytes(), source.read_bytes(),
                        f'{reader} does not read the image back as written')
