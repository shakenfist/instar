"""A fixed VHD is found by its footer whatever the file's length (#1162).

The footer is the file's last 512 bytes, and the device's capacity is
that length rounded up to a whole input sector. These tests build the
images that make the difference visible -- qemu-img's own CHS-rounded
fixed VHDs -- rather than reading a static fixture, because the defect
is in the arithmetic between a file's length and its device's geometry
and a fixture pins one length.
"""

import json
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase, QEMU_TOOL_TIMEOUT


class TestCheckVhdFooterRounding(InstarTestBase):
    """A fixed VHD is found by its footer whatever the file's length (#1162).

    The footer is the file's last 512 bytes. The device's capacity is that
    length rounded up to a whole input sector, 64 KiB by default, so a
    footer looked for at the start of the last device sector is found only
    when the file ends exactly 512 bytes into it. qemu-img's own default
    fixed VHDs are CHS-rounded and so are the misread case: they were
    reported as `unknown` by info and `raw` by check.
    """

    # Three sizes whose CHS-rounded files end at different offsets within
    # a 64 KiB sector, none of them 512. `force_size=on` gives the one
    # length the old reading got right, and is here to stay right.
    CHS_SIZES = ['1M', '4M', '10M']

    def _create(self, directory, size, force_size=False):
        """A fixed VHD of `size`, and its file's length."""
        options = 'subformat=fixed'
        if force_size:
            options += ',force_size=on'
        path = Path(directory) / f'fixed-{size}-{int(force_size)}.vhd'
        subprocess.run(
            ['qemu-img', 'create', '-q', '-f', 'vpc', '-o', options,
             str(path), size],
            capture_output=True, check=True, timeout=QEMU_TOOL_TIMEOUT)
        return path, path.stat().st_size

    def test_info_reports_vpc_for_a_chs_rounded_fixed_vhd(self):
        """Every CHS-rounded fixed VHD is a vpc, not an unknown image."""
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            for size in self.CHS_SIZES:
                with self.subTest(size=size):
                    path, length = self._create(td, size)
                    # The premise: not 512 past a whole sector, so the old
                    # reading looked at payload bytes instead of the footer.
                    self.assertNotEqual(
                        length % 65536, 512,
                        f'{size} is the one length the old reading got right, '
                        f'so it proves nothing here')
                    stdout, stderr, rc = self.run_instar_info(path)
                    self.assertEqual(0, rc, f'info failed: {stderr}')
                    self.assertIn(
                        'file format: vpc', stdout,
                        f'a fixed VHD of {length} bytes reads as something '
                        f'else: {stdout}')

    def test_check_reports_vhd_for_a_chs_rounded_fixed_vhd(self):
        """check validates it as a VHD, and finds it sound."""
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            for size in self.CHS_SIZES:
                with self.subTest(size=size):
                    path, length = self._create(td, size)
                    stdout, stderr, rc = self.run_instar_check(
                        path, output_format='json')
                    self.assertEqual(0, rc, f'check failed: {stderr}')
                    result = json.loads(stdout)
                    self.assertEqual(
                        0, result.get('corruptions', 0),
                        f'a sound fixed VHD of {length} bytes is reported '
                        f'corrupt: {stdout}')
                    # The image ends where its file does, not where the
                    # device's padding does.
                    self.assertEqual(
                        length, result.get('image-end-offset'),
                        f'the image end offset is the padded capacity, not '
                        f'the file: {stdout}')

    def test_the_sector_size_does_not_decide_the_format(self):
        """The same image is a vpc at any --sector-size.

        It was a vpc only at the sector size whose rounding happened to put
        the footer where the reader looked, so `--sector-size 512` answered
        `vpc` for an image that read as `unknown` by default.
        """
        self._require_qemu_img()
        instar = str(self.get_instar_binary())
        with tempfile.TemporaryDirectory() as td:
            path, _ = self._create(td, '10M')
            for sector_size in ['512', '4096', '65536']:
                with self.subTest(sector_size=sector_size):
                    r = subprocess.run(
                        [instar, 'info', '--sector-size', sector_size,
                         str(path)],
                        capture_output=True, text=True, timeout=30)
                    self.assertEqual(0, r.returncode, r.stderr)
                    self.assertIn(
                        'file format: vpc', r.stdout,
                        f'at --sector-size {sector_size} the image is not a '
                        f'vpc: {r.stdout}')

    def test_a_force_size_fixed_vhd_still_reads(self):
        """The length the old reading got right is still read correctly."""
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            path, length = self._create(td, '1M', force_size=True)
            self.assertEqual(
                512, length % 65536,
                'force_size=on no longer gives the length this guards')
            stdout, stderr, rc = self.run_instar_info(path)
            self.assertEqual(0, rc, f'info failed: {stderr}')
            self.assertIn('file format: vpc', stdout, stdout)

    def test_a_truncated_fixed_vhd_is_reported_corrupt(self):
        """A payload cut short is a corruption, not a clean raw image.

        The old reading compared the declared size against the device's
        padded capacity, so a truncation of up to a sector less one byte
        fitted inside the padding and was invisible -- when the image was
        recognised as a VHD at all.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            path, _ = self._create(td, '10M')
            data = path.read_bytes()
            # Drop one payload sector, keeping the footer at the end.
            path.write_bytes(data[:-1024] + data[-512:])
            stdout, stderr, rc = self.run_instar_check(
                path, output_format='json')
            result = json.loads(stdout)
            self.assertGreater(
                result.get('corruptions', 0), 0,
                f'a truncated fixed VHD is reported sound: {stdout}')
            # 2, the corruption class, and not 1, which is a refusal or an
            # I/O error (docs/check.md).
            self.assertEqual(2, rc, f'check should exit 2: {stderr}')

    def test_convert_reads_a_chs_rounded_fixed_vhd(self):
        """The chain reader finds the footer wherever the file ends.

        `info` now says `vpc`, which routes the image through the VHD
        chain reader in every data operation, so each of them must find
        the footer in the padded last sector too.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            for size in self.CHS_SIZES:
                with self.subTest(size=size):
                    path, length = self._create(td, size)
                    ours = Path(td) / f'ours-{size}.raw'
                    theirs = Path(td) / f'theirs-{size}.raw'
                    _, stderr, rc = self.run_instar_convert(
                        path, ours, output_format='raw')
                    self.assertEqual(
                        0, rc, f'convert of {length} bytes failed: {stderr}')
                    subprocess.run(
                        ['qemu-img', 'convert', '-f', 'vpc', '-O', 'raw',
                         str(path), str(theirs)],
                        capture_output=True, check=True,
                        timeout=QEMU_TOOL_TIMEOUT)
                    self.assertEqual(
                        self.sha256(theirs), self.sha256(ours),
                        f'{size}: converted payload differs from qemu-img')

    def test_compare_reads_a_chs_rounded_fixed_vhd(self):
        """compare finds the footer, and sees the image equal to its payload."""
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            for size in self.CHS_SIZES:
                with self.subTest(size=size):
                    path, length = self._create(td, size)
                    raw = Path(td) / f'payload-{size}.raw'
                    subprocess.run(
                        ['qemu-img', 'convert', '-f', 'vpc', '-O', 'raw',
                         str(path), str(raw)],
                        capture_output=True, check=True,
                        timeout=QEMU_TOOL_TIMEOUT)
                    _, stderr, rc = self.run_instar_compare(path, raw)
                    self.assertEqual(
                        0, rc,
                        f'a fixed VHD of {length} bytes differs from its own '
                        f'payload: {stderr}')
