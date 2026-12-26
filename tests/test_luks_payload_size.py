"""A LUKS container's payload size comes from the file, not the device (#1150).

`info` derived the payload's size from the device's capacity, which is
the file's length rounded up to a whole input sector. Every LUKS image
qemu-img writes has a length 36864 bytes past a 64 KiB sector, so every
one of them was reported 28 KiB too large, and `convert` then failed at
the offset where the real payload ran out.

The arithmetic itself is tested in `shared`
(`luks_payload_virtual_size`), against measurements from eleven
container sizes. What these tests cover is the wiring: that `info`'s
LUKS arm is given the file's length and not the capacity. They truncate
a copy of a stored fixture rather than creating a container, because a
runtime LUKS create spends about four seconds in PBKDF and that is what
ejected pull requests from the merge queue in #905 --
tools/ci/check-no-runtime-luks-create.sh keeps them out of tests/.
"""

import shutil
import subprocess
from pathlib import Path

from base import InstarTestBase
from helpers.scratch import ScratchFile


class TestLuksPayloadSize(InstarTestBase):
    """`info` reports the payload qemu-img reports, at any file length."""

    # The stored fixture's length is a whole number of 64 KiB sectors, so
    # on its own it cannot tell the file's length from the device's
    # capacity. Removing this much leaves a length 36864 past a sector --
    # the same remainder every qemu-img-written container has.
    TRUNCATE_BY = 28672

    def _fixture(self):
        image = self.get_image('luks-v1-raw-gpt')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')
        return image.path

    def test_a_whole_sector_fixture_agrees_with_qemu(self):
        """The aligned case, where capacity and length are the same."""
        path = self._fixture()
        self.assertEqual(
            0, path.stat().st_size % 65536,
            'the fixture is no longer sector-aligned, so it no longer '
            'anchors the aligned case')
        stdout, stderr, rc = self.run_instar_info(path)
        self.assertEqual(0, rc, f'info failed: {stderr}')
        self.assertIn('virtual size: 10 MiB (10485760 bytes)', stdout, stdout)

    def test_a_truncated_container_reports_the_shorter_payload(self):
        """A length that is not a whole sector is not rounded up.

        The payload shrinks by exactly what was removed from the file.
        Taken from the device's capacity it would not shrink at all: the
        bytes are gone, but the capacity rounds back up to where they
        were.
        """
        source = self._fixture()
        original = source.stat().st_size
        with ScratchFile(suffix='.img') as scratch:
            truncated = Path(scratch.name)
            shutil.copyfile(source, truncated)
            with open(truncated, 'r+b') as handle:
                handle.truncate(original - self.TRUNCATE_BY)
            self.assertEqual(
                36864, truncated.stat().st_size % 65536,
                'the truncated copy no longer has the remainder this test '
                'is about')

            stdout, stderr, rc = self.run_instar_info(truncated)
            self.assertEqual(0, rc, f'info failed: {stderr}')
            # 10485760 is what the padded capacity gives, and is the
            # figure this issue was filed for.
            self.assertIn(
                f'({10485760 - self.TRUNCATE_BY} bytes)', stdout,
                f'the payload was not shortened by the {self.TRUNCATE_BY} '
                f'bytes removed from the file: {stdout}')

    def test_the_sector_size_does_not_change_the_payload(self):
        """The same container reports one payload size at any sector size.

        The defect's signature: the answer moved with the rounding, so
        `--sector-size 512` gave the right payload for an image that was
        28 KiB too large by default.
        """
        source = self._fixture()
        original = source.stat().st_size
        instar = str(self.get_instar_binary())
        with ScratchFile(suffix='.img') as scratch:
            truncated = Path(scratch.name)
            shutil.copyfile(source, truncated)
            with open(truncated, 'r+b') as handle:
                handle.truncate(original - self.TRUNCATE_BY)
            expected = f'({10485760 - self.TRUNCATE_BY} bytes)'
            for sector_size in ['512', '4096', '65536']:
                with self.subTest(sector_size=sector_size):
                    result = subprocess.run(
                        [instar, 'info', '--sector-size', sector_size,
                         str(truncated)],
                        capture_output=True, text=True, timeout=30)
                    self.assertEqual(0, result.returncode, result.stderr)
                    self.assertIn(
                        expected, result.stdout,
                        f'at --sector-size {sector_size} the payload is a '
                        f'different size: {result.stdout}')
