"""`compare` names the sector a difference is in, as qemu-img does (#1042).

`qemu-img compare` compares sector by sector and prints the start of the
first sector that does not match. instar printed the first differing
*byte*, which is the same number only when that byte is itself
sector-aligned. Every fixture in the suite differs at a sector-aligned
offset -- 0, 524288, 1048576 -- so nothing could see the difference.

Each case here is measured against qemu-img rather than asserted from
the rule, and the two tools are run over the same pair of images, so a
future change to either side's granularity shows up as a disagreement
rather than as a test that was written to agree.
"""

import subprocess
from pathlib import Path

from base import InstarTestBase, QEMU_TOOL_TIMEOUT
from helpers.scratch import ScratchFile

# (description, length of image 1, length of image 2, offset written in
# image 2, expected reported offset). A difference not at a sector start
# is the point of every one of them.
SAME_SIZE_CASES = [
    ('byte 513 of a 1 KiB pair', 1024, 1024, 513, 512),
    ('byte 1500 of a 2 KiB pair', 2048, 2048, 1500, 1024),
    ('byte 512, already a sector start', 1024, 1024, 512, 512),
    ('byte 0', 1024, 1024, 0, 0),
]

# The same, for the region past the end of a shorter image, which
# non-strict mode compares against zeros.
TAIL_CASES = [
    ('tail byte 513', 512, 1024, 513, 512),
    ('tail byte 1024', 512, 2048, 1024, 1024),
    ('tail byte 1500', 512, 2048, 1500, 1024),
    ('tail byte 2148', 512, 4096, 2148, 2048),
]


class TestCompareMismatchOffset(InstarTestBase):
    """The reported offset is the sector's, and matches qemu-img."""

    def _pair(self, directory, len1, len2, poke_at):
        """Two raw images, the second with one non-zero byte at `poke_at`."""
        first = Path(directory) / 'a.raw'
        second = Path(directory) / 'b.raw'
        first.write_bytes(bytes(len1))
        payload = bytearray(len2)
        payload[poke_at] = 0xAB
        second.write_bytes(bytes(payload))
        return first, second

    def _reported(self, argv):
        """The offset a tool printed, or None if it printed no mismatch."""
        result = subprocess.run(
            argv, capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
        for line in result.stdout.splitlines():
            if line.startswith('Content mismatch at offset '):
                return int(line.removeprefix(
                    'Content mismatch at offset ').rstrip('!'))
        return None

    def _check(self, cases):
        self._require_qemu_img()
        instar = str(self.get_instar_binary())
        for name, len1, len2, poke_at, expected in cases:
            with self.subTest(case=name):
                with ScratchFile(suffix='.dir') as holder:
                    directory = Path(holder.name).parent
                    first, second = self._pair(
                        directory, len1, len2, poke_at)
                    try:
                        got = self._reported(
                            [instar, 'compare', str(first), str(second)])
                        oracle = self._reported(
                            ['qemu-img', 'compare', str(first), str(second)])
                        self.assertEqual(
                            expected, got,
                            f'{name}: instar reported {got}')
                        self.assertEqual(
                            got, oracle,
                            f'{name}: instar says {got}, qemu-img says '
                            f'{oracle}')
                    finally:
                        for path in (first, second):
                            path.unlink(missing_ok=True)

    def test_a_difference_in_the_common_region(self):
        """The ordinary comparison path, which the issue did not cover."""
        self._check(SAME_SIZE_CASES)

    def test_a_difference_past_the_shorter_image(self):
        """The size-mismatch tail, which the issue was filed for."""
        self._check(TAIL_CASES)

    def test_a_zero_length_first_image(self):
        """The whole second image is the tail (#1030 made this reachable)."""
        self._check([('empty against 1536 bytes', 0, 1536, 700, 512)])
