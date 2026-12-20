"""Operations given a source with no bytes, measured against qemu-img.

A zero-length file reaches the guest as a device with no capacity, so
there is no sector zero to read and no header to detect. qemu-img probes
such a file as raw. `info`, `map` and `measure` answer for it (#1030);
their tests live with their own modules. This module holds the
operations that refused it or failed on it.
"""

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
