"""`instar info` reads a qcow2 v2 header's extensions, as qemu-img does.

qemu writes header extensions into a ``compat=0.10`` (v2) header too,
starting at offset 72, and ``qemu-img info`` reports what it finds there.
instar read extensions only from a v3 header, so a v2 overlay created with
``-F qcow2`` lost its "backing file format" line (#987).

Three records behave differently in a v2 header, and each assertion here
pins what qemu-img 10.0.13 was measured to do:

* the backing format is reported, which is the defect this module exists
  for;
* an external data file is **not** reported, because honouring one needs
  the ``INCOMPAT_EXTERNAL_DATA`` bit and a v2 header has no
  incompatible-features word to carry it -- qemu refuses to create such an
  image and reports no data file for a crafted one;
* a LUKS header pointer is read for v2 as for v3, since ``crypt_method``
  is at offset 32 in both versions and qemu does write a v2 encrypted
  image. That record is covered by the crate's own unit tests rather
  than here, because building the image would mean creating an
  encrypted container at test time.

The fixtures are built here with qemu-img rather than drawn from
instar-testdata: a v2 overlay naming a backing file is not a shape the
fixture set carries, and the crafted ones are not shapes qemu-img will
write at all.
"""

import struct
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase

# Header-extension record types (qcow2 spec; `src/crates/qcow2/src/lib.rs`).
EXT_BACKING_FORMAT = 0xE2792ACA
EXT_EXTERNAL_DATA_FILE = 0x44415441
EXT_END = 0
# Where a v2 header ends and its extension chain starts.
V2_HEADER_EXTENSION_OFFSET = 72


def _put_extension(path: Path, ext_type: int, body: bytes) -> None:
    """Overwrite the extension chain at offset 72 with one record.

    Used for shapes qemu-img refuses to create, so the only way to have
    one is to write it. The record is followed by an EXT_END terminator,
    which is what makes the chain well-formed rather than truncated.
    """
    padded = body + b'\x00' * ((8 - len(body) % 8) % 8)
    record = struct.pack('>II', ext_type, len(body)) + padded
    record += struct.pack('>II', EXT_END, 0)
    with open(path, 'r+b') as f:
        f.seek(V2_HEADER_EXTENSION_OFFSET)
        f.write(record)


class TestInfoV2HeaderExtensions(InstarTestBase):
    """info reports a v2 header's extensions the way qemu-img does."""

    def setUp(self):
        super().setUp()
        self._require_qemu_img()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def _qemu_img(self, *args):
        result = subprocess.run(
            ['qemu-img'] + [str(a) for a in args],
            capture_output=True, text=True, timeout=60
        )
        self.assertEqual(
            0, result.returncode,
            'qemu-img {} failed: {}'.format(' '.join(str(a) for a in args),
                                            result.stderr)
        )
        return result.stdout

    def _make_overlay(self, name, compat):
        """A qcow2 overlay over a qcow2 base, with an explicit -F."""
        base = self.dir / '{}-base.qcow2'.format(name)
        overlay = self.dir / '{}-overlay.qcow2'.format(name)
        self._qemu_img('create', '-q', '-f', 'qcow2', base, '1M')
        self._qemu_img('create', '-q', '-f', 'qcow2',
                       '-o', 'compat={}'.format(compat),
                       '-b', base, '-F', 'qcow2', overlay, '1M')
        return overlay

    @staticmethod
    def _backing_lines(text):
        """The backing-file lines of an info report, path-normalised.

        instar appends "(actual path: ...)" to a relative backing
        reference, as qemu-img does not, so the comparison is on the
        format line and the stored name rather than the whole block.
        """
        out = []
        for line in text.splitlines():
            if line.startswith('backing file format:'):
                out.append(line.strip())
            elif line.startswith('backing file:'):
                out.append(line.split('(actual path:')[0].strip())
        return out

    def test_v2_overlay_reports_its_backing_format(self):
        """#987: the v2 record at offset 72 reaches info's output."""
        overlay = self._make_overlay('v2', '0.10')
        qemu_out = self._qemu_img('info', overlay)
        self.assertIn('compat: 0.10', qemu_out)

        stdout, stderr, rc = self.run_instar_info(overlay)
        self.assertEqual(0, rc, 'instar info failed: {}'.format(stderr))
        self.assertIn('backing file format: qcow2', stdout)
        self.assertEqual(self._backing_lines(qemu_out),
                         self._backing_lines(stdout))

    def test_v2_overlay_reports_its_backing_format_in_json(self):
        """The machine-read field carries it too, not just the human line."""
        overlay = self._make_overlay('v2json', '0.10')
        stdout, stderr, rc = self.run_instar_info(overlay,
                                                  output_format='json')
        self.assertEqual(0, rc, 'instar info failed: {}'.format(stderr))
        import json
        self.assertEqual('qcow2',
                         json.loads(stdout).get('backing-filename-format'))

    def test_v3_overlay_still_reports_its_backing_format(self):
        """The v3 path is unchanged by the v2 widening."""
        overlay = self._make_overlay('v3', '1.1')
        qemu_out = self._qemu_img('info', overlay)
        stdout, stderr, rc = self.run_instar_info(overlay)
        self.assertEqual(0, rc, 'instar info failed: {}'.format(stderr))
        self.assertIn('backing file format: qcow2', stdout)
        self.assertEqual(self._backing_lines(qemu_out),
                         self._backing_lines(stdout))

    def test_v2_data_file_extension_is_not_reported(self):
        """A v2 header cannot carry INCOMPAT_EXTERNAL_DATA, so neither tool
        honours a data-file record in one.

        Measured with qemu-img 10.0.13: it refuses to create the shape
        ("External data files are only supported with compatibility level
        1.1 and above") and reports no data file for this crafted image.
        """
        image = self.dir / 'v2-datafile.qcow2'
        self._qemu_img('create', '-q', '-f', 'qcow2', '-o', 'compat=0.10',
                       image, '1M')
        _put_extension(image, EXT_EXTERNAL_DATA_FILE, b'df.raw')

        qemu_out = self._qemu_img('info', image)
        self.assertNotIn('data file', qemu_out)

        stdout, stderr, rc = self.run_instar_info(image)
        self.assertEqual(0, rc, 'instar info failed: {}'.format(stderr))
        self.assertNotIn('data file', stdout)

    def test_v3_data_file_extension_is_still_reported(self):
        """The v2 exemption above does not reach a v3 image."""
        data = self.dir / 'df.raw'
        image = self.dir / 'v3-datafile.qcow2'
        self._qemu_img('create', '-q', '-f', 'qcow2',
                       '-o', 'data_file={}'.format(data), image, '1M')
        qemu_out = self._qemu_img('info', image)
        self.assertIn('data file', qemu_out)

        stdout, stderr, rc = self.run_instar_info(image)
        self.assertEqual(0, rc, 'instar info failed: {}'.format(stderr))
        self.assertIn('data file', stdout)
