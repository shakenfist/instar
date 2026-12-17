"""An operation on a remote object describes and reads one version of it.

The server here answers the first connection with one object and every later
connection with a materially different one under the same URL, as a pool of
backends that disagree about a name would. An operation that opened the source
twice would take the format and the cluster size from one object and every byte
from the other, and report a conversion that is neither. The property is that it
either reports the one version it first met, whole, or fails and says why.
"""

import hashlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase
from helpers import range_server


# The subprocess bound for one run: a hang is the failure, not a slow success.
HTTP_TIMEOUT = 100

# Not a format instar recognises, and a length that no qcow2 fixture shares.
OTHER_OBJECT_BYTES = 3 * 1024 * 1024 + 4321

# Where the changed copy of the first object differs, as a fraction of its length. Far from the
# header and the tables, so that the copy still converts on its own; a point further on was found
# to make it fail to convert at all.
CHANGED_AT_FRACTION = (11, 20)
CHANGED_BYTES = 64

# What a refusal has to say for the failure to name the problem: that the
# object changed under the operation.
NAMES_THE_PROBLEM = ('changed', 'different', 'differs', 'mismatch', 'replaced', 'two versions')


class TestOneObjectPerOperation(InstarTestBase):

    def setUp(self):
        super().setUp()
        self.scratch = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.scratch, True)

    def _fixture(self, image_id):
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')
        return image.path.resolve()

    def _other_object(self):
        other = self.scratch / 'other.img'
        other.write_bytes((bytes(range(251)) * (OTHER_OBJECT_BYTES // 251 + 1))[:OTHER_OBJECT_BYTES])
        return other

    def _run(self, argv):
        env = range_server.fetch_environment(allow_loopback=True)
        cmd = [str(self.get_instar_binary())] + list(argv)
        try:
            done = subprocess.run(cmd, capture_output=True, text=True, timeout=HTTP_TIMEOUT, env=env)
            return done.stdout, done.stderr, done.returncode
        except subprocess.TimeoutExpired:
            return '', f'the run did not finish inside {HTTP_TIMEOUT}s', -1

    def _digest(self, path):
        """A digest rather than the bytes, so a mismatch does not put a hundred megabytes in the report."""
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def _changed_copy(self, first):
        """A copy of `first` with some data bytes flipped: same format, same length, other content."""
        data = bytearray(first.read_bytes())
        start = len(data) * CHANGED_AT_FRACTION[0] // CHANGED_AT_FRACTION[1]
        for offset in range(start, start + CHANGED_BYTES):
            data[offset] ^= 0xFF
        copy = self.scratch / 'changed.qcow2'
        copy.write_bytes(data)
        return copy

    def _convert_locally(self, source, name):
        out = self.scratch / name
        done = subprocess.run(
            [str(self.get_instar_binary()), 'convert', '-O', 'raw', str(source), str(out)],
            capture_output=True, text=True, timeout=HTTP_TIMEOUT)
        self.assertEqual(0, done.returncode, done.stderr)
        return out

    def _assert_one_version(self, first, later, expected):
        server = range_server.RangeServer(first, later_path=later)
        self.addCleanup(server.close)

        out = self.scratch / 'out.raw'
        stdout, stderr, rc = self._run(['convert', '-O', 'raw', server.url, str(out)])
        context = (f'rc={rc} stdout={stdout!r} stderr={stderr!r} connections={server.connections} '
                   f'requests={server.requests}')

        if rc == 0:
            self.assertTrue(out.exists(), f'success with no output: {context}')
            self.assertEqual(
                os.path.getsize(expected), os.path.getsize(out),
                f'reported success on an output the size of neither a whole first object nor the '
                f'second: {context}')
            self.assertEqual(self._digest(expected), self._digest(out),
                             f'reported success on an output that is not the first object: {context}')
            self.assertEqual(1, server.connections, f'the source was opened more than once: {context}')
            return

        self.assertTrue(
            any(word in stderr.lower() for word in NAMES_THE_PROBLEM),
            f'failed without naming a change of object: {context}')

    def test_a_convert_never_mixes_two_versions_of_one_object(self):
        first = self._fixture('cirros-qcow2')
        # Read from the file rather than through the server, so the expectation does not depend on the run.
        expected = self._convert_locally(first, 'expected.raw')
        self._assert_one_version(first, self._other_object(), expected)

    def test_a_convert_of_a_changed_but_valid_object_is_not_silently_mixed(self):
        first = self._fixture('cirros-qcow2')
        expected = self._convert_locally(first, 'expected.raw')

        # The changed copy has to be a good image in its own right, or a failure to read it would be
        # a loud failure relabelled as the property.
        changed = self._changed_copy(first)
        changed_raw = self._convert_locally(changed, 'changed.raw')
        self.assertEqual(os.path.getsize(first), os.path.getsize(changed))
        self.assertEqual(os.path.getsize(expected), os.path.getsize(changed_raw))
        self.assertNotEqual(self._digest(expected), self._digest(changed_raw), 'the copy converts to the same bytes')

        self._assert_one_version(first, changed, expected)
