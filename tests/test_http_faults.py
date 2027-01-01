"""Remote reads that go wrong partway through, rather than at the first byte.

`tests/helpers/range_server.py` can answer one request differently from the
next, which is what these tests need: a source that opens, serves a while, and
then fails is a different case from one that is refused at open, because the
guest has by then decided what the image is and is in the middle of an
operation.

Every URL here carries `?sig=SUPERSECRET`, the shape of a presigned URL, and
every failure is asserted not to repeat it.
"""

import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from base import InstarTestBase
from helpers import range_server


SECRET = 'SUPERSECRET'
SIGNED_QUERY = f'sig={SECRET}'
REDACTED_QUERY = '?<redacted>'

# The subprocess bound for one run: a request is given fifteen seconds, a read
# forty-five and the privileged side waits sixty for a reply, so a run still
# going at a hundred is the hang rather than the failure.
HTTP_TIMEOUT = 100

# How many reads are served honestly before a compare's source fails. Enough
# that both images have been described and the comparison itself is reading
# data when the failure arrives. The value was found by sweeping 1..30; if a
# change to prefetch or chunking moves the boundary, the assertion on
# 'reading the first image' is what pins the phase and what to re-derive from.
READS_BEFORE_FAILURE = 8


class TestRangeServerSequence(InstarTestBase):
    """The fixture's own contract, checked without instar."""

    def _file(self):
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory, True)
        path = directory / 'data'
        path.write_bytes(bytes(range(256)) * 16)
        return path

    def _get(self, server, first, last):
        request = urllib.request.Request(server.url, headers={'Range': f'bytes={first}-{last}'})
        try:
            with urllib.request.urlopen(request, timeout=10) as reply:
                return reply.status, reply.read()
        except urllib.error.HTTPError as err:
            return err.code, b''

    def test_a_sequence_is_consumed_one_entry_per_request(self):
        server = range_server.RangeServer(self._file(), sequence=[
            range_server.BEHAVIOUR_CORRECT,
            range_server.BEHAVIOUR_RANGE_NOT_SATISFIABLE,
            range_server.BEHAVIOUR_NOT_FOUND,
        ])
        self.addCleanup(server.close)
        statuses = [self._get(server, 0, 3)[0] for _ in range(5)]
        # The last entry applies for ever once the list is used up.
        self.assertEqual([206, 416, 404, 404, 404], statuses)
        self.assertEqual(5, server.requests)

    def test_a_fixed_behaviour_is_unchanged(self):
        server = range_server.RangeServer(self._file(), behaviour=range_server.BEHAVIOUR_NOT_FOUND)
        self.addCleanup(server.close)
        self.assertEqual([404, 404, 404], [self._get(server, 0, 3)[0] for _ in range(3)])

    def test_a_head_does_not_consume_an_entry(self):
        server = range_server.RangeServer(self._file(), sequence=[
            range_server.BEHAVIOUR_CORRECT, range_server.BEHAVIOUR_NOT_FOUND])
        self.addCleanup(server.close)
        head = urllib.request.Request(server.url, method='HEAD')
        with urllib.request.urlopen(head, timeout=10) as reply:
            self.assertEqual(200, reply.status)
        self.assertEqual(206, self._get(server, 0, 3)[0])
        self.assertEqual(404, self._get(server, 0, 3)[0])


class TestRemoteFailuresPartwayThrough(InstarTestBase):
    """A source that opens and then fails, for each way it can."""

    def _fixture(self, image_id):
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')
        return image.path.resolve()

    def _after(self, count, behaviour):
        """`count` honest answers, then `behaviour` for every one after."""
        return [range_server.BEHAVIOUR_CORRECT] * count + [behaviour]

    def _signed(self, path, sequence):
        server = range_server.RangeServer(path, sequence=sequence)
        self.addCleanup(server.close)
        return server, f'{server.url}?{SIGNED_QUERY}'

    def _run(self, argv):
        """Returns `(stdout, stderr, returncode, seconds)`."""
        env = range_server.fetch_environment(allow_loopback=True)
        cmd = [str(self.get_instar_binary())] + list(argv)
        started = time.monotonic()
        try:
            done = subprocess.run(
                cmd, capture_output=True, text=True, timeout=HTTP_TIMEOUT, env=env)
            return done.stdout, done.stderr, done.returncode, time.monotonic() - started
        except subprocess.TimeoutExpired:
            return ('', f'the run did not finish inside {HTTP_TIMEOUT}s', -1,
                    time.monotonic() - started)

    def _assert_failed_read(self, stdout, stderr, rc, context):
        self.assertNotEqual(0, rc, f'{context}: a source that failed was reported on: {stdout!r}')
        self.assertEqual('', stdout, f'{context}: a result was printed for a failed read')
        self.assertIn(
            'reading the input image', stderr, f'{context}: the failed read is not named: {stderr!r}')
        self.assertNotIn(SECRET, stderr, f'{context}: the query reached stderr: {stderr!r}')
        self.assertIn(REDACTED_QUERY, stderr, f'{context}: the input is not named: {stderr!r}')

    def test_a_compare_that_fails_late_names_the_side_and_the_offset(self):
        """The failure arrives while the comparison is reading data.

        `compare` words this from the flagged result its guest sends, which
        names the image and the offset, so the generic "no result received"
        text is never what a failed read reaches.
        """
        path = self._fixture('cirros-qcow2')
        server, target = self._signed(
            path, self._after(READS_BEFORE_FAILURE, range_server.BEHAVIOUR_SHORT_BODY))
        stdout, stderr, rc, _ = self._run(['compare', target, str(path)])
        self.assertEqual(4, rc, f'stdout={stdout!r} stderr={stderr!r}')
        self.assertIn('reading the first image', stderr)
        self.assertRegex(stderr, r'failed at virtual offset [1-9][0-9]* \(0x[0-9a-f]+\)')
        self.assertIn('the images were not compared', stderr)
        self.assertNotIn('no result received', stderr)
        self.assertNotIn(SECRET, stderr, f'the query reached stderr: {stderr!r}')
        self.assertIn(REDACTED_QUERY, stderr)
        self.assertGreater(server.requests, READS_BEFORE_FAILURE)

    def test_a_416_after_the_probe_is_a_failed_read(self):
        path = self._fixture('cirros-qcow2')
        _, target = self._signed(path, self._after(1, range_server.BEHAVIOUR_RANGE_NOT_SATISFIABLE))
        stdout, stderr, rc, _ = self._run(['info', target])
        self._assert_failed_read(stdout, stderr, rc, 'a 416 after the probe')

    def test_a_416_on_the_probe_refuses_the_source(self):
        path = self._fixture('cirros-qcow2')
        server = range_server.RangeServer(
            path, behaviour=range_server.BEHAVIOUR_RANGE_NOT_SATISFIABLE)
        self.addCleanup(server.close)
        stdout, stderr, rc, _ = self._run(['info', f'{server.url}?{SIGNED_QUERY}'])
        self.assertNotEqual(0, rc, f'a refused source was reported on: {stdout!r}')
        self.assertEqual('', stdout)
        self.assertNotIn(SECRET, stderr, f'the query reached stderr: {stderr!r}')

    def test_a_content_range_that_contradicts_the_length_is_a_failed_read(self):
        path = self._fixture('cirros-qcow2')
        _, target = self._signed(path, self._after(1, range_server.BEHAVIOUR_CONTENT_RANGE_DISAGREES))
        stdout, stderr, rc, _ = self._run(['info', target])
        self._assert_failed_read(stdout, stderr, rc, 'a disagreeing Content-Range')

    def test_a_check_with_a_disagreeing_content_range_names_the_read(self):
        path = self._fixture('cirros-qcow2')
        _, target = self._signed(path, self._after(1, range_server.BEHAVIOUR_CONTENT_RANGE_DISAGREES))
        stdout, stderr, rc, _ = self._run(['check', target])
        self.assertNotEqual(0, rc, f'stdout={stdout!r}')
        self.assertIn('check: reading the input image', stderr)
        self.assertNotIn(SECRET, stderr)

    def _raw_longer_than_the_metadata_cut(self):
        """A raw image whose last sector starts past `METADATA_BYTES`.

        `BEHAVIOUR_SHORT_BODY_PAST_METADATA` truncates exactly the ranges
        that start at or past that cut, so this fixture makes the front of
        the file -- sector zero, and the ISO magic at 32769 -- answer
        honestly while the read of the final sector fails. A sequence
        would do it too, but only by counting requests, and the count
        moves whenever prefetch or chunking changes.

        Zero-filled and sparse: header detection falls through to raw,
        which is what reaches the VHD footer probe. The partition-table
        rule names the file `unknown` only afterwards, once the probe has
        already read the final sector.
        """
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory, True)
        path = directory / 'zeros.raw'
        with open(path, 'wb') as handle:
            handle.truncate(2 * range_server.METADATA_BYTES)
        return path

    def test_an_info_whose_footer_probe_fails_prints_no_result(self):
        """A failed read anywhere in the parse fails the command.

        The guest carries on past a failed read of anything but sector
        zero: the VHD footer probe and the DMG trailer probe are both
        conditional, so the parse finishes and a result is sent. `info`
        used to print it and exit 0, against `docs/info.md` and
        `docs/remote-input.md`, which both say the command fails (issue
        #1164).
        """
        path = self._raw_longer_than_the_metadata_cut()
        server = range_server.RangeServer(
            path, behaviour=range_server.BEHAVIOUR_SHORT_BODY_PAST_METADATA)
        self.addCleanup(server.close)
        stdout, stderr, rc, _ = self._run(['info', f'{server.url}?{SIGNED_QUERY}'])
        self._assert_failed_read(stdout, stderr, rc, 'a failed footer probe')
        self.assertIn(
            'the image was not described', stderr,
            f'the message does not say what did not happen: {stderr!r}')

    def test_a_check_whose_footer_copy_read_fails_names_the_read(self):
        """A read `check`'s guest carried on past still fails the command.

        A dynamic VHD's footer is written twice, at the file's start and at
        its end, and the guest reads the copy at the end through a
        conditional read: a failure there skips the comparison between the
        two and the result is sent as though the pair agreed. `check` used
        to map that result to an exit code -- 0, for an image whose
        end-of-file footer was never read -- and say nothing about the
        failure, against what docs/remote-input.md says it does (issue
        #1176).

        The fixture is a plain dynamic VHD of six megabytes. Its footer
        copy, dynamic header and BAT are all inside the first megabyte and
        are served honestly; the read of its final sector is the one
        `BEHAVIOUR_SHORT_BODY_PAST_METADATA` truncates. The guest reads no
        data block, so nothing else in the walk is past the cut.
        """
        path = self._fixture('vhd-diff-parent')
        server = range_server.RangeServer(
            path, behaviour=range_server.BEHAVIOUR_SHORT_BODY_PAST_METADATA)
        self.addCleanup(server.close)
        stdout, stderr, rc, _ = self._run(['check', f'{server.url}?{SIGNED_QUERY}'])
        self._assert_failed_read(stdout, stderr, rc, 'a failed footer copy read')
        # The helper only asks for a non-zero exit. Pin 1 here: a failed read is
        # a refusal to report, not a corruption, and exit 2 would say the image
        # was checked and found bad.
        self.assertEqual(1, rc, f'a failed read is exit 1, not a verdict: {stderr!r}')
        self.assertIn(
            'the image was not checked', stderr,
            f'the message does not say what did not happen: {stderr!r}')

    def test_a_stall_partway_through_a_body_ends_inside_the_deadline(self):
        """Half a body and then silence is bounded by the request's deadline.

        The server holds the connection for `STALL_SECONDS`, longer than a
        request is allowed, so a run that finished only when the server let go
        would have waited on it.
        """
        path = self._fixture('cirros-qcow2')
        _, target = self._signed(path, self._after(1, range_server.BEHAVIOUR_STALL_MID_BODY))
        stdout, stderr, rc, seconds = self._run(['info', target])
        self._assert_failed_read(stdout, stderr, rc, 'a mid-body stall')
        self.assertIn('did not answer within the time the fetcher allows', stderr)
        self.assertLess(
            seconds, range_server.STALL_SECONDS,
            f'the run waited on the server rather than on its own deadline: {seconds:.1f}s')
