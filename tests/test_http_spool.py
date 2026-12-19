"""A source that cannot serve byte ranges is read once into a copy, and the copy is what is used.

A server that answers every request with a `200` and the whole body cannot be read a window at a
time. `--spool DIRECTORY` makes instar read it from first byte to last into a file in that
directory before the operation starts, and work from the file. Three things have to hold: the
result is the one a local file with the same bytes gives, a refusal says what the user can do
about it, and nothing is left in the directory afterwards -- not after a success, not after a
refusal, and not after a transfer that fails part-way through, which is the one most likely to
leave a file behind.
"""

import hashlib
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase
from helpers import range_server


# The subprocess bound for one run: a hang is the failure, not a slow success.
HTTP_TIMEOUT = 100

# What the refusal for an object over the limit says the limit is, in bytes.
LIMIT_IN_REFUSAL = re.compile(r'at most (\d+) bytes')

# The two clauses that can follow a limit: instar's own ceiling, or what the filesystem holding the
# spool directory has free. Which one binds depends on the machine running the test.
WHOSE_LIMIT = ('the most instar will spool anywhere', 'what is free on the filesystem')

# What a fetcher killed by the kernel for a call its policy denies is told as. A size limit is not
# that, and a refusal that reads like it would send a user looking for a sandbox breach.
KILLED_FETCHER = 'was killed by'


class TestSpool(InstarTestBase):

    def setUp(self):
        super().setUp()
        self.scratch = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.scratch, True)
        # Empty and used for nothing else, so that anything in it afterwards is a spool file.
        self.spool = self.scratch / 'spool'
        self.spool.mkdir()

    def _fixture(self, image_id):
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')
        return image.path.resolve()

    def _serve(self, path, behaviour):
        server = range_server.RangeServer(path, behaviour=behaviour)
        self.addCleanup(server.close)
        return server

    def _run(self, argv):
        env = range_server.fetch_environment(allow_loopback=True)
        cmd = [str(self.get_instar_binary())] + [str(arg) for arg in argv]
        try:
            done = subprocess.run(cmd, capture_output=True, text=True, timeout=HTTP_TIMEOUT, env=env)
            return done.stdout, done.stderr, done.returncode
        except subprocess.TimeoutExpired:
            return '', f'the run did not finish inside {HTTP_TIMEOUT}s', -1

    def _digest(self, path):
        """A digest rather than the bytes, so a mismatch does not put a hundred megabytes in the report."""
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()

    def _convert_locally(self, source):
        out = self.scratch / 'expected.raw'
        done = subprocess.run(
            [str(self.get_instar_binary()), 'convert', '-O', 'raw', str(source), str(out)],
            capture_output=True, text=True, timeout=HTTP_TIMEOUT)
        self.assertEqual(0, done.returncode, done.stderr)
        return out

    def _convert(self, server, spool=True):
        out = self.scratch / 'out.raw'
        argv = ['convert', '-O', 'raw']
        if spool:
            argv += ['--spool', self.spool]
        stdout, stderr, rc = self._run(argv + [server.url, out])
        context = (f'rc={rc} stdout={stdout!r} stderr={stderr!r} connections={server.connections} '
                   f'requests={server.requests} spool={self._spool_listing()}')
        return out, stderr, rc, context

    def _spool_listing(self):
        """What is in the spool directory, read from the directory and not from the code."""
        return sorted(entry.name for entry in self.spool.iterdir())

    def _assert_nothing_left_behind(self, context):
        self.assertEqual([], self._spool_listing(), f'a spool file was left in the directory: {context}')

    def test_a_range_less_source_converts_to_what_a_local_file_does(self):
        first = self._fixture('cirros-qcow2')
        expected = self._convert_locally(first)
        server = self._serve(first, range_server.BEHAVIOUR_IGNORE_RANGE)

        out, stderr, rc, context = self._convert(server)

        self.assertEqual(0, rc, context)
        self.assertTrue(out.exists(), f'success with no output: {context}')
        self.assertEqual(self._digest(expected), self._digest(out),
                         f'the spooled convert is not what a local one gives: {context}')
        # The copy is the one read of the object, so the source is opened once, with one request.
        self.assertEqual(1, server.connections, f'the source was opened more than once: {context}')
        self.assertEqual(1, server.requests, f'the object was requested more than once: {context}')
        self._assert_nothing_left_behind(context)

    def test_a_range_less_source_is_refused_without_the_flag_and_the_refusal_offers_it(self):
        first = self._fixture('cirros-qcow2')
        server = self._serve(first, range_server.BEHAVIOUR_IGNORE_RANGE)

        out, stderr, rc, context = self._convert(server, spool=False)

        self.assertNotEqual(0, rc, f'a source with no ranges was read without --spool: {context}')
        self.assertFalse(out.exists(), f'a refused run left an output: {context}')
        self.assertIn('--spool DIRECTORY', stderr, f'the refusal does not name the flag and what it takes: {context}')
        # Instar has the flag now, so a sentence that says otherwise sends a user away from it.
        for stale in ('does not have', 'not yet', 'not supported'):
            self.assertNotIn(stale, stderr, f'the refusal still says the flag is absent: {context}')
        self.assertEqual(1, server.connections, f'the refusal took more than one connection: {context}')
        self._assert_nothing_left_behind(context)

    def test_a_source_with_nothing_to_pin_it_to_is_read_with_the_flag(self):
        """`--spool` lifts the no-validator refusal as well as the range one.

        The refusal exists so that a second request cannot be answered from a different object than
        the first. A spooled source makes one request, so the copy is the pin and there is nothing
        left for a validator to protect. Without the flag the same server is still refused.
        """
        first = self._fixture('cirros-qcow2')
        expected = self._convert_locally(first)
        server = self._serve(first, range_server.BEHAVIOUR_IGNORE_RANGE_NO_VALIDATOR)

        out, stderr, rc, context = self._convert(server)
        self.assertEqual(0, rc, context)
        self.assertEqual(self._digest(expected), self._digest(out), context)
        self.assertEqual(1, server.connections, context)
        self._assert_nothing_left_behind(context)

        refused = self._serve(first, range_server.BEHAVIOUR_IGNORE_RANGE_NO_VALIDATOR)
        _, stderr, rc, context = self._convert(refused, spool=False)
        self.assertNotEqual(0, rc, f'a source with no validator was read without --spool: {context}')
        self.assertIn('--spool DIRECTORY', stderr, context)

    def test_a_transfer_that_fails_part_way_through_leaves_no_copy_and_no_image(self):
        """The server promises the whole object, delivers half and hangs up.

        A copy that is short must never be parsed as though it were whole, and the half-written file
        must not outlive the run that was filling it.
        """
        first = self._fixture('cirros-qcow2')
        server = self._serve(first, range_server.BEHAVIOUR_WHOLE_BODY_SHORT)

        out, stderr, rc, context = self._convert(server)

        self.assertEqual(1, rc, f'a truncated transfer did not fail cleanly: {context}')
        self.assertIn('whole-body read', stderr, f'the failure does not say which read failed: {context}')
        self.assertIn('connection to the source failed', stderr, f'the failure does not say what happened: {context}')
        self.assertNotIn(KILLED_FETCHER, stderr, f'a failed transfer was reported as a fetcher death: {context}')
        self.assertFalse(out.exists(), f'a truncated copy produced an output: {context}')
        self._assert_nothing_left_behind(context)

    def test_an_object_over_the_limit_is_refused_by_a_sentence_naming_it(self):
        """The server declares a tebibyte; nothing is poured and the limit is named.

        The check compares the declared length with the limit before a byte is written, so the
        object need not exist and the kernel's size limit is never reached.
        """
        first = self._fixture('cirros-qcow2')
        server = self._serve(first, range_server.BEHAVIOUR_WHOLE_BODY_OVERSIZE)

        out, stderr, rc, context = self._convert(server)

        self.assertEqual(1, rc, f'an object over the limit was not refused by an error: {context}')
        self.assertFalse(out.exists(), f'a refused run left an output: {context}')
        self.assertIn(str(range_server.OVERSIZE_DECLARED_BYTES), stderr,
                      f'the refusal does not say how large the source claims to be: {context}')
        found = LIMIT_IN_REFUSAL.search(stderr)
        self.assertIsNotNone(found, f'the refusal does not name the limit in bytes: {context}')
        limit = int(found.group(1))
        self.assertLess(0, limit, context)
        self.assertLess(limit, range_server.OVERSIZE_DECLARED_BYTES, context)
        self.assertTrue(any(clause in stderr for clause in WHOSE_LIMIT),
                        f'the refusal does not say whose limit it is: {context}')
        self.assertIn(str(self.spool), stderr, f'the refusal does not name the directory: {context}')
        self.assertNotIn(KILLED_FETCHER, stderr, f'a limit was reported as a fetcher death: {context}')
        self._assert_nothing_left_behind(context)

    def test_a_source_that_states_no_length_is_refused_by_name(self):
        first = self._fixture('cirros-qcow2')
        server = self._serve(first, range_server.BEHAVIOUR_WHOLE_BODY_NO_LENGTH)

        out, stderr, rc, context = self._convert(server)

        self.assertEqual(1, rc, f'a source of unknown length was not refused: {context}')
        self.assertFalse(out.exists(), f'a refused run left an output: {context}')
        self.assertIn('Content-Length', stderr, f'the refusal does not name the header: {context}')
        self.assertIn('will not read a body of unknown length', stderr, context)
        self.assertNotIn(KILLED_FETCHER, stderr, context)
        self._assert_nothing_left_behind(context)

    def test_info_and_check_spool_a_whole_object_to_read_it(self):
        """Both take the flag, and both pay for it: the whole object is read to answer a question about its header."""
        first = self._fixture('cirros-qcow2')
        local, _, rc = self._run(['info', first])
        self.assertEqual(0, rc)
        # The disk size is a property of the file that was read, which here is a copy instar made,
        # so it is the one line the two runs are not expected to share.
        shared = [line for line in local.splitlines() if line.startswith(('file format:', 'virtual size:'))]
        self.assertEqual(2, len(shared), local)

        server = self._serve(first, range_server.BEHAVIOUR_IGNORE_RANGE)
        stdout, stderr, rc = self._run(['info', '--spool', self.spool, server.url])
        context = f'rc={rc} stdout={stdout!r} stderr={stderr!r} spool={self._spool_listing()}'
        self.assertEqual(0, rc, context)
        for line in shared:
            self.assertIn(line, stdout, context)
        self.assertEqual(1, server.connections, context)
        self._assert_nothing_left_behind(context)

        server = self._serve(first, range_server.BEHAVIOUR_IGNORE_RANGE)
        stdout, stderr, rc = self._run(['check', '--spool', self.spool, server.url])
        context = f'rc={rc} stdout={stdout!r} stderr={stderr!r} spool={self._spool_listing()}'
        self.assertEqual(0, rc, context)
        self.assertIn('No errors were found on the image.', stdout, context)
        self.assertEqual(1, server.connections, context)
        self._assert_nothing_left_behind(context)

    def test_a_directory_that_does_not_exist_is_refused_before_the_network_is_touched(self):
        first = self._fixture('cirros-qcow2')
        server = self._serve(first, range_server.BEHAVIOUR_IGNORE_RANGE)
        missing = self.scratch / 'no-such-directory'

        stdout, stderr, rc = self._run(
            ['convert', '-O', 'raw', '--spool', missing, server.url, self.scratch / 'out.raw'])

        self.assertNotEqual(0, rc, f'a missing spool directory was accepted: {stderr!r}')
        self.assertIn(str(missing), stderr)
        self.assertEqual(0, server.connections, f'the network was touched before the directory was checked: {stderr!r}')
        self.assertFalse(missing.exists(), 'the spool directory was created rather than refused')
