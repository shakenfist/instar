"""What a remote input's name looks like when instar reports a failure.

A URL is how a signed object is named: an S3 presigned URL, an Azure SAS URL
and a GCS signed URL each carry the credential that authorises the read in the
query string, and the rest of the URL is public. instar prints the input's
name in about a dozen failure messages, and a failure message is the text
somebody pastes into a bug report without reading it twice, so every one of
them names the URL with its query replaced by a fixed marker.

The asymmetry these tests pin down is deliberate. A *result* -- `info`'s
`image:` line, `map`'s extent rows -- keeps the whole URL, because it answers
a question the user asked about that exact object and because `qemu-img`
prints the same thing. A *diagnostic* does not, and that includes the
`--verbose` lines, which go to stderr like any failure.

Each test drives one failure path against a URL whose query is
`sig=SUPERSECRET` and asserts that the word appears nowhere in stderr. The
word is asserted by absence rather than the marker by presence wherever the
two differ in strength: a message that stopped naming the input at all would
satisfy a marker assertion while telling the user nothing, so both are
asserted where both are available.

The server is `tests/helpers/range_server.py`, which serves one local file by
byte range and ignores the request target, so the same fixture is reachable
whatever query is hung off the URL.
"""

import shutil
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase
from helpers import range_server


# The query every URL here carries, and the word that must not escape it. A
# single distinctive token, so that an assertion about it cannot be satisfied
# by a message that happens to quote part of the URL.
SECRET = 'SUPERSECRET'
SIGNED_QUERY = f'sig={SECRET}'

# What a redacted name reads instead, which is the marker plus the `?` that
# shows a query was there at all. Restated rather than derived, because
# nothing exports a Rust constant to a Python test and a test that asserted
# only "the secret is gone" would pass against a message that dropped the
# input's name entirely.
REDACTED_QUERY = '?<redacted>'

# The subprocess bound for one run here. A remote failure is bounded by the
# fetcher's own deadlines -- fifteen seconds for a request, forty-five for a
# read -- and the privileged side waits sixty for a reply, so a run that has
# not finished by then is the hang rather than the failure.
HTTP_TIMEOUT = 100

# Where a VHD keeps the checksum of its footer copy, which is over the
# footer's own 512 bytes with this field zeroed. Flipping a bit in it is how
# these tests mint an image whose format is recognised and then refused, which
# is the shape that reaches the refusal renderers rather than format
# detection.
VHD_CHECKSUM_OFFSET = 64


class TestRemoteFailuresRedactTheQuery(InstarTestBase):
    """Every failure path that names a remote input, named without its query."""

    def _fixture(self, image_id):
        """Resolve a manifest image, skipping if it is not on disk."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')
        return image.path.resolve()

    def _scratch(self):
        """A temporary directory this test owns, for an output or a fixture."""
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        return Path(directory)

    def _server(self, path, behaviour=range_server.BEHAVIOUR_CORRECT):
        """A server over `path`, registered for teardown with this test."""
        server = range_server.RangeServer(path, behaviour=behaviour)
        self.addCleanup(server.close)
        return server

    def _signed_url(self, server):
        """The server's URL with a credential-bearing query on the end."""
        return f'{server.url}?{SIGNED_QUERY}'

    def _run(self, argv, timeout=HTTP_TIMEOUT):
        """Run instar with the environment a loopback server needs.

        Returns `(stdout, stderr, returncode)`. A timeout is returned as a
        failure whose stderr says so, because a hang and a refusal are
        otherwise indistinguishable from the assertions below.
        """
        env = range_server.fetch_environment(allow_loopback=True)
        cmd = [str(self.get_instar_binary())] + list(argv)
        try:
            done = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
            return done.stdout, done.stderr, done.returncode
        except subprocess.TimeoutExpired:
            return '', f'the run did not finish inside {timeout}s', -1

    def _assert_redacted(self, stderr, context):
        """The secret is absent and the input is still named."""
        self.assertNotIn(
            SECRET, stderr,
            f'{context}: the query reached stderr: {stderr!r}'
        )
        self.assertIn(
            REDACTED_QUERY, stderr,
            f'{context}: the message does not name the input at all, so a reader cannot '
            f'tell which input failed: {stderr!r}'
        )

    def _bad_checksum_vhd(self):
        """A 4 MiB dynamic VHD whose footer copy fails its checksum.

        Recognised as a VHD and then refused, which is what reaches the
        refusal renderers: a file no format claims fails in detection instead
        and never names the input the same way. `qemu-img` refusing it is the
        fixture's own oracle -- if the bit flip missed the checksum, the tests
        below would be measuring something else.
        """
        self._require_qemu_img()
        path = self._scratch() / 'badsum.vhd'
        made = subprocess.run(
            ['qemu-img', 'create', '-q', '-f', 'vpc', str(path), '4M'],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(0, made.returncode, f'qemu-img create failed: {made.stderr}')
        data = bytearray(path.read_bytes())
        data[VHD_CHECKSUM_OFFSET] ^= 0x01
        path.write_bytes(bytes(data))
        probed = subprocess.run(
            ['qemu-img', 'info', str(path)], capture_output=True, text=True, timeout=60)
        self.assertNotEqual(
            0, probed.returncode, 'qemu-img opened the image this fixture means to corrupt')
        return path

    def test_a_verbose_run_keeps_the_query_out_of_its_diagnostics(self):
        """`--verbose` names the input on stderr, and so is redacted too.

        The result on stdout is the other half of the same assertion: the
        `image:` line is what `qemu-img info` prints for a remote source and
        keeps the whole URL, so this proves the split rather than a blanket
        rule that would have broken parity.
        """
        server = self._server(self._fixture('cirros-qcow2'))
        target = self._signed_url(server)
        stdout, stderr, rc = self._run(['--verbose', 'info', target])
        self.assertEqual(0, rc, f'{target} was not read: {stderr!r}')
        self._assert_redacted(stderr, 'a verbose remote info')
        self.assertIn(
            SECRET, stdout,
            f'the result stopped naming the URL the user asked about, which qemu-img '
            f'parity depends on: {stdout!r}'
        )

    def test_an_info_refusal_names_the_url_without_its_query(self):
        """The refusal `info` renders when the guest sends no result.

        A VHD whose footer copy fails its checksum is refused by the reader,
        so there is no result to print and the run reports the refusal
        instead, naming the image as `qemu-img` does.
        """
        server = self._server(self._bad_checksum_vhd())
        target = self._signed_url(server)
        stdout, stderr, rc = self._run(['info', target])
        self.assertNotEqual(0, rc, f'{target} must not be read: {stdout!r}')
        self.assertIn(
            'Incorrect header checksum', stderr,
            f'the image was refused for some other reason: {stderr!r}'
        )
        self._assert_redacted(stderr, 'an info refusal')

    def test_a_map_refusal_names_the_url_without_its_query(self):
        """`map` renders the same refusal, from its own call to it."""
        server = self._server(self._bad_checksum_vhd())
        target = self._signed_url(server)
        stdout, stderr, rc = self._run(['map', target])
        self.assertNotEqual(0, rc, f'{target} must not be mapped: {stdout!r}')
        self.assertIn(
            'Incorrect header checksum', stderr,
            f'the image was refused for some other reason: {stderr!r}'
        )
        self._assert_redacted(stderr, 'a map refusal')

    def test_a_measure_refusal_names_the_url_without_its_query(self):
        """And `measure`, which is the third site that renders it."""
        server = self._server(self._bad_checksum_vhd())
        target = self._signed_url(server)
        stdout, stderr, rc = self._run(['measure', '-O', 'raw', target])
        self.assertNotEqual(0, rc, f'{target} must not be measured: {stdout!r}')
        self.assertIn(
            'Incorrect header checksum', stderr,
            f'the image was refused for some other reason: {stderr!r}'
        )
        self._assert_redacted(stderr, 'a measure refusal')

    def test_a_map_result_still_names_the_whole_url(self):
        """`map`'s rows end in the input's name, and that is a result.

        `qemu-img map` prints the file each extent comes from, and tooling
        matches that column against what it asked for, so the query stays.
        """
        server = self._server(self._fixture('cirros-qcow2'))
        target = self._signed_url(server)
        stdout, stderr, rc = self._run(['map', target])
        self.assertEqual(0, rc, f'{target} was not mapped: {stderr!r}')
        self.assertIn(
            SECRET, stdout,
            f'the extent rows stopped naming the URL the user asked about: {stdout!r}'
        )
        self.assertNotIn(SECRET, stderr, f'the query reached stderr: {stderr!r}')

    def test_a_chain_refusal_names_the_url_without_its_query(self):
        """`check --chain` over a URL is refused before anything is opened.

        A backing reference is resolved against the directory of the image
        that named it, which a URL has not got. The server proves how early
        the refusal is: it was listening and was never asked for a byte.
        """
        server = self._server(self._fixture('cirros-qcow2'))
        target = self._signed_url(server)
        stdout, stderr, rc = self._run(['check', '--chain', target])
        self.assertNotEqual(0, rc, f'{target} must not be checked: {stdout!r}')
        self.assertIn(
            'backing chain', stderr,
            f'the refusal was for some other reason: {stderr!r}'
        )
        self._assert_redacted(stderr, 'a chain refusal')
        self.assertEqual(
            0, server.requests,
            'the refusal came after a connection rather than before one'
        )

    def test_a_descriptor_refusal_names_the_url_without_its_query(self):
        """A VMDK descriptor served remotely is refused naming the input.

        Its extents are sibling files named relative to it, so reading one
        means fetching a further object that a URL cannot name. The refusal is
        made on the bytes, through the fetcher already serving them.
        """
        server = self._server(self._fixture('vmdk-flat-1m'))
        target = self._signed_url(server)
        out = self._scratch() / 'out.raw'
        stdout, stderr, rc = self._run(['convert', '-O', 'raw', target, str(out)])
        self.assertNotEqual(0, rc, f'{target} must not be converted: {stdout!r}')
        self.assertIn(
            'VMDK descriptor', stderr,
            f'the descriptor was refused for some other reason: {stderr!r}'
        )
        self._assert_redacted(stderr, 'a descriptor refusal')

    def test_a_backing_file_refusal_names_the_url_without_its_query(self):
        """An image whose header names a backing file is refused the same way.

        A backing reference is a second object named relative to the image
        that named it, so reading the overlay alone would report its
        unwritten clusters as its own bytes.
        """
        self._require_qemu_img()
        scratch = self._scratch()
        base, overlay = scratch / 'base.raw', scratch / 'overlay.qcow2'
        for argv in (['qemu-img', 'create', '-q', '-f', 'raw', str(base), '4M'],
                     ['qemu-img', 'create', '-q', '-f', 'qcow2', '-b', str(base),
                      '-F', 'raw', str(overlay)]):
            made = subprocess.run(argv, capture_output=True, text=True, timeout=60)
            self.assertEqual(0, made.returncode, f'qemu-img create failed: {made.stderr}')

        server = self._server(overlay)
        target = self._signed_url(server)
        out = scratch / 'out.raw'
        stdout, stderr, rc = self._run(['convert', '-O', 'raw', target, str(out)])
        self.assertNotEqual(0, rc, f'{target} must not be converted: {stdout!r}')
        self.assertIn(
            'backing file', stderr,
            f'the overlay was refused for some other reason: {stderr!r}'
        )
        self._assert_redacted(stderr, 'a backing-file refusal')

    def test_a_convert_read_failure_names_the_url_without_its_query(self):
        """A read that fails mid-conversion, which is the widest site of all.

        One renderer words every mid-read I/O failure for `convert`, `dd` and
        `copy`, and it takes the input's name from the same place the refusals
        above do. The server serves the metadata honestly and truncates the
        bulk reads, so the conversion gets far enough to be reading data
        before anything goes wrong.
        """
        server = self._server(
            self._fixture('cirros-qcow2'),
            behaviour=range_server.BEHAVIOUR_SHORT_BODY_PAST_METADATA)
        target = self._signed_url(server)
        out = self._scratch() / 'out.raw'
        stdout, stderr, rc = self._run(['convert', '-O', 'raw', target, str(out)])
        self.assertNotEqual(0, rc, f'{target} must not convert: {stdout!r}')
        self.assertIn(
            'reading the input image', stderr,
            f'the conversion failed before it was reading data, so the renderer this '
            f'covers was not the one that worded it: {stderr!r}'
        )
        self._assert_redacted(stderr, 'a failed remote convert')

    def _assert_names_the_failed_read(self, stderr, generic, outcome):
        """The message names the read that failed, not a guest that said nothing."""
        self.assertIn(
            'reading the input image', stderr,
            f'the failed read is not named: {stderr!r}'
        )
        self.assertIn(
            outcome, stderr,
            f'the message does not say what did not happen: {stderr!r}'
        )
        self.assertNotIn(
            generic, stderr,
            f'the generic text was printed where the failed read was known: {stderr!r}'
        )
        self._assert_redacted(stderr, 'a failed read')

    def test_an_info_whose_first_read_fails_names_the_read(self):
        """The guest sends no result when sector zero cannot be read.

        This needs the truncation to start at the front of the file, so it
        uses the server that truncates every block read: the one-byte probe
        opens the source and the guest's first read is what fails. A read
        past the metadata, as above, would never be reached by `info`.
        """
        server = self._server(
            self._fixture('cirros-qcow2'), behaviour=range_server.BEHAVIOUR_SHORT_BODY)
        stdout, stderr, rc = self._run(['info', self._signed_url(server)])
        self.assertNotEqual(0, rc, f'a source that cannot be read was reported on: {stdout!r}')
        self._assert_names_the_failed_read(
            stderr, 'No info result received from guest', 'no information was read')

    def test_a_check_whose_first_read_fails_names_the_read(self):
        """`check` said "image check failed: no result received" for the same failure."""
        server = self._server(
            self._fixture('cirros-qcow2'), behaviour=range_server.BEHAVIOUR_SHORT_BODY)
        stdout, stderr, rc = self._run(['check', self._signed_url(server)])
        self.assertNotEqual(0, rc, f'a source that cannot be read was checked: {stdout!r}')
        self._assert_names_the_failed_read(
            stderr, 'no result received', 'the image was not checked')

    def test_a_chain_discovery_whose_first_read_fails_names_the_read(self):
        """`compare` describes each input with `info` first, and that is a second site.

        The discovery run is the one that fails here, so the message comes
        from the info renderer, wrapped in the input it was describing.
        """
        path = self._fixture('cirros-qcow2')
        server = self._server(path, behaviour=range_server.BEHAVIOUR_SHORT_BODY)
        stdout, stderr, rc = self._run(['compare', self._signed_url(server), str(path)])
        self.assertNotEqual(0, rc, f'a source that cannot be read was compared: {stdout!r}')
        self._assert_names_the_failed_read(
            stderr, 'No info result received from guest', 'no information was read')

    def test_a_compare_read_failure_names_each_url_without_its_query(self):
        """`compare` has its own renderer, and two names to word it with."""
        path = self._fixture('cirros-qcow2')
        server = self._server(
            path, behaviour=range_server.BEHAVIOUR_SHORT_BODY_PAST_METADATA)
        target = self._signed_url(server)
        stdout, stderr, rc = self._run(['compare', target, str(path)])
        self.assertNotEqual(0, rc, f'{target} must not compare: {stdout!r}')
        self.assertIn(
            'reading the first image', stderr,
            f'the comparison failed before it read either image, so the renderer this '
            f'covers was not the one that worded it: {stderr!r}'
        )
        self._assert_redacted(stderr, 'a failed remote compare')


class TestBackingOptionRefusesAUrl(InstarTestBase):
    """`create -o backing_file=<URL>` is refused by name, before anything is made.

    A backing reference stays local whatever its origin, so a URL is refused
    wherever it is spelled. `--backing` has always been refused that way; the
    same reference given through `-o` is merged over it only after the command
    line has parsed, and used to fall through to a path-shaped "not
    accessible" message that quoted the typed URL, query and all. Every case
    here points at an address nothing listens on, so a run that got as far as
    fetching would fail differently, and asserts that the output was never
    created, which is what "refused before anything is made" means.
    """

    REFUSAL = (
        'create: instar cannot use a URL as a backing reference, because every backing '
        'reference stays local whatever its origin; pass a local path'
    )

    def _refused(self, backing, *flags):
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory, True)
        out = directory / 'out.qcow2'
        cmd = [str(self.get_instar_binary()), 'create', '-f', 'qcow2',
               '-o', f'backing_file={backing}', *flags, str(out), '4M']
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=HTTP_TIMEOUT)
        combined = done.stdout + done.stderr
        self.assertNotEqual(0, done.returncode, f'{cmd} was not refused: {combined!r}')
        self.assertIn(self.REFUSAL, done.stderr)
        self.assertNotIn(SECRET, combined, f'the query reached the output: {combined!r}')
        self.assertNotIn('not accessible', combined)
        self.assertFalse(out.exists(), f'{out} was created before the refusal')
        self.assertEqual([], list(directory.iterdir()), 'the refusal left a file behind')

    def test_an_https_backing_option_is_refused_by_name(self):
        self._refused(f'https://host.invalid/b.qcow2?{SIGNED_QUERY}')

    def test_an_https_backing_option_is_refused_with_backing_unsafe(self):
        """`-u` skips the existence check, which took a different path."""
        self._refused(f'https://host.invalid/b.qcow2?{SIGNED_QUERY}', '-u')
        self._refused(f'https://host.invalid/b.qcow2?{SIGNED_QUERY}', '--backing-unsafe')

    def test_an_http_backing_option_is_refused_by_name(self):
        self._refused(f'http://host.invalid/b.qcow2?{SIGNED_QUERY}')

    def test_a_file_url_backing_option_is_refused_like_the_flag(self):
        """`--backing` refuses a `file://` URL too, so `-o` must agree."""
        self._refused('file:///images/b.qcow2')
        self._refused('file:///images/b.qcow2', '-u')

    def test_the_backing_option_and_the_flag_give_the_same_refusal(self):
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory, True)
        flag = subprocess.run(
            [str(self.get_instar_binary()), 'create', '-f', 'qcow2', '-b',
             f'https://host.invalid/b.qcow2?{SIGNED_QUERY}', str(directory / 'out.qcow2'), '4M'],
            capture_output=True, text=True, timeout=HTTP_TIMEOUT)
        self.assertIn(self.REFUSAL, flag.stderr)
