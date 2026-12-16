"""Integration tests for `instar info` over `http://` and `https://`.

A remote image is read with ranged GETs rather than from a descriptor the
privileged process opened, so these tests need a server. The one they use is
`tests/helpers/range_server.py`, which serves one local file by byte range on
a loopback port and can be told to answer wrongly: to ignore the range, to
change its validator after the probe, to offer no validator at all, to stop a
body early, to redirect, to refuse, and to say nothing until a deadline has
gone by.

Nothing here reaches the network. Every server binds a loopback address, every
certificate is minted into the test's own temporary directory, and the one
URL naming an address off this machine -- the cloud metadata service, which
the address policy must refuse whatever the environment says -- is refused
before a connection is attempted, which is the property that test asserts.
"""

import json
import os
import shutil
import subprocess
import tempfile
import time

from base import InstarTestBase
from helpers import confinement, range_server


# One safe image per format for the HTTP comparison below, chosen for the
# same reason the `file://` list is: every format parses its own headers in
# the guest and so asks for its own set of ranged reads. `vmdk-flat-1m` is
# deliberately absent -- a descriptor names its extents as sibling paths and
# is refused over a URL, which
# `test_a_remote_vmdk_descriptor_is_refused_by_name` covers instead.
HTTP_FIXTURES = (
    'cirros-qcow2',
    'hyperv-dynamic-vhd',
    'qemu-vhdx',
    'vdi-simple',
    'raw-mbr-partitioned',
)

# One image per format that `qemu-img` reports with no top-level `dirty-flag`
# key, because those block drivers do not implement `bdrv_get_info`. These
# four are the whole of that set, and they are the only formats for which a
# remote source makes `format` the last member of the JSON object: locally
# `actual-size` follows it, and a remote source has no allocation to report.
# Nothing else is suppressed for them either -- no format-specific section, no
# backing file -- so a comma after `format` has nothing to separate it from
# and the document would not parse. None of HTTP_FIXTURES is in this set,
# which is why the comparison above cannot reach the branch.
LAST_MEMBER_IS_FORMAT_FIXTURES = (
    'parallels-data-v2',
    'bochs-growing',
    'cloop-simple',
    'dmg-simple',
)

# What the one column that cannot be answered over a URL reads instead, and
# the JSON key that is omitted rather than rendered. `qemu-img` 10.0.13
# prints this word for a remote source and emits no allocation key at all,
# which is why instar does both.
REMOTE_DISK_SIZE_LINE = 'disk size: unavailable'
ALLOCATION_KEY = 'actual-size'

# The variable naming an extra trust anchor, and the longest file it will
# accept as one: `MAX_TRUST_ANCHOR_LEN` in `src/crates/fetch-protocol`, which
# is also where the reasoning for the number is. Restated rather than derived
# because nothing exports a Rust constant to a Python test, and a test that
# asserted only "some bound fired" would pass against no bound at all.
ANCHOR_VAR = 'INSTAR_FETCH_TRUST_ANCHOR'
MAX_TRUST_ANCHOR_LEN = 16384

# The subprocess bound for a run that is expected to fail. The fetcher gives
# one request fifteen seconds and a whole read forty-five, and the privileged
# side gives a reply sixty, so a failure that has not arrived by then is the
# hang these tests exist to rule out.
HTTP_TIMEOUT = 100

# The wall-clock ceiling a bounded failure must come in under. Generous
# against the fetcher's own bounds, because what is asserted is that some
# bound fired rather than which one.
BOUNDED_SECONDS = 95


# The three server answers that each render their own sentence, and a
# fragment of it, in the order the distinctness test reads them.
SERVER_ANSWERS = (
    (range_server.BEHAVIOUR_NOT_FOUND, 'does not exist at the address'),
    (range_server.BEHAVIOUR_FORBIDDEN, 'refused access'),
    (range_server.BEHAVIOUR_REDIRECT, 'answered with a redirect'),
)

# Each useless trust anchor, named by what it is, and what the refusal says.
USELESS_ANCHORS = (
    ('empty', 'is empty'),
    ('oversized', f'longer than {MAX_TRUST_ANCHOR_LEN} bytes'),
    ('dev_zero', f'longer than {MAX_TRUST_ANCHOR_LEN} bytes'),
    ('absent', 'cannot read the trust anchor'),
)

# Refusals made before any connection: label, how the URL is spelled from the
# server, whether the loopback opt-in is set, and what the refusal says.
REFUSED_ADDRESSES = (
    ('loopback_with_no_opt_in', lambda server: server.url, False, 'IPv4 loopback address'),
    ('userinfo', lambda server: server.url_with(userinfo='user:secret'), True,
     'user name or password in the URL'),
)


class TestInfoOverHttp(InstarTestBase):
    """`instar info` over `http://` and `https://`.

    A remote image is read with one `Range: bytes=0-0` probe that sizes the
    source and pins it to a validator, then a conditional ranged GET per
    block. The privileged process resolves the name, screens every address it
    resolves to, pins one, connects, and hands the connected socket to a
    fetcher holding no `socket` and no `connect` of its own. These tests cover
    that end to end against a server on this machine: the bytes it produces,
    the requests it makes on the wire, each way a server can misbehave, and
    the addresses the privileged side will not dial at all.

    # Two environment variables, and why they are not optional here

    Every address a server can be bound to on this machine is on the deny
    list -- loopback, the host's own private address, the container bridges,
    the link-locals -- so `INSTAR_FETCH_ALLOW_LOOPBACK` is what makes a
    permitted address exist to test. It forgives a loopback denial and
    nothing else, which `test_a_refused_address_is_never_contacted` asserts by
    refusing a link-local address with the variable set.
    `INSTAR_FETCH_TRUST_ANCHOR` names one DER certificate, read by the
    privileged side and passed over the protocol because the fetcher can open
    no path, and it is what makes HTTPS testable without a public trust store.

    Both print a line saying they were honoured, so that line is part of what
    these tests read on stderr rather than noise to be filtered out.
    """

    def _fixture(self, image_id):
        """Resolve a manifest image, skipping if it is not on disk."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')
        return image.path.resolve()

    def _server(self, path, behaviour=range_server.BEHAVIOUR_CORRECT, tls=False):
        """A server over `path`, registered for teardown with this test.

        A TLS server needs a minted chain, so it needs a directory to mint it
        into; both it and the server are cleaned up by the test that asked for
        them rather than by a context manager, because several tests run two
        servers and reading them as nested blocks is worse than reading them
        as two statements.
        """
        if tls:
            scratch = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, scratch, True)
            server = range_server.RangeServer.over_tls(path, scratch, behaviour=behaviour)
        else:
            server = range_server.RangeServer(path, behaviour=behaviour)
        self.addCleanup(server.close)
        return server

    def _run(self, target, output_format=None, verbose=False, allow_loopback=True,
             anchor=None, timeout=HTTP_TIMEOUT):
        """Run `instar info` on `target` with the environment this needs.

        Returns `(stdout, stderr, returncode, seconds)`. The elapsed time is
        returned because several tests here assert a failure arrived inside a
        bound, and a subprocess timeout is a non-zero exit like any other --
        which would make a hang and a refusal indistinguishable without it.
        """
        env = range_server.fetch_environment(allow_loopback=allow_loopback, anchor=anchor)

        cmd = [str(self.get_instar_binary())]
        if verbose:
            cmd.append('--verbose')
        cmd.append('info')
        if output_format:
            cmd.extend(['--output', output_format])
        cmd.append(str(target))

        started = time.monotonic()
        try:
            done = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=timeout, env=env)
            return done.stdout, done.stderr, done.returncode, time.monotonic() - started
        except subprocess.TimeoutExpired:
            return ('', f'the run did not finish inside {timeout}s', -1,
                    time.monotonic() - started)

    def _serve_and_run(self, path, behaviour=range_server.BEHAVIOUR_CORRECT, tls=False,
                       output_format=None, verbose=False, allow_loopback=True,
                       with_anchor=True, spelling=None):
        """Start a server over `path` and run `info` against it.

        Returns `(server, target, stdout, stderr, returncode, seconds)`. The
        server is still listening and still counting when this returns, so a
        caller can assert what it was asked for -- including that it was asked
        for nothing at all.
        """
        server = self._server(path, behaviour=behaviour, tls=tls)
        target = server.url if spelling is None else spelling(server)
        anchor = server.anchor if with_anchor else None
        stdout, stderr, rc, seconds = self._run(
            target, output_format=output_format, verbose=verbose,
            allow_loopback=allow_loopback, anchor=anchor)
        return server, target, stdout, stderr, rc, seconds

    @staticmethod
    def _without_allocation(value):
        """The same JSON with every allocation figure removed, recursively.

        The allocation is the one figure a byte server cannot report, so it is
        absent from a remote image's JSON and from each of its protocol
        children. It is dropped from both sides rather than from one, which is
        what makes the remaining equality an assertion about everything else.
        """
        if isinstance(value, dict):
            return {
                key: TestInfoOverHttp._without_allocation(item)
                for key, item in value.items() if key != ALLOCATION_KEY
            }
        if isinstance(value, list):
            return [TestInfoOverHttp._without_allocation(item) for item in value]
        return value

    def _assert_matches_local(self, image_id, path, output_format, tls=False):
        """Assert a URL prints what the local file prints, bar the one column.

        The name differs by necessity -- a remote image is reported under its
        URL, as `qemu-img` reports one -- so the URL is substituted for the
        path before the comparison, and what is asserted is that nothing else
        differs except the disk-size column. The local run's exit status and
        output length are inside the comparison rather than checked elsewhere:
        two failed runs print two empty streams that compare equal.
        """
        expected, local_err, local_rc, _ = self._run(str(path), output_format)
        self.assertEqual(0, local_rc, f'{image_id}: the local run failed: {local_err!r}')
        self.assertNotEqual('', expected, f'{image_id}: the local run printed nothing')

        _server, target, stdout, stderr, rc, _ = self._serve_and_run(
            path, tls=tls, output_format=output_format)
        self.assertEqual(0, rc, f'{image_id}: info {target} exited {rc}; stderr={stderr!r}')
        self.assertNotEqual(
            '', stdout, f'{image_id}: info {target} exited 0 and printed nothing')
        actual = stdout.replace(target, str(path))

        if output_format == 'json':
            self.assertEqual(
                self._without_allocation(json.loads(expected)),
                self._without_allocation(json.loads(actual)),
                f'{image_id}: the JSON differs from the local file\'s by more than the '
                f'allocation a source cannot report'
            )
            self.assertNotIn(
                f'"{ALLOCATION_KEY}"', actual,
                f'{image_id}: a remote source reported an allocation it cannot know: '
                f'{actual!r}'
            )
            return

        wanted, got = expected.splitlines(), actual.splitlines()
        self.assertEqual(
            len(wanted), len(got),
            f'{image_id}: the remote report has a different number of lines:\n{actual}'
        )
        differing = [pair for pair in zip(wanted, got) if pair[0] != pair[1]]
        self.assertNotEqual(
            [], differing,
            f'{image_id}: the remote report matched the local one exactly, so the '
            f'disk-size column was not rendered as unavailable: {actual!r}'
        )
        for want, line in differing:
            self.assertIn(
                'disk size:', want,
                f'{image_id}: a line that is not the disk-size column differs; locally '
                f'{want!r}, remotely {line!r}'
            )
            self.assertEqual(
                REMOTE_DISK_SIZE_LINE, line.strip(),
                f'{image_id}: the disk-size column reads {line.strip()!r} rather than '
                f'what qemu-img prints for a remote source'
            )

    def _check_http_matches_local(self, image_id, output_format):
        """One image over `http://`, in one output form."""
        path = self._fixture(image_id)
        self._assert_matches_local(image_id, path, output_format)

    def _check_json_ends_on_format(self, image_id):
        """The four formats whose remote JSON ends on the `format` key.

        The HTTP comparison tests already parse a remote
        source's JSON, but not for a format in this set, and this is the one
        shape where the omitted allocation changes punctuation rather than
        only content: `format` becomes the object's last member, so an
        emitter that printed its comma unconditionally would produce a
        document no parser accepts. Every other format still prints
        `dirty-flag` after it and so cannot reach the branch.

        The last key is asserted rather than left to `json.loads`, because a
        future key appended after `format` would make the document parse
        again while leaving the branch this covers untested -- and the
        failure would then be about a key nobody expected rather than about
        well-formedness.
        """
        path = self._fixture(image_id)
        _server, target, stdout, stderr, rc, _ = self._serve_and_run(
            path, output_format='json')
        self.assertEqual(
            0, rc, f'{image_id}: info {target} exited {rc}; stderr={stderr!r}')
        try:
            report = json.loads(stdout)
        except json.JSONDecodeError as err:
            self.fail(
                f'{image_id}: a remote source printed JSON that does not parse '
                f'({err}): {stdout!r}'
            )
        self.assertNotIn(
            ALLOCATION_KEY, report,
            f'{image_id}: a remote source reported an allocation it cannot know: '
            f'{stdout!r}'
        )
        self.assertNotIn(
            'dirty-flag', report,
            f'{image_id}: this format is in the set because qemu-img omits '
            f'dirty-flag for it, and instar printed one: {stdout!r}'
        )
        self.assertEqual(
            'format', list(report)[-1],
            f'{image_id}: the object no longer ends on the format key, so the '
            f'branch this test covers is not the one it exercised: {stdout!r}'
        )
        expected, local_err, local_rc, _ = self._run(str(path), 'json')
        self.assertEqual(
            0, local_rc, f'{image_id}: the local run failed: {local_err!r}')
        self.assertEqual(
            self._without_allocation(json.loads(expected)),
            self._without_allocation(json.loads(stdout.replace(target, str(path)))),
            f'{image_id}: the JSON differs from the local file\'s by more than '
            f'the allocation a source cannot report'
        )

    def _check_https_matches_local(self, image_id, output_format):
        """The same over TLS, trusting a certificate minted by this test.

        The chain is a throwaway CA and a leaf for `127.0.0.1`, trusted only
        by the run handed the CA in DER. Nothing public is involved, which is
        the point of the parent reading the anchor and passing it over the
        protocol: the fetcher's Landlock ruleset denies it every path, so a
        trust store it could open does not exist.
        """
        path = self._fixture(image_id)
        self._assert_matches_local(image_id, path, output_format, tls=True)

    def test_https_without_the_trust_anchor_is_refused(self):
        """The anchor is what makes the TLS run work, and nothing else is.

        Without it the same server, the same URL and the same image fail, so
        the passing TLS test above is not quietly succeeding through a trust
        store the fetcher found somewhere.
        """
        path = self._fixture('cirros-qcow2')
        _server, target, stdout, stderr, rc, _ = self._serve_and_run(
            path, tls=True, with_anchor=False)
        self.assertNotEqual(0, rc, f'{target} was trusted with no anchor; stdout={stdout!r}')
        self.assertEqual('', stdout, f'{target} printed an image report: {stdout!r}')
        self.assertIn(
            'the connection to the source failed', stderr,
            f'an untrusted certificate failed for some other reason: {stderr!r}'
        )

    def test_a_run_that_reads_an_anchor_says_it_replaced_the_public_roots(self):
        """The narrowing variable announces itself, as the widening one does.

        `INSTAR_FETCH_ALLOW_LOOPBACK` prints a line at any verbosity because
        it widens what instar will dial. This one narrows what instar will
        trust, replacing the compiled-in roots rather than adding to them,
        and a stale value left in an environment file turns every public
        source into a TLS failure months later -- so the line that explains
        it has to be in the run that failed.
        """
        path = self._fixture('cirros-qcow2')
        _server, target, stdout, stderr, rc, _ = self._serve_and_run(path, tls=True)
        self.assertEqual(0, rc, f'info {target} exited {rc}; stderr={stderr!r}')
        self.assertNotEqual('', stdout, f'info {target} printed nothing')
        self.assertIn(
            ANCHOR_VAR, stderr,
            f'a run reading an anchor did not name the variable: {stderr!r}'
        )
        self.assertIn(
            'none of the compiled-in public roots', stderr,
            f'the notice does not say the anchor replaces rather than adds: {stderr!r}'
        )

    def _check_useless_anchor_is_refused(self, label, why):
        """One shape of useless anchor file, refused where it was read.

        The anchor is read before anything is resolved, dialled or spawned,
        which is why no server appears here: the run ends on the variable,
        not on a connection. `/dev/zero` is in the list because it is the
        case the bound exists for -- an unbounded read of it never returns --
        and an empty file is, because empty is how the protocol spells "no
        anchor", so passing one on would leave the public roots in place
        while the operator believed they had been replaced.
        """
        scratch = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, scratch, True)
        anchor = os.path.join(scratch, f'{label}.der')
        if label == 'empty':
            with open(anchor, 'wb'):
                pass
        elif label == 'oversized':
            with open(anchor, 'wb') as handle:
                handle.write(b'\x30' * (MAX_TRUST_ANCHOR_LEN + 1))
        elif label == 'dev_zero':
            anchor = '/dev/zero'

        stdout, stderr, rc, _ = self._run(
            'https://127.0.0.1:1/image.qcow2', anchor=anchor)
        self.assertNotEqual(
            0, rc, f'{anchor} was accepted as a trust anchor; stdout={stdout!r}')
        self.assertEqual('', stdout, f'{anchor}: an image report was printed: {stdout!r}')
        self.assertIn(
            ANCHOR_VAR, stderr,
            f'{anchor}: the refusal does not name the variable: {stderr!r}'
        )
        self.assertIn(why, stderr, f'{anchor}: the refusal reads {stderr!r}')

    def test_every_read_after_the_probe_is_conditional_on_the_pinned_validator(self):
        """The wire carries `If-Range` on every read after the probe.

        Observed on the server rather than inferred from the outcome, because
        it cannot be inferred: a server whose object has not changed answers
        a conditional and an unconditional ranged GET with the same bytes, so
        a read that stopped sending the header would produce a correct image
        report and no symptom at all. What the header buys is the next test's
        failure, and this is what keeps it being sent.
        """
        path = self._fixture('cirros-qcow2')
        server, target, stdout, stderr, rc, _ = self._serve_and_run(path)
        self.assertEqual(0, rc, f'info {target} exited {rc}; stderr={stderr!r}')
        self.assertNotEqual('', stdout, f'info {target} printed nothing')

        conditions = server.conditions
        self.assertGreater(
            len(conditions), 1,
            f'only {len(conditions)} ranged request was made, so there was no read after '
            f'the probe to be conditional: {conditions!r}'
        )
        probe = conditions[0]
        self.assertEqual(
            (0, 0, None), probe,
            f'the opening request was not an unconditional one-byte probe: {probe!r}'
        )
        for first, last, condition in conditions[1:]:
            self.assertEqual(
                server.etag, condition,
                f'the read of bytes {first}-{last} did not carry If-Range with the '
                f'validator the probe pinned: {condition!r}'
            )

    def test_a_confined_fetcher_serves_the_remote_source(self):
        """The bytes came out of a fetcher with both policies on.

        One test rather than two, for the reason the `file://` class gives:
        a comparison of the bytes alone stays green if the fetcher quietly
        stops being confined, and an assertion about the sandbox alone stays
        green if a confined fetcher serves different bytes.

        `--verbose` appends this run's VMM statistics to stdout, so the oracle
        is the local run and the verbose remote run is held to printing that
        report first.
        """
        path = self._fixture('cirros-qcow2')
        expected, local_err, local_rc, _ = self._run(str(path))
        self.assertEqual(0, local_rc, f'the local run failed: {local_err!r}')
        _server, target, stdout, stderr, rc, _ = self._serve_and_run(path, verbose=True)
        self.assertEqual(0, rc, f'info --verbose {target} exited {rc}; stderr={stderr!r}')

        report = expected.replace(str(path), target)
        for line in report.splitlines():
            if line.strip().startswith('disk size:'):
                continue
            self.assertIn(
                line, stdout,
                f'info --verbose {target} did not print the line {line!r} the local run '
                f'printed: {stdout!r}'
            )

        confinement.assert_every_layer_is_accounted_for(self, stderr, target)

    def test_a_server_that_ignores_the_range_is_refused_naming_spool(self):
        """A `200` to the probe is refused, and the sentence names the flag.

        The probe is what sizes the source: a server offering its whole body
        is offering no size, and reading it whole is what `--spool` will be
        for. The flag is named because a user who met this has exactly one
        thing to do about it.
        """
        path = self._fixture('cirros-qcow2')
        server, target, stdout, stderr, rc, _ = self._serve_and_run(
            path, behaviour=range_server.BEHAVIOUR_IGNORE_RANGE)
        self.assertNotEqual(0, rc, f'{target} must not succeed; stdout={stdout!r}')
        self.assertEqual('', stdout, f'{target} printed an image report: {stdout!r}')
        self.assertIn(
            'cannot serve a byte range', stderr,
            f'a server that ignored the range was refused for some other reason: {stderr!r}'
        )
        self.assertIn(
            '--spool', stderr,
            f'the refusal does not name the flag that will read a source whole: {stderr!r}'
        )
        self.assertEqual(
            1, server.requests,
            f'the refusal took {server.requests} requests; one probe is enough to know'
        )

    def test_a_source_with_no_validator_is_refused_at_open(self):
        """Neither an `ETag` nor a `Last-Modified` means no read at all.

        Refused at open rather than part-way through, and the sentence names
        both headers, because the person reading it is the one who can go and
        look at what their server sends.
        """
        path = self._fixture('cirros-qcow2')
        server, target, stdout, stderr, rc, _ = self._serve_and_run(
            path, behaviour=range_server.BEHAVIOUR_NO_VALIDATOR)
        self.assertNotEqual(0, rc, f'{target} must not succeed; stdout={stdout!r}')
        self.assertEqual('', stdout, f'{target} printed an image report: {stdout!r}')
        self.assertIn(
            'no strong ETag and no Last-Modified', stderr,
            f'an unpinnable source was refused for some other reason: {stderr!r}'
        )
        self.assertEqual(
            1, server.requests,
            f'the refusal took {server.requests} requests, so it was not made at open'
        )

    def test_a_source_that_changes_under_the_read_fails_as_a_changed_source(self):
        """A validator that changes after the probe stops the read.

        The server answers the probe honestly and then changes its entity tag,
        so the first block read's `If-Range` no longer matches and the server
        answers `200` with a whole body instead of a `206`. The fetcher reads
        any such reply as the object it opened no longer being there.

        What the user sees is asserted on the fetcher's own diagnostic under
        `--verbose`: a read that fails part-way through surfaces to the
        privileged side as the guest getting no answer, so the status's own
        sentence is not what the default run prints. That is recorded in the
        phase plan rather than papered over here.
        """
        path = self._fixture('cirros-qcow2')
        server, target, stdout, stderr, rc, _ = self._serve_and_run(
            path, behaviour=range_server.BEHAVIOUR_CHANGE_ETAG, verbose=True)
        self.assertNotEqual(0, rc, f'{target} must not succeed; stdout={stdout!r}')
        self.assertIn(
            'no longer the one that was pinned', stderr,
            f'a changed source failed for some other reason: {stderr!r}'
        )
        self.assertGreater(
            server.requests, 1,
            'the source was refused before the read that would have met the change'
        )

    def test_a_body_that_stops_early_fails_inside_the_bound(self):
        """A truncated body is retried over a replacement connection, then given up.

        The fetcher cannot make a socket, so each replacement is a request to
        the privileged side, and both the number of them and the time they may
        take are bounded. This asserts the failure arrives rather than the read
        going round for ever.
        """
        path = self._fixture('cirros-qcow2')
        server, target, stdout, stderr, rc, seconds = self._serve_and_run(
            path, behaviour=range_server.BEHAVIOUR_SHORT_BODY, verbose=True)
        self.assertNotEqual(0, rc, f'{target} must not succeed; stdout={stdout!r}')
        self.assertLess(
            seconds, BOUNDED_SECONDS,
            f'a body that stops early took {seconds:.1f}s to fail, so some bound did not fire'
        )
        self.assertIn(
            'ran out of retries', stderr,
            f'a truncated body failed for some other reason: {stderr!r}'
        )
        self.assertGreater(
            server.requests, 1,
            'the read was not tried again over a replacement connection'
        )

    def test_a_server_that_says_nothing_fails_inside_the_bound(self):
        """A stalled server becomes a timeout, not a hang.

        The deadline is the fetcher's own, pushed onto the socket, which is
        why it fires long before the sixty seconds the privileged side would
        otherwise wait for a reply.
        """
        path = self._fixture('cirros-qcow2')
        _server, target, stdout, stderr, rc, seconds = self._serve_and_run(
            path, behaviour=range_server.BEHAVIOUR_STALL)
        self.assertNotEqual(0, rc, f'{target} must not succeed; stdout={stdout!r}')
        self.assertLess(
            seconds, BOUNDED_SECONDS,
            f'a stalling server took {seconds:.1f}s to fail, so some bound did not fire'
        )
        self.assertIn(
            'did not answer within the time', stderr,
            f'a stalling server failed for some other reason: {stderr!r}'
        )

    def _refused_on_the_probe(self, behaviour):
        """Run against `behaviour` and return `(stderr, error_lines)`, checking it was refused."""
        path = self._fixture('cirros-qcow2')
        server, target, stdout, stderr, rc, _ = self._serve_and_run(
            path, behaviour=behaviour, verbose=True)
        self.assertNotEqual(0, rc, f'{behaviour} must not succeed; stdout={stdout!r}')
        self.assertEqual('', stdout, f'{behaviour} printed an image report')
        self.assertEqual(
            1, server.requests,
            f'{behaviour} took {server.requests} requests rather than being refused '
            f'on the probe'
        )
        return stderr, [line for line in stderr.splitlines() if line.startswith('Error:')]

    def _check_server_answer_has_its_own_sentence(self, behaviour, expected):
        """One server answer renders the sentence written for it."""
        stderr, _ = self._refused_on_the_probe(behaviour)
        self.assertIn(
            expected, stderr, f'{behaviour} did not get its own sentence: {stderr!r}')

    def test_the_three_answers_render_three_different_sentences(self):
        """Three server answers, three different sentences, none of them the server's.

        The statuses are a closed vocabulary owned by the privileged side and
        each sentence is a literal chosen by a number, so what is asserted is
        that the three differ from each other and that none of them quotes the
        server: no reason phrase, no header, no body.

        A redirect is never followed -- following one would mean a request to
        a host the privileged side never resolved, screened or connected to --
        and its sentence names a redirect as what happened and says to pass
        the URL the redirect leads to, which is the only thing a user can do
        about one.
        """
        sentences = [self._refused_on_the_probe(behaviour)[1] for behaviour, _ in SERVER_ANSWERS]
        self.assertEqual(
            3, len({tuple(group) for group in sentences}),
            f'two of the three answers render the same sentence: {sentences!r}'
        )

        # The redirect's sentence is the one with a remedy in it, and the
        # remedy is the whole reason it is not the generic unsupported
        # sentence it used to share with a version mismatch.
        redirect = '\n'.join(sentences[2])
        self.assertIn(
            'pass the URL', redirect,
            f'the redirect\'s sentence does not say what to do about one: {redirect!r}'
        )

    def _check_slow_down_at_open(self, behaviour):
        """A 429 and a 503 on the probe each say the server asked instar to wait.

        Both used to fall through to the sentence for a source instar could
        not read, which named nothing a user could act on. There is one
        sentence for the pair because they are one condition -- a server
        saying "not now" about the request rather than anything about the
        object -- and it says which of the two answers arrived.
        """
        path = self._fixture('cirros-qcow2')
        server, target, stdout, stderr, rc, seconds = self._serve_and_run(
            path, behaviour=behaviour)
        self.assertNotEqual(0, rc, f'{target} must not succeed; stdout={stdout!r}')
        self.assertEqual('', stdout, f'{behaviour} printed an image report')
        self.assertIn(
            'asked instar to slow down', stderr,
            f'{behaviour} did not say the server asked instar to wait: {stderr!r}'
        )
        self.assertNotIn(
            'failed to read its source', stderr,
            f'{behaviour} is still the unexplained-status sentence: {stderr!r}'
        )
        self.assertEqual(
            1, server.requests,
            f'{behaviour} took {server.requests} requests rather than being refused '
            f'on the probe'
        )
        # `Retry-After` named ten minutes and the run did not wait:
        # the delay a rate limiter asks for is longer than any
        # deadline instar has, so the header is read by nobody and
        # the answer comes back at once for the user to act on.
        self.assertLess(
            seconds, BOUNDED_SECONDS,
            f'{behaviour} took {seconds:.1f}s, so something waited'
        )

    def test_a_server_asking_to_slow_down_mid_read_does_not_blame_the_image(self):
        """A throttled block read is not the source changing underneath it.

        The sharp half. Every read after the probe is conditional on the
        validator the probe pinned, so any answer but a 206 was reported as
        the object having been replaced -- telling a user that their image
        changed while it was being read, when all that happened was a server
        declining to be read this fast. That is a false statement about their
        data, and it is the one asserted against here by absence.
        """
        path = self._fixture('cirros-qcow2')
        server, target, stdout, stderr, rc, seconds = self._serve_and_run(
            path, behaviour=range_server.BEHAVIOUR_RATE_LIMITED_PAST_PROBE)
        self.assertNotEqual(0, rc, f'{target} must not succeed; stdout={stdout!r}')
        self.assertIn(
            'asked instar to slow down', stderr,
            f'a throttled read did not say the server asked instar to wait: {stderr!r}'
        )
        self.assertNotIn(
            'changed while it was being read', stderr,
            f'a throttled read still claims the image changed: {stderr!r}'
        )
        self.assertGreater(
            server.requests, 1,
            'the probe was not answered, so this is the refusal at open rather than mid-read'
        )
        self.assertLess(
            seconds, BOUNDED_SECONDS,
            f'a throttled read took {seconds:.1f}s, so something waited'
        )

    def test_a_truncated_body_names_what_went_wrong_and_not_the_socket(self):
        """The reason a user is given is the read that failed, not its aftermath.

        A source whose every block read stops part-way through is retried
        over replacement connections and then given up on, which retires the
        fetch connection. The host side then asks whether the input's first
        bytes are a VMDK descriptor, a question asked with the error
        discarded because a read that fails is not a descriptor -- so the
        guest's own first read is the one whose message a user sees, and that
        read never reached the source at all. It used to report only that the
        connection could not be reused: true, and useless, because what the
        user needed to know had already been thrown away.
        """
        path = self._fixture('cirros-qcow2')
        _server, target, stdout, stderr, rc, seconds = self._serve_and_run(
            path, behaviour=range_server.BEHAVIOUR_SHORT_BODY)
        self.assertNotEqual(0, rc, f'{target} must not succeed; stdout={stdout!r}')
        self.assertLess(
            seconds, BOUNDED_SECONDS,
            f'a truncated body took {seconds:.1f}s to fail, so some bound did not fire'
        )
        self.assertIn(
            'could not be re-established', stderr,
            f'the message does not name the read that failed: {stderr!r}'
        )
        error = [line for line in stderr.splitlines() if line.startswith('Error:')]
        self.assertEqual(1, len(error), f'expected one error line: {stderr!r}')
        self.assertNotIn(
            'already failed', error[0],
            f'the error leads with the retired connection rather than the cause: {error[0]!r}'
        )

    def test_a_redirect_is_named_as_one_rather_than_quoted(self):
        """Both halves say 'redirect' and neither repeats the server's words.

        The privileged side renders the sentence from a status number and the
        fetcher writes its own bounded diagnostic, so a verbose run has both;
        each names a redirect and neither needs the server's help to.

        The `Location` the server sends names a host the privileged side never
        screened, so it must appear nowhere: not in a sentence, not in a
        diagnostic, and not as a second request.
        """
        path = self._fixture('cirros-qcow2')
        server, target, _stdout, stderr, rc, _ = self._serve_and_run(
            path, behaviour=range_server.BEHAVIOUR_REDIRECT, verbose=True)
        self.assertNotEqual(0, rc, f'{target} must not succeed')
        self.assertIn(
            'answered with a redirect, which is not followed', stderr,
            f'the fetcher\'s diagnostic does not name the redirect: {stderr!r}'
        )
        self.assertIn(
            'instar does not follow one', stderr,
            f'the privileged side\'s sentence does not name the redirect: {stderr!r}'
        )
        self.assertNotIn(
            'elsewhere', stderr,
            f'the server\'s Location header reached the user: {stderr!r}'
        )
        self.assertEqual(
            1, server.requests, 'the redirect was followed, which it must never be')

    def _check_refused_address_is_never_contacted(self, label, spelling, allow_loopback, expected):
        """A refusal the privileged side makes before any connection.

        Proved by the server: it is listening on the port the URL names, and
        it was asked for nothing. The cases are a loopback address with no
        opt-in and a URL carrying a user name and password.
        """
        path = self._fixture('cirros-qcow2')
        server, target, stdout, stderr, rc, _ = self._serve_and_run(
            path, spelling=spelling, allow_loopback=allow_loopback)
        self.assertNotEqual(0, rc, f'{label}: {target} must not succeed')
        self.assertEqual('', stdout, f'{label}: {target} printed an image report')
        self.assertIn(
            expected, stderr, f'{label}: refused for some other reason: {stderr!r}')
        self.assertEqual(
            0, server.requests,
            f'{label}: the server was contacted {server.requests} times, so the '
            f'refusal came after a connection rather than before one'
        )
        self.assertNotIn(
            'secret', stderr,
            f'{label}: the refusal repeated the credentials back: {stderr!r}'
        )

    def test_the_metadata_address_is_refused_even_with_the_loopback_opt_in(self):
        """The link-local metadata address is refused with the opt-in set.

        That is what makes the opt-in a loopback allowance and not a hole.
        """
        path = self._fixture('cirros-qcow2')
        # The link-local metadata address, with the loopback opt-in set. There
        # is nothing of this test's on that address, so the assertion is the
        # sentence: the opt-in forgives loopback and this is refused anyway.
        server = self._server(path)
        stdout, stderr, rc, _ = self._run('http://169.254.169.254/latest/meta-data')
        self.assertNotEqual(0, rc, f'the metadata address must not be read; {stdout!r}')
        self.assertIn(
            'IPv4 link-local address', stderr,
            f'the metadata address was refused for some other reason: {stderr!r}'
        )
        self.assertEqual(
            0, server.requests, 'a refused name reached a server on this machine')

    def test_a_remote_vmdk_descriptor_is_refused_by_name(self):
        """A descriptor is refused on its bytes, not on its URL.

        Its extents are sibling files named relative to it, so resolving them
        means fetching further objects and deciding which of them may be read
        -- a question about a filesystem. The refusal reads the input's first
        bytes through the fetcher that is already serving it, so an image that
        merely has a `.vmdk` target is not refused for its name.
        """
        path = self._fixture('vmdk-flat-1m')
        _server, target, stdout, stderr, rc, _ = self._serve_and_run(path)
        self.assertNotEqual(0, rc, f'{target} must not succeed; stdout={stdout!r}')
        self.assertEqual('', stdout, f'{target} printed an image report: {stdout!r}')
        self.assertIn(
            'VMDK descriptor', stderr,
            f'a remote descriptor was refused for some other reason: {stderr!r}'
        )

        # The server serves both images at the same request target, so an
        # image that is not a descriptor being served from that same URL is
        # what shows the refusal above came from the bytes.
        plain = self._fixture('cirros-qcow2')
        _server, target, stdout, stderr, rc, _ = self._serve_and_run(plain)
        self.assertEqual(0, rc, f'{target} must still be served; stderr={stderr!r}')
        self.assertNotEqual('', stdout, f'{target} printed nothing')


def _generate(prefix, check, cases):
    """Add one test per case to `TestInfoOverHttp`, named from the case's own label.

    A name built from the fixture does not move when the list is reordered
    or another entry is added, and a failing fixture is then named in the
    result stream rather than reported only inside a subtest.
    """
    for label, args in cases:
        def test(self, check=check, args=args):
            getattr(self, check)(*args)
        test.__name__ = f'{prefix}_{label}'
        test.__doc__ = f'{check} for {label}.'
        setattr(TestInfoOverHttp, test.__name__, test)


def _slug(*parts):
    return '_'.join(part.replace('-', '_') for part in parts)


_generate(
    'test_http_prints_what_a_local_file_prints', '_check_http_matches_local',
    [(_slug(image, fmt or 'human'), (image, fmt))
     for image in HTTP_FIXTURES for fmt in (None, 'json')])
_generate(
    'test_https_prints_what_a_local_file_prints', '_check_https_matches_local',
    [(_slug(image, fmt or 'human'), (image, fmt))
     for image in HTTP_FIXTURES for fmt in (None, 'json')])
_generate(
    'test_json_stays_well_formed_when_format_is_the_last_member', '_check_json_ends_on_format',
    [(_slug(image), (image,)) for image in LAST_MEMBER_IS_FORMAT_FIXTURES])
_generate(
    'test_an_anchor_that_cannot_be_a_certificate_is_refused', '_check_useless_anchor_is_refused',
    [(label, (label, why)) for label, why in USELESS_ANCHORS])
_generate(
    'test_a_server_answer_gets_its_own_sentence', '_check_server_answer_has_its_own_sentence',
    [(_slug(behaviour), (behaviour, expected)) for behaviour, expected in SERVER_ANSWERS])
_generate(
    'test_a_server_asking_to_slow_down_says_so_at_open', '_check_slow_down_at_open',
    [(_slug(behaviour), (behaviour,))
     for behaviour in (range_server.BEHAVIOUR_RATE_LIMITED, range_server.BEHAVIOUR_UNAVAILABLE)])
_generate(
    'test_a_refused_address_is_never_contacted', '_check_refused_address_is_never_contacted',
    [(label, (label, spelling, allow, expected)) for label, spelling, allow, expected in REFUSED_ADDRESSES])
