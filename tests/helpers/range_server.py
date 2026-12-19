"""A ranged-GET server for one local file, and the ways it can misbehave.

`instar info` over `http://` and `https://` reads an image with ranged GETs:
one `Range: bytes=0-0` probe that sizes the source and pins it to a
validator, then a conditional ranged GET per block. Proving that end to end
needs a server on this machine, and proving the failure paths needs a server
that can be told to answer wrongly -- to ignore the range, to change its
validator part-way through, to offer no validator at all, to stop a body
early (every body, or only the ones past an image's metadata), to redirect,
to refuse, to ask to be asked again later, to answer 416, to send a
Content-Range that contradicts its own length, to stall part-way through a
body, and to say nothing until a deadline has passed.

A server can also be given a `sequence` of behaviours, one per GET in the
order they arrive, the last repeating: that is how a test makes the probe
succeed and a later read fail.

Nothing here reaches the network. The server binds a loopback address on a
port the kernel chooses, and the TLS chain is minted in the test's own
temporary directory and trusted only by the one run that was given it.

# Why the counters and the delays are part of the server

Several of the properties being proved are about requests that must never
happen: a URL naming a loopback address without the opt-in, a URL naming the
link-local metadata range, a URL carrying a user name and password. Each is
refused by the privileged process before it resolves or connects, and the
only way to show that from outside is a server that was listening and was
never spoken to. So every handler increments a counter, and `requests` is
read after the run.

Accepted connections and completed TLS handshakes are counted apart from
requests, because one keep-alive connection carries many of them: how many
times an operation opened the source is a fact about connections, and no
request count can report it. For the same reason the server can be told to
wait a fixed number of milliseconds before it takes up a connection and
before it answers each request, which puts a chosen round trip in front of
exchanges that otherwise happen at loopback speed. That is the only way on
one machine to see what an open costs a reader the object is far away from.
"""

import datetime
import hashlib
import http.server
import ipaddress
import os
import ssl
import sys
import threading
import time


# The behaviours a server can be built with. Each names what the server does
# wrongly, and the default names doing it right.
BEHAVIOUR_CORRECT = 'correct'
# Answer every GET with 200 and the whole body, as a server with no range
# support does.
BEHAVIOUR_IGNORE_RANGE = 'ignore-range'
# The same, with neither an `ETag` nor a `Last-Modified`: a source that can be
# read once and has nothing to pin a second read to.
BEHAVIOUR_IGNORE_RANGE_NO_VALIDATOR = 'ignore-range-no-validator'
# Answer every GET with a 200 and the whole body but no `Content-Length`, the
# body ending where the connection does.
BEHAVIOUR_WHOLE_BODY_NO_LENGTH = 'whole-body-no-length'
# Answer every GET with a 200 that declares the whole length, send half the
# body, and close: a whole-body read that fails part-way through.
BEHAVIOUR_WHOLE_BODY_SHORT = 'whole-body-short'
# Answer every GET with a 200 that declares `OVERSIZE_DECLARED_BYTES` and
# sends none of it. Declaring is all the size limit looks at, so the object
# need not exist.
BEHAVIOUR_WHOLE_BODY_OVERSIZE = 'whole-body-oversize'
# Serve the probe honestly, then change the entity tag, so that a later read's
# `If-Range` no longer matches and the server answers 200 with a whole body.
# The change happens once the one-byte probe has been answered, so the source
# opens and it is the first block read that meets the new object.
BEHAVIOUR_CHANGE_ETAG = 'change-etag'
# Serve ranges correctly but offer neither an `ETag` nor a `Last-Modified`,
# leaving nothing a conditional read could be pinned to.
BEHAVIOUR_NO_VALIDATOR = 'no-validator'
# Answer a block-sized range with a correct 206 header and then close the
# connection part-way through the body. The probe is served whole, so the
# source opens and a later read is what fails.
BEHAVIOUR_SHORT_BODY = 'short-body'
# The same truncation, but only for a range that starts at or past
# `METADATA_BYTES`. An image's headers and tables live at the front of the
# file, so a read of the metadata is served honestly and a read of the bulk
# data is not: that is what makes the failure arrive in the middle of an
# operation that has already decided what the image is, rather than in the
# preflight that was deciding it.
BEHAVIOUR_SHORT_BODY_PAST_METADATA = 'short-body-past-metadata'
# Say nothing at all until well past the deadline one request is given.
BEHAVIOUR_STALL = 'stall'
# Answer every request with a 302 naming somewhere else.
BEHAVIOUR_REDIRECT = 'redirect'
# Answer every request with the named status and no body.
BEHAVIOUR_NOT_FOUND = 'not-found'
BEHAVIOUR_FORBIDDEN = 'forbidden'
# Answer every request with a status that asks to be asked again later, and
# carry a `Retry-After` naming a delay longer than any deadline instar has.
# The source is refused at open, on the probe.
BEHAVIOUR_RATE_LIMITED = 'rate-limited'
BEHAVIOUR_UNAVAILABLE = 'unavailable'
# The same rate limit, but only once the one-byte probe has been answered
# honestly: the source opens and it is a read of a block that is throttled.
# That is the case worth a behaviour of its own, because the read is
# conditional on the validator the probe pinned, so an answer that is not a
# 206 looks at first like the object having been replaced.
BEHAVIOUR_RATE_LIMITED_PAST_PROBE = 'rate-limited-past-probe'
# Answer a ranged request with 416, as a server does for a range it cannot
# satisfy. Names the status only; with a sequence the probe can be answered
# first, so the source opens and a later read is what is refused.
BEHAVIOUR_RANGE_NOT_SATISFIABLE = 'range-not-satisfiable'
# Answer a ranged request with a 206 whose `Content-Range` names the range
# that was asked for but whose `Content-Length` is one byte shorter, so the
# two headers of one reply contradict each other.
BEHAVIOUR_CONTENT_RANGE_DISAGREES = 'content-range-disagrees'
# Send the header and half the body, then go quiet without closing the
# connection. The same truncation as `BEHAVIOUR_SHORT_BODY`, but the failure is
# a read that does not finish rather than one that ends early.
BEHAVIOUR_STALL_MID_BODY = 'stall-mid-body'

# The length `BEHAVIOUR_WHOLE_BODY_OVERSIZE` declares: one tebibyte, past any
# ceiling or free space a spool directory can have.
OVERSIZE_DECLARED_BYTES = 1 << 40

# What the throttling behaviours put in `Retry-After`. Far longer than the
# forty-five seconds a read is given and the sixty the privileged side waits
# for a reply, so a run that honoured it could not finish inside either and a
# test can tell the difference by the clock.
RETRY_AFTER_SECONDS = 600

# How long a stalling server waits before answering. The fetcher gives one
# request fifteen seconds, so this has to be comfortably past that while
# staying short enough that a test waiting on it is not waiting for ever. The
# server is a daemon thread, so an abandoned sleep costs nothing at teardown.
STALL_SECONDS = 40

# Where `BEHAVIOUR_SHORT_BODY_PAST_METADATA` starts truncating. Every format
# instar reads keeps its header, and the tables an info parse walks, in the
# first part of the file, so a megabyte is generous for the metadata of the
# small fixtures these tests use and well short of the end of any of them.
METADATA_BYTES = 1024 * 1024

# The path every server serves, whatever file is behind it. A URL's last
# component is what `info` prints as the image's name, so a fixed one keeps
# the reported name independent of where the fixture lives on this machine.
SERVED_PATH = '/disk.img'


# Every header value this handler sends is a literal, an integer, or the
# entity tag below, which is a hex digest and a counter. Nothing from a
# request reaches a header value: the only request headers read are `Range`
# and `If-Range`, the first parsed into two integers and the second only
# compared. So there is no value a CR or an LF could arrive in, and
# occystrap's `SafeHeaderMixin` would have nothing to strip.
#
# It is left out rather than taken as defence in depth because this fixture's
# purpose is to answer wrongly on demand: a behaviour that splits a response
# header on purpose -- to prove what the fetcher does with one -- is a
# plausible thing to want here, and a sanitising mixin in the base list would
# silently defeat it while the test still read as though it had passed. Put
# outside data in a header value and the exemption below stops being true:
# take the mixin then, and give the splitting fixture a handler of its own.
#
# audit-ok: header-sanitization -- loopback fixture, header values all its own
class _Handler(http.server.BaseHTTPRequestHandler):
    """One request against the file the server was built on."""

    protocol_version = 'HTTP/1.1'
    # Set per server subclass; see RangeServer._handler_class.
    server_state = None
    # What this request is answered with; chosen once per GET.
    _behaviour = BEHAVIOUR_CORRECT

    def log_message(self, fmt, *args):
        """Keep the server's own chatter out of the test's output."""
        self.server_state.log.append(fmt % args)

    def _path(self):
        """The file this connection is served from."""
        return self.server_state.path_for(self.client_address)

    def _etag(self):
        return self.server_state.etag(self._path())

    def _total(self):
        return os.path.getsize(self._path())

    def _requested_range(self, total):
        """The byte range this request asks for, or None if it asks for none.

        Only the one form the fetcher sends is understood -- a single
        `bytes=first-last` with both ends present -- because a server that
        understood more would be proving something about this helper rather
        than about instar.
        """
        header = self.headers.get('Range')
        if not header or not header.startswith('bytes='):
            return None
        spec = header[len('bytes='):]
        if ',' in spec:
            return None
        first, _, last = spec.partition('-')
        if not first or not last:
            return None
        start, end = int(first), int(last)
        end = min(end, total - 1)
        if start > end or start >= total:
            return None
        return start, end

    def _send_validator(self):
        """The headers a conditional read can pin this source to."""
        if self._behaviour in (BEHAVIOUR_NO_VALIDATOR, BEHAVIOUR_IGNORE_RANGE_NO_VALIDATOR):
            return
        self.send_header('ETag', self._etag())
        self.send_header(
            'Last-Modified',
            datetime.datetime(2026, 1, 2, 3, 4, 5).strftime('%a, %d %b %Y %H:%M:%S GMT'))

    def _send_whole_body(self, total):
        """A 200 with the whole file, which is what ignoring a range means."""
        self.send_response(200)
        self.send_header('Content-Length', str(total))
        self.send_header('Accept-Ranges', 'bytes')
        self._send_validator()
        self.end_headers()
        with open(self._path(), 'rb') as handle:
            self.wfile.write(handle.read())

    def _send_whole_body_that_goes_wrong(self, behaviour, total):
        """A 200 whose length is missing, wrong or absurd, for a source read once from start to end."""
        self.send_response(200)
        if behaviour == BEHAVIOUR_WHOLE_BODY_OVERSIZE:
            self.send_header('Content-Length', str(OVERSIZE_DECLARED_BYTES))
        elif behaviour == BEHAVIOUR_WHOLE_BODY_SHORT:
            self.send_header('Content-Length', str(total))
        self._send_validator()
        self.end_headers()
        # The body is delimited by the connection closing, or has been
        # promised and not delivered: either way this connection cannot carry
        # another request.
        self.close_connection = True
        if behaviour == BEHAVIOUR_WHOLE_BODY_OVERSIZE:
            return
        with open(self._path(), 'rb') as handle:
            data = handle.read()
        if behaviour == BEHAVIOUR_WHOLE_BODY_SHORT:
            data = data[:len(data) // 2]
        self.wfile.write(data)

    def _send_status_only(self, status, location=None, retry_after=None):
        self.send_response(status)
        if location is not None:
            self.send_header('Location', location)
        if retry_after is not None:
            self.send_header('Retry-After', str(retry_after))
        self.send_header('Content-Length', '0')
        self.end_headers()

    def do_HEAD(self):
        state = self.server_state
        state.requests += 1
        # A HEAD takes the fixed behaviour and no sequence entry: it asks
        # about the object rather than reading it, so there is no read for a
        # sequence to describe. Set explicitly because one keep-alive
        # connection reuses a handler, which would otherwise leave whatever
        # the last GET on it was answered with.
        self._behaviour = state.behaviour
        state.delay_request()
        total = self._total()
        self.send_response(200)
        self.send_header('Content-Length', str(total))
        self.send_header('Accept-Ranges', 'bytes')
        self._send_validator()
        self.end_headers()

    def do_GET(self):
        state = self.server_state
        state.requests += 1
        behaviour = self._behaviour = state.next_behaviour()
        state.delay_request()

        if behaviour == BEHAVIOUR_STALL:
            # Nothing is sent, not even a status line: the request is left
            # unanswered for longer than it is allowed to take.
            threading.Event().wait(STALL_SECONDS)
            return
        if behaviour == BEHAVIOUR_NOT_FOUND:
            self._send_status_only(404)
            return
        if behaviour == BEHAVIOUR_FORBIDDEN:
            self._send_status_only(403)
            return
        if behaviour == BEHAVIOUR_REDIRECT:
            self._send_status_only(302, location='http://127.0.0.1:1/elsewhere')
            return
        if behaviour == BEHAVIOUR_RATE_LIMITED:
            self._send_status_only(429, retry_after=RETRY_AFTER_SECONDS)
            return
        if behaviour == BEHAVIOUR_UNAVAILABLE:
            self._send_status_only(503, retry_after=RETRY_AFTER_SECONDS)
            return

        total = self._total()
        if behaviour in (BEHAVIOUR_IGNORE_RANGE, BEHAVIOUR_IGNORE_RANGE_NO_VALIDATOR):
            self._send_whole_body(total)
            return
        if behaviour in (BEHAVIOUR_WHOLE_BODY_NO_LENGTH, BEHAVIOUR_WHOLE_BODY_SHORT,
                         BEHAVIOUR_WHOLE_BODY_OVERSIZE):
            self._send_whole_body_that_goes_wrong(behaviour, total)
            return

        wanted = self._requested_range(total)
        if wanted is None:
            self._send_whole_body(total)
            return
        start, end = wanted

        # Every request's `If-Range` is recorded against the range it asked
        # for, which is what lets a test assert that each read after the probe
        # was conditional on the validator the probe pinned. Observing the
        # wire is the only way to see that from outside: a read that dropped
        # the header would be answered with the same bytes by any server that
        # had not changed.
        conditional = self.headers.get('If-Range')
        state.conditions.append((start, end, conditional))

        if behaviour == BEHAVIOUR_RANGE_NOT_SATISFIABLE:
            self.send_response(416)
            self.send_header('Content-Range', 'bytes */{}'.format(total))
            self.send_header('Content-Length', '0')
            self.end_headers()
            return

        # Throttled after the probe. Recorded as a conditional request first,
        # because that is what it was: the throttle is an answer about the
        # request rate and says nothing about the object the condition names.
        if behaviour == BEHAVIOUR_RATE_LIMITED_PAST_PROBE and (start, end) != (0, 0):
            self._send_status_only(429, retry_after=RETRY_AFTER_SECONDS)
            return

        # RFC 9110: an `If-Range` that does not match the current validator
        # turns the conditional ranged request into a request for the whole
        # body. Serving that honestly is what makes a changed source visible
        # to the fetcher as a reply that is not a 206.
        if conditional is not None and conditional != self._etag():
            self._send_whole_body(total)
            return

        with open(self._path(), 'rb') as handle:
            handle.seek(start)
            chunk = handle.read(end - start + 1)

        self.send_response(206)
        # One byte short of what the body then carries, so that the two
        # headers disagree about how long the reply is.
        advertised = len(chunk)
        if behaviour == BEHAVIOUR_CONTENT_RANGE_DISAGREES and chunk:
            advertised -= 1
        self.send_header('Content-Length', str(advertised))
        self.send_header('Accept-Ranges', 'bytes')
        self.send_header(
            'Content-Range', 'bytes {}-{}/{}'.format(start, start + len(chunk) - 1, total))
        self._send_validator()
        self.end_headers()

        if (behaviour == BEHAVIOUR_SHORT_BODY_PAST_METADATA
                and start >= METADATA_BYTES and len(chunk) > 1):
            self.wfile.write(chunk[:len(chunk) // 2])
            self.close_connection = True
            return

        if behaviour == BEHAVIOUR_STALL_MID_BODY and len(chunk) > 1:
            self.wfile.write(chunk[:len(chunk) // 2])
            self.wfile.flush()
            threading.Event().wait(STALL_SECONDS)
            self.close_connection = True
            return

        if behaviour == BEHAVIOUR_SHORT_BODY and len(chunk) > 1:
            # A header promising more than the body delivers, and then the
            # connection goes away. The one-byte probe is served whole, so the
            # source opens and it is a later read that stops early.
            self.wfile.write(chunk[:len(chunk) // 2])
            self.close_connection = True
            return
        if behaviour == BEHAVIOUR_CONTENT_RANGE_DISAGREES:
            # The surplus byte must not become the start of the next reply, or
            # the framing is wrong as well as the headers.
            self.close_connection = True
        self.wfile.write(chunk)

        # The validator changes once the one-byte probe has been answered --
        # after its reply has gone, so that the probe pins the old value and
        # the first block read asks for an object that is no longer there.
        if behaviour == BEHAVIOUR_CHANGE_ETAG and (start, end) == (0, 0):
            state.generation += 1


class _Server(http.server.ThreadingHTTPServer):
    """A threading server that does not print a traceback for a hang-up.

    Several of the behaviours above end with instar closing a connection
    part-way through a body it did not ask for, and the default handler prints
    the resulting `BrokenPipeError` and its traceback to stderr. A test's
    output is evidence, so a traceback from a connection the test caused on
    purpose does not belong in it; the error goes into the server's own log,
    which a failing test can print.
    """

    state = None
    # The TLS context a connection is wrapped in once it has been accepted, or
    # None for a plain server. Held here and applied per connection rather than
    # to the listening socket, so that accepting a connection and completing
    # its handshake are two events the server can count separately.
    tls_context = None

    def handle_error(self, request, client_address):
        self.state.log.append(
            'connection from {} ended: {!r}'.format(client_address, sys.exc_info()[1]))

    def get_request(self):
        """Take up one connection, counting it and its handshake.

        The accept delay is taken before the handshake begins, so it stands in
        for the round trips of the connect and the handshake together; a
        handshake that fails is not counted and leaves the connection closed,
        as `socketserver` expects of an `OSError` from here.
        """
        connection, address = self.socket.accept()
        self.state.connections += 1
        self.state.number_connection(address)
        self.state.delay_accept()
        if self.tls_context is not None:
            try:
                connection = self.tls_context.wrap_socket(connection, server_side=True)
            except OSError:
                connection.close()
                raise
            self.state.handshakes += 1
        return connection, address


class _State:
    """What one server knows: its file, its behaviour (fixed or a per-GET sequence) and what it was asked."""

    def __init__(self, path, behaviour, sequence=None, accept_delay_ms=0, request_delay_ms=0,
                 later_path=None, later_from_connection=2):
        self.path = str(path)
        self._later_path = str(later_path) if later_path is not None else None
        self._later_from = later_from_connection
        # Which connection, counting from one, each live peer address is.
        self._connection_numbers = {}
        self.behaviour = behaviour
        self._sequence = list(sequence) if sequence else None
        self._lock = threading.Lock()
        self.requests = 0
        # Incremented from the accept loop only, which is one thread, so these
        # two need no lock while `requests` is raised by each handler thread.
        self.connections = 0
        self.handshakes = 0
        self._accept_delay = accept_delay_ms / 1000.0
        self._request_delay = request_delay_ms / 1000.0
        self.generation = 0
        self.log = []
        # One `(first, last, if_range)` per ranged GET, in the order they
        # arrived.
        self.conditions = []
        self._digests = {}
        for served in (self.path, self._later_path):
            if served is not None:
                with open(served, 'rb') as handle:
                    self._digests[served] = hashlib.sha256(handle.read()).hexdigest()[:16]

    def number_connection(self, address):
        """Record which connection `address` is; the accept loop is the only caller."""
        self._connection_numbers[address] = self.connections

    def path_for(self, address):
        """The file the connection from `address` is served from."""
        if self._later_path is not None and self._connection_numbers.get(address, 1) >= self._later_from:
            return self._later_path
        return self.path

    def next_behaviour(self):
        """What the GET now arriving is answered with.

        Without a sequence this is the fixed behaviour. With one it is the
        next entry, consumed in arrival order, and the last entry repeats once
        the list runs out.
        """
        if self._sequence is None:
            return self.behaviour
        with self._lock:
            if len(self._sequence) > 1:
                return self._sequence.pop(0)
            return self._sequence[0]

    def delay_accept(self):
        """Wait the configured time before a connection is taken up."""
        if self._accept_delay:
            time.sleep(self._accept_delay)

    def delay_request(self):
        """Wait the configured time before a request is answered."""
        if self._request_delay:
            time.sleep(self._request_delay)

    def etag(self, path=None):
        """A strong entity tag, which is the only kind `If-Range` can use."""
        return '"{}-{}"'.format(self._digests[str(path) if path is not None else self.path], self.generation)


class RangeServer:
    """A loopback ranged-GET server over one file, as a context manager.

    `url` is what to hand `instar info`. `requests` counts every request the
    server answered, which is how a test shows that one was never made;
    `connections` and `handshakes` count the connections taken up and the TLS
    handshakes finished, which is how it shows how many times the source was
    opened.
    """

    @classmethod
    def over_tls(cls, path, directory, behaviour=BEHAVIOUR_CORRECT, accept_delay_ms=0,
                 request_delay_ms=0):
        """A TLS server over `path`, carrying the anchor that trusts it.

        The chain is minted into `directory`, which the caller owns and
        removes. `anchor` is the DER file to name in
        `INSTAR_FETCH_TRUST_ANCHOR`.
        """
        anchor, chain, key = mint_trust_chain(directory)
        return cls(path, behaviour=behaviour, certificate=chain, key=key, anchor=anchor,
                   accept_delay_ms=accept_delay_ms, request_delay_ms=request_delay_ms)

    def __init__(self, path, behaviour=BEHAVIOUR_CORRECT, certificate=None, key=None,
                 anchor=None, sequence=None, accept_delay_ms=0, request_delay_ms=0,
                 later_path=None, later_from_connection=2):
        """Serve `path`, answering every GET with `behaviour`.

        `later_path` names a different object, served on every connection from
        number `later_from_connection` (counted from one) onward under the
        same URL, as a pool of backends that disagree about one name would. A
        reader that opens the source once only ever meets `path`.

        `sequence`, a list of behaviours, replaces that for a test that needs
        the answer to change: GET number N is answered with entry N, the probe
        being the first, and the last entry applies to every GET after the
        list is used up. `HEAD` does not consume an entry.

        `accept_delay_ms` is waited out once per connection before it is taken
        up, and `request_delay_ms` before each request is answered, which is
        how a run on one machine is made to pay a round trip it would pay to a
        server elsewhere. The accept wait is taken before the TLS handshake
        starts rather than during it, so it charges the connect and the
        handshake one wait between them where a network charges each its own:
        a cost measured this way is a floor, not an estimate.
        """
        self.anchor = anchor
        self._state = _State(path, behaviour, sequence, accept_delay_ms=accept_delay_ms,
                             request_delay_ms=request_delay_ms,
                             later_path=later_path, later_from_connection=later_from_connection)
        self._scheme = 'http' if certificate is None else 'https'
        handler = type('_BoundHandler', (_Handler,), {'server_state': self._state})
        self._server = _Server(('127.0.0.1', 0), handler)
        self._server.state = self._state
        if certificate is not None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(str(certificate), str(key))
            self._server.tls_context = context
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def port(self):
        return self._server.socket.getsockname()[1]

    @property
    def authority(self):
        return '127.0.0.1:{}'.format(self.port)

    @property
    def url(self):
        """The URL of the file this server serves."""
        return '{}://{}{}'.format(self._scheme, self.authority, SERVED_PATH)

    def url_with(self, userinfo=None, host=None):
        """The same URL spelled differently, for a refusal test."""
        authority = '{}:{}'.format(host or '127.0.0.1', self.port)
        if userinfo:
            authority = '{}@{}'.format(userinfo, authority)
        return '{}://{}{}'.format(self._scheme, authority, SERVED_PATH)

    @property
    def requests(self):
        return self._state.requests

    @property
    def connections(self):
        """Connections accepted, whether or not a handshake or a request followed."""
        return self._state.connections

    @property
    def handshakes(self):
        """TLS handshakes completed, which is zero for a server without a certificate."""
        return self._state.handshakes

    @property
    def conditions(self):
        """`(first, last, if_range)` for every ranged GET, in arrival order."""
        return list(self._state.conditions)

    @property
    def etag(self):
        """The entity tag the server offers now."""
        return self._state.etag()

    def close(self):
        """Stop serving. Safe to call more than once."""
        self._server.shutdown()
        self._server.server_close()

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()
        return False


def mint_trust_chain(directory):
    """Mint a throwaway CA and a leaf for 127.0.0.1, and return the paths.

    Returns `(anchor_der, leaf_chain_pem, leaf_key_pem)`: the CA in DER for
    `INSTAR_FETCH_TRUST_ANCHOR`, which the privileged process reads as bytes
    and passes over the protocol rather than parsing, and the leaf plus its
    key in PEM for the server.

    Two levels rather than one self-signed certificate: rustls refuses a CA
    certificate offered as the end entity, so a single `-x509` certificate
    cannot be both the anchor and what the server presents.

    Minted with `cryptography`, which tests/requirements.txt already declares,
    rather than by running `openssl`: it needs no binary on the host and the
    certificate's validity window is set here rather than inherited from a
    command line.
    """
    # Imported here rather than at module scope so that a test module can
    # import this helper's server on a host with no `cryptography`, and only
    # the TLS tests fail to collect their certificate.
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    window = (now - datetime.timedelta(hours=1), now + datetime.timedelta(hours=24))

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'instar test ca')])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(window[0])
        .not_valid_after(window[1])
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False),
            critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, '127.0.0.1')]))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(window[0])
        .not_valid_after(window[1])
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([
                x509.IPAddress(ipaddress.ip_address('127.0.0.1')),
                x509.DNSName('localhost'),
            ]),
            critical=False)
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    anchor_der = os.path.join(str(directory), 'anchor.der')
    with open(anchor_der, 'wb') as handle:
        handle.write(ca.public_bytes(serialization.Encoding.DER))

    leaf_chain = os.path.join(str(directory), 'leaf-chain.pem')
    with open(leaf_chain, 'wb') as handle:
        handle.write(leaf.public_bytes(serialization.Encoding.PEM))
        handle.write(ca.public_bytes(serialization.Encoding.PEM))

    leaf_key_path = os.path.join(str(directory), 'leaf-key.pem')
    with open(leaf_key_path, 'wb') as handle:
        handle.write(leaf_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()))

    return anchor_der, leaf_chain, leaf_key_path


def fetch_environment(allow_loopback=True, anchor=None):
    """The environment an `instar` run needs to reach one of these servers.

    Every address a server can bind on this machine is on the address policy's
    deny list, so `INSTAR_FETCH_ALLOW_LOOPBACK` is what makes a permitted one
    exist; `INSTAR_FETCH_TRUST_ANCHOR` names the one certificate that makes a
    TLS server trustable. Both are removed from the inherited environment
    first, so a variable set in the shell running the suite cannot make a test
    that asserts a refusal pass for the wrong reason.
    """
    env = dict(os.environ)
    env.pop('INSTAR_FETCH_ALLOW_LOOPBACK', None)
    env.pop('INSTAR_FETCH_TRUST_ANCHOR', None)
    if allow_loopback:
        env['INSTAR_FETCH_ALLOW_LOOPBACK'] = '1'
    if anchor is not None:
        env['INSTAR_FETCH_TRUST_ANCHOR'] = str(anchor)
    return env
