"""What a remote input's progress display does when nobody is watching it.

A remote read is tens of thousands of round trips, so instar narrates one: it
redraws a line on stderr saying how much of the image it has read and how fast.
That line exists for a person sitting at a terminal, and for nobody else. The
moment stderr is a pipe or a file -- which is every CI job, every `2>log`, and
every test in this suite -- the narration goes to the debug log instead, where
it is invisible without `--verbose`, and the bytes a redirected stderr receives
are the bytes it received before the display existed.

That property is what these tests pin down, because it is the one the rest of
the suite silently depends on: dozens of tests assert on a remote operation's
stderr, and a progress line leaking into it would break them in a way that
looked like a dozen unrelated regressions.

The terminal half cannot be tested from here. Nothing in a test runner gives a
subprocess a real terminal, and a test that minted a pseudo-terminal would be
asserting that `isatty` works rather than that instar does the right thing with
the answer. It is measured by hand instead, and the formatting and the throttle
that decides when to redraw are unit-tested in the Rust tree, where neither
needs a terminal to exercise.

The server is `tests/helpers/range_server.py`, which serves one local file by
byte range on a loopback port.
"""

import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from base import InstarTestBase
from helpers import range_server


# How long instar leaves between redraws, restated here because nothing
# exports a Rust constant to a Python test. It is used only to size the
# fixture below and to prove the run was long enough to be worth asserting
# about: a transfer that finished inside one interval would have drawn
# nothing on a terminal either, so a silent stderr would prove nothing.
DRAW_INTERVAL_SECONDS = 0.25

# A sparse image big enough that reading it over a loopback socket takes
# several redraw intervals, and cheap enough to mint that doing so costs a
# `truncate`. Measured at rather over a second on a developer machine; a
# slower runner makes the transfer longer rather than shorter, which is the
# direction that keeps these assertions meaningful.
STREAMED_IMAGE_SIZE = 256 * 1024 * 1024

# The shape of a progress line: a quantity, a unit, and the image it was
# taken from. Matched as a pattern rather than as a fixed string so that a
# reworded line is still caught, and anchored on `from a ... image` so that an
# ordinary sentence mentioning a read cannot satisfy it. The wording is
# `progress_line` and `final_line` in src/vmm/src/fetch/progress.rs, and the
# two have to agree: a pattern that no longer matches what those render is a
# pattern this suite cannot fail on.
PROGRESS_LINE = re.compile(r'read(ing)? [\d.]+ [KMGTP]?i?B from a [\d.]+ [KMGTP]?i?B image')

# A transfer rate. A pattern rather than the bare string `/s`, which a
# filesystem path satisfies.
RATE = re.compile(r'[\d.]+ [KMGTP]?i?B/s')

# The subprocess bound for one run here, as in the other remote modules: a
# remote failure is bounded by the fetcher's own deadlines, so a run that has
# not finished by then is a hang rather than a result.
HTTP_TIMEOUT = 300


class TestRemoteProgressStaysOffARedirectedStderr(InstarTestBase):
    """A redirected stderr receives what it always received, and no more."""

    def _scratch(self):
        """A temporary directory this test owns."""
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        return Path(directory)

    def _server(self, path):
        """A server over `path`, registered for teardown with this test."""
        server = range_server.RangeServer(path, behaviour=range_server.BEHAVIOUR_CORRECT)
        self.addCleanup(server.close)
        return server

    def _streamed_image(self):
        """A raw image whose size, not its contents, is the point.

        Sparse, so it costs nothing on disk and nothing to read on the serving
        side: what the test needs from it is that sending it over a socket
        takes longer than instar's redraw interval, and the bytes it sends do
        not have to be interesting to take that long.
        """
        path = self._scratch() / 'streamed.raw'
        with open(path, 'wb') as image:
            image.truncate(STREAMED_IMAGE_SIZE)
        return path

    def _fixture(self, image_id):
        """Resolve a manifest image, skipping if it is not on disk."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')
        return image.path.resolve()

    def _run(self, argv, timeout=HTTP_TIMEOUT):
        """Run instar with both streams redirected, and time it.

        `capture_output` is what makes this test what it is: both streams are
        pipes, so instar sees a stderr that is not a terminal, which is the
        condition under test. Returns `(stdout, stderr, returncode, seconds)`.

        Decoded here rather than by `text=True`, whose universal-newline
        translation rewrites every carriage return as a newline -- which would
        turn the assertion that nothing was redrawn in place into one that
        cannot fail.
        """
        env = range_server.fetch_environment(allow_loopback=True)
        cmd = [str(self.get_instar_binary())] + list(argv)
        started = time.monotonic()
        done = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env)
        return (
            done.stdout.decode('utf-8', 'replace'),
            done.stderr.decode('utf-8', 'replace'),
            done.returncode,
            time.monotonic() - started,
        )

    def _assert_no_progress(self, stdout, stderr, context):
        """No progress line, no rate, and no redraw, on either stream."""
        for stream, name in ((stderr, 'stderr'), (stdout, 'stdout')):
            found = PROGRESS_LINE.search(stream)
            self.assertIsNone(
                found,
                f'{context}: a progress line reached {name}: {stream!r}'
            )
            self.assertIsNone(
                RATE.search(stream),
                f'{context}: a transfer rate reached {name}: {stream!r}'
            )
            # The strongest form of the assertion, and the one a reworded line
            # cannot slip past: instar writes no carriage return anywhere, so
            # one appearing at all means something was drawn in place.
            self.assertNotIn(
                '\r', stream,
                f'{context}: something was redrawn in place on {name}: {stream!r}'
            )

    def test_a_streaming_convert_narrates_nothing_to_a_pipe(self):
        """The case the display exists for, with nobody at a terminal.

        The elapsed-time assertion is the one that keeps this test honest. A
        silent stderr means nothing unless the run lasted long enough that a
        terminal would have been drawn on, so the run is timed and the test
        fails if it was over before the first redraw was due.
        """
        server = self._server(self._streamed_image())
        output = self._scratch() / 'out.raw'
        stdout, stderr, rc, seconds = self._run(
            ['convert', '-O', 'raw', server.url, str(output)])
        self.assertEqual(0, rc, f'the image was not converted: {stderr!r}')
        self.assertGreater(
            seconds, DRAW_INTERVAL_SECONDS,
            f'the transfer finished in {seconds:.2f}s, inside one redraw interval, so a '
            f'terminal would have shown nothing either and this run proves nothing'
        )
        self._assert_no_progress(stdout, stderr, 'a streaming convert')
        self.assertEqual(
            '', stdout,
            f'a remote convert printed something on stdout: {stdout!r}'
        )

    def test_a_remote_info_narrates_nothing_and_still_answers(self):
        """A short read says nothing even where there is a result beside it.

        `info` reads a few blocks and is over long before a redraw falls due,
        which is the other half of the rule: the display is not opened for a
        read nobody waited on, so there is no summary line to close it either.
        The result is asserted too, because the way to make this pass by
        accident is to break the operation.
        """
        server = self._server(self._fixture('cirros-qcow2'))
        stdout, stderr, rc, _ = self._run(['info', server.url])
        self.assertEqual(0, rc, f'the image was not read: {stderr!r}')
        self.assertIn('file format:', stdout, f'info printed no result: {stdout!r}')
        self._assert_no_progress(stdout, stderr, 'a remote info')
