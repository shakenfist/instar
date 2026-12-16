"""Integration tests for which operations accept a URL, and which refuse one.

An operation that only reads an image accepts an `http://` URL for its input.
An operation that writes to an image -- in place, as its output, or as a
backing reference -- refuses a URL before it connects to anything, because
instar writes only to a local file. These tests cover one accepted operation
end to end, one refusal for each refused class, and the property that makes
refusing early matter: a refused output URL creates nothing on disk.

Only the accepted case needs a server. The refusals land before any
connection, so those tests run against a name that resolves nowhere.
"""

import os
import subprocess
import tempfile

from base import InstarTestBase
from helpers import range_server


# What a refused run must say, one fragment per refused class. They are
# fragments of the sentence rather than the whole of it so that rewording the
# image name or the operation prefix does not fail a test about the reason.
IN_PLACE_REASON = 'instar writes only to a local file; pass a local path'
REPAIR_REASON = 'a repair writes to the image it checked'
OUTPUT_REASON = 'instar never writes to a URL; pass a local path'

# The subprocess bound for a run expected to finish quickly.
RUN_TIMEOUT = 120


class TestUrlScope(InstarTestBase):
    """`instar` over a URL, for an operation outside `info`."""

    def _fixture(self, image_id):
        """Resolve a manifest image, skipping if it is not on disk."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')
        return image.path.resolve()

    def _scratch(self):
        """A temporary directory, removed with the test."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return directory.name

    def _instar(self, args, cwd=None, allow_loopback=True):
        """Run `instar` with `args`, returning `(stdout, stderr, returncode)`."""
        done = subprocess.run(
            [str(self.get_instar_binary())] + list(args),
            capture_output=True, text=True, timeout=RUN_TIMEOUT, cwd=cwd,
            env=range_server.fetch_environment(allow_loopback=allow_loopback))
        return done.stdout, done.stderr, done.returncode

    def _serve(self, path):
        """A correct ranged server over `path`, closed with the test."""
        server = range_server.RangeServer(path)
        self.addCleanup(server.close)
        return server

    def _assert_refused(self, args, reason, cwd):
        """The run exited non-zero, said `reason`, and wrote nothing into `cwd`."""
        stdout, stderr, rc = self._instar(args, cwd=cwd)
        self.assertNotEqual(0, rc, f'{args} exited 0; stdout={stdout!r} stderr={stderr!r}')
        self.assertIn(reason, stderr, f'{args} did not give its reason; stderr={stderr!r}')
        self.assertEqual('', stdout, f'{args} printed on stdout despite refusing')
        self.assertEqual([], os.listdir(cwd), f'{args} left something in its working directory')

    def test_convert_over_http_matches_convert_from_a_path(self):
        """A served image converts to the same bytes as the same image from disk."""
        path = self._fixture('cirros-qcow2')
        server = self._serve(path)
        scratch = self._scratch()
        remote_out = os.path.join(scratch, 'remote.raw')
        local_out = os.path.join(scratch, 'local.raw')

        stdout, stderr, rc = self._instar(['convert', '-O', 'raw', server.url, remote_out])
        self.assertEqual(0, rc, f'remote convert failed; stderr={stderr!r}')
        stdout, stderr, rc = self._instar(['convert', '-O', 'raw', str(path), local_out])
        self.assertEqual(0, rc, f'local convert failed; stderr={stderr!r}')

        self.assertGreater(os.path.getsize(local_out), 0)
        self.assertEqual(os.path.getsize(local_out), os.path.getsize(remote_out))
        self.assertEqual(self.sha256(local_out), self.sha256(remote_out))
        self.assertGreater(server.requests, 0, 'the image was not read through the server')

    def test_compare_of_two_http_inputs_reports_identical(self):
        """Two remote inputs at once both read through their own fetcher."""
        path = self._fixture('cirros-qcow2')
        first = self._serve(path)
        second = self._serve(path)

        stdout, stderr, rc = self._instar(['compare', first.url, second.url])
        self.assertEqual(0, rc, f'compare failed; stdout={stdout!r} stderr={stderr!r}')
        self.assertGreater(first.requests, 0)
        self.assertGreater(second.requests, 0)

    def test_resize_of_a_url_is_refused(self):
        """An in-place mutator refuses a URL by name, before connecting."""
        cwd = self._scratch()
        self._assert_refused(['resize', 'https://h/x.img', '+1M'], IN_PLACE_REASON, cwd)

    def test_check_repair_of_a_url_is_refused(self):
        """`check --repair` refuses a URL, because a repair writes to the image."""
        cwd = self._scratch()
        self._assert_refused(['check', '--repair', 'all', 'https://h/x.img'], REPAIR_REASON, cwd)

    def test_convert_to_a_url_is_refused(self):
        """A URL as the output of `convert` is refused, with a local input."""
        path = self._fixture('cirros-qcow2')
        cwd = self._scratch()
        self._assert_refused(['convert', '-O', 'raw', str(path), 'https://h/x.img'], OUTPUT_REASON, cwd)

    def _check_output_url_creates_nothing(self, operation, scheme):
        """A refused output URL leaves no `https:` directory or file behind.

        `https://h/x.img` read as a path is the relative path `https:/h/x.img`,
        so an output that was opened before it was classified would create a
        directory called `https:` in the working directory. The run is made
        from an empty directory so that an empty listing afterwards means
        something, for each scheme and for each operation that writes an output.
        """
        path = self._fixture('cirros-qcow2')
        url = f'{scheme}://h/x.img'
        if operation == 'convert':
            args = ['convert', '-O', 'raw', str(path), url]
        else:
            args = ['copy', str(path), url]
        cwd = self._scratch()
        stdout, stderr, rc = self._instar(args, cwd=cwd)
        self.assertNotEqual(0, rc, f'{args} exited 0; stderr={stderr!r}')
        self.assertEqual([], os.listdir(cwd), f'{args} created {os.listdir(cwd)}')


for _scheme in ('https', 'http'):
    for _operation in ('convert', 'copy'):
        def _test(self, operation=_operation, scheme=_scheme):
            self._check_output_url_creates_nothing(operation, scheme)
        _test.__name__ = f'test_an_output_url_creates_nothing_on_disk_{_operation}_{_scheme}'
        _test.__doc__ = f'A refused {_scheme} output of `{_operation}` creates nothing on disk.'
        setattr(TestUrlScope, _test.__name__, _test)
