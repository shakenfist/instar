r"""Reading a monolithicSparse VMDK overlay through the parent it records.

`info` reporting `parentFileNameHint` as `backing_file` does more than
report. `discover_backing_chain` asks `info` for every image's parent, so
a sparse vmdk overlay now has its parent resolved, allowlist-checked and
attached as the next device -- and the guest's chain walker already
continues to that device on an unallocated grain. `convert`, `compare`,
`dd`, `bench` and `rebase` therefore answer differently than they did:
where an unallocated grain used to read as zeros, it now reads the
parent's bytes. That is what qemu-img does, and it is the point of the
change, but it is a read-path behaviour and the field being reported is
not what proves it.

The fixtures are built by qemu-img and qemu-io rather than by `instar
create`, so what is compared is instar's reader against qemu's on one
chain, with instar's writer out of the question.

Every fixture here is shaped so that reading the chain differs from
reading either image alone:

* `0..64K` is written in the parent and untouched in the overlay, so a
  reader that ignores the parent sees zeros where qemu-img sees 0xAA;
* `1M..1M+64K` is written in the overlay over a parent that has nothing
  there, so a reader that reached past the overlay sees zeros where
  qemu-img sees 0xBB;
* `2M..2M+64K` is written in both, differently, so a reader that resolved
  the parent but preferred its bytes sees 0xCC where qemu-img sees 0xDD.

The last of those is the one that would survive a naive implementation.
"""

import shutil
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase


class TestSparseVmdkOverlayReadsThroughItsParent(InstarTestBase):
    """A sparse vmdk overlay's unallocated grains resolve to its parent."""

    def setUp(self):
        super().setUp()
        self._require_qemu_tools()

    def _run(self, cmd):
        """Run a fixture-building command, failing the test if it fails."""
        result = subprocess.run(
            [str(c) for c in cmd], capture_output=True, text=True, timeout=120)
        self.assertEqual(
            0, result.returncode,
            f'{cmd!r} failed: {result.stdout!r} {result.stderr!r}')
        return result

    def _chain(self, directory):
        """Build `base.vmdk` and the `overlay.vmdk` that records it.

        The overlay names its parent relatively, which is what qemu-img
        writes and what the backing allowlist expects to resolve against
        the overlay's own directory.
        """
        base = Path(directory) / 'base.vmdk'
        overlay = Path(directory) / 'overlay.vmdk'

        self._run(['qemu-img', 'create', '-f', 'vmdk', base, '8M'])
        self._run(['qemu-io', '-c', 'write -P 0xAA 0 64k', base])
        self._run(['qemu-io', '-c', 'write -P 0xCC 2M 64k', base])

        self._run(['qemu-img', 'create', '-f', 'vmdk',
                   '-b', 'base.vmdk', '-F', 'vmdk', overlay])
        self._run(['qemu-io', '-c', 'write -P 0xBB 1M 64k', overlay])
        self._run(['qemu-io', '-c', 'write -P 0xDD 2M 64k', overlay])

        return base, overlay

    def _qemu_raw(self, image, out):
        """qemu-img's own composition of the chain, as the oracle."""
        self._run(['qemu-img', 'convert', '-O', 'raw', image, out])
        return Path(out).read_bytes()

    def test_convert_matches_qemu_img_on_the_composed_chain(self):
        """`convert -O raw` of the overlay is qemu-img's bytes, exactly."""
        with tempfile.TemporaryDirectory() as td:
            _base, overlay = self._chain(td)
            expected = self._qemu_raw(overlay, Path(td) / 'expected.raw')

            actual_path = Path(td) / 'actual.raw'
            stdout, stderr, rc = self.run_instar_convert(
                overlay, actual_path, output_format='raw')
            self.assertEqual(0, rc, f'stdout={stdout!r} stderr={stderr!r}')

            self.assert_bytes_identical(
                actual_path.read_bytes(), expected,
                'a sparse vmdk overlay must read through the parent it '
                'records, as qemu-img does')

    def test_the_parents_bytes_are_actually_in_the_output(self):
        """The three windows carry the bytes composition produces.

        Without this the test above would pass against an oracle that was
        itself wrong, and would not say which of the three ways of getting
        a chain wrong had been avoided.
        """
        with tempfile.TemporaryDirectory() as td:
            _base, overlay = self._chain(td)

            actual_path = Path(td) / 'actual.raw'
            _stdout, stderr, rc = self.run_instar_convert(
                overlay, actual_path, output_format='raw')
            self.assertEqual(0, rc, f'stderr={stderr!r}')
            data = actual_path.read_bytes()

            self.assertEqual(8 * 1024 * 1024, len(data), 'virtual size')
            self.assertEqual(
                {0xAA}, set(data[0:65536]),
                'a grain only the parent holds comes from the parent')
            self.assertEqual(
                {0xBB}, set(data[1048576:1048576 + 65536]),
                'a grain only the overlay holds comes from the overlay')
            self.assertEqual(
                {0xDD}, set(data[2097152:2097152 + 65536]),
                'a grain both hold comes from the overlay, not the parent')
            self.assertEqual(
                {0x00}, set(data[65536:1048576]),
                'a grain neither holds is still zeros')

    def test_compare_sees_the_chain_and_not_the_overlay_alone(self):
        """`compare` of the overlay against qemu-img's flattening matches.

        `compare` reads through the chain walker on its own account rather
        than through `convert`, so a chain attached for one and not the
        other would show up here.
        """
        with tempfile.TemporaryDirectory() as td:
            _base, overlay = self._chain(td)
            flat = Path(td) / 'flat.raw'
            self._qemu_raw(overlay, flat)

            stdout, stderr, rc = self.run_instar_compare(overlay, flat)
            self.assertEqual(
                0, rc,
                f'the chain and its flattening are the same image; '
                f'stdout={stdout!r} stderr={stderr!r}')

    def test_dd_matches_qemu_img_dd_on_the_composed_chain(self):
        """`dd` reads the chain too, byte for byte with `qemu-img dd`."""
        with tempfile.TemporaryDirectory() as td:
            _base, overlay = self._chain(td)

            expected_path = Path(td) / 'expected.raw'
            self._run(['qemu-img', 'dd', '-f', 'vmdk', '-O', 'raw',
                       f'if={overlay}', f'of={expected_path}'])

            actual_path = Path(td) / 'actual.raw'
            stdout, stderr, rc = self.run_instar_dd(
                [f'if={overlay}', f'of={actual_path}'],
                input_format='vmdk', output_format='raw')
            self.assertEqual(0, rc, f'stdout={stdout!r} stderr={stderr!r}')

            self.assert_bytes_identical(
                actual_path.read_bytes(), expected_path.read_bytes(),
                'dd composes the chain as qemu-img dd does')


class TestSparseVmdkOverlayWithAnUnresolvableParent(InstarTestBase):
    """What an overlay whose recorded parent cannot be resolved does.

    Reporting the hint made this reachable. A qcow2 or VMDK hop errors
    hard on an unresolvable parent for every caller, reporting ones
    included, so `info --chain` on an overlay whose parent was deleted now
    exits non-zero where before the hint was invisible and the listing
    succeeded with one image. That is deliberate -- a listing that
    quietly stopped short would disagree with what the very next
    `convert` of the same image does -- and it is the behaviour this
    class pins, in both directions.
    """

    def setUp(self):
        super().setUp()
        self._require_qemu_img()

    def _overlay_without_its_parent(self, directory):
        """An overlay recording `base.vmdk`, with `base.vmdk` deleted."""
        base = Path(directory) / 'base.vmdk'
        overlay = Path(directory) / 'overlay.vmdk'
        for cmd in (
            ['qemu-img', 'create', '-f', 'vmdk', str(base), '8M'],
            ['qemu-img', 'create', '-f', 'vmdk', '-b', 'base.vmdk',
             '-F', 'vmdk', str(overlay)],
        ):
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=120)
            self.assertEqual(0, result.returncode, f'{cmd!r}: {result.stderr!r}')
        base.unlink()
        return overlay

    def test_chain_listing_fails_rather_than_listing_one_image(self):
        """`info --chain` exits non-zero and names the broken link."""
        with tempfile.TemporaryDirectory() as td:
            overlay = self._overlay_without_its_parent(td)

            stdout, stderr, rc = self.run_instar_info(overlay, chain=True)
            self.assertNotEqual(
                0, rc,
                f'a VMDK hop errors on an unresolvable parent; '
                f'stdout={stdout!r} stderr={stderr!r}')
            self.assertIn(
                'backing chain', stderr.lower(),
                f'the failure has to say what it could not do; '
                f'stderr={stderr!r}')

    def test_single_image_info_still_reports_the_missing_parent(self):
        """Without `--chain` the recorded name is still printed, and rc 0.

        The parent is a name read out of the overlay, not a file `info`
        opened, so an image whose parent is gone is still describable.
        This is what keeps the failure above confined to the walk.
        """
        with tempfile.TemporaryDirectory() as td:
            overlay = self._overlay_without_its_parent(td)

            stdout, stderr, rc = self.run_instar_info(overlay)
            self.assertEqual(0, rc, f'stderr={stderr!r}')
            self.assertIn(
                'backing file: base.vmdk', stdout,
                f'the reference is reported whether or not it resolves; '
                f'stdout={stdout!r}')
