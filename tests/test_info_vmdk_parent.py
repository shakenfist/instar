r"""`info` reports a VMDK's `parentFileNameHint` as its backing file.

A vmdk names its parent in its descriptor, in `parentFileNameHint`.
`create` writes that line and `rebase` rewrites it, but the `info`
operation did not read it back, so instar's answer to "what is this
image's parent" depended on which subcommand was asked. `commit` was the
caller that noticed: its host pre-check compares `-b` against the
overlay's recorded parent, found nothing recorded, and refused every
vmdk commit that did not spell the parent out.

Both descriptor arms are covered, because the hint lives in a different
place in each:

* a monolithicSparse image carries its descriptor embedded in the binary
  header, read through the call table at `desc_offset_sectors`;
* a monolithicFlat image *is* its descriptor, read from the first input
  sector.

The JSON `backing-filename-format` assertion is the one that matters
most. That field defaults to `qcow2` when no format is recorded, which
is right for a qcow2 v2 image; a vmdk descriptor records a parent name
and no format at all, so the default would put "this vmdk's parent is a
qcow2" into a field callers parse. SPEC(VMDK) makes a parent the same
format as its child, which is also what qemu's own vmdk driver fills in.

The human-output assertion deliberately does not require qemu-img's
exact rendering. qemu-img prints `backing file format: vmdk` and omits
the resolved path; instar prints the resolved path and no format line,
which is the same shape it already prints for a differencing VHD, where
qemu-img prints nothing at all. That divergence is instar's documented
choice about reporting a parent it can see, and is not this file's
subject.
"""

import json
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase


class TestInfoReportsAVmdkParent(InstarTestBase):
    """A vmdk's recorded parent reaches `info`'s backing-file field."""

    def _create(self, *args):
        """Run `instar create`, failing the test if it does not succeed."""
        cmd = [str(self.get_instar_binary()), 'create', *[str(a) for a in args]]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        self.assertEqual(
            0, result.returncode,
            f'create {args!r} failed: {result.stderr!r}')
        return result

    def _sparse_overlay(self, directory):
        """A monolithicSparse overlay over `base.vmdk`, both in `directory`."""
        base = Path(directory) / 'base.vmdk'
        overlay = Path(directory) / 'overlay.vmdk'
        self._create('-f', 'vmdk', base, '8M')
        self._create('-f', 'vmdk', '-b', 'base.vmdk', '-F', 'vmdk', overlay)
        return overlay

    def test_sparse_overlay_reports_its_parent(self):
        """An embedded descriptor's hint is reported as the backing file."""
        with tempfile.TemporaryDirectory() as td:
            overlay = self._sparse_overlay(td)

            stdout, stderr, rc = self.run_instar_info(overlay)
            self.assertEqual(0, rc, f'stderr={stderr!r}')
            self.assertIn(
                'backing file: base.vmdk', stdout,
                f'the recorded parent must be reported; stdout={stdout!r}')

            stdout, stderr, rc = self.run_instar_info(
                overlay, output_format='json')
            self.assertEqual(0, rc, f'stderr={stderr!r}')
            data = json.loads(stdout)
            self.assertEqual(
                'base.vmdk', data.get('backing-filename'),
                f'the recorded name goes in verbatim; {data!r}')
            self.assertEqual(
                'vmdk', data.get('backing-filename-format'),
                f"a vmdk's parent is a vmdk, not the qcow2 default; {data!r}")

    def test_a_vmdk_without_a_parent_reports_none(self):
        """An image with no hint gains no backing file.

        Without this the test above would pass for an implementation
        that reported a backing file unconditionally.
        """
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / 'base.vmdk'
            self._create('-f', 'vmdk', base, '8M')

            stdout, stderr, rc = self.run_instar_info(base)
            self.assertEqual(0, rc, f'stderr={stderr!r}')
            self.assertNotIn(
                'backing file', stdout,
                f'a parentless vmdk has no parent to report; '
                f'stdout={stdout!r}')

            stdout, _stderr, rc = self.run_instar_info(
                base, output_format='json')
            self.assertEqual(0, rc)
            data = json.loads(stdout)
            self.assertNotIn('backing-filename', data, f'{data!r}')
            self.assertNotIn('backing-filename-format', data, f'{data!r}')

    def test_flat_descriptor_reports_its_parent(self):
        """A descriptor file's own hint is reported as the backing file.

        `vmdk-flat-with-parent` is a qemu-img-written monolithicFlat
        descriptor whose `parentFileNameHint` names `vmdk-flat-parent`.
        It reaches a different arm of the info operation from the sparse
        case: the descriptor is the file, not a block inside it.
        """
        image = self.get_image('vmdk-flat-with-parent')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        stdout, stderr, rc = self.run_instar_info(image.path)
        self.assertEqual(0, rc, f'stderr={stderr!r}')
        self.assertIn(
            'backing file: vmdk-flat-parent.vmdk', stdout,
            f'the recorded parent must be reported; stdout={stdout!r}')

        stdout, _stderr, rc = self.run_instar_info(
            image.path, output_format='json')
        self.assertEqual(0, rc)
        data = json.loads(stdout)
        self.assertEqual(
            'vmdk-flat-parent.vmdk', data.get('backing-filename'),
            f'{data!r}')
        self.assertEqual(
            'vmdk', data.get('backing-filename-format'), f'{data!r}')
