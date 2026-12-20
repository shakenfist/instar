r"""`map` and `measure` refuse a descriptor-driven VMDK source, and say so.

`qemu-img map` reads a VMDK descriptor and walks its extents. instar's `map`
and `measure` do not: a host-side pre-check, `peek_is_vmdk_descriptor`, refuses
a descriptor-driven source -- `monolithicFlat` or either `twoGbMaxExtent`
subformat -- before any guest launches, and points the user at `qemu-img`.
`docs/map.md` documents it as policy rather than inability.

Nothing else asserts it. `TestMapBaselineSource` in `tests/test_map.py` reaches
these fixtures through the safe-tier manifest and then discards them, by design,
under its skip for a non-zero instar exit, because that skip is what stops a
format instar has not learned yet from reading as a regression. So the refusal
is pinned here instead, and the skip is left alone.

What is asserted is the substance of the refusal, not its wording: a non-zero
exit, the command named, the VMDK descriptor named as the thing refused, and
`qemu-img` offered as the way forward. A reworded parenthetical does not break
these; a refusal that stops saying what it refused, or stops offering a way
out, does.

The split suites' `FORBIDDEN_IN_REFUSALS` applies here as well: a refusal says
what it will not do and never promises when that changes, so neither message
may say "yet", a plan, a phase or a date.

The sources are the stored `vmdk-multi-flat` and `vmdk-split-sparse-5g`
fixtures, both written by `qemu-img`. The refusal is host-side and fires before
any guest launches, so the input must not need a guest to build, and a foreign
descriptor is what a user actually points these commands at.
"""

import re
import subprocess

from base import InstarTestBase
from test_create_vmdk_split_flat import FORBIDDEN_IN_REFUSALS

FLAT = 'vmdk-multi-flat'
SPARSE = 'vmdk-split-sparse-5g'


class _RefusalBase(InstarTestBase):

    command = None

    def run_command(self, source):
        cmd = [str(self.get_instar_binary()), self.command, str(source)]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        return result.stdout, result.stderr, result.returncode

    def image(self, image_id):
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')
        return image.path

    def assert_refused(self, image_id):
        source = self.image(image_id)
        directory = source.parent
        before = sorted(one.name for one in directory.iterdir())
        stdout, stderr, rc = self.run_command(source)
        after = sorted(one.name for one in directory.iterdir())

        self.assertNotEqual(0, rc, f'{self.command} of {image_id} must be refused, got: {stdout}')
        self.assertEqual('', stdout.strip(), f'a refused {self.command} must not print a result')
        self.assertRegex(stderr, rf'(?m)^(?:Error:\s*)?"?{self.command}:', 'the refusal must name the command')
        self.assertRegex(stderr, re.compile(r'VMDK\s+descriptor', re.IGNORECASE),
                         f'the refusal must name the VMDK descriptor: {stderr}')
        self.assertRegex(stderr, r'qemu-img', f'the refusal must point the user at qemu-img: {stderr}')
        refusal = re.search(rf'(?m)^(?:Error:\s*)?"?{self.command}:.*$', stderr).group(0)
        for pattern in FORBIDDEN_IN_REFUSALS:
            self.assertIsNone(pattern.search(refusal), f'the refusal must not say {pattern.pattern!r}: {refusal}')
        self.assertEqual(before, after, 'a refusal must not leave files behind')


class TestMapRefusesVmdkDescriptor(_RefusalBase):
    """`map` of a split VMDK is refused host-side and points at `qemu-img map`."""

    command = 'map'

    def test_split_flat_is_refused(self):
        self.assert_refused(FLAT)

    def test_split_sparse_is_refused(self):
        self.assert_refused(SPARSE)

    def test_refusal_offers_qemu_img_map(self):
        _, stderr, _ = self.run_command(self.image(FLAT))
        self.assertRegex(stderr, r'qemu-img map')


class TestMeasureRefusesVmdkDescriptor(_RefusalBase):
    """`measure` of a split VMDK as the source is refused host-side.

    Issue #1110 will teach `measure` to read these sources. Whoever lands it
    must change this class: the assertions here are the refusal being lifted.
    """

    command = 'measure'

    def test_split_flat_is_refused(self):
        self.assert_refused(FLAT)

    def test_split_sparse_is_refused(self):
        self.assert_refused(SPARSE)
