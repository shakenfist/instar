"""Differencing chains: the operations that compose a chain, and `info`, which only reports the parent.

* `TestDifferencingComposition` -- `convert` and `dd` read each real
  chain and produce the recorded composition exactly.
* `TestDifferencingDepthThree` -- the same, through a chain three
  images deep, so the composing arm descends past a device that is
  neither the top of the chain nor the bottom.
* `TestDifferencingBenchComposes` -- `bench` reads across the full
  declared virtual size of a real chain and across its validated
  parent- and child-owned probe sectors, since `bench` reports a
  throughput number regardless of whether the bytes underneath it
  were composed correctly.
* `TestDifferencingCompareTwoChains` -- the only operation that packs
  two chains into one device array, and the properties no single-chain
  test can be wrong about: a child composed against image2 rather than
  its own parent, a difference reported at a known offset, and a
  differencing child at the head of the *second* chain.
* `TestDifferencingDdMatchesConvert` -- the only record in the tree
  that `dd` and `convert` share a guest binary.
* `TestDifferencingInfoReports` -- `info` reports, it does not refuse.
"""

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from helpers.differencing import (CHAIN_FIXTURE_ANCESTORS, CHAIN_FIXTURE_FORMAT, CHAIN_FIXTURE_PARENT,
                                  CHAIN_PROBE_SECTORS, COMPOSED_CHAIN_FIXTURES, DIFFERENCING_CHAIN_FIXTURES,
                                  GRANDCHILD_CHAIN_FIXTURES, GRANDCHILD_PROBE_SECTORS, IMAGE_VIRTUAL_SIZE,
                                  PARENTLESS_DIFFERENCING_FIXTURES, DifferencingTestBase)


# Sectors the base disk wrote that a fully-present block above it
# shadows to zero: 7000 under the middle child's block 3, 10240 under
# the grandchild's block 5. Composing them from the base disk is the
# mistake a reader makes by treating "this level never wrote here" as
# "ask the level below", and these are the only sectors in either
# golden where the right answer is zero at a sector some image holds
# data for. VHD has no block state that can shadow a parent, so the
# VHD chain has no entry.
GRANDCHILD_SHADOWED_SECTORS = {
    'vhdx-diff-grandchild': (7000, 10240),
}


class TestDifferencingComposition(DifferencingTestBase):
    """`convert` and `dd` read a real differencing chain correctly.

    The assertion is the whole output file against the chain's
    recorded composition, byte for byte. A digest would do as well for
    the pass case and much worse for the failure case, which is the
    one that matters here: a composition defect is a run of sectors
    taken from the wrong image, and a test that can say "first
    differing byte at 0x2a00" names the sector whose ownership was
    decided wrongly.

    Both formats and all three chains, including
    `vhd-diff-child-mixed`, whose sector bitmap deliberately puts
    parent-owned and child-owned sectors in the same bitmap byte. That
    is the chain a reader using an unmasked shift gets wrong, and the
    only one of the three where the bit arithmetic is load-bearing.

    `dd` is here beside `convert` because it has no guest binary of
    its own -- `run_dd` ends in `execute_convert` -- so composing is
    something it inherits rather than implements. Asserting it
    separately is what would catch the two being given different read
    paths.
    """

    def test_convert_matches_the_recorded_composition(self):
        """`convert -O raw` of each chain equals its recorded composition."""
        for image_id, golden_id, _format_name in COMPOSED_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                golden = self.composed_golden(golden_id)
                with tempfile.TemporaryDirectory() as tmp:
                    out = Path(tmp) / 'composed.raw'
                    stdout, stderr, rc = self.run_instar_convert(
                        source, out, output_format='raw'
                    )
                    self.assertEqual(
                        0, rc,
                        f'{image_id}: convert must compose a chain whose '
                        f'parent is beside it; stdout={stdout[:400]!r} '
                        f'stderr={stderr[:400]!r}'
                    )
                    self.assertTrue(
                        out.exists(),
                        f'{image_id}: convert exited 0 and wrote nothing'
                    )
                    self.assert_bytes_identical(out, golden, image_id)

    def test_dd_matches_the_recorded_composition(self):
        """`dd` composes identically to `convert`."""
        for image_id, golden_id, _format_name in COMPOSED_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                golden = self.composed_golden(golden_id)
                with tempfile.TemporaryDirectory() as tmp:
                    out = Path(tmp) / 'composed.raw'
                    stdout, stderr, rc = self.run_instar_dd(
                        [f'if={source}', f'of={out}']
                    )
                    self.assertEqual(
                        0, rc,
                        f'{image_id}: dd must compose a chain whose parent '
                        f'is beside it; stdout={stdout[:400]!r} '
                        f'stderr={stderr[:400]!r}'
                    )
                    self.assert_bytes_identical(out, golden, f'{image_id} (dd)')

    def test_convert_to_qcow2_composes_the_same_content(self):
        """The composition is the reader's, not the raw writer's.

        `convert -O raw` and `convert -O qcow2` share the source-side
        chain walk and differ only in what they write, so a qcow2
        target must carry the same virtual content. If this ever
        diverges from the raw case, composition has been attached to
        the writer rather than to the reader -- the same mistake the
        refused `-O qcow2` test was written to catch from the other
        side.

        The verdict comes from `instar compare` rather than from
        bytes, because a qcow2 file is not expected to be
        byte-identical to a raw one; what must be identical is the
        content, and `compare` reads both through the guest.
        """
        for image_id, golden_id, _format_name in COMPOSED_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                golden = self.composed_golden(golden_id)
                with tempfile.TemporaryDirectory() as tmp:
                    out = Path(tmp) / 'composed.qcow2'
                    stdout, stderr, rc = self.run_instar_convert(
                        source, out, output_format='qcow2'
                    )
                    self.assertEqual(
                        0, rc,
                        f'{image_id}: convert -O qcow2 must compose; '
                        f'stdout={stdout[:400]!r} stderr={stderr[:400]!r}'
                    )
                    c_stdout, c_stderr, c_rc = self.run_instar_compare(
                        out, golden
                    )
                self.assertEqual(
                    0, c_rc,
                    f'{image_id}: the qcow2 output does not match the '
                    f'recorded composition; stdout={c_stdout!r} '
                    f'stderr={c_stderr!r}'
                )
                self.assertIn(
                    'Images are identical', c_stdout,
                    f'{image_id}: stdout={c_stdout!r}'
                )

    def test_compare_against_the_recorded_composition_is_identical(self):
        """`compare` composes the child and finds no difference.

        The composing half of `compare`, stated against an expectation
        nothing in instar produced. A wrongly composed read can still
        report "identical" when both sides are wrong the same way, so
        the second side here is the recorded `.raw` rather than
        another copy of the chain.
        """
        for image_id, golden_id, _format_name in COMPOSED_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                golden = self.composed_golden(golden_id)
                stdout, stderr, rc = self.run_instar_compare(source, golden)
                self.assertEqual(
                    0, rc,
                    f'{image_id}: compare against the recorded composition '
                    f'must report identical; stdout={stdout!r} '
                    f'stderr={stderr!r}'
                )
                self.assertIn(
                    'Images are identical', stdout,
                    f'{image_id}: stdout={stdout!r}'
                )


class TestDifferencingDepthThree(DifferencingTestBase):
    """A chain three images deep, with the differencing child in the middle.

    Both real fixtures are two images, so nothing else in the suite
    makes the chain reader descend twice: for a differencing child at
    index 0 whose parent is at index 1, "descend to the next device"
    and "descend to the last device" are the same instruction. Stacking
    a qcow2 overlay on the child moves the differencing device to index
    1 of a three-device chain, so the VHD and VHDX composing arms
    recurse with a chain-relative offset into a device that is neither
    the top of the chain nor the bottom of it.

    The overlay is built with `qemu-img`, not `instar create -b`, which
    refuses a differencing backing file (see
    `TestDifferencingCreateRefusesAsBacking`). It is created
    standalone, written into, and then given its backing reference with
    `qemu-img rebase -u` -- the `-u` matters, because qemu's own
    readers cannot open either child: its VHDX driver refuses a
    parent-referencing image outright and its VPC driver would read a
    differencing VHD as though it were dynamic. Neither contributes to
    the expectation: the overlay owns exactly one cluster, written with
    a single repeated byte, and the expected file is the recorded
    composition with that one cluster overwritten.

    The overlay owning a cluster is what makes this more than a
    pass-through test -- a reader that ignored the top of the chain
    would otherwise produce the recorded composition and pass.
    """

    # A cluster-aligned region of the overlay's own, well inside the
    # image and clear of offset 0, so that neither a reader starting
    # one device too low nor one that confuses "unallocated" with
    # "zero" at the start of the image can pass by coincidence.
    OVERLAY_OFFSET = 0x100000
    OVERLAY_LENGTH = 0x10000
    OVERLAY_BYTE = 0x5a

    def _require_qemu_tools(self):
        for tool in ('qemu-img', 'qemu-io'):
            if shutil.which(tool) is None:
                self.skipTest(f'{tool} is required to build a depth-3 chain')

    def _run(self, argv, context):
        """Run one qemu tool, failing the test if it does not exit 0."""
        r = subprocess.run(argv, capture_output=True, text=True, timeout=120)
        self.assertEqual(
            0, r.returncode,
            f'{context}: {argv[0]} exited {r.returncode}; '
            f'stdout={r.stdout!r} stderr={r.stderr!r}'
        )
        return r

    def _build_overlay(self, tmp, child, child_format, context):
        """Create a qcow2 overlay over `child` holding one cluster of its own."""
        overlay = Path(tmp) / 'overlay.qcow2'
        self._run(
            ['qemu-img', 'create', '-f', 'qcow2', str(overlay),
             str(IMAGE_VIRTUAL_SIZE)],
            f'{context}: creating the overlay'
        )
        self._run(
            ['qemu-io', '-c',
             f'write -P 0x{self.OVERLAY_BYTE:02x} '
             f'0x{self.OVERLAY_OFFSET:x} 0x{self.OVERLAY_LENGTH:x}',
             str(overlay)],
            f'{context}: writing the overlay\'s own cluster'
        )
        self._run(
            ['qemu-img', 'rebase', '-u', '-b', child.name,
             '-F', child_format, str(overlay)],
            f'{context}: attaching the overlay to the chain'
        )
        return overlay

    def _expected(self, tmp, golden):
        """The recorded composition with the overlay's own cluster patched in."""
        expected = Path(tmp) / 'expected.raw'
        data = bytearray(golden.read_bytes())
        self.assertEqual(
            IMAGE_VIRTUAL_SIZE, len(data),
            'the recorded composition is not the size this test assumes'
        )
        end = self.OVERLAY_OFFSET + self.OVERLAY_LENGTH
        data[self.OVERLAY_OFFSET:end] = bytes(
            [self.OVERLAY_BYTE] * self.OVERLAY_LENGTH
        )
        expected.write_bytes(bytes(data))
        return expected

    def test_convert_composes_a_three_image_chain(self):
        """A qcow2 over a differencing child over its parent, read in full."""
        self._require_qemu_tools()
        for image_id, golden_id, _format_name in COMPOSED_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                golden = self.get_image(golden_id)
                if not golden.path.exists():
                    self.skipTest(f'fixture not available: {golden.path}')
                with tempfile.TemporaryDirectory() as tmp:
                    child = self.chain_copy(image_id, tmp)
                    overlay = self._build_overlay(
                        tmp, child, CHAIN_FIXTURE_FORMAT[image_id], image_id
                    )
                    chain_stdout, _, chain_rc = self.run_instar_info(
                        overlay, chain=True
                    )
                    self.assertEqual(0, chain_rc, chain_stdout)
                    self.assertIn(
                        'Chain: 3 image(s)', chain_stdout,
                        f'{image_id}: the fixture is not three images deep, '
                        f'so this test is not testing what it says; '
                        f'stdout={chain_stdout!r}'
                    )

                    out = Path(tmp) / 'composed.raw'
                    stdout, stderr, rc = self.run_instar_convert(
                        overlay, out, output_format='raw'
                    )
                    self.assertEqual(
                        0, rc,
                        f'{image_id}: convert must compose a three-image '
                        f'chain; stdout={stdout[:400]!r} '
                        f'stderr={stderr[:400]!r}'
                    )
                    expected = self._expected(tmp, golden.path)
                    self.assert_bytes_identical(
                        out, expected, f'{image_id} (depth 3)'
                    )


class TestDifferencingDepthThreeAllDifferencing(DifferencingTestBase):
    """A three-image chain whose top two images are both differencing.

    `TestDifferencingDepthThree` above stacks a qcow2 overlay on a
    differencing child, which moves the differencing device off both
    ends of a three-device chain. What it does not do is make the
    reader compose one differencing level against another: the overlay
    owns a single cluster and defers every other cluster to one
    composing read at index 1. Here the top two images each carry a
    sector bitmap of their own, so resolving one sector can take two
    descents, and the second descent starts from a device that is
    itself incomplete.

    That is the path `qcow2`'s own
    `vhd_arm_composes_a_differencing_child_over_a_differencing_parent`
    and its VHDX counterpart cover with synthetic fixtures, and
    nothing drove it through the CLI until these two chains existed.
    The fixtures are the expensive half: `qemu-img create -o help`
    offers no parent option for `vpc` or for `vhdx`, so it cannot
    author a differencing image of either format at any depth, and its
    readers cannot check one either -- the `vpc` driver reads a
    differencing VHD as though it were dynamic and the `vhdx` driver
    refuses a parent-referencing image outright. The generator
    therefore writes the VHD half byte by byte and patches the VHDX
    half after converting a dynamic image, and both grandchild
    fixtures carry `skip_qemu_img`.

    The expectation is each chain's recorded
    `*-grandchild-composed.raw` golden, whole. The first test is what
    keeps the second from going vacuous: it asserts the golden really
    does leave sectors to all three levels, so a reader that stopped
    descending early cannot produce it by coincidence.
    """

    def test_the_recorded_composition_spreads_ownership_over_three_levels(self):
        """Every level of each chain owns a sector in that chain's golden.

        Read out of the golden rather than taken on trust from the
        generator's tables. A regenerated fixture with a different
        content plan fails here, loudly, instead of quietly leaving the
        `convert` test below comparing against a composition that only
        ever needed one descent.
        """
        for image_id, golden_id, _format_name in GRANDCHILD_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                golden = self.composed_golden(golden_id).read_bytes()
                self.assertEqual(
                    IMAGE_VIRTUAL_SIZE, len(golden),
                    f'{golden_id}: the recorded composition is '
                    f'{len(golden)} bytes, not the size this chain declares'
                )
                owners = set()
                for sector, owner in GRANDCHILD_PROBE_SECTORS[image_id]:
                    pattern = f'{owner}-sector-{sector:06d}'.encode()
                    self.assertTrue(
                        self._sector(golden, sector).startswith(pattern),
                        f'{image_id}: the recorded composition does not hold '
                        f'{pattern!r} at sector {sector}, so ownership is no '
                        f'longer spread the way this class assumes and a '
                        f'reader that stopped descending early could still '
                        f'produce it'
                    )
                    owners.add(owner)
                self.assertEqual(
                    {'PARENT', 'CHILD', 'GRAND'}, owners,
                    f'{image_id}: the probe table does not name all three '
                    f'levels, so it cannot show that all three are read'
                )
                for sector in GRANDCHILD_SHADOWED_SECTORS.get(image_id, ()):
                    self.assertEqual(
                        bytes(self.SECTOR_SIZE),
                        self._sector(golden, sector),
                        f'{image_id}: sector {sector} is written in the base '
                        f'disk and shadowed by a fully-present block above '
                        f'it, so the recorded composition must hold zeros '
                        f'there rather than the base disk\'s data'
                    )

    def test_convert_composes_a_chain_of_three_differencing_images(self):
        """`convert -O raw` over each grandchild equals its golden.

        The chain listing comes first and is asserted rather than
        printed: three images, and a parent reference recorded against
        each of the top two. A fixture whose middle image had lost its
        own parent reference would still convert, to something a
        two-level reader could produce, and this is what separates the
        two cases.
        """
        for image_id, golden_id, _format_name in GRANDCHILD_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                golden = self.composed_golden(golden_id)
                for ancestor in CHAIN_FIXTURE_ANCESTORS[image_id]:
                    self.differencing_image(Path(ancestor).stem)

                chain_stdout, chain_stderr, chain_rc = self.run_instar_info(
                    source, chain=True
                )
                self.assertEqual(
                    0, chain_rc,
                    f'{image_id}: info --chain must walk a resolvable '
                    f'chain; stdout={chain_stdout!r} stderr={chain_stderr!r}'
                )
                self.assertIn(
                    'Chain: 3 image(s)', chain_stdout,
                    f'{image_id}: the fixture is not three images deep, so '
                    f'this test is not testing what it says; '
                    f'stdout={chain_stdout!r}'
                )
                for ancestor in CHAIN_FIXTURE_ANCESTORS[image_id]:
                    self.assertIn(
                        f'-> {ancestor}', chain_stdout,
                        f'{image_id}: the chain listing does not record '
                        f'{ancestor} as the parent of the image above it, so '
                        f'this is not a chain of two differencing images '
                        f'over a base disk; stdout={chain_stdout!r}'
                    )

                with tempfile.TemporaryDirectory() as tmp:
                    out = Path(tmp) / 'composed.raw'
                    stdout, stderr, rc = self.run_instar_convert(
                        source, out, output_format='raw'
                    )
                    self.assertEqual(
                        0, rc,
                        f'{image_id}: convert must compose a chain of three '
                        f'differencing images; stdout={stdout[:400]!r} '
                        f'stderr={stderr[:400]!r}'
                    )
                    self.assertTrue(
                        out.exists(),
                        f'{image_id}: convert exited 0 and wrote nothing'
                    )
                    self.assert_bytes_identical(
                        out, golden, f'{image_id} (depth 3, all differencing)'
                    )


class TestDifferencingBenchComposes(DifferencingTestBase):
    """`bench` reads a real differencing chain across its full extent.

    `bench` does not verify the content it reads -- it reports a
    throughput number whether the bytes it got back were composed
    correctly or were the child's own zeros served in their place.
    Exit code and a parsed JSON blob are therefore not enough: this
    class pins two properties the brief's own byte-count check
    reduces to, since `bench`'s JSON ``count`` / ``buffer-size`` are
    plain echoes of the arguments and prove nothing about the read
    underneath them.

    The first is range: `-o`/`-s`/`-c` are chosen so a single,
    non-wrapping request lands on the last byte of the chain's
    declared virtual size (`IMAGE_VIRTUAL_SIZE`, asserted elsewhere
    against the fixture table). If composing silently truncated the
    chain to something shorter -- the class of defect the guest-side
    bound already catches as a read error rather than wrong data --
    this request goes out of bounds and bench fails instead of
    quietly succeeding on a short chain.

    The second is that a request anchored exactly on one of
    `CHAIN_PROBE_SECTORS`'s validated parent-owned sectors succeeds.
    That is all it is: a successful read, not a correct one. A reader
    that ignored the sector bitmap would hand back the child's own
    bytes, or zeros for a block it never allocated, and report no
    error -- and `bench` would not notice, because it never looks at
    the content. Content correctness for `bench` rests on it sharing
    the chain walker that `TestDifferencingComposition`'s whole-file
    `convert` comparisons pin byte for byte; what this class adds is
    that `bench`'s own request path reaches that walker over the
    whole declared extent, including the parts only the parent owns.
    """

    BENCH_BUFSIZE = 4096

    def test_bench_reads_to_the_end_of_the_full_virtual_size(self):
        """A single request at (virtual_size - bufsize) must succeed."""
        for image_id, _golden_id, _format_name in COMPOSED_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                offset = IMAGE_VIRTUAL_SIZE - self.BENCH_BUFSIZE
                stdout, stderr, rc = self.run_instar_bench(
                    '-c', '1', '-s', str(self.BENCH_BUFSIZE),
                    '-o', str(offset), '--output', 'json', source
                )
                self.assertEqual(
                    0, rc,
                    f'{image_id}: bench must read the final '
                    f'{self.BENCH_BUFSIZE} bytes of the full composed '
                    f'chain; stdout={stdout[:400]!r} stderr={stderr[:400]!r}'
                )
                data = json.loads(stdout)
                self.assertEqual(data['count'], 1)
                self.assertEqual(data['buffer-size'], self.BENCH_BUFSIZE)
                self.assertEqual(data['offset'], offset)
                self.assertGreater(
                    data['bytes-per-second'], 0,
                    f'{image_id}: a completed read must report a positive rate'
                )

    def test_bench_reads_a_parent_owned_sector_without_error(self):
        """A probe read anchored on a validated parent-owned sector.

        Paired with the child-owned sector from the same table, so a
        failure here points specifically at the parent-descending
        half of composition rather than at reading the chain at all.
        """
        for image_id, _golden_id, _format_name in COMPOSED_CHAIN_FIXTURES:
            parent_sector, child_sector = CHAIN_PROBE_SECTORS[image_id]
            for label, sector in (('parent', parent_sector), ('child', child_sector)):
                with self.subTest(image=image_id, owner=label):
                    source = self.differencing_image(image_id)
                    offset = sector * 512
                    stdout, stderr, rc = self.run_instar_bench(
                        '-c', '1', '-s', '512', '-o', str(offset),
                        '--output', 'json', source
                    )
                    self.assertEqual(
                        0, rc,
                        f'{image_id}: bench must read the {label}-owned '
                        f'sector {sector} without error; '
                        f'stdout={stdout[:400]!r} stderr={stderr[:400]!r}'
                    )
                    data = json.loads(stdout)
                    self.assertEqual(data['offset'], offset)


class TestDifferencingCompareTwoChains(DifferencingTestBase):
    """`compare` composes two independent chains out of one device array.

    `compare` is the only operation that reads two images at once, and
    it does it by packing both backing chains into the single device
    array the guest is handed: `CompareConfig.image1_device_count` and
    `image2_device_count` say how long each chain is, the guest derives
    image2's first device by adding the two, and the host writes one
    `ChainSegment` per chain. Nothing in a single-chain test can be
    wrong about any of that, which is why these cases are here and not
    folded into `TestDifferencingComposition`.

    Three distinct ways to get it wrong, and the case that catches each:

    * Taking "a device follows in the array" for "a parent follows in
      my chain". The rule the guest used to be tempted by,
      `dev_idx + 1 >= device_count`, admits a differencing child at
      index 0 of a two-device array whose own chain is one image long,
      and composes it against image2 -- an unrelated file (issue #614).
      `test_compare_refuses_a_child_against_the_image2_that_would_look_
      identical` picks the one image2 for which that wrong read reports
      "Images are identical", so the test cannot pass by the wrong
      answer merely looking wrong.
    * Reading image2 from the wrong place in the array, or giving one
      chain the other's bounds. Every case here asserts a verdict, and
      the ones that expect a difference assert the offset of it, so a
      read served from the wrong device is a wrong offset rather than
      an exit code that happens to be non-zero.
    * Asking "is there a parent behind me" with an array-absolute
      offset instead of a chain-relative one. That is invisible for
      chain 1, whose segment begins at 0, and wrong for chain 2.
      `test_compare_two_differencing_chains_are_identical` is the case
      where image2 is itself a differencing child, so it is the only
      one that can see it.

    A verdict and not an exit code, throughout. A composition that is
    wrong on both sides in the same way still reports "identical", so
    the expectations here are the recorded `*-composed.raw` fixtures
    and offsets derived from the generator's own sector plan -- never
    another instar read of the same chain.
    """

    SECTOR = 512

    # The byte written over a probe sector. Not 0x00, which an
    # unallocated sector also reads as, and not 0xff, which is what an
    # all-ones sector bitmap byte would be: a difference reported for
    # this byte cannot be a hole or a bitmap read back as data.
    PATCH_BYTE = 0x7e

    def _require_qemu_io(self):
        if shutil.which('qemu-io') is None:
            self.skipTest('qemu-io is required to alter a parent in place')

    def _probe_offsets(self, image_id, golden):
        """The two probe offsets for a chain, checked against its golden.

        Returns (parent-owned offset, jointly-owned offset). The
        recorded composition names the owner of every sector it holds
        in the sector's own first bytes, so the table's claim about
        each probe is asserted here rather than trusted: a fixture
        regenerated from a different content plan fails with the
        offset it disagreed at.
        """
        parent_sector, child_sector = CHAIN_PROBE_SECTORS[image_id]
        data = golden.read_bytes()
        self.assertEqual(
            IMAGE_VIRTUAL_SIZE, len(data),
            f'{image_id}: the recorded composition is '
            f'{len(data)} bytes, not the size these probes assume'
        )
        probes = (
            (parent_sector, f'PARENT-sector-{parent_sector:06d}'.encode()),
            (child_sector, f'CHILD-sector-{child_sector:06d}'.encode()),
        )
        for sector, marker in probes:
            offset = sector * self.SECTOR
            self.assertEqual(
                marker, data[offset:offset + len(marker)],
                f'{image_id}: the recorded composition does not hold '
                f'{marker!r} at offset {offset}, so this probe sector no '
                f'longer means what CHAIN_PROBE_SECTORS says it does'
            )
        return parent_sector * self.SECTOR, child_sector * self.SECTOR

    def _patch_parent_sector(self, chain_dir, image_id, offset, context):
        """Overwrite one sector of the parent beside the child in `chain_dir`.

        Written through `qemu-io` rather than into the file's bytes
        because the parents are dynamic images: the sector's home has
        to be found through a BAT, and a block may have to be
        allocated for it. The parents are plain dynamic VHD and VHDX,
        which is the one thing in these chains qemu reads correctly --
        its VPC driver would read a differencing child as dynamic and
        its VHDX driver refuses one outright, so neither child is ever
        handed to it.
        """
        parent = Path(chain_dir) / CHAIN_FIXTURE_PARENT[image_id]
        parent_format = (
            'vhdx' if parent.suffix == '.vhdx' else 'vpc'
        )
        argv = [
            'qemu-io', '-f', parent_format, '-c',
            f'write -P 0x{self.PATCH_BYTE:02x} {offset} {self.SECTOR}',
            str(parent),
        ]
        r = subprocess.run(argv, capture_output=True, text=True, timeout=120)
        self.assertEqual(
            0, r.returncode,
            f'{context}: qemu-io could not write offset {offset} of '
            f'{parent.name}; stdout={r.stdout!r} stderr={r.stderr!r}'
        )

    def assert_compare_identical(self, image1, image2, context):
        """`compare` reports the two images identical, and says so."""
        stdout, stderr, rc = self.run_instar_compare(image1, image2)
        self.assertEqual(
            0, rc,
            f'{context}: compare must report identical; '
            f'stdout={stdout!r} stderr={stderr!r}'
        )
        self.assertIn(
            'Images are identical', stdout,
            f'{context}: stdout={stdout!r}'
        )

    def assert_compare_differs_at(self, image1, image2, offset, context):
        """`compare` reports a first difference at exactly `offset`.

        Both output formats, because they are two renderings of the
        same number and a test that reads only one cannot tell a
        formatting change from a read served off the wrong device.
        """
        stdout, stderr, rc = self.run_instar_compare(image1, image2)
        self.assertEqual(
            1, rc,
            f'{context}: compare must report a difference; '
            f'stdout={stdout!r} stderr={stderr!r}'
        )
        self.assertIn(
            f'Content mismatch at offset {offset}!', stdout,
            f'{context}: compare reported a difference somewhere other '
            f'than offset {offset}; stdout={stdout!r}'
        )
        stdout, stderr, rc = self.run_instar_compare(
            image1, image2, output_format='json'
        )
        self.assertEqual(
            1, rc,
            f'{context} (json): stdout={stdout!r} stderr={stderr!r}'
        )
        report = json.loads(stdout)
        self.assertFalse(
            report['identical'],
            f'{context} (json): report={report!r}'
        )
        self.assertEqual(
            offset, report['first-mismatch-offset'],
            f'{context} (json): report={report!r}'
        )

    def assert_chain_is_two_images(self, image, context):
        """Pin that this side of the comparison really is a two-image chain.

        Without it the four-device claim these tests rest on is an
        assumption. A chain that silently resolved to one image would
        make the test below a two-device case asserting nothing new.
        """
        stdout, _stderr, rc = self.run_instar_info(image, chain=True)
        self.assertEqual(0, rc, f'{context}: stdout={stdout!r}')
        self.assertIn(
            'Chain: 2 image(s)', stdout,
            f'{context}: this side is not a two-image chain, so the '
            f'comparison is not the four-device case; stdout={stdout!r}'
        )

    def test_compare_refuses_a_child_against_the_image2_that_would_look_identical(self):
        """Issue #614, stated so that the wrong answer is "identical".

        A differencing child at index 0 of a two-device array whose own
        chain holds no parent. `device_count` says a device follows;
        the segmentation says nothing follows in this child's chain, and
        the segmentation is right -- the device that follows is image2.

        image2 here is not an arbitrary unrelated file. It is qemu's
        reading of the child itself, which its VPC driver decodes as a
        dynamic VHD: every allocated block's bytes verbatim, the sector
        bitmap ignored, holes elsewhere. That is precisely the file a
        reader composing this child against image2 would agree with at
        every byte -- child-owned sectors from the child, parent-owned
        sectors read out of image2, which holds the child's own bytes
        there, and holes from image2 for the unallocated blocks. So the
        wrong read does not merely produce a wrong verdict here, it
        produces the right-looking one, and the refusal is the only
        answer distinguishable from it.

        VHD only, and deliberately so: the construction needs a reader
        that will decode a parent-referencing child as though it had no
        parent, and qemu's VPC driver is the only one that does. Its
        VHDX driver refuses such an image outright, so there is no
        VHDX file to build this side of the comparison out of. The
        format-blind half of the property -- that every parentless
        differencing fixture is refused rather than composed against
        image2 -- is `TestDifferencingRefusal.test_compare_does_not_
        compose_a_child_against_an_unrelated_image`.
        """
        if shutil.which('qemu-img') is None:
            self.skipTest('qemu-img is required to build the adversarial image2')
        vhd_fixtures = [
            (image_id, format_name)
            for image_id, format_name in PARENTLESS_DIFFERENCING_FIXTURES
            if format_name == 'VHD'
        ]
        self.assertTrue(
            vhd_fixtures,
            'no parentless differencing VHD fixture is left, so this test '
            'exercises nothing'
        )
        for image_id, format_name in vhd_fixtures:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                with tempfile.TemporaryDirectory() as tmp:
                    other = Path(tmp) / 'reads-back-as-the-child.raw'
                    r = subprocess.run(
                        ['qemu-img', 'convert', '-f', 'vpc', '-O', 'raw',
                         str(source), str(other)],
                        capture_output=True, text=True, timeout=120
                    )
                    self.assertEqual(
                        0, r.returncode,
                        f'{image_id}: qemu-img could not flatten the child; '
                        f'stdout={r.stdout!r} stderr={r.stderr!r}'
                    )
                    flattened = other.read_bytes()
                    self.assertNotEqual(
                        bytes(len(flattened)), flattened,
                        f'{image_id}: the adversarial image2 is all zeros, so '
                        f'a wrong composition would no longer match it and '
                        f'this test proves nothing'
                    )
                    stdout, stderr, rc = self.run_instar_compare(source, other)
                self.assert_refused(
                    'compare', format_name, stdout, stderr, rc,
                    f'{image_id} against an image2 a wrong composition '
                    f'would match'
                )
                combined = stdout + stderr
                self.assertNotIn(
                    'Images are identical', combined,
                    f'{image_id}: compare composed the child against image2 '
                    f'and reported the wrong answer as success; '
                    f'output={combined!r}'
                )
                self.assertNotIn(
                    'Content mismatch', combined,
                    f'{image_id}: compare reached a verdict against an '
                    f'image it should not have read; output={combined!r}'
                )

    def test_compare_reports_the_offset_of_one_altered_parent_owned_sector(self):
        """A difference at a known offset, not merely a difference.

        The second side is the recorded composition with a single
        parent-owned sector overwritten, so the offset `compare`
        reports is the offset of a sector whose content the chain can
        only have taken from the parent. An exit code cannot say that;
        a reader that served the child's zeros for its parent's sectors
        would differ from the golden somewhere too, just not here.

        For `vhd-diff-child-mixed` the sector is 2, which shares its
        sector-bitmap byte with the child's own sectors 1 and 3, so the
        offset reported here is the one a nearly-correct bit shift gets
        wrong.
        """
        for image_id, golden_id, _format_name in COMPOSED_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                golden = self.composed_golden(golden_id)
                parent_offset, _child_offset = self._probe_offsets(
                    image_id, golden
                )
                with tempfile.TemporaryDirectory() as tmp:
                    altered = Path(tmp) / 'altered.raw'
                    data = bytearray(golden.read_bytes())
                    end = parent_offset + self.SECTOR
                    data[parent_offset:end] = bytes(
                        [self.PATCH_BYTE] * self.SECTOR
                    )
                    altered.write_bytes(bytes(data))
                    self.assert_compare_differs_at(
                        source, altered, parent_offset,
                        f'{image_id} against its composition with the '
                        f'parent-owned sector at {parent_offset} overwritten'
                    )

    def test_compare_two_differencing_chains_are_identical(self):
        """Four devices, two chains, both of them differencing.

        Each child is copied beside its own copy of the parent in a
        directory of its own, so the host resolves two independent
        two-image chains and writes a segment for each. Nothing else in
        this suite puts a differencing child at the head of a *second*
        chain, and a chain beginning at index 0 is the one position at
        which an array-absolute device offset and a chain-relative one
        agree, so this is the only case that can tell them apart.

        The two chains hold the same content, so the verdict must be
        identical -- and the two cases below, which alter one parent,
        are what stop that verdict being reachable by a read that
        served neither chain's data.
        """
        for image_id, _golden_id, _format_name in COMPOSED_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                with tempfile.TemporaryDirectory() as tmp:
                    first_dir = Path(tmp) / 'chain-one'
                    second_dir = Path(tmp) / 'chain-two'
                    first_dir.mkdir()
                    second_dir.mkdir()
                    first = self.chain_copy(image_id, first_dir)
                    second = self.chain_copy(image_id, second_dir)
                    self.assert_chain_is_two_images(
                        first, f'{image_id}: image1'
                    )
                    self.assert_chain_is_two_images(
                        second, f'{image_id}: image2'
                    )
                    self.assert_compare_identical(
                        first, second,
                        f'{image_id} against a separate copy of the same '
                        f'chain'
                    )

    def test_compare_reads_each_chain_against_its_own_parent(self):
        """Two differencing children of genuinely different parents.

        The two chains start as copies of one another and then one
        parent -- image2's -- has a single parent-owned sector
        overwritten. The children are untouched and byte-identical, so
        the only thing that can make the comparison differ is each
        chain descending into its own parent file, and the offset of
        the difference says which sector it descended for.

        This is the case that fails if image2's chain is read from the
        wrong index in the device array: reading image2 from image1's
        chain start compares a chain with itself and reports identical,
        and reading it one device low compares the composition against a
        parent alone, which differs at a different offset.
        """
        self._require_qemu_io()
        for image_id, golden_id, _format_name in COMPOSED_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                golden = self.composed_golden(golden_id)
                parent_offset, _child_offset = self._probe_offsets(
                    image_id, golden
                )
                with tempfile.TemporaryDirectory() as tmp:
                    first_dir = Path(tmp) / 'chain-one'
                    second_dir = Path(tmp) / 'chain-two'
                    first_dir.mkdir()
                    second_dir.mkdir()
                    first = self.chain_copy(image_id, first_dir)
                    second = self.chain_copy(image_id, second_dir)
                    self._patch_parent_sector(
                        second_dir, image_id, parent_offset, image_id
                    )
                    self.assert_chain_is_two_images(
                        second, f'{image_id}: image2 after its parent changed'
                    )
                    self.assert_compare_differs_at(
                        first, second, parent_offset,
                        f'{image_id} against the same chain over a parent '
                        f'altered at {parent_offset}'
                    )

    def test_compare_two_chains_let_each_child_outrank_its_own_parent(self):
        """The same four devices, altered where the child wins instead.

        The altered sector is one both the child and its parent hold.
        The child's sector bitmap claims it, so the parent's copy is
        never read and overwriting it must change nothing -- which is
        the complement of the case above: there the parent's byte was
        the answer, here it is unreachable.

        For `vhd-diff-child-mixed` that sector is 1, in the same
        sector-bitmap byte as the parent-owned sector 2 the previous
        test alters. One byte of bitmap, two sectors, two opposite
        verdicts, and a reader that resolves the byte with an unmasked
        shift gets one of them wrong.
        """
        self._require_qemu_io()
        for image_id, golden_id, _format_name in COMPOSED_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                golden = self.composed_golden(golden_id)
                _parent_offset, child_offset = self._probe_offsets(
                    image_id, golden
                )
                with tempfile.TemporaryDirectory() as tmp:
                    first_dir = Path(tmp) / 'chain-one'
                    second_dir = Path(tmp) / 'chain-two'
                    first_dir.mkdir()
                    second_dir.mkdir()
                    first = self.chain_copy(image_id, first_dir)
                    second = self.chain_copy(image_id, second_dir)
                    self._patch_parent_sector(
                        second_dir, image_id, child_offset, image_id
                    )
                    self.assert_compare_identical(
                        first, second,
                        f'{image_id} against the same chain over a parent '
                        f'altered at {child_offset}, which the child owns'
                    )


class TestDifferencingDdMatchesConvert(DifferencingTestBase):
    """`dd` and `convert` must refuse identically.

    This is the only thing in the tree recording that the two share an
    implementation. There is no `src/operations/dd`: `run_dd` in
    `src/vmm/src/main.rs` builds a convert execution and calls
    `execute_convert`, so `dd` inherits convert's guest binary and
    therefore convert's refusal. Nothing else -- no comment, no type,
    no test -- would catch the two diverging, which is exactly what
    would happen if someone gave `dd` its own read path and forgot the
    differencing check. Hence the assertion is on the messages being
    the same sentence rather than on each being separately correct.
    """

    def test_dd_and_convert_give_the_same_refusal(self):
        """Both refusals differ only in the leading operation name."""
        for image_id, _format_name in PARENTLESS_DIFFERENCING_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                with tempfile.TemporaryDirectory() as tmp:
                    convert_out = Path(tmp) / 'convert.raw'
                    _, convert_err, convert_rc = self.run_instar_convert(
                        source, convert_out, output_format='raw'
                    )
                    dd_out = Path(tmp) / 'dd.raw'
                    _, dd_err, dd_rc = self.run_instar_dd(
                        [f'if={source}', f'of={dd_out}']
                    )

                self.assertEqual(
                    convert_rc, dd_rc,
                    f'{image_id}: convert exited {convert_rc} but dd exited '
                    f'{dd_rc}; dd shares convert\'s guest binary and must '
                    f'refuse identically'
                )
                convert_reason = self._refusal_reason('convert', convert_err)
                dd_reason = self._refusal_reason('dd', dd_err)
                self.assertEqual(
                    convert_reason, dd_reason,
                    f'{image_id}: dd and convert gave different refusals. '
                    f'convert: {convert_err!r} dd: {dd_err!r}'
                )
                self.assertIn(
                    'differencing', convert_reason,
                    f'{image_id}: neither op refused for the expected reason; '
                    f'convert stderr={convert_err!r}'
                )

    def _refusal_reason(self, op, stderr):
        """The refusal sentence with every mention of the operation masked.

        The message names the operation more than once -- it leads
        with it and then says what that operation did -- so stripping
        only the leading `<op>: ` would leave two sentences that
        differ in the body and compare unequal for a reason that is
        not a divergence. Masking every occurrence keeps this an
        assertion about the reason the two gave rather than about
        their names.
        """
        marker = f'{op}: '
        index = stderr.find(marker)
        self.assertNotEqual(
            -1, index,
            f'expected a message beginning {marker!r} in {stderr!r}'
        )
        sentence = stderr[index + len(marker):].strip().rstrip('"')
        return sentence.replace(op, '<op>')


class TestDifferencingInfoReports(DifferencingTestBase):
    """`info` reports the parent; it does not refuse.

    `info` composes nothing, so it has no wrong answer to give, and
    refusing would remove the only way to inspect an image the rest of
    the tool declines to read -- which is precisely when a user needs
    it.
    """

    def test_info_human_reports_the_parent(self):
        """Human `info` exits 0 and names the backing file."""
        for image_id, parent_name in DIFFERENCING_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                stdout, stderr, rc = self.run_instar_info(source)
                self.assertEqual(
                    0, rc,
                    f'{image_id}: info must not refuse a differencing image; '
                    f'stderr={stderr!r}'
                )
                self.assertIn(
                    f'backing file: {parent_name}', stdout,
                    f'{image_id}: info must report the parent; stdout={stdout!r}'
                )
                self.assertNotIn(
                    'differencing', stdout + stderr,
                    f'{image_id}: info must report, not refuse; '
                    f'output={(stdout + stderr)!r}'
                )

    def test_info_json_reports_the_parent(self):
        """`info --output json` exits 0 and carries backing-filename."""
        for image_id, parent_name in DIFFERENCING_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                stdout, stderr, rc = self.run_instar_info(
                    source, output_format='json'
                )
                self.assertEqual(
                    0, rc,
                    f'{image_id}: info --output json must not refuse; '
                    f'stderr={stderr!r}'
                )
                parsed = json.loads(stdout)
                self.assertEqual(
                    parent_name, parsed.get('backing-filename'),
                    f'{image_id}: unexpected backing-filename in {stdout!r}'
                )
                self.assertIn(
                    'full-backing-filename', parsed,
                    f'{image_id}: expected a resolved parent path in {stdout!r}'
                )

    def test_info_reports_a_parentless_differencing_image(self):
        """A differencing image with no parent reference still reports.

        Both of these declare themselves differencing and name no
        parent: `vhd-differencing` is a dynamic VHD patched to disk
        type 4 with an all-zero parent name, and `vhdx-differencing` is
        a dynamic VHDX with the `HasParent` flag set and no parent
        locator item at all. The composing operations refuse both, and
        `info` must do the opposite -- exit 0 and identify the format
        -- rather than treating a missing parent reference as an error.

        Parameterised over the derived table rather than naming one
        fixture, because the two formats arrive at the same state by
        different routes and an `info` that handled only the VHD one
        would have passed a test written against VHD alone.
        """
        formats = {'VHD': 'vpc', 'VHDX': 'vhdx'}
        for image_id, format_name in PARENTLESS_DIFFERENCING_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                stdout, stderr, rc = self.run_instar_info(source)
                self.assertEqual(
                    0, rc,
                    f'info must not refuse {image_id}; stderr={stderr!r}'
                )
                self.assertIn(
                    f'file format: {formats[format_name]}', stdout,
                    f'{image_id}: stdout={stdout!r}'
                )

    def test_info_chain_walks_a_resolvable_vhd_or_vhdx_parent(self):
        """`info --chain` walks a resolvable VHD or VHDX parent.

        Host-side chain discovery used to stop at any VHD or VHDX parent,
        annotated but never opened. That gate is now a walk
        policy (`ChainUse`, `src/vmm/src/main.rs`): only `run_info`'s
        `--chain` branch passes `ChainUse::Report`, so it is the sole
        caller that resolves a differencing parent, while every composing
        operation still passes `ChainUse::Compose` and refuses identically
        -- see `TestDifferencingParentAbsent` for that half of the
        invariant. All three fixtures below name a parent that sits beside
        them, so the chain now has two entries, and `[1]` must be the
        parent resolved to an absolute path: a relative path there would
        mean the walk happened to find the file rather than resolving it
        against a known directory, which is not the guarantee this test
        exists to pin.
        """
        for image_id, parent_name in DIFFERENCING_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                stdout, stderr, rc = self.run_instar_info(source, chain=True)
                self.assertEqual(
                    0, rc,
                    f'{image_id}: info --chain must not error; stderr={stderr!r}'
                )
                self.assertIn(
                    'Chain: 2 image(s)', stdout,
                    f'{image_id}: expected a two-image chain now the parent '
                    f'is resolved; stdout={stdout!r}'
                )
                parent_lines = [
                    line for line in stdout.splitlines()
                    if line.startswith('  [1] ')
                ]
                self.assertEqual(
                    1, len(parent_lines),
                    f'{image_id}: expected exactly one [1] chain entry; '
                    f'stdout={stdout!r}'
                )
                match = re.match(r'^  \[1\] (\S+) ', parent_lines[0])
                self.assertIsNotNone(
                    match,
                    f'{image_id}: could not parse the [1] entry path from '
                    f'{parent_lines[0]!r}'
                )
                parent_path = Path(match.group(1))
                self.assertTrue(
                    parent_path.is_absolute(),
                    f'{image_id}: expected [1] to be an absolute path, got '
                    f'{parent_path}; stdout={stdout!r}'
                )
                self.assertEqual(
                    parent_name, parent_path.name,
                    f'{image_id}: expected [1] to resolve to {parent_name!r}, '
                    f'got {parent_path}'
                )
