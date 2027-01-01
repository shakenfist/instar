"""libvhdi as an independent reader of differencing chains and of children instar wrote.

* `TestDifferencingLibvhdiOracle` -- the only place an independent
  parser reads a differencing child instar wrote and is asked whether
  it names the intended parent.
* `TestDifferencingOracleComposes` -- the same parser reading composed
  content rather than structure: three readers compose each real
  chain and agree, with one pinned exception where libvhdi's sector
  bitmap decoder is known to be wrong.
* `TestDifferencingCreatedChildComposes` -- the write-then-read loop
  over instar's own output: a child `create -b` wrote composes to
  exactly its parent's content, read back by instar and by libvhdi,
  with a second pinned exception where libvhdi ignores a chunk whose
  sector bitmap is absent.
"""

import re
import subprocess
import tempfile
from pathlib import Path

from helpers.differencing import (CHAIN_FIXTURE_ANCESTORS, CHAIN_PROBE_SECTORS, COMPOSED_CHAIN_FIXTURES,
                                  GRANDCHILD_CHAIN_FIXTURES, GRANDCHILD_PROBE_SECTORS, IMAGE_VIRTUAL_SIZE,
                                  DifferencingTestBase)


class TestDifferencingLibvhdiOracle(DifferencingTestBase):
    """An independent parser agrees a child instar wrote names its parent.

    Everything else in this suite and in `test_create.py` checks
    instar's differencing output with instar's own reader, or with
    hand-rolled struct reads written from the same understanding of the
    specification that produced the bytes. That is a closed loop: a
    field written into the wrong offset, or under the wrong key, is
    read back from the wrong offset and agrees with itself.

    libvhdi is the external oracle picked for exactly this, because
    qemu-img cannot serve: qemu-img reads a
    differencing child as though the parent were absent, so it has no
    opinion about which parent the child names. `vhdiinfo` does, and it
    resolves a VHD parent through the *parent unicode name* field and a
    VHDX parent through the parent identity, which are the two things
    the emitter has to get right.

    Scope, deliberately narrow: **structure only**. Nothing here reads
    composed image content -- whether instar assembles a chain the way
    libvhdi does is `TestDifferencingOracleComposes`'s question, asked
    with the same parser over the same chains. The split falls on a
    real seam: the fields below never reach libvhdi's VHD
    sector-bitmap decoder, which is where the known oracle defect
    (defect A, see tests/manifest.json on `vhd-diff-child-mixed.vhd`)
    lives, so a defect that forces an exception there cannot reach an
    assertion here.

    Not used here: the `vhd-diff-locator-overlong.vhd` fixture, whose
    parent unicode name fills all 512 bytes with no NUL terminator.
    `vhdiinfo` over-reads two bytes past the field into the locator
    table and reports a 257th character (libvhdi defect C, recorded
    against that fixture in tests/manifest.json). That is an oracle
    defect, so the fixture is not a valid input for an oracle
    cross-check -- an assertion built on it would be asserting
    libvhdi's bug. It is exercised in `test_malformed.py`, where the
    reader under test is instar's.

    The parents are third-party fixtures rather than images instar
    wrote. Every image instar writes today carries the same constant
    identity (#566), so a child instar wrote against a parent instar
    wrote would satisfy an identity check by comparing zeros to zeros
    and would keep passing with the plumbing ripped out. The parent's
    expected identity is read back out of `vhdiinfo` on the parent
    rather than hardcoded, so these tests pin the emitter's behaviour
    and not the fixture's bytes.
    """

    # Field labels exactly as `vhdiinfo 20240509` prints them -- the
    # Debian 13 build (libvhdi-utils 20240509-2+b1) that
    # src/.devcontainer/Dockerfile installs, and so the build CI runs.
    # Measured, not remembered; the raw output is in the commit that
    # added this class.
    DISK_TYPE = 'Disk type'
    IDENTIFIER = 'Identifier'
    PARENT_IDENTIFIER = 'Parent identifier'
    PARENT_FILENAME = 'Parent filename'

    # The value `Disk type` takes for a differencing image of either
    # format. libvhdi calls it "Differential"; SPEC(VHD) calls the same
    # thing a differencing disk.
    DIFFERENTIAL = 'Differential'

    # `vhdiinfo` prints one field per line as a tab-indented label, a
    # colon, and the value. Lines at column zero are the version banner
    # and the "Virtual Hard Disk image information:" heading, which
    # carry no value and must not be parsed as fields.
    FIELD_RE = re.compile(r'^\s+(\S.*?)\s*:\s*(.*)$')

    def _vhdiinfo(self, path: Path, required=()) -> dict:
        """Parse `vhdiinfo PATH` into a {label: value} mapping.

        *required* names labels the caller is about to assert on. They
        are checked here rather than at the call site because
        `fields.get(MISSING)` is `None`, and `None` compares equal to
        `None`: a libvhdi release that renamed `Parent identifier`
        would turn both identity assertions into a comparison of two
        absent values and keep passing. An oracle whose whole claim is
        that it is not a closed loop cannot afford to go vacuous
        quietly.
        """
        r = subprocess.run(
            ['vhdiinfo', str(path)], capture_output=True, text=True, timeout=60
        )
        self.assertEqual(
            0, r.returncode,
            f'vhdiinfo failed on {path}: stdout={r.stdout!r} stderr={r.stderr!r}'
        )
        fields = {}
        for line in r.stdout.splitlines():
            match = self.FIELD_RE.match(line)
            if not match:
                continue
            label, value = match.group(1), match.group(2)
            # Plain assignment would let a repeated label overwrite an
            # earlier one with no signal, so a second section or a new
            # field under an indented sub-heading would quietly change
            # what every assertion below reads. The vacuous-parse guard
            # underneath is the same concern approached from the other
            # end: there, nothing was understood; here, two things were
            # and the parser cannot say which one counts.
            self.assertNotIn(
                label, fields,
                f'vhdiinfo printed {label!r} more than once for {path}, so '
                f'the parser cannot tell which value to assert on: {r.stdout!r}'
            )
            fields[label] = value
        # A parse that silently produced nothing would make every
        # assertion below vacuous, so prove the output was understood
        # before trusting any of it.
        for label in (self.DISK_TYPE, *required):
            self.assertIn(
                label, fields,
                f'vhdiinfo did not report {label!r} for {path}, so an '
                f'assertion on it would compare None with None: {r.stdout!r}'
            )
        return fields

    # libvhdi 20240509 prints GUIDs bare, lowercase and hyphenated.
    # A release that rendered them braced or uppercase would silently
    # disable the placeholder guard below, because an assertNotEqual
    # against a literal it can never match always passes -- so the
    # shape is asserted rather than assumed, and the comparison is
    # made on a normalised form.
    GUID_RE = re.compile(
        r'^\{?[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}?$')

    def _guid(self, value, label: str) -> str:
        """Normalise a GUID `vhdiinfo` printed, asserting it is one."""
        self.assertIsNotNone(
            value, f'vhdiinfo reported no {label}, so there is nothing to compare')
        self.assertRegex(
            value, self.GUID_RE,
            f'vhdiinfo rendered {label} as {value!r}, which is not a GUID this '
            f'test knows how to compare; the zero-identity guard would not fire'
        )
        return value.strip('{}').lower()

    def test_libvhdi_reads_a_vhd_child_as_naming_its_parent(self):
        """`vhdiinfo` on a VHD child reports the parent instar was given.

        Two path shapes, because the distinction between them is what
        the create-side wiring got wrong once, and what round 4 of
        #581's review found.
        The `Parent filename` libvhdi reports comes from the dynamic
        header's *parent unicode name*, which keeps the path **as
        typed** -- it is emphatically not the `.\\`-prefixed, backslash
        separated rendering that goes into the parent locator table.
        A bare name cannot tell those two apart (`parent.vhd` renders
        to `.\\parent.vhd`, which merely gains a prefix); a name inside
        a subdirectory can, because `sub/parent.vhd` renders to
        `.\\sub\\parent.vhd` and the separator changes too.

        The third shape is absolute, which takes the other branch of
        the rendering entirely: an absolute path keeps its POSIX bytes
        and never gains the `.\\` prefix. `test_create.py` covers that
        shape today with a whole-file substring search and an `instar
        info` round-trip -- but the round-trip is instar reading what
        instar wrote, which is the assertion strength this oracle
        exists to improve on.

        libvhdi never parses the VHD locator table at all, so nothing
        here asserts anything about it. The locator's own structure is
        pinned by `src/crates/create/tests/round_trip.rs`.
        """
        self._require_vhdiinfo()
        for shape in ('bare', 'subdirectory', 'absolute'):
            subdirectory = 'sub' if shape == 'subdirectory' else None
            with self.subTest(parent_path=shape):
                with tempfile.TemporaryDirectory() as td:
                    parent, typed = self._stage_parent(
                        'vhd-diff-parent', td, subdirectory)
                    if shape == 'absolute':
                        # What -b is given, and so what the parent
                        # unicode name must hold verbatim. FIELD_RE
                        # splits on the first colon, which a POSIX
                        # absolute path does not contain, so the value
                        # comes back whole.
                        typed = str(parent)

                    # Derived from the parent, never hardcoded: a
                    # constant here would pin the fixture rather than
                    # the emitter, and would go stale the day the
                    # fixture is regenerated.
                    parent_fields = self._vhdiinfo(
                        parent, required=(self.IDENTIFIER,))
                    want_identity = self._guid(
                        parent_fields.get(self.IDENTIFIER), self.IDENTIFIER)
                    self.assertNotEqual(
                        self.ZERO_GUID, want_identity,
                        'the parent fixture has a zero identifier, so this '
                        'test cannot tell a real identity from the '
                        'placeholder instar writes for #566'
                    )

                    child = self._create_child(td, 'vpc', typed, 'child.vhd')
                    fields = self._vhdiinfo(
                        child,
                        required=(self.PARENT_IDENTIFIER, self.PARENT_FILENAME))

                    self.assertEqual(
                        self.DIFFERENTIAL, fields.get(self.DISK_TYPE),
                        f'libvhdi does not read the child as differencing: '
                        f'{fields!r}'
                    )
                    self.assertEqual(
                        want_identity,
                        self._guid(fields.get(self.PARENT_IDENTIFIER),
                                   self.PARENT_IDENTIFIER),
                        f'libvhdi reads a parent identity that is not the '
                        f'parent\'s own: {fields!r}'
                    )
                    self.assertEqual(
                        typed, fields.get(self.PARENT_FILENAME),
                        f'libvhdi reads a parent filename that is not the '
                        f'path -b was given ({typed!r}): {fields!r}'
                    )

    def test_libvhdi_reads_a_vhdx_child_as_naming_its_parent(self):
        """`vhdiinfo` on a VHDX child reports the parent's linkage GUID.

        This is the assertion that replaces a much weaker one.
        `test_create.py:test_create_vhd_and_vhdx_differencing_round_trip`
        proves the VHDX linkage with a whole-file substring search for
        the GUID's UTF-16 bytes, which would pass with the GUID written
        under the wrong key, in a stray second locator item, or
        anywhere else in the file at all. A parser that has to locate
        the metadata region, find the parent locator item and read the
        entry cannot be satisfied that way. That test is left alone;
        this one is independent coverage beside it, not a rewrite of
        it.

        What libvhdi calls a VHDX's `Identifier` is the **active**
        header's `DataWriteGuid` -- the two headers carry different
        GUIDs and the one with the higher sequence number wins -- and
        the child's `Parent identifier` is its `parent_linkage`. Asking
        the oracle for the parent's own `Identifier` rather than
        reading the parent's header bytes here means this test does not
        contain a second implementation of "which header is active" to
        disagree with the first.

        Only one path shape, unlike the VHD arm above: `vhdiinfo`
        prints **no** `Parent filename` line for a VHDX, with or
        without `-v` -- measured against 20240509, which has no such
        field for this format. So there is no oracle-visible path to
        vary, and an assertion written against that line would be an
        assertion against a line that does not exist. The VHDX parent
        locator's path key is pinned structurally instead, by
        `src/crates/create/tests/round_trip.rs:vhdx_differencing_path_key_follows_the_path`.
        """
        self._require_vhdiinfo()
        with tempfile.TemporaryDirectory() as td:
            parent, typed = self._stage_parent('vhdx-diff-parent', td)

            parent_fields = self._vhdiinfo(
                parent, required=(self.IDENTIFIER,))
            want_identity = self._guid(
                parent_fields.get(self.IDENTIFIER), self.IDENTIFIER)
            self.assertNotEqual(
                self.ZERO_GUID, want_identity,
                'the parent fixture has a zero DataWriteGuid, so this test '
                'cannot tell a real identity from the placeholder instar '
                'writes for #566'
            )

            child = self._create_child(td, 'vhdx', typed, 'child.vhdx')
            fields = self._vhdiinfo(
                child, required=(self.PARENT_IDENTIFIER,))

            # The File Parameters `HasParent` bit, seen from outside.
            # Nothing else in the Python suite asserts it: the round
            # trip test's VHDX arm never checks it, where its VHD arm
            # does assert disk_type == 4.
            self.assertEqual(
                self.DIFFERENTIAL, fields.get(self.DISK_TYPE),
                f'libvhdi does not read the child as differencing: {fields!r}'
            )
            self.assertEqual(
                want_identity,
                self._guid(fields.get(self.PARENT_IDENTIFIER),
                           self.PARENT_IDENTIFIER),
                f'libvhdi reads a parent linkage that is not the parent\'s '
                f'active-header DataWriteGuid: {fields!r}'
            )


class TestDifferencingOracleComposes(DifferencingTestBase):
    """Three readers compose each real chain, and they agree.

    `TestDifferencingLibvhdiOracle` asks libvhdi a question about
    *structure*: does a child instar wrote name the parent it was
    told to name. This class asks the other half, and the one that
    could not be asked until instar could compose a chain at all:
    given a child and its parent, do independent readers produce the
    same bytes?

    Three of them, and the third is the point. The recorded
    `*-composed.raw` goldens and `instar convert -O raw` are compared
    throughout `test_composition.py`, and both are checked here too so
    that a disagreement can be attributed rather than merely noticed.
    What is new is libvhdi reading the same two files through
    `set_parent`, which shares no code and no author with either: a
    sector whose ownership the goldens and instar both got wrong the
    same way -- the generator and the reader built from one reading of
    the specification -- would pass every other test in this package and
    fail here.

    libvhdi cannot compose by accident. A differencing child opened
    without a parent fails every read rather than serving the child's
    own blocks or zeros for the sectors it does not own, and
    `set_parent` checks the parent's recorded identity against the
    child's before accepting it. So an oracle that had quietly stopped
    composing would raise, not agree; the test below asserts the first
    of those directly rather than leaving it as a claim.

    The two chains that are three differencing images deep are here as
    well, which is the question only a third level can ask: does
    `set_parent` chain, or does it only stack one image on another?
    Measured, it chains, to either depth and in either order -- and it
    still refuses a level that is missing, so the depth-three
    comparison cannot pass without libvhdi having descended twice.
    Both chains agree with their golden and with instar on every one
    of 16777216 bytes, so neither adds an exception to the table
    below; what they add is a reading of the same bytes by an
    implementation that shares nothing with the generator or the
    reader.

    **The one pinned exception.** libvhdi decodes a VHD per-block
    sector bitmap with an unmasked shift, so once a higher bit in a
    bitmap byte is set, every later sector that byte covers reads as
    present in the child (defect A, recorded against
    `vhd-diff-child-mixed.vhd` in tests/manifest.json).
    `vhd-diff-child-mixed` is the fixture built to put parent-owned
    and child-owned sectors in one bitmap byte, and sector 2 is where
    that lands: libvhdi reads it out of the child's block, which was
    never written there, so it returns **zeros** -- not the child's
    data, which is what a reader of the defect would expect to find.
    `vhd-diff-child-aligned` is the fixture built to keep ownership
    out of shared bitmap bytes, and libvhdi agrees with it on all
    16777216 bytes. That contrast is the control: the fault is
    libvhdi's decoder and not this harness, nor the generator, nor
    instar.

    The exception is asserted positively, in both directions. That
    sector must differ, and the oracle's bytes there must be exactly
    512 zeros, while the golden and instar must both hold the
    parent's pattern. Allowing the sector to agree would be the easy
    shape and the wrong one: it would make this class insensitive to
    the defect widening, and it would keep quiet on the day the defect
    is fixed upstream, when the right outcome is a red test and one
    table entry deleted with a clear conscience.
    """

    #: Where libvhdi's composition is known to be wrong, as fixture id
    #: to sector index. Every other chain must agree exactly, and a
    #: chain listed here must disagree at exactly the sector named --
    #: both are asserted, so this table cannot drift into permission
    #: for an unrelated difference.
    ORACLE_DEFECT_SECTORS = {
        'vhd-diff-child-mixed': 2,
    }

    def _oracle_composition(self, image_id: str) -> bytes:
        """Compose one real chain with libvhdi; return every byte.

        The child and its ancestors are read where they sit, not
        copied. Each `set_parent` is given its image explicitly, so
        nothing here depends on libvhdi resolving the paths the chain
        records -- the resolution behaviour is the other oracle class's
        subject, and keeping it out of this one means a locator defect
        cannot be mistaken for a composition defect.
        """
        child = self.differencing_image(image_id)
        ancestors = [
            self.differencing_image(Path(name).stem)
            for name in CHAIN_FIXTURE_ANCESTORS[image_id]
        ]
        return self.compose_with_pyvhdi(child, *ancestors)

    def _assert_three_readers_agree(self, image_id: str, golden_id: str) -> None:
        """Compare golden, instar and libvhdi over one chain."""
        golden = self.composed_golden(golden_id).read_bytes()
        oracle = self._oracle_composition(image_id)

        # The length comes from what libvhdi reports as the media size,
        # compared with the recorded composition rather than with a
        # constant. A chain regenerated at another virtual size stays
        # testable; a chain whose two readers disagree about how big it
        # is fails here rather than in a short comparison further down.
        self.assertEqual(
            len(golden), len(oracle),
            f'{image_id}: libvhdi reports a media size of {len(oracle)} '
            f'bytes where the recorded composition is {len(golden)}'
        )

        source = self.differencing_image(image_id)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'composed.raw'
            stdout, stderr, rc = self.run_instar_convert(
                source, out, output_format='raw'
            )
            self.assertEqual(
                0, rc,
                f'{image_id}: convert must compose a chain whose parent is '
                f'beside it; stdout={stdout[:400]!r} stderr={stderr[:400]!r}'
            )
            self.assertTrue(
                out.exists(),
                f'{image_id}: convert exited 0 and wrote nothing'
            )
            produced = out.read_bytes()

        self.assertEqual(
            [], self._differing_sectors(produced, golden, image_id),
            f'{image_id}: instar disagrees with the recorded composition, so '
            f'the oracle comparison below would be measuring two faults at '
            f'once'
        )

        defect_sector = self.ORACLE_DEFECT_SECTORS.get(image_id)
        expected = [] if defect_sector is None else [defect_sector]
        for label, other in (('the recorded composition', golden),
                             ('instar', produced)):
            self.assertEqual(
                expected,
                self._differing_sectors(oracle, other, image_id),
                f'{image_id}: libvhdi and {label} differ at a set of sectors '
                f'that is not the known one. An empty result where a sector '
                f'was expected means libvhdi now composes this chain '
                f'correctly and the exception should be deleted; anything '
                f'else is a real disagreement between two independent '
                f'readers.'
            )

        if defect_sector is None:
            return

        # The shape of the exception, not merely its position. libvhdi
        # reads this sector out of the child's block, which the
        # generator never wrote, so what comes back is zeros rather
        # than the child's data for some other sector.
        self.assertEqual(
            bytes(self.SECTOR_SIZE), self._sector(oracle, defect_sector),
            f'{image_id}: libvhdi mis-composes sector {defect_sector} as '
            f'expected, but with something other than zeros, so its decoder '
            f'is now wrong in a way this exception does not describe'
        )
        pattern = f'PARENT-sector-{defect_sector:06d}'.encode()
        for label, data in (('the recorded composition', golden),
                            ('instar', produced)):
            self.assertTrue(
                self._sector(data, defect_sector).startswith(pattern),
                f'{image_id}: {label} does not hold {pattern!r} at sector '
                f'{defect_sector}, so this chain no longer leaves that '
                f'sector to its parent and the exception is pinned to the '
                f'wrong place'
            )

    def test_three_readers_compose_each_chain_identically(self):
        """Golden, instar and libvhdi agree on every real chain.

        One `convert` per chain, and one libvhdi composition per
        chain, compared whole. The oracle read is 16 MiB in a single
        call and costs under a tenth of a second, so nothing here
        trades coverage for time.

        The three-deep chains are driven by the same helper as the
        two-deep ones. Nothing in it is depth-aware: the ancestors come
        from one table and the comparison is the same, which is what
        makes "libvhdi agrees at depth three as well" a result rather
        than a separately-written assertion.
        """
        for image_id, golden_id, _format_name in (COMPOSED_CHAIN_FIXTURES
                                                  + GRANDCHILD_CHAIN_FIXTURES):
            with self.subTest(image=image_id):
                self._assert_three_readers_agree(image_id, golden_id)

    def test_the_oracle_cannot_compose_without_being_given_a_parent(self):
        """A differencing child libvhdi opens alone fails every read.

        The guard that keeps the comparison above from going vacuous.
        If `set_parent` were ignored -- a renamed method, a binding
        that took its argument by value, an upstream change of
        semantics -- libvhdi would have to serve something for the
        sectors the child leaves to its parent, and if that something
        were zeros then a composition of a chain whose parent-owned
        sectors happened to be zero would still match.

        It is not: libvhdi refuses the read outright, at the
        parent-owned probe sector of each chain. That is also the
        contrast worth recording, because serving zeros in place of an
        absent parent is exactly the shape instar shipped in issue
        #547.
        """
        pyvhdi = self._require_pyvhdi()
        for image_id, _golden_id, _format_name in COMPOSED_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                parent_owned, _child_owned = CHAIN_PROBE_SECTORS[image_id]
                child = self.differencing_image(image_id)
                handle = pyvhdi.file()
                handle.open(str(child), 'r')
                try:
                    with self.assertRaises(
                        OSError,
                        msg=f'{image_id}: libvhdi served a parent-owned '
                            f'sector from a child with no parent set, so a '
                            f'composition it reports cannot be trusted to '
                            f'have involved the parent at all'
                    ):
                        handle.read_buffer_at_offset(
                            self.SECTOR_SIZE,
                            parent_owned * self.SECTOR_SIZE
                        )
                finally:
                    handle.close()

    def test_the_oracle_refuses_a_three_deep_chain_given_only_in_part(self):
        """A grandchild stacked on its nearest ancestor and no further.

        The guard the depth-three half of the comparison above needs.
        `set_parent` chains, so a harness that attached the middle
        image and forgot the base disk would leave libvhdi reading a
        two-image chain, and if that served zeros where the base disk
        holds data the comparison would be measuring instar against a
        shorter chain than the one instar read.

        It serves nothing. With the middle image attached and the base
        disk left off, a read of a base-owned sector fails outright,
        while a sector the grandchild owns itself still reads -- so the
        refusal is specific to the sectors that need the missing level
        rather than a handle that has stopped working. With nothing
        attached at all, even the grandchild's own sector is refused,
        which is the two-image property restated one level up.
        """
        pyvhdi = self._require_pyvhdi()
        for image_id, _golden_id, _format_name in GRANDCHILD_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                probes = GRANDCHILD_PROBE_SECTORS[image_id]
                base_owned = next(sector for sector, owner in probes
                                  if owner == 'PARENT')
                own = next(sector for sector, owner in probes
                           if owner == 'GRAND')
                nearest = Path(CHAIN_FIXTURE_ANCESTORS[image_id][0]).stem

                handles = [pyvhdi.file()]
                handles[0].open(str(self.differencing_image(image_id)), 'r')
                try:
                    with self.assertRaises(
                        OSError,
                        msg=f'{image_id}: libvhdi served sector {own} from a '
                            f'differencing image with no ancestor attached '
                            f'at all'
                    ):
                        handles[0].read_buffer_at_offset(
                            self.SECTOR_SIZE, own * self.SECTOR_SIZE
                        )

                    middle = pyvhdi.file()
                    handles.append(middle)
                    middle.open(str(self.differencing_image(nearest)), 'r')
                    handles[0].set_parent(middle)

                    with self.assertRaises(
                        OSError,
                        msg=f'{image_id}: libvhdi served the base-owned '
                            f'sector {base_owned} from a chain missing its '
                            f'base disk, so a composition it reports cannot '
                            f'be trusted to have descended twice'
                    ):
                        handles[0].read_buffer_at_offset(
                            self.SECTOR_SIZE, base_owned * self.SECTOR_SIZE
                        )

                    pattern = f'GRAND-sector-{own:06d}'.encode()
                    self.assertTrue(
                        handles[0].read_buffer_at_offset(
                            self.SECTOR_SIZE, own * self.SECTOR_SIZE
                        ).startswith(pattern),
                        f'{image_id}: libvhdi does not read {pattern!r} from '
                        f'the grandchild\'s own block with one ancestor '
                        f'attached, so the refusal above says nothing about '
                        f'the missing level'
                    )
                finally:
                    for handle in reversed(handles):
                        handle.close()


class TestDifferencingCreatedChildComposes(DifferencingTestBase):
    """A child `create -b` wrote reads back as its parent's content.

    The write-then-read loop over instar's own differencing output,
    which nothing else in the tree closes. `test_create.py` asserts
    what a created child *records* about its parent -- the identity
    fields, the backing filename, the disk type -- and never reads a
    byte through it, while every composition this package checks is of a
    chain `scripts/create-vhd-testdata.sh` wrote. So a child instar's
    own emitters produced had never been handed to a reader at all,
    which is the one case here where a disagreement indicts the
    writer rather than the reader.

    The expectation needs no new fixture and no golden. A freshly
    created child allocates nothing -- every VHD BAT entry is
    `0xffffffff`, and every VHDX BAT entry is zero, payload and
    sector bitmap alike -- so the child owns no sector and the chain
    composes to exactly its parent's own content. `convert -O raw` of
    the parent alone is therefore the expectation, and it is produced
    by the same reader rather than recorded, which is why libvhdi
    reading the same two files is what makes this a cross-check and
    not a tautology. The parent's composition is asserted to hold
    something other than zeros first: two readers agreeing on 16 MiB
    of nothing would agree whatever either of them did.

    The parents are the third-party fixtures, for the reason
    `TestDifferencingLibvhdiOracle` gives: every image instar writes
    carries the same constant identity (#566), so a child instar
    wrote against a parent instar wrote would satisfy libvhdi's
    identity check by comparing zeros to zeros. The identity is
    asserted non-zero before the acceptance is read as meaning
    anything.

    **libvhdi reads the padded differencing BAT.** A differencing
    VHDX reserves its BAT in whole chunk groups of `chunk_ratio + 1`
    entries where an image with no parent stops at the last entry its
    virtual disk needs (issue #623), so instar's differencing BAT is
    longer than any third-party reader has been shown one. Measured
    rather than assumed, and it is read without complaint: libvhdi
    accepts the child, reports the parent's 16 MiB media size, and
    returns every byte of it. The same holds at each block size it has
    been measured at -- 32 MiB, instar's default for every size when
    first measured, `block_size=1M`, which puts the padding in a
    different place, and the 8 MiB qemu-img default instar now gives an
    image this small -- and the compositions come back byte-identical.

    **Defect D: libvhdi ignores `SB_BLOCK_NOT_PRESENT`.** What it
    does not read correctly is the *absence* of a sector bitmap. A
    chunk whose sector-bitmap BAT entry is not present is legal while
    no payload block in that chunk is partially present, and it is
    the only thing a child with nothing written in it can say.
    libvhdi composes such a chunk as though the bitmap lay at file
    offset zero: it takes the child's own file identifier as a
    megabyte of bitmap, so every sector whose bit happens to be set
    in `vhdxfile` and the UTF-16 creator string after it reads as
    owned by the child, and is then served out of the child's file at
    the same offset as the virtual sector. 56 of this child's 32768
    sectors are claimed that way. Two of them show: virtual sector 5,
    where the parent holds its pattern and the child's file holds
    zeros, and virtual sector 128, where the child's file holds its
    own VHDX header and the parent holds zeros. The rest are zeros on
    both sides and invisible, which is why this is asserted against
    the whole predicted composition rather than against the two
    sectors that happen to differ today.

    The control that makes it libvhdi's defect and not instar's:
    appending a megabyte of zeros to the child and pointing the
    chunk's sector-bitmap entry at it with `SB_BLOCK_PRESENT` -- the
    only change, and a bitmap of zeros says exactly what an absent
    one says -- makes libvhdi compose the chain to the parent's
    content exactly. Neither the BAT padding nor the block size nor
    the parent is involved; the ignored state is.

    instar never makes the same mistake, by two separate guards, and
    it is worth being exact about which one does the work here.
    `sector_bitmap_lookup` fails any entry whose state is not
    `SB_BLOCK_PRESENT` rather than dereferencing it, which is
    precisely the step libvhdi takes and instar does not; and
    separately it refuses a *present* entry naming offset zero,
    because a zeroed or truncated entry whose state bits happen to
    read as present can only name offset zero, and the file
    identifier there is not a sector bitmap (issue #547). The second
    guard is the one that was written against a crafted image before
    anything was known to produce one, and it is not the one that
    saves instar on this child: a child that allocates nothing has
    every payload block not present, so the composing reader descends
    to the parent and never asks about a bitmap at all.

    Not asserted, and worth knowing before someone goes looking for
    it: `get_parent_filename()` returns `None` for this VHDX child.
    instar writes a single parent-locator key, `relative_path` for
    the relative path `-b` was given, and libvhdi looks that key up
    with the wrong length and never matches it (defect B). Path
    resolution is the other oracle class's subject, `set_parent` is
    handed the parent explicitly here, and pinning a second upstream
    defect in a test about composed content would make this class
    fail for a reason that is not its own.
    """

    #: The `create -f` formats whose freshly created child libvhdi
    #: mis-composes, with the shape of the error asserted positively
    #: below so that an upstream fix turns this class red rather than
    #: quiet. VHD is absent deliberately: a created VHD child
    #: allocates no block at all, so libvhdi never reaches a sector
    #: bitmap for it and composes the chain exactly.
    ORACLE_ABSENT_BITMAP_FORMATS = ('vhdx',)

    #: Each case as (`create -f` format, parent fixture id, child
    #: basename). The parent is staged beside the child and named to
    #: `-b` relatively, which is both how a user writes it and what
    #: keeps the recorded parent path short.
    CREATED_CHILD_CASES = (
        ('vpc', 'vhd-diff-parent', 'child.vhd'),
        ('vhdx', 'vhdx-diff-parent', 'child.vhdx'),
    )

    #: libvhdi's numeric disk type for a differencing image of either
    #: format; `vhdiinfo` prints the same value as `Differential`.
    DIFFERENTIAL_DISK_TYPE = 4

    def _create_chain(self, workdir, fmt: str, parent_id: str, child_name: str):
        """Stage a third-party parent and create a child against it.

        Returns (child, parent) as paths inside *workdir*.
        """
        parent, typed = self._stage_parent(parent_id, workdir)
        child = self._create_child(workdir, fmt, typed, child_name)
        return child, parent

    def _instar_composition(self, source: Path, outdir, label: str) -> bytes:
        """`convert -O raw` of one image; return every byte of it.

        The output goes somewhere other than the directory holding the
        chain. A raw file written beside the child is harmless to the
        walk today, and it is one fewer thing for a future reader of a
        failure to have to rule out.
        """
        out = Path(outdir) / f'{label}.raw'
        stdout, stderr, rc = self.run_instar_convert(
            source, out, output_format='raw'
        )
        self.assertEqual(
            0, rc,
            f'{label}: convert of {source.name} failed; '
            f'stdout={stdout[:400]!r} stderr={stderr[:400]!r}'
        )
        self.assertTrue(
            out.exists(), f'{label}: convert exited 0 and wrote nothing'
        )
        return out.read_bytes()

    def _composition_libvhdi_reads_without_a_bitmap(
        self, child: Path, parent_composition: bytes
    ) -> bytes:
        """Defect D's composition, written out rather than described.

        The class docstring says what libvhdi does with a chunk whose
        sector-bitmap entry is not present; this produces the bytes
        that follow from it, so the assertion can be an equality over
        the whole 16 MiB rather than a list of the sectors that
        happen to be visibly wrong in this chain. A defect that
        widened, narrowed or moved would stop matching.

        The bitmap is the child's file from offset zero, one bit per
        sector, least significant bit first; a sector whose bit is
        set comes from the child's file at the virtual sector's own
        offset, and every other sector from the parent.
        """
        child_bytes = child.read_bytes()
        sectors = len(parent_composition) // self.SECTOR_SIZE
        self.assertGreater(
            len(child_bytes), sectors // 8,
            f'{child.name} is too short to hold the bitmap bits this model '
            f'reads out of it, so the model does not describe this child'
        )
        composed = bytearray()
        for sector in range(sectors):
            if child_bytes[sector // 8] >> (sector % 8) & 1:
                end = (sector + 1) * self.SECTOR_SIZE
                self.assertLessEqual(
                    end, len(child_bytes),
                    f'{child.name}: the model claims sector {sector} for the '
                    f'child, which lies past the end of its file -- what '
                    f'libvhdi reads there has not been measured'
                )
                composed += self._sector(child_bytes, sector)
            else:
                composed += self._sector(parent_composition, sector)
        return bytes(composed)

    def test_three_readers_compose_a_created_child(self):
        """A created child, its parent alone, and libvhdi.

        One `create -b`, two `convert -O raw` runs and one libvhdi
        composition per format. The child owns nothing, so the first
        two must be identical; libvhdi must agree for VHD and must
        disagree in exactly defect D's shape for VHDX.
        """
        for fmt, parent_id, child_name in self.CREATED_CHILD_CASES:
            with self.subTest(format=fmt):
                with tempfile.TemporaryDirectory() as td:
                    child, parent = self._create_chain(
                        td, fmt, parent_id, child_name)
                    with tempfile.TemporaryDirectory() as outdir:
                        through_child = self._instar_composition(
                            child, outdir, f'{fmt}-child')
                        parent_only = self._instar_composition(
                            parent, outdir, f'{fmt}-parent')

                    self.assertEqual(
                        IMAGE_VIRTUAL_SIZE, len(parent_only),
                        f'{fmt}: the parent fixture no longer declares '
                        f'{IMAGE_VIRTUAL_SIZE} bytes, so every length '
                        f'compared below has moved'
                    )
                    # Two readers agreeing on 16 MiB of zeros would
                    # agree whatever either of them did with a parent.
                    self.assertTrue(
                        any(parent_only),
                        f'{fmt}: the parent composes to nothing but zeros, so '
                        f'the comparisons below cannot tell a composed chain '
                        f'from an ignored parent'
                    )
                    self.assertEqual(
                        [], self._differing_sectors(
                            through_child, parent_only, fmt),
                        f'{fmt}: instar reads its own freshly created child '
                        f'as something other than its parent, though the '
                        f'child allocates no block and owns no sector'
                    )

                    # Last, and deliberately: instar's own two answers
                    # are compared first so that a writer defect is
                    # named as one rather than surfacing as an
                    # exception out of the oracle, which would be two
                    # faults measured at once.
                    oracle = self.compose_with_pyvhdi(child, parent)

                    if fmt not in self.ORACLE_ABSENT_BITMAP_FORMATS:
                        self.assertEqual(
                            [], self._differing_sectors(
                                oracle, parent_only, fmt),
                            f'{fmt}: libvhdi composes a child instar created '
                            f'as something other than its parent'
                        )
                        continue

                    predicted = self._composition_libvhdi_reads_without_a_bitmap(
                        child, parent_only)
                    visible = self._differing_sectors(
                        predicted, parent_only, fmt)
                    self.assertNotEqual(
                        [], visible,
                        f'{fmt}: defect D predicts a composition identical to '
                        f'the parent for this child, so this case no longer '
                        f'demonstrates anything and the exception is pinned '
                        f'to the wrong chain. Before concluding that, check '
                        f'whether the header bytes this model reads as '
                        f'bitmap bits have changed: they are the file '
                        f'identifier and creator string instar writes, so a '
                        f'new creator string or a moved header field can '
                        f'leave only zero-valued sectors under the set bits '
                        f'and empty this list without the defect having '
                        f'moved at all'
                    )
                    self.assertEqual(
                        [], self._differing_sectors(oracle, predicted, fmt),
                        f'{fmt}: libvhdi composes this child in some way '
                        f'other than by reading a sector bitmap from file '
                        f'offset zero. An agreement with the parent means '
                        f'the defect is fixed upstream and this exception '
                        f'should be deleted; anything else is a '
                        f'disagreement between two readers that nobody has '
                        f'accounted for'
                    )
                    self.assertEqual(
                        visible, self._differing_sectors(
                            oracle, through_child, fmt),
                        f'{fmt}: libvhdi and instar differ at a set of '
                        f'sectors that is not the one defect D accounts for'
                    )

    def test_the_oracle_accepts_a_created_child_and_its_identity(self):
        """libvhdi takes instar's child, and the identity it recorded.

        The measurement the comparison above rests on, asserted on its
        own so that a refusal reads as a refusal rather than as an
        error raised somewhere inside a composition. libvhdi checks
        the parent handed to `set_parent` against the identity the
        child records -- a VHD parent's footer `uuid`, a VHDX
        parent's active-header `DataWriteGuid` -- and instar copies
        that identity out of the parent when it writes the child, so
        this is the emitter's identity work read back by something
        that did not write it.

        The parent's identity is asserted non-zero first. Every image
        instar writes carries the same constant identity (#566), so
        against a parent instar wrote this check would compare zeros
        with zeros and would keep passing with the identity plumbing
        removed.
        """
        pyvhdi = self._require_pyvhdi()
        for fmt, parent_id, child_name in self.CREATED_CHILD_CASES:
            with self.subTest(format=fmt):
                with tempfile.TemporaryDirectory() as td:
                    child, parent = self._create_chain(
                        td, fmt, parent_id, child_name)
                    child_file = pyvhdi.file()
                    child_file.open(str(child), 'r')
                    parent_file = pyvhdi.file()
                    parent_file.open(str(parent), 'r')
                    try:
                        self.assertEqual(
                            self.DIFFERENTIAL_DISK_TYPE,
                            child_file.get_disk_type(),
                            f'{fmt}: libvhdi does not read the created child '
                            f'as a differencing image at all'
                        )
                        identity = parent_file.get_identifier()
                        self.assertNotEqual(
                            self.ZERO_GUID, identity,
                            f'{fmt}: the parent fixture has a zero identity, '
                            f'so libvhdi accepting it proves nothing about '
                            f'what instar recorded'
                        )
                        self.assertEqual(
                            identity, child_file.get_parent_identifier(),
                            f'{fmt}: the identity instar recorded in the '
                            f'child is not the one libvhdi reads out of the '
                            f'parent'
                        )
                        try:
                            child_file.set_parent(parent_file)
                        except OSError as exc:
                            self.fail(
                                f'{fmt}: libvhdi refused the parent of a '
                                f'child instar created ({exc}), so it cannot '
                                f'be asked what the chain composes to'
                            )
                        self.assertEqual(
                            IMAGE_VIRTUAL_SIZE, child_file.get_media_size(),
                            f'{fmt}: libvhdi reads the composed chain as a '
                            f'different size from the parent `create -b` '
                            f'sized it against'
                        )
                    finally:
                        parent_file.close()
                        child_file.close()
