"""Differencing images that are not composed: the refusals, an absent parent, and the negative controls.

* `TestDifferencingRefusal` -- what each operation does with a
  differencing source it cannot compose.
* `TestDifferencingNonComposingRefusalPolicy` -- the compose/report
  boundary, asserted on its own terms: `map`, `measure` and `check` must
  each still refuse, each naming itself rather than instar generally,
  and `check` must refuse the same way with or without `--chain`.
* `TestDifferencingConvertLeavesNoOutput` -- issue #547's core.
* `TestDifferencingMapStillRefuses` -- regression guard on map's own,
  older refusal.
* `TestDifferencingParentAbsent` -- which operations depend on the
  parent file existing, and which are unchanged by it.
* `TestDifferencingNegativeControls` -- the plain dynamic parents of
  these chains must keep working, so the refusal is not over-broad.
* `TestDifferencingCreateRefusesAsBacking` -- `create -b` fails closed
  on a differencing base, which is what the removed `VhdxState::init`
  rejection used to do for VHDX.
"""

import shutil
import subprocess
import tempfile
from pathlib import Path

from helpers.differencing import (DIFFERENCING_CHAIN_FIXTURES, DIFFERENCING_FIXTURES, PARENTLESS_DIFFERENCING_FIXTURES,
                                  DifferencingTestBase)


# The plain dynamic base disks of the two real chains. These are NOT
# differencing and must keep working normally.
NEGATIVE_CONTROL_FIXTURES = ('vhd-diff-parent', 'vhdx-diff-parent')

# `map` refuses with its own, older text and its own error code. It
# predates composition for VHD; the VHDX arm was added alongside
# it, because removing `VhdxState::init`'s `has_parent` rejection would
# otherwise have let map emit a differencing VHDX's parent blocks as
# holes.
MAP_REFUSAL = (
    'map: source has a backing/parent reference; map reads an image '
    'on its own rather than composing a parent into it'
)
MAP_ERROR_CODE = 'map: guest reported error code 3'


class TestDifferencingRefusal(DifferencingTestBase):
    """What each operation does with a differencing source.

    One test per operation, each iterating the fixture table that
    applies to it so a failure names the fixture that broke. The
    operation names in the assertions are the names the user typed,
    which is what the host formatter is handed.

    The composing operations iterate
    `PARENTLESS_DIFFERENCING_FIXTURES` -- the differencing images with
    no parent reference for a walk to resolve, and so the only ones
    they still refuse. Their behaviour on the real chains is
    `TestDifferencingComposition`'s, and the two tables together cover
    `DIFFERENCING_FIXTURES` exactly, by construction rather than by
    hand.

    `check` and `measure` iterate the whole table, because they refuse
    every differencing source whatever its chain holds.
    """

    def test_convert_refuses_a_source_with_no_parent_to_compose(self):
        """`convert -O raw` refuses and writes nothing."""
        for image_id, format_name in PARENTLESS_DIFFERENCING_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                with tempfile.TemporaryDirectory() as tmp:
                    out = Path(tmp) / 'out.raw'
                    stdout, stderr, rc = self.run_instar_convert(
                        source, out, output_format='raw'
                    )
                    self.assert_refused(
                        'convert', format_name, stdout, stderr, rc, image_id
                    )
                    self.assertFalse(
                        out.exists(),
                        f'{image_id}: convert must leave no output file, '
                        f'found one of {out.stat().st_size if out.exists() else 0}'
                        f' bytes'
                    )

    def test_dd_refuses_a_source_with_no_parent_to_compose(self):
        """`dd` refuses and writes nothing."""
        for image_id, format_name in PARENTLESS_DIFFERENCING_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                with tempfile.TemporaryDirectory() as tmp:
                    out = Path(tmp) / 'out.raw'
                    stdout, stderr, rc = self.run_instar_dd(
                        [f'if={source}', f'of={out}']
                    )
                    self.assert_refused(
                        'dd', format_name, stdout, stderr, rc, image_id
                    )
                    self.assertFalse(
                        out.exists(),
                        f'{image_id}: dd must leave no output file'
                    )

    def test_compare_refuses_a_source_with_no_parent_to_compose(self):
        """`compare` refuses a differencing source it cannot compose."""
        for image_id, format_name in PARENTLESS_DIFFERENCING_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                stdout, stderr, rc = self.run_instar_compare(source, source)
                self.assert_refused(
                    'compare', format_name, stdout, stderr, rc, image_id
                )

    def test_bench_refuses_a_source_with_no_parent_to_compose(self):
        """`bench` refuses a differencing source it cannot compose."""
        for image_id, format_name in PARENTLESS_DIFFERENCING_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                stdout, stderr, rc = self.run_instar_bench('-c', '4', source)
                self.assert_refused(
                    'bench', format_name, stdout, stderr, rc, image_id
                )

    def test_check_refuses_every_differencing_source(self):
        """`check` refuses a differencing source with exit 1, not 2.

        Every fixture, including the two with their parents beside
        them: `check` validates chain members independently and
        composes nothing, so a complete chain makes no difference to
        it. Its message says so, which is what
        `composing=False` pins.

        Exit 2 is check's corruption code. A differencing source is
        not corrupt -- it is incomplete -- so it is reported as a
        refusal instead. `assert_refused` pins the 1.
        """
        for image_id, format_name in DIFFERENCING_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                stdout, stderr, rc = self.run_instar_check(source)
                self.assert_refused(
                    'check', format_name, stdout, stderr, rc, image_id,
                    composing=False
                )

    def test_measure_refuses_every_differencing_source(self):
        """`measure` refuses a differencing source.

        Every fixture, for the same reason as `check`: `measure` has
        no chain plumbing at all, so there is no chain for a parent to
        be missing from.
        """
        for image_id, format_name in DIFFERENCING_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                stdout, stderr, rc = self.run_instar_measure(source)
                self.assert_refused(
                    'measure', format_name, stdout, stderr, rc, image_id,
                    composing=False
                )

    def test_compare_does_not_compose_a_child_against_an_unrelated_image(self):
        """Issue #614: a second image is not a parent.

        `compare` packs two independent chains into one device array,
        so a differencing child at index 0 of a two-device array may
        have nothing behind it in its own chain. The rule the guest
        used to be tempted by -- "a parent follows if another device
        follows" -- would admit this and read every parent-owned
        sector out of `image2`, reporting a verdict on data that came
        from the wrong file. No single-chain test can fail that way,
        which is why this one exists.

        The source is the fixture with no parent reference, because it
        is the only differencing image whose chain the host walk
        genuinely leaves one device long: a child with a resolvable
        parent gets a two-device chain of its own and composes.
        """
        for image_id, format_name in PARENTLESS_DIFFERENCING_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                with tempfile.TemporaryDirectory() as tmp:
                    other = Path(tmp) / 'unrelated.raw'
                    other.write_bytes(b'\xa5' * (2 * 1024 * 1024))
                    stdout, stderr, rc = self.run_instar_compare(
                        source, other
                    )
                self.assert_refused(
                    'compare', format_name, stdout, stderr, rc,
                    f'{image_id} against an unrelated second image'
                )
                combined = stdout + stderr
                self.assertNotIn(
                    'Images are identical', combined,
                    f'{image_id}: compare reached a verdict against an '
                    f'unrelated image; output={combined!r}'
                )
                self.assertNotIn(
                    'Content mismatch', combined,
                    f'{image_id}: compare reached a verdict against an '
                    f'unrelated image; output={combined!r}'
                )

    def test_compare_self_is_refused_not_mismatch(self):
        """Issue #548: an image compared with itself must not "differ".

        Before the read-side refusal landed, a differencing source
        reached sector composition, read the parent's sectors as
        zeroes on both sides
        of the comparison for VHD and failed opaquely for VHDX. The
        VHDX case surfaced as "Content mismatch at offset 0!", which
        told the user nothing about the parent. That string must never
        come back, so its absence is asserted explicitly rather than
        merely implied by the refusal assertion above.
        """
        for image_id, format_name in PARENTLESS_DIFFERENCING_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                stdout, stderr, rc = self.run_instar_compare(source, source)
                self.assert_refused(
                    'compare', format_name, stdout, stderr, rc, image_id
                )
                combined = stdout + stderr
                self.assertNotIn(
                    'Content mismatch', combined,
                    f'{image_id}: issue #548 regression -- compare reported a '
                    f'content mismatch instead of refusing; output={combined!r}'
                )
                self.assertNotIn(
                    'Images are identical', combined,
                    f'{image_id}: compare must refuse, not claim a verdict; '
                    f'output={combined!r}'
                )


class TestDifferencingNonComposingRefusalPolicy(DifferencingTestBase):
    """The boundary this suite exists to hold: `map`, `measure` and `check`
    still refuse a differencing source, and their messages hold up both
    halves of the policy at once.

    `test_check_refuses_every_differencing_source` and
    `test_measure_refuses_every_differencing_source` above already pin the
    exact sentence `expected_non_composing_refusal` renders, so the tests
    here are not duplicating that: they name the two properties that
    sentence has to keep -- naming its own operation, and never reading as
    a claim about every operation -- independently of its exact wording.
    `map` keeps its own, separate sentence rather than the one
    `expected_non_composing_refusal` renders, and that sentence is pinned
    verbatim in `TestDifferencingMapStillRefuses` below. Its test here
    checks the same two properties rather than the wording, so a
    rewording of `map`'s sentence cannot quietly drop one of them.

    A reader told only "composition is not supported" has no way to tell
    whether that is true of the command they just typed or of every
    command in the tool. That is exactly the contradiction a user who has
    just run a successful `convert` would meet in a refused `map`, so every
    message here must name its own operation and must not use `instar`'s
    own name, or another operation's name, as though the limitation
    applied generally.
    """

    def test_check_and_measure_name_themselves_rather_than_instar(self):
        """`check` and `measure` each refuse by their own name, not instar's."""
        self.assertTrue(
            DIFFERENCING_FIXTURES, 'DIFFERENCING_FIXTURES must not be empty'
        )
        runners = {
            'check': self.run_instar_check,
            'measure': self.run_instar_measure,
        }
        for op, runner in runners.items():
            for image_id, format_name in DIFFERENCING_FIXTURES:
                with self.subTest(op=op, image=image_id):
                    source = self.differencing_image(image_id)
                    _stdout, stderr, rc = runner(source)
                    self.assertEqual(
                        1, rc,
                        f'{op}/{image_id}: expected exit 1, got {rc}; '
                        f'stderr={stderr!r}'
                    )
                    message = self.expected_non_composing_refusal(op, format_name)
                    self.assertIn(
                        message, stderr,
                        f'{op}/{image_id}: refusal message not found; '
                        f'stderr={stderr!r}'
                    )
                    self.assert_refusal_names_itself_not_instar(op, message)

    def test_check_refuses_identically_with_and_without_the_chain_flag(self):
        """`--chain` must not change what `check` decides.

        `check`'s own chain-discovery call states that it cannot compose a
        differencing parent, so passing `--chain` must not let the host
        resolve one it is never going to validate. Every chain fixture
        here has its real parent sitting beside it, which is the one case
        where chain discovery has something to resolve, so a gate that
        only behaved differently with `--chain` present would be invisible
        without this comparison.
        """
        self.assertTrue(
            DIFFERENCING_CHAIN_FIXTURES, 'DIFFERENCING_CHAIN_FIXTURES must not be empty'
        )
        for image_id, _parent_name in DIFFERENCING_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                plain = self.run_instar_check(source, chain=False)
                chained = self.run_instar_check(source, chain=True)
                self.assertEqual(
                    plain, chained,
                    f'{image_id}: check --chain disagreed with check without '
                    f'it; plain={plain!r} chained={chained!r}'
                )
                _stdout, stderr, rc = plain
                self.assertEqual(
                    1, rc,
                    f'{image_id}: expected exit 1, got {rc}; stderr={stderr!r}'
                )


class TestDifferencingConvertLeavesNoOutput(DifferencingTestBase):
    """Issue #547: `convert -O raw` produced a wrong file and exited 0.

    `TestDifferencingRefusal.test_convert_refuses` already checks the
    output file, but this states the defect on its own so the reason
    the check exists survives any later refactor of that loop. The
    output path is inside a fresh temporary directory, so "the file
    does not exist" cannot be satisfied by a leftover from an earlier
    test.
    """

    def test_convert_raw_writes_no_file(self):
        """No output file survives a refused convert, for any fixture."""
        for image_id, format_name in PARENTLESS_DIFFERENCING_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                with tempfile.TemporaryDirectory() as tmp:
                    out = Path(tmp) / 'issue-547.raw'
                    stdout, stderr, rc = self.run_instar_convert(
                        source, out, output_format='raw'
                    )
                    self.assertEqual(
                        1, rc,
                        f'{image_id}: convert exited {rc}, expected 1; '
                        f'stderr={stderr!r}'
                    )
                    self.assertEqual(
                        [], list(Path(tmp).iterdir()),
                        f'{image_id}: convert left files behind in its output '
                        f'directory: {[p.name for p in Path(tmp).iterdir()]}'
                    )
                    self.assertIn(
                        self.expected_refusal('convert', format_name), stderr
                    )

    def test_convert_to_qcow2_writes_no_file(self):
        """The refusal is not specific to a raw target.

        The defect was reported against `-O raw`, but the refusal
        lives at the source-reading entry point, so a qcow2 target
        must be refused identically. If this ever diverges from the
        raw case, the refusal has been attached to the writer rather
        than the reader.
        """
        for image_id, format_name in PARENTLESS_DIFFERENCING_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                with tempfile.TemporaryDirectory() as tmp:
                    out = Path(tmp) / 'out.qcow2'
                    stdout, stderr, rc = self.run_instar_convert(
                        source, out, output_format='qcow2'
                    )
                    self.assert_refused(
                        'convert', format_name, stdout, stderr, rc, image_id
                    )
                    self.assertEqual(
                        [], list(Path(tmp).iterdir()),
                        f'{image_id}: convert -O qcow2 left files behind'
                    )


class TestDifferencingMapStillRefuses(DifferencingTestBase):
    """`map` keeps its own, older refusal.

    `map` was refusing a differencing VHD before any of this, with
    different wording and its own guest error code, and the rollout
    left that precedent in place rather than migrating it. Its VHDX
    arm, however, is new: map's VHDX safety came entirely from the
    `VhdxState::init` rejection the rollout removed, so without the
    added arm map would have started emitting a differencing VHDX's
    parent blocks as holes -- the silent wrong answer the whole
    refusal policy exists to stop. Both arms are pinned here.
    """

    def test_map_refuses_with_its_own_message(self):
        """map refuses every differencing fixture, error code 3."""
        for image_id, _format_name in DIFFERENCING_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                stdout, stderr, rc = self.run_instar_map(source)
                self.assertEqual(
                    1, rc,
                    f'{image_id}: expected exit 1 from map, got {rc}; '
                    f'stdout={stdout[:400]!r}'
                )
                self.assertIn(
                    MAP_REFUSAL, stderr,
                    f'{image_id}: map must keep its own refusal wording; '
                    f'stderr={stderr!r}'
                )
                self.assertIn(
                    MAP_ERROR_CODE, stderr,
                    f'{image_id}: map must report guest error code 3 '
                    f'(ERROR_HAS_BACKING); stderr={stderr!r}'
                )

    def test_map_emits_no_extents_for_a_differencing_source(self):
        """map prints its header but no extent rows before refusing.

        An extent row here would mean map had walked the child's block
        allocation table and reported parent-owned regions as holes.
        """
        for image_id, _format_name in DIFFERENCING_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                stdout, _stderr, _rc = self.run_instar_map(source)
                rows = [
                    line for line in stdout.splitlines()
                    if line.strip() and not line.startswith('Offset')
                ]
                self.assertEqual(
                    [], rows,
                    f'{image_id}: map emitted extent rows for a differencing '
                    f'source: {rows}'
                )

    def test_map_refusal_names_itself_rather_than_instar(self):
        """map's own wording still names map and does not read as a claim
        about every operation in the tool.

        `test_map_refuses_with_its_own_message` above pins `MAP_REFUSAL`
        verbatim. This test is written against the two properties that
        sentence has to keep rather than against the sentence itself, so
        a rewording -- a wording change, not a policy change -- passes
        here and fails only if it drops one of the two properties.

        That separation earned its keep when `map`'s sentence was
        reworded to stop citing a planning document: the verbatim pin
        above had to be updated and this test did not.
        """
        self.assertTrue(DIFFERENCING_FIXTURES, 'DIFFERENCING_FIXTURES must not be empty')
        for image_id, _format_name in DIFFERENCING_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                _stdout, stderr, rc = self.run_instar_map(source)
                self.assertEqual(
                    1, rc,
                    f'{image_id}: expected exit 1 from map, got {rc}; '
                    f'stderr={stderr!r}'
                )
                self.assert_refusal_names_itself_not_instar('map', stderr)


class TestDifferencingParentAbsent(DifferencingTestBase):
    """What each operation does when the parent is not beside the child.

    The host walks the backing chain before the guest runs, and whether
    that walk resolves a differencing parent is a capability each call
    site states for itself rather than a property of every composing
    caller. So there are two halves to pin here, and the whole value of
    this class is that they are pinned against the same fixture.

    An operation that is going to refuse a differencing source by name
    must not resolve the parent: `check`, `measure` and `map` behave
    byte-for-byte identically whether the parent is there or not,
    because resolving a file they will never read could only replace
    one error with a different, more alarming one -- and would make
    their refusal contingent on a file's presence, which is the one
    thing a refusal must not be.

    An operation that is going to read the parent must resolve it, and
    an absent parent is then a real error that has to be named:
    `convert`, `dd`, `compare` and `bench` report "Backing file not
    found" and the parent's name. That is not the invariant weakening;
    it is the invariant applying to a different set of operations.

    Copying the child alone into an empty directory is the only way to
    exercise either half.
    """

    def _orphaned_copy(self, image_id):
        """Copy one child fixture, alone, into a fresh directory."""
        source = self.differencing_image(image_id)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        target = Path(tmp) / source.name
        shutil.copy2(source, target)
        self.assertEqual(
            [target.name], [p.name for p in Path(tmp).iterdir()],
            'the orphan directory must hold the child and nothing else'
        )
        return target

    def test_convert_names_an_absent_parent_it_meant_to_read(self):
        """convert reports the missing parent, and writes nothing.

        `convert` resolves a differencing parent because it is going to
        read it, so an orphaned child fails in the host chain walk with
        the parent named. The alarming-sounding error is the correct one
        here: the file convert needed really is missing, and the only
        alternative -- declining the source by name and saying nothing
        about the parent -- would hide which file the user has to go and
        find.
        """
        for image_id, parent_name in DIFFERENCING_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                orphan = self._orphaned_copy(image_id)
                out = orphan.parent / 'out.raw'
                stdout, stderr, rc = self.run_instar_convert(
                    orphan, out, output_format='raw'
                )
                self.assertEqual(
                    1, rc,
                    f'{image_id}: expected exit 1 for an orphaned child; '
                    f'stdout={stdout[:400]!r} stderr={stderr[:400]!r}'
                )
                self.assertIn(
                    'Backing file not found', stderr,
                    f'{image_id}: convert must say the parent is missing '
                    f'rather than decline the source by name; '
                    f'stderr={stderr!r}'
                )
                self.assertIn(
                    parent_name, stderr,
                    f'{image_id}: the error must name the parent the user '
                    f'has to find; stderr={stderr!r}'
                )
                self.assertFalse(
                    out.exists(),
                    f'{image_id}: orphaned convert left an output file'
                )

    def test_convert_refuses_a_child_with_no_parent_reference(self):
        """A differencing flag with no parent name is still refused by name.

        The complement of the test above, and the part of the original
        unconditional-refusal assertion that survives unchanged: there
        is no reference here for the walk to resolve, so the capability
        never comes into it and the typed refusal is the only possible
        answer whether the child stands alone or not.
        """
        for image_id, format_name in PARENTLESS_DIFFERENCING_FIXTURES:
            with self.subTest(image=image_id):
                orphan = self._orphaned_copy(image_id)
                out = orphan.parent / 'out.raw'
                stdout, stderr, rc = self.run_instar_convert(
                    orphan, out, output_format='raw'
                )
                self.assert_refused(
                    'convert', format_name, stdout, stderr, rc,
                    f'{image_id} (orphaned)'
                )
                self.assertNotIn(
                    'Backing file not found', stderr,
                    f'{image_id}: there is no parent reference to miss; '
                    f'stderr={stderr!r}'
                )
                self.assertFalse(
                    out.exists(),
                    f'{image_id}: orphaned convert left an output file'
                )

    def test_check_refuses_an_orphaned_child(self):
        """check refuses an orphaned child for the same reason."""
        for image_id, format_name in DIFFERENCING_FIXTURES:
            with self.subTest(image=image_id):
                orphan = self._orphaned_copy(image_id)
                stdout, stderr, rc = self.run_instar_check(orphan)
                self.assert_refused(
                    'check', format_name, stdout, stderr, rc,
                    f'{image_id} (orphaned)', composing=False
                )
                self.assertNotIn(
                    'Backing file not found', stderr,
                    f'{image_id}: stderr={stderr!r}'
                )

    def test_info_chain_reports_one_image_for_an_orphaned_child(self):
        """`info --chain` on an orphaned child stays a one-image chain, rc 0.

        This is the walking caller's half of the same invariant the two
        tests above pin for the refusing callers: the reporting walk
        (`ChainUse::Report`) must not depend on the parent existing either.
        An unresolvable parent -- for whatever reason --
        ends the listing without erroring, so an orphaned child's own
        directory listing is empty of everything but the child, and the
        walk stops with a "was not found" reason rather than failing the
        command. Both real chains are covered, VHD and VHDX.
        """
        for image_id, parent_name in DIFFERENCING_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                orphan = self._orphaned_copy(image_id)
                stdout, stderr, rc = self.run_instar_info(orphan, chain=True)
                self.assertEqual(
                    0, rc,
                    f'{image_id}: info --chain on an orphaned child must '
                    f'not error; stderr={stderr!r}'
                )
                self.assertIn(
                    'Chain: 1 image(s)', stdout,
                    f'{image_id}: expected a one-image chain once the '
                    f'parent is gone; stdout={stdout!r}'
                )
                expected_reason = f"parent '{parent_name}' was not found"
                self.assertIn(
                    expected_reason, stderr,
                    f'{image_id}: expected {expected_reason!r} on stderr; '
                    f'stderr={stderr!r}'
                )

    def _run_op(self, op, source, tmp_dir):
        """Run one chain-walking operation against `source`.

        Returns (stdout, stderr, rc). `tmp_dir` is scratch space for the
        two operations that write an output file (`convert`, `dd`); the
        others ignore it.
        """
        out = Path(tmp_dir) / 'out.raw'
        if op == 'convert':
            return self.run_instar_convert(source, out, output_format='raw')
        if op == 'dd':
            return self.run_instar_dd([f'if={source}', f'of={out}'])
        if op == 'compare':
            return self.run_instar_compare(source, source)
        if op == 'bench':
            return self.run_instar_bench('-c', '4', source)
        if op == 'check':
            return self.run_instar_check(source)
        if op == 'measure':
            return self.run_instar_measure(source)
        if op == 'map':
            return self.run_instar_map(source)
        raise ValueError(f'unknown composing op {op!r}')

    def test_refusing_operations_are_unchanged_by_parent_presence(self):
        """`check`, `measure` and `map` are byte-for-byte unchanged either way.

        This is the surviving half of the walk policy's central
        invariant, and the half that still carries the whole argument.
        These three refuse a differencing source by name before any
        parent matters, so their `discover_backing_chain` calls state
        that they cannot compose one and the parent is recorded without
        being resolved. If that ever changed, the same image would give
        the typed refusal when its parent happened to sit beside it and
        a path error when it did not -- a refusal contingent on a file
        instar was never going to read, which is no refusal at all.

        `TestDifferencingRefusal` and the orphan tests above only assert
        that both runs contain the same fixed refusal sentence, which
        would still pass if a path leaked into some *other* part of the
        output. Diffing stdout, stderr and exit code exactly, against
        the same fixture with and without its real parent, is the test
        that would actually fail if the boundary were crossed. The four
        operations that now resolve the parent on purpose are covered by
        the test below instead; `measure` and `map` are here because
        they refuse without walking a chain at all, so the invariant is
        trivially true for them and a future chain-aware `measure` would
        be caught by it.
        """
        refusing_ops = ('check', 'measure', 'map')
        for image_id, _parent_name in DIFFERENCING_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                present = self.differencing_image(image_id)
                orphan = self._orphaned_copy(image_id)

                def anonymise(text, source, workdir):
                    """Mask the paths that differ by construction, not by behaviour.

                    The two runs necessarily read a different file and
                    write into a different scratch directory, so an
                    operation that named either would differ here for a
                    reason that has nothing to do with the parent. Nothing
                    prints them today, which is why this started as a raw
                    comparison; masking keeps the diff strict about the
                    invariant rather than about paths, so an operation that
                    later names its input or its output does not turn this
                    into a false failure. Both are masked, not just the
                    input, because the output directory has exactly the
                    same property.
                    """
                    return text.replace(str(source), '<SRC>').replace(str(workdir), '<WORKDIR>')
                for op in refusing_ops:
                    with self.subTest(image=image_id, op=op):
                        with tempfile.TemporaryDirectory() as tmp_present:
                            with tempfile.TemporaryDirectory() as tmp_orphan:
                                p_stdout, p_stderr, p_rc = self._run_op(
                                    op, present, tmp_present
                                )
                                a_stdout, a_stderr, a_rc = self._run_op(
                                    op, orphan, tmp_orphan
                                )
                                self.assertEqual(
                                    p_rc, a_rc,
                                    f'{image_id}/{op}: exit code changed when '
                                    f'the parent went missing: {p_rc} -> {a_rc}'
                                )
                                self.assertEqual(
                                    anonymise(p_stdout, present, tmp_present),
                                    anonymise(a_stdout, orphan, tmp_orphan),
                                    f'{image_id}/{op}: stdout changed when '
                                    f'the parent went missing; present='
                                    f'{p_stdout!r} absent={a_stdout!r}'
                                )
                                self.assertEqual(
                                    anonymise(p_stderr, present, tmp_present),
                                    anonymise(a_stderr, orphan, tmp_orphan),
                                    f'{image_id}/{op}: stderr changed when '
                                    f'the parent went missing; present='
                                    f'{p_stderr!r} absent={a_stderr!r}'
                                )

    def test_resolving_operations_report_the_absent_parent(self):
        """`convert`, `dd`, `compare` and `bench` do depend on the parent.

        The other half of the policy, and the assertion that the host
        now resolves a differencing parent for the operations that read
        through the guest chain walker. Each of these four states that
        it can compose a differencing chain, so the walk resolves the
        parent for them exactly as it does for a qcow2 backing file:
        with the parent beside the child the walk succeeds and so does
        the operation, composing the chain rather than refusing it;
        with the parent gone the walk itself fails and names the file
        it could not find.

        Asserting both directions is what makes this a test of the gate
        rather than of an error string. An operation that still refused
        to resolve would produce the same output in both runs, which is
        what the test above *requires* of `check` -- so the two tests
        fail in opposite directions if a capability is ever set the
        wrong way round at a call site.
        """
        resolving_ops = ('convert', 'dd', 'compare', 'bench')
        for image_id, parent_name in DIFFERENCING_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                present = self.differencing_image(image_id)
                orphan = self._orphaned_copy(image_id)
                for op in resolving_ops:
                    with self.subTest(image=image_id, op=op):
                        with tempfile.TemporaryDirectory() as tmp_present:
                            with tempfile.TemporaryDirectory() as tmp_orphan:
                                p_stdout, p_stderr, p_rc = self._run_op(
                                    op, present, tmp_present
                                )
                                a_stdout, a_stderr, a_rc = self._run_op(
                                    op, orphan, tmp_orphan
                                )
                        # compare's exit 1 means "the images differ", so
                        # an image it could not open takes qemu-img's exit
                        # 2 instead (issue #807).
                        expected_rc = 2 if op == 'compare' else 1
                        self.assertEqual(
                            expected_rc, a_rc,
                            f'{image_id}/{op}: expected exit {expected_rc} '
                            f'with the parent absent; stdout={a_stdout[:400]!r} '
                            f'stderr={a_stderr[:400]!r}'
                        )
                        self.assertIn(
                            'Backing file not found', a_stderr,
                            f'{image_id}/{op}: the walk must report the '
                            f'parent it could not resolve; '
                            f'stderr={a_stderr!r}'
                        )
                        self.assertIn(
                            parent_name, a_stderr,
                            f'{image_id}/{op}: the error must name the '
                            f'parent; stderr={a_stderr!r}'
                        )
                        self.assertEqual(
                            0, p_rc,
                            f'{image_id}/{op}: with the parent present '
                            f'the operation must compose the chain and '
                            f'succeed; stdout={p_stdout[:400]!r} '
                            f'stderr={p_stderr[:400]!r}'
                        )
                        self.assertNotIn(
                            'Backing file not found', p_stderr,
                            f'{image_id}/{op}: with the parent present '
                            f'the walk must resolve it rather than '
                            f'reporting it missing; stderr={p_stderr!r}'
                        )


class TestDifferencingNegativeControls(DifferencingTestBase):
    """The chains' plain dynamic base disks must keep working.

    `vhd-diff-parent.vhd` and `vhdx-diff-parent.vhdx` are the parents
    of the two real chains: ordinary dynamic images with no parent of
    their own. If the tests above pass but these fail, the refusal has
    been attached to the format or to the fixture directory rather
    than to the differencing flag, and every dynamic VHD and VHDX in
    the wild has just stopped working.
    """

    def test_convert_succeeds(self):
        """convert produces an output file and exits 0."""
        for image_id in NEGATIVE_CONTROL_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                with tempfile.TemporaryDirectory() as tmp:
                    out = Path(tmp) / 'out.raw'
                    stdout, stderr, rc = self.run_instar_convert(
                        source, out, output_format='raw'
                    )
                    self.assertEqual(
                        0, rc,
                        f'{image_id}: convert must still succeed; '
                        f'stderr={stderr!r}'
                    )
                    self.assertTrue(
                        out.exists() and out.stat().st_size > 0,
                        f'{image_id}: convert produced no output'
                    )

    def test_check_succeeds(self):
        """check reports a clean image and exits 0."""
        for image_id in NEGATIVE_CONTROL_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                stdout, stderr, rc = self.run_instar_check(source)
                self.assertEqual(
                    0, rc,
                    f'{image_id}: check must still succeed; stderr={stderr!r}'
                )
                self.assertIn(
                    'No errors were found', stdout,
                    f'{image_id}: stdout={stdout!r}'
                )

    def test_measure_succeeds(self):
        """measure reports sizes and exits 0."""
        for image_id in NEGATIVE_CONTROL_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                stdout, stderr, rc = self.run_instar_measure(source)
                self.assertEqual(
                    0, rc,
                    f'{image_id}: measure must still succeed; stderr={stderr!r}'
                )
                self.assertIn(
                    'required size:', stdout, f'{image_id}: stdout={stdout!r}'
                )

    def test_compare_self_is_identical(self):
        """compare of the parent with itself reports identical images."""
        for image_id in NEGATIVE_CONTROL_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                stdout, stderr, rc = self.run_instar_compare(source, source)
                self.assertEqual(
                    0, rc,
                    f'{image_id}: compare must still succeed; stderr={stderr!r}'
                )
                self.assertIn(
                    'Images are identical', stdout,
                    f'{image_id}: stdout={stdout!r}'
                )

    def test_map_succeeds(self):
        """map emits extents and exits 0."""
        for image_id in NEGATIVE_CONTROL_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                stdout, stderr, rc = self.run_instar_map(source)
                self.assertEqual(
                    0, rc,
                    f'{image_id}: map must still succeed; stderr={stderr!r}'
                )
                rows = [
                    line for line in stdout.splitlines()
                    if line.strip() and not line.startswith('Offset')
                ]
                self.assertNotEqual(
                    [], rows,
                    f'{image_id}: map produced no extents; stdout={stdout!r}'
                )

    def test_info_reports_no_backing_file(self):
        """info shows no parent for a base disk."""
        for image_id in NEGATIVE_CONTROL_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                stdout, stderr, rc = self.run_instar_info(source)
                self.assertEqual(
                    0, rc, f'{image_id}: info failed; stderr={stderr!r}'
                )
                self.assertNotIn(
                    'backing file:', stdout,
                    f'{image_id}: a base disk has no parent; stdout={stdout!r}'
                )


class TestDifferencingCreateRefusesAsBacking(DifferencingTestBase):
    """`create -b <differencing image>` fails closed.

    Removing `VhdxState::init`'s blanket `has_parent` rejection (so the
    read entry points could refuse with a reason instead of failing
    anonymously) also removed the only thing stopping `create` from
    accepting a differencing VHDX as a backing file. An overlay on a
    base every read path refuses is a chain that can never be read
    back, so `create` now refuses both formats explicitly.

    The plain dynamic parents of the same chains must keep working --
    that is what separates "refuses a differencing base" from "refuses
    a VHD base".
    """

    EXPECTED = (
        'backing file is a differencing VHD or VHDX; create does not '
        'support stacking a backing file on one'
    )

    BACKING_FORMAT = {'VHD': 'vpc', 'VHDX': 'vhdx'}

    # Extension per child format, so the overlay's name matches what it
    # actually is rather than always reading `overlay.qcow2`.
    CHILD_EXTENSION = {'qcow2': 'qcow2', 'vpc': 'vhd', 'vhdx': 'vhdx'}

    def _create_overlay(self, tmp, base, backing_format, child_format='qcow2'):
        """`instar create -f <child_format> -b <base> -F <fmt>` into a temp dir."""
        instar = self.get_instar_binary()
        overlay = Path(tmp) / f'overlay.{self.CHILD_EXTENSION[child_format]}'
        r = subprocess.run(
            [str(instar), 'create', '-f', child_format, '-b', str(base),
             '-F', backing_format, str(overlay)],
            capture_output=True, text=True, timeout=60
        )
        return overlay, r.stdout, r.stderr, r.returncode

    def test_create_refuses_a_differencing_backing_file(self):
        """Every differencing fixture is refused as `-b`."""
        for image_id, format_name in DIFFERENCING_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                with tempfile.TemporaryDirectory() as tmp:
                    base = Path(tmp) / source.name
                    shutil.copy(source, base)
                    overlay, stdout, stderr, rc = self._create_overlay(
                        tmp, base, self.BACKING_FORMAT[format_name]
                    )
                    self.assertNotEqual(
                        0, rc,
                        f'{image_id}: create -b must fail; '
                        f'stdout={stdout!r}'
                    )
                    self.assertIn(
                        self.EXPECTED, stderr,
                        f'{image_id}: expected the differencing reason, '
                        f'not a generic parse failure; stderr={stderr!r}'
                    )
                    self.assertFalse(
                        overlay.exists(),
                        f'{image_id}: no overlay should be left behind'
                    )

    # Format instar would give the child if it were foolish enough to
    # accept the same-format differencing parent above it. VHD's arm of
    # `probe_backing` (main.rs:313) and VHDX's (main.rs:343) are separate
    # code paths, and the test above always requests a qcow2 child, so
    # neither arm is exercised with a child in its own native format.
    SAME_FORMAT_CHILD = {'VHD': 'vpc', 'VHDX': 'vhdx'}

    def test_create_refuses_a_differencing_backing_file_for_a_same_format_child(self):
        """A same-format child is refused a differencing parent too.

        `test_create_refuses_a_differencing_backing_file` above proves the
        refusal fires, but only into a qcow2 child, for every fixture. That
        leaves a distinct, reachable input unexercised: a vpc child offered
        a differencing VHD parent, and a vhdx child offered a differencing
        VHDX parent. A child accepted here would itself be a structurally
        valid differencing image naming a parent that is itself
        differencing -- a chain instar cannot compose -- and nothing else
        in the suite looks at that shape.
        """
        for image_id, format_name in DIFFERENCING_FIXTURES:
            child_format = self.SAME_FORMAT_CHILD[format_name]
            with self.subTest(image=image_id, child_format=child_format):
                source = self.differencing_image(image_id)
                with tempfile.TemporaryDirectory() as tmp:
                    base = Path(tmp) / source.name
                    shutil.copy(source, base)
                    overlay, stdout, stderr, rc = self._create_overlay(
                        tmp, base, self.BACKING_FORMAT[format_name],
                        child_format=child_format,
                    )
                    self.assertNotEqual(
                        0, rc,
                        f'{image_id}: create -b must fail for a '
                        f'{child_format} child too; stdout={stdout!r}'
                    )
                    self.assertIn(
                        self.EXPECTED, stderr,
                        f'{image_id}: expected the differencing reason, '
                        f'not a generic parse failure; stderr={stderr!r}'
                    )
                    self.assertFalse(
                        overlay.exists(),
                        f'{image_id}: no {child_format} overlay should be '
                        f'left behind'
                    )

    def test_create_accepts_the_plain_parents(self):
        """The negative control: a dynamic VHD/VHDX base still works."""
        for image_id in NEGATIVE_CONTROL_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                fmt = 'vhdx' if image_id.startswith('vhdx') else 'vpc'
                with tempfile.TemporaryDirectory() as tmp:
                    base = Path(tmp) / source.name
                    shutil.copy(source, base)
                    overlay, stdout, stderr, rc = self._create_overlay(
                        tmp, base, fmt
                    )
                    self.assertEqual(
                        0, rc,
                        f'{image_id}: a plain dynamic base must still be '
                        f'accepted; stderr={stderr!r}'
                    )
                    self.assertTrue(
                        overlay.exists(),
                        f'{image_id}: overlay was not created'
                    )
