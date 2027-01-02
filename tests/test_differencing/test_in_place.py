"""`rebase` and `commit`, which change an image in place, over chains with a differencing member.

* `TestDifferencingRebaseThroughChain` -- a differencing VHD or VHDX
  sitting in the backing chain of a qcow2 overlay `rebase` detaches,
  asserted against the detached overlay's own content, and the typed
  refusal `rebase` renders for a parentless differencing member of
  that chain.
* `TestDifferencingCommitDoesNotOpenTheAncestor` -- `commit` never
  resolves a differencing parent sitting further back in the
  backing's own chain: committing through one gives the right
  content, and still succeeds when that parent is missing
  altogether.
"""

import shutil
import subprocess
import tempfile
from pathlib import Path

from helpers.differencing import CHAIN_FIXTURE_FORMAT, COMPOSED_CHAIN_FIXTURES, IMAGE_VIRTUAL_SIZE, DifferencingTestBase


class TestDifferencingRebaseThroughChain(DifferencingTestBase):
    """`rebase` composes a differencing VHD or VHDX in a backing chain.

    `rebase` itself only accepts a qcow2 or vmdk overlay as the file
    being rebased, so "rebasing a differencing VHD or VHDX child" is
    not a thing this tool does. What is testable, and what this class
    covers, is a differencing VHD or VHDX child sitting *behind* a
    qcow2 overlay in that overlay's own backing chain: a safe-mode
    detach reads the whole old chain and copies every byte the
    overlay does not already own into the overlay itself, so a
    wrongly composed differencing member shows up directly in the
    detached overlay's content.

    The overlay is built the way `TestDifferencingDepthThree` builds
    its three-image chain: created and written to standalone, then
    given its backing reference with `qemu-img rebase -u`, because
    `instar create -b` refuses a differencing backing file and
    because qemu's own VPC/VHDX readers cannot open either
    differencing fixture directly. Detaching (`-b ''`, safe mode, no
    `-u`) is the rebase target rather than a new backing: it is the
    one mode that reads the whole old chain and writes every sector
    back into the overlay, so the resulting, now-standalone overlay's
    content is the strongest assertion available here -- the same
    whole-file comparison `TestDifferencingComposition` uses for
    `convert`, with the overlay's own written cluster patched into
    the expectation the way `TestDifferencingDepthThree` does.
    """

    OVERLAY_OFFSET = 0x100000
    OVERLAY_LENGTH = 0x10000
    OVERLAY_BYTE = 0x5a

    def _require_qemu_tools(self):
        for tool in ('qemu-img', 'qemu-io'):
            if shutil.which(tool) is None:
                self.skipTest(f'{tool} is required to build the overlay chain')

    def _run(self, argv, context):
        r = subprocess.run(argv, capture_output=True, text=True, timeout=120)
        self.assertEqual(
            0, r.returncode,
            f'{context}: {argv[0]} exited {r.returncode}; '
            f'stdout={r.stdout!r} stderr={r.stderr!r}'
        )
        return r

    def _build_overlay(self, tmp, child, child_format, context):
        """Create a qcow2 overlay holding one cluster of its own, backed
        by `child`."""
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
            f'{context}: attaching the differencing child as backing'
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

    def test_rebase_detach_composes_the_differencing_backing_chain(self):
        """Detaching a qcow2 overlay copies the whole composed chain in."""
        self._require_qemu_tools()
        for image_id, golden_id, _format_name in COMPOSED_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                golden = self.composed_golden(golden_id)
                with tempfile.TemporaryDirectory() as tmp:
                    child = self.chain_copy(image_id, tmp)
                    overlay = self._build_overlay(
                        tmp, child, CHAIN_FIXTURE_FORMAT[image_id], image_id
                    )
                    stdout, stderr, rc = self.run_instar_rebase(overlay, '-b', '')
                    self.assertEqual(
                        0, rc,
                        f'{image_id}: rebase must compose the differencing '
                        f'backing chain when detaching; '
                        f'stdout={stdout[:400]!r} stderr={stderr[:400]!r}'
                    )

                    out = Path(tmp) / 'flattened.raw'
                    c_stdout, c_stderr, c_rc = self.run_instar_convert(
                        overlay, out, output_format='raw'
                    )
                    self.assertEqual(
                        0, c_rc,
                        f'{image_id}: reading the detached, now-standalone '
                        f'overlay back failed; stdout={c_stdout[:400]!r} '
                        f'stderr={c_stderr[:400]!r}'
                    )
                    expected = self._expected(tmp, golden)
                    self.assert_bytes_identical(
                        out, expected, f'{image_id} (rebase detach)'
                    )

    def test_rebase_onto_a_new_backing_keeps_the_two_chains_apart(self):
        """A rebase with both an old and a new chain writes two segments.

        Every other rebase test here detaches (`-b \'\'`), which leaves
        `run_rebase_guest` with one chain and so one `ChainSegment`.
        Giving `-b` a real target is the only way to reach the
        two-segment config: the old chain the overlay is being moved
        off and the new chain it is being moved onto are written into
        one device array, and the segments are what stop the guest
        reading the first device of the new chain as the parent of the
        last device of the old one.

        The old chain is the differencing child and its parent, so
        safe mode has to compose it to know what the overlay must keep.
        The new backing holds the recorded composition itself, which
        means a correct rebase finds the two chains already agree and
        writes nothing -- and a rebase that composed the old chain
        wrongly finds a difference that is not there and writes those
        wrong bytes into the overlay, where the content comparison
        catches them.

        The new backing is qcow2 rather than the raw file the golden
        already is, because safe-mode rebase onto a raw backing fails
        with the generic unparseable-header error regardless of what
        the old chain holds -- issue #632, which predates the
        composition rollout and is not what this test is about.
        """
        self._require_qemu_tools()
        for image_id, golden_id, _format_name in COMPOSED_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                golden = self.composed_golden(golden_id)
                with tempfile.TemporaryDirectory() as tmp:
                    child = self.chain_copy(image_id, tmp)
                    overlay = self._build_overlay(
                        tmp, child, CHAIN_FIXTURE_FORMAT[image_id], image_id
                    )
                    # Named, not pathed, and deliberately shorter than
                    # either fixture's own filename: safe-mode rebase
                    # writes the new reference into the overlay's
                    # existing backing-filename slot and refuses a
                    # path that does not fit (`rebase` error 8), which
                    # an absolute path under a temporary directory
                    # never does.
                    new_backing = Path(tmp) / 'nb.qcow2'
                    self._run(
                        ['qemu-img', 'convert', '-f', 'raw', '-O', 'qcow2',
                         str(golden), str(new_backing)],
                        f'{image_id}: building the new backing'
                    )

                    stdout, stderr, rc = self.run_instar_rebase(
                        overlay, '-b', new_backing.name, '-F', 'qcow2'
                    )
                    self.assertEqual(
                        0, rc,
                        f'{image_id}: rebase must accept an old chain and a '
                        f'new chain in one device array; '
                        f'stdout={stdout[:400]!r} stderr={stderr[:400]!r}'
                    )

                    out = Path(tmp) / 'rebased.raw'
                    c_stdout, c_stderr, c_rc = self.run_instar_convert(
                        overlay, out, output_format='raw'
                    )
                    self.assertEqual(
                        0, c_rc,
                        f'{image_id}: reading the rebased overlay back '
                        f'failed; stdout={c_stdout[:400]!r} '
                        f'stderr={c_stderr[:400]!r}'
                    )
                    expected = self._expected(tmp, golden)
                    self.assert_bytes_identical(
                        out, expected, f'{image_id} (rebase onto a new chain)'
                    )

    def test_rebase_old_chain_refusal_is_the_typed_message(self):
        """A parentless differencing VHD in the old chain names itself.

        `rebase` had no `differencing_refusal_error` call site: a
        refusal reaching it rendered as the generic
        ``the overlay's header could not be parsed`` instead of the
        typed sentence `convert`/`dd`/`compare`/`bench` already use.
        This pins the fixed rendering.
        """
        self._require_qemu_tools()
        source = self.differencing_image('vhd-differencing')
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / source.name
            shutil.copy2(source, target)
            overlay = Path(tmp) / 'overlay.qcow2'
            self._run(
                ['qemu-img', 'create', '-f', 'qcow2', str(overlay),
                 str(IMAGE_VIRTUAL_SIZE)],
                'building the refusal overlay'
            )
            self._run(
                ['qemu-img', 'rebase', '-u', '-b', target.name, '-F', 'vpc',
                 str(overlay)],
                'attaching the parentless differencing VHD'
            )
            stdout, stderr, rc = self.run_instar_rebase(overlay, '-b', '')
            self.assertEqual(
                1, rc,
                f'stdout={stdout[:400]!r} stderr={stderr[:400]!r}'
            )
            self.assertIn(self.expected_refusal('rebase', 'VHD'), stderr)


class TestDifferencingCommitDoesNotOpenTheAncestor(DifferencingTestBase):
    """`commit` never resolves a differencing parent further back in the
    backing's own chain. That was settled in the code and its comment
    when the composing operations were rolled out, and shipped with no
    test at all.

    `run_commit` passes `DifferencingComposition::Unsupported` to the
    host's chain walk when it discovers the backing's own ancestors,
    under a comment saying the guest reads only the overlay (input slot
    0) and the backing (the output device) and ignores whatever ancestor
    devices the host attaches beyond those -- confirmed on the guest side
    too: every `read_input_byte_range` / `write_input_byte_range` call in
    `src/operations/commit/src/main.rs` passes device index 0, and
    nothing in the file ever reads `config.backing_chain_first` or
    `config.backing_chain_count`. So a differencing parent is never data
    `commit` would read, and resolving one could only turn a command that
    works today into a path error the day its own parent happens to be
    missing.

    `commit` itself refuses any overlay that is not qcow2 or vmdk, and
    the backing being committed into is the operation's output, so a
    differencing VHD or VHDX can only ever appear *behind* the backing --
    as the backing's own parent, which is the chain position attached
    here. Getting a real differencing fixture into that position needs
    the same move `TestDifferencingRebaseThroughChain` uses: `instar
    create -b` refuses a differencing base directly, and qemu's own
    VPC/VHDX readers cannot open either differencing fixture well enough
    to validate one as a target of their own `-b`, so the backing is
    built standalone and then given the reference with an unsafe `-u`
    rebase, which writes the pointer without opening what it names.
    """

    #: One cluster the overlay owns outright, away from either fixture's
    #: own probe sectors, so the patched expectation cannot collide with
    #: content the chain already varies by position.
    OVERLAY_OFFSET = 0x200000
    OVERLAY_LENGTH = 0x10000
    OVERLAY_BYTE = 0x5a

    def _build_chain(self, tmp, image_id, with_grandparent):
        """Build `overlay.qcow2` -> `mid.qcow2` -> the differencing
        fixture named by `image_id` [-> its own parent].

        `with_grandparent` selects whether the differencing fixture's own
        parent is copied in beside it. Returns `(overlay, mid)`.

        The differencing fixture is attached to `mid` as the very last
        step, after the overlay's own cluster is written. qemu's VPC and
        VHDX drivers cannot open a differencing child at all (an open,
        not merely a read, since even `-u`'s own target needs to open
        cleanly): writing through `overlay -> mid` with `qemu-io` opens
        both devices in the chain, so that write has to happen while
        `mid` is still backing-less and only gains the differencing
        parent afterwards, via an unsafe `-u` rebase that writes the
        reference without opening what it names.
        """
        tmp = Path(tmp)

        mid = tmp / 'mid.qcow2'
        self._run_tool(
            ['qemu-img', 'create', '-f', 'qcow2', str(mid),
             str(IMAGE_VIRTUAL_SIZE)],
            tmp,
        )

        overlay = tmp / 'overlay.qcow2'
        instar = self.get_instar_binary()
        r = subprocess.run(
            [str(instar), 'create', '-f', 'qcow2', '-b', mid.name, '-F',
             'qcow2', str(overlay), str(IMAGE_VIRTUAL_SIZE)],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(
            0, r.returncode,
            f'{image_id}: building the overlay: {r.stderr!r}'
        )

        self._run_tool(
            ['qemu-io', '-c',
             f'write -P 0x{self.OVERLAY_BYTE:02x} '
             f'0x{self.OVERLAY_OFFSET:x} 0x{self.OVERLAY_LENGTH:x}',
             str(overlay)],
            tmp,
        )

        if with_grandparent:
            child = self.chain_copy(image_id, tmp)
        else:
            source = self.differencing_image(image_id)
            child = tmp / source.name
            shutil.copy2(source, child)

        self._run_tool(
            ['qemu-img', 'rebase', '-u', '-b', child.name, '-F',
             CHAIN_FIXTURE_FORMAT[image_id], str(mid)],
            tmp,
        )
        return overlay, mid

    def test_commit_through_a_differencing_ancestor_matches_the_recorded_composition(self):
        """Committing into a backing whose own parent is a real
        differencing chain writes the right bytes into that backing.

        An exit-code assertion alone would pass just as well if the
        ancestor had been resolved and silently composed into the
        commit, which is exactly the thing the `Unsupported` decision
        rules out -- so this reads the backing back through its own
        composition and compares the whole file to the recorded
        composition with the overlay's committed cluster patched in,
        the same whole-file standard `TestDifferencingComposition` and
        `TestDifferencingRebaseThroughChain` hold the reader to.
        """
        self._require_qemu_tools()
        for image_id, golden_id, _format_name in COMPOSED_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                golden = self.composed_golden(golden_id)
                with tempfile.TemporaryDirectory() as tmp:
                    overlay, mid = self._build_chain(
                        tmp, image_id, with_grandparent=True
                    )
                    stdout, stderr, rc = self.run_instar_commit(overlay)
                    self.assertEqual(
                        0, rc,
                        f'{image_id}: commit must succeed with a '
                        f'differencing ancestor further back in the '
                        f'chain; stdout={stdout[:400]!r} '
                        f'stderr={stderr[:400]!r}'
                    )
                    self.assertIn(
                        'Image committed.', stdout,
                        f'{image_id}: stdout={stdout!r}'
                    )

                    out = Path(tmp) / 'flattened.raw'
                    c_stdout, c_stderr, c_rc = self.run_instar_convert(
                        mid, out, output_format='raw'
                    )
                    self.assertEqual(
                        0, c_rc,
                        f'{image_id}: reading the committed-into backing '
                        f'back failed; stdout={c_stdout[:400]!r} '
                        f'stderr={c_stderr[:400]!r}'
                    )

                    expected = Path(tmp) / 'expected.raw'
                    data = bytearray(golden.read_bytes())
                    self.assertEqual(
                        IMAGE_VIRTUAL_SIZE, len(data),
                        'the recorded composition is not the size this '
                        'test assumes'
                    )
                    end = self.OVERLAY_OFFSET + self.OVERLAY_LENGTH
                    data[self.OVERLAY_OFFSET:end] = bytes(
                        [self.OVERLAY_BYTE] * self.OVERLAY_LENGTH
                    )
                    expected.write_bytes(bytes(data))

                    self.assert_bytes_identical(
                        out, expected,
                        f'{image_id} (commit through a differencing '
                        f'ancestor)'
                    )

    def test_commit_succeeds_when_the_differencing_ancestors_parent_is_absent(self):
        """Commit still succeeds when the differencing ancestor's own
        parent cannot be found anywhere.

        This is the specific property the `Unsupported` decision buys:
        the host's chain walk stops at the differencing ancestor itself
        without ever trying to resolve what is behind it, so whether
        that file exists cannot affect commit at all. A regression to
        `DifferencingComposition::Supported` would make the walk try to
        resolve it, turning this into a path error during host-side
        chain discovery, before KVM is even opened -- which is what
        `tools/mutate-differencing.sh`'s
        `commit-host-capability-reverted-to-supported` case flips to
        confirm this test would actually notice.
        """
        self._require_qemu_tools()
        for image_id, _golden_id, _format_name in COMPOSED_CHAIN_FIXTURES:
            with self.subTest(image=image_id):
                with tempfile.TemporaryDirectory() as tmp:
                    overlay, _mid = self._build_chain(
                        tmp, image_id, with_grandparent=False
                    )
                    stdout, stderr, rc = self.run_instar_commit(overlay)
                    self.assertEqual(
                        0, rc,
                        f'{image_id}: commit must succeed even though '
                        f'the differencing ancestor\'s own parent is '
                        f'absent, since commit never opens it; '
                        f'stdout={stdout[:400]!r} stderr={stderr[:400]!r}'
                    )
                    self.assertIn(
                        'Image committed.', stdout,
                        f'{image_id}: stdout={stdout!r}'
                    )
