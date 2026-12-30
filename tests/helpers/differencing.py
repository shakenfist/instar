"""The differencing chain fixtures and test base that more than one test module uses."""

import re
import shutil
import subprocess
from pathlib import Path

# This helper imports `base`, so `base.py` must never import `helpers.differencing`
# (an import cycle). A helper holding a test base class is the one kind that may import `base`.
from base import InstarTestBase

# Every differencing fixture, with the format name that must appear in
# a refusal message naming it. `vhd-differencing` is a dynamic VHD
# patched to disk type 4 whose parent name field is all zeroes, and
# `vhdx-differencing` is its VHDX counterpart: a dynamic VHDX patched
# to set HasParent with no parent locator metadata item added. Neither
# gives `info` a backing file to report, and no walk can resolve one
# for either: they are the fixtures every operation still refuses. The
# `*-diff-child-*` fixtures are real chains with a real parent beside
# them, which the composing operations now read.
DIFFERENCING_FIXTURES = (
    ('vhd-diff-child-aligned', 'VHD'),
    ('vhd-diff-child-mixed', 'VHD'),
    ('vhd-differencing', 'VHD'),
    ('vhdx-diff-child', 'VHDX'),
    ('vhdx-differencing', 'VHDX'),
)

# The subset with a real, resolvable parent. Used where the test needs
# `info` to report a parent name, which neither `vhd-differencing` nor
# `vhdx-differencing` can do.
#
# All three are bare POSIX names. The VHDX entry used to read
# `.\\vhdx-diff-parent.vhdx`, the raw contents of the locator's
# `relative_path` key -- a genuine Hyper-V child records its parent in
# the Windows convention, and `info` reported those bytes unchanged.
# This table was where the asymmetry showed: the same column held bare
# names for VHD, whose parent *unicode name* field keeps the path as
# typed, and a Windows path for VHDX, which has no such field. `info`
# now renders the relative key back into POSIX convention, so
# `full-backing-filename` resolves instead of yielding
# `<dir>/.\\vhdx-diff-parent.vhdx`, which opens nothing.
DIFFERENCING_CHAIN_FIXTURES = (
    ('vhd-diff-child-aligned', 'vhd-diff-parent.vhd'),
    ('vhd-diff-child-mixed', 'vhd-diff-parent.vhd'),
    ('vhdx-diff-child', 'vhdx-diff-parent.vhdx'),
)

# The differencing fixtures with no parent reference at all -- HasParent
# (or disk type 4) set with no usable parent locator. Derived from the
# two tables above rather than written out, so a fixture added to
# either cannot quietly fall out of both. These are the images for
# which the walk has nothing to resolve whatever an operation's
# composition capability says, so they are the ones that still get the
# typed refusal when they stand alone in an empty directory.
PARENTLESS_DIFFERENCING_FIXTURES = tuple(
    (image_id, format_name)
    for image_id, format_name in DIFFERENCING_FIXTURES
    if image_id not in {i for i, _ in DIFFERENCING_CHAIN_FIXTURES}
)

# The virtual size every image in these chains declares, and so the
# size of each recorded composition. Asserted against the golden
# wherever it is used rather than trusted, so a regenerated fixture of
# a different size fails loudly instead of yielding a short
# expectation.
IMAGE_VIRTUAL_SIZE = 16 * 1024 * 1024

# Each real chain and the raw image it composes to, as (child fixture,
# composed fixture, format name).
#
# The composed `.raw` fixtures are the expectation for every
# whole-file assertion in the modules that use this table, and they are usable as one because
# nothing in instar produced them.
# `scripts/create-vhd-testdata.sh` writes the parents and children
# from per-sector byte patterns and writes the composition from the
# same patterns and the same ownership tables, in Python, in the same
# run. The libvhdi oracle did not contribute either, which matters
# most for `vhd-diff-child-mixed`: libvhdi decodes a VHD per-block
# sector bitmap with an unmasked shift, so its composition of that
# chain is wrong at sector 2, where a parent-owned and a child-owned
# sector share a bitmap byte. A recorded expectation is not exposed to
# that defect, and `vhd-diff-child-mixed` is the fixture that makes
# mixed-ownership bytes the interesting case rather than an untested
# one.
COMPOSED_CHAIN_FIXTURES = (
    ('vhd-diff-child-aligned', 'vhd-diff-aligned-composed', 'VHD'),
    ('vhd-diff-child-mixed', 'vhd-diff-mixed-composed', 'VHD'),
    ('vhdx-diff-child', 'vhdx-diff-composed', 'VHDX'),
)

# The format name `instar create`/`qemu-img` use for each child, keyed
# by the fixture id, for the places a test has to name it explicitly.
CHAIN_FIXTURE_FORMAT = {
    'vhd-diff-child-aligned': 'vpc',
    'vhd-diff-child-mixed': 'vpc',
    'vhdx-diff-child': 'vhdx',
}

# The parent each chain child resolves to, by fixture id. Derived from
# DIFFERENCING_CHAIN_FIXTURES so the two cannot disagree.
CHAIN_FIXTURE_PARENT = dict(DIFFERENCING_CHAIN_FIXTURES)

# Two probe sectors per chain, as (a sector the parent owns and the
# child leaves to it, a sector both own where the child must win).
#
# These are the sectors `TestDifferencingCompareTwoChains` alters, and
# they are what makes an altered byte attributable. A difference at the
# first says a parent-owned sector really was read from the parent; the
# absence of one at the second says the child's bitmap bit beat its
# parent's copy of the same sector. Every test that uses them first
# asserts the recorded composition says `PARENT-sector-NNNNNN` and
# `CHILD-sector-NNNNNN` at the two offsets, so a regenerated fixture
# with a different content plan fails loudly rather than quietly
# testing nothing.
#
# `vhd-diff-child-mixed`'s pair is the interesting one: sectors 1, 2
# and 3 share a single sector-bitmap byte, 1 and 3 belonging to the
# child and 2 to its parent, so a reader whose bit arithmetic is nearly
# right reports a difference at the wrong offset here rather than none
# at all.
CHAIN_PROBE_SECTORS = {
    'vhd-diff-child-aligned': (100, 8),
    'vhd-diff-child-mixed': (2, 1),
    'vhdx-diff-child': (2048, 5),
}

# The two chains that are three differencing images deep, in
# COMPOSED_CHAIN_FIXTURES' shape so the two tables concatenate.
#
# Separate from that table rather than folded into it because almost
# every consumer of it assumes a chain of exactly two images:
# `chain_copy` copies a child and one parent, and
# `TestDifferencingCompareTwoChains` asserts a two-image chain by name.
# A grandchild in that table would be read through helpers that cannot
# carry its grandparent, which would fail for the harness's reasons
# rather than the reader's.
GRANDCHILD_CHAIN_FIXTURES = (
    ('vhd-diff-grandchild', 'vhd-diff-grandchild-composed', 'VHD'),
    ('vhdx-diff-grandchild', 'vhdx-diff-grandchild-composed', 'VHDX'),
)

# Every ancestor of each differencing child, nearest first, by fixture
# id. The two-image chains are derived from DIFFERENCING_CHAIN_FIXTURES
# so the two cannot disagree; the grandchildren name both of theirs,
# and the nearer of the two being differencing itself is the point of
# the fixture.
CHAIN_FIXTURE_ANCESTORS = {
    **{image_id: (parent_name,)
       for image_id, parent_name in DIFFERENCING_CHAIN_FIXTURES},
    'vhd-diff-grandchild': ('vhd-diff-child-aligned.vhd',
                            'vhd-diff-parent.vhd'),
    'vhdx-diff-grandchild': ('vhdx-diff-child.vhdx',
                             'vhdx-diff-parent.vhdx'),
}

# What each level of the two three-deep chains owns, as fixture id to
# (sector, owning level) pairs. The level names are the tags the
# generator stamps into every sector it writes: `PARENT` for the base
# disk, `CHILD` for the differencing image in the middle, `GRAND` for
# the one on top.
#
# This is `CHAIN_PROBE_SECTORS`'s property at depth three. A reader
# that never descends serves nothing for the CHILD and PARENT sectors;
# one that descends once and stops still serves nothing for the PARENT
# ones. The GRAND entries include sectors an ancestor wrote as well --
# 8 and 100 for VHD, 5 for VHDX -- so a reader that let a lower level
# win is caught here too.
GRANDCHILD_PROBE_SECTORS = {
    'vhd-diff-grandchild': (
        (0, 'PARENT'), (4096, 'PARENT'), (32767, 'PARENT'),
        (200, 'CHILD'), (8192, 'CHILD'), (9000, 'CHILD'),
        (8, 'GRAND'), (100, 'GRAND'), (16384, 'GRAND'),
    ),
    'vhdx-diff-grandchild': (
        (0, 'PARENT'), (2048, 'PARENT'), (32767, 'PARENT'),
        (1, 'CHILD'), (6144, 'CHILD'), (6200, 'CHILD'),
        (5, 'GRAND'), (100, 'GRAND'), (10300, 'GRAND'),
    ),
}


class DifferencingTestBase(InstarTestBase):
    """Shared fixture handling and runners for the differencing suite."""

    #: Operation names that compose a differencing source today. Used by
    #: `assert_refusal_names_itself_not_instar` to check that a
    #: non-composing refusal never mentions one of these as though the
    #: limitation it describes were general rather than specific to the
    #: operation that refused.
    COMPOSING_OP_NAMES = ('convert', 'dd', 'compare', 'bench', 'rebase')

    #: The unit the compositions are compared in. Sector-wise rather
    #: than byte-wise because a composition defect is a whole sector
    #: taken from the wrong image, and because 16 MiB of Python
    #: byte-at-a-time comparison costs seconds where this costs
    #: milliseconds.
    SECTOR_SIZE = 512

    #: The all-zero GUID, which is what every identity field of an
    #: image instar writes holds today (#566). Asserted against
    #: wherever an identity comparison would otherwise be able to
    #: pass by comparing zeros with zeros.
    ZERO_GUID = '00000000-0000-0000-0000-000000000000'

    def assert_refusal_names_itself_not_instar(self, op: str, message: str) -> None:
        """Assert `message` names `op` and never reads as a claim about
        every operation in the tool.

        Shared by every non-composing operation's refusal, including
        `map`'s own, older wording, so the two properties a refusal must
        keep -- naming its own operation, and never implying a blanket
        incapacity -- are defined once rather than once per operation.
        """
        self.assertTrue(
            message.startswith(f'{op}: '),
            f'{op}: message does not open by naming its own operation: '
            f'{message!r}'
        )
        self.assertNotIn(
            'instar', message.lower(),
            f'{op}: message generalises to instar rather than naming '
            f'{op}: {message!r}'
        )
        for other in self.COMPOSING_OP_NAMES:
            if other == op:
                continue
            self.assertIsNone(
                re.search(rf'\b{other}\b', message, re.IGNORECASE),
                f'{op}: message mentions {other!r}, which would make the '
                f'limitation sound general rather than specific to {op}: '
                f'{message!r}'
            )

    def expected_refusal(self, op: str, format_name: str) -> str:
        """The refusal sentence for an operation that does compose.

        Rendered by `differencing_refusal_error` in
        `src/vmm/src/main.rs`. An operation that reads a differencing
        child against its parent reaches this message only when the
        chain it was given held no parent to read, so the sentence
        says that rather than anything about instar's abilities. The
        wording is user-visible and is asserted verbatim: a reworded
        message is a behaviour change that should surface here rather
        than pass silently.
        """
        return (
            f'{op}: a differencing {format_name} image in the chain {op} '
            f'was given has no parent behind it, so the sectors it leaves '
            f'to its parent could not be composed'
        )

    def expected_non_composing_refusal(self, op: str, format_name: str) -> str:
        """The refusal sentence for an operation that composes nothing.

        `check` and `measure` decline a differencing source however
        complete its chain is, so their message must not blame the
        chain for a parent they were never going to resolve. A user
        whose `convert` of the same image has just succeeded would
        otherwise be told the parent is missing when it is sitting
        beside the child.
        """
        return (
            f'{op}: source is a differencing {format_name} image, and {op} '
            f'reads an image on its own rather than composing a parent into '
            f'it, so the sectors it leaves to its parent could not be '
            f'composed'
        )

    def assert_bytes_identical(self, produced, expected, context):
        """Compare two files in full, naming the first differing byte.

        The whole file, not a prefix and not a digest. A composition
        defect appears wherever one sector's ownership was decided
        wrongly, and zeros served in place of a parent's sectors are
        exactly what a spot check at offset 0 misses -- which is the
        shape issue #547 shipped in.
        """
        got = produced.read_bytes()
        want = expected.read_bytes()
        self.assertEqual(
            len(want), len(got),
            f'{context}: produced {len(got)} bytes, expected {len(want)}'
        )
        if got == want:
            return
        first = next(i for i in range(len(got)) if got[i] != want[i])
        differing = sum(1 for i in range(len(got)) if got[i] != want[i])
        self.fail(
            f'{context}: output differs from the recorded composition in '
            f'{differing} of {len(want)} bytes, first at offset {first} '
            f'(0x{first:x}): produced 0x{got[first]:02x}, expected '
            f'0x{want[first]:02x}'
        )

    def chain_copy(self, image_id, target_dir):
        """Copy one chain child and its parent into `target_dir`.

        Both keep their fixture basenames, which is what lets the host
        walk resolve the parent reference the child carries. Returns
        the copied child's path.
        """
        child = self.differencing_image(image_id)
        parent_name = CHAIN_FIXTURE_PARENT[image_id]
        parent = self.differencing_image(Path(parent_name).stem)
        self.assertEqual(
            parent_name, parent.name,
            f'{image_id}: the parent fixture id does not resolve to the '
            f'basename the child names'
        )
        target = Path(target_dir) / child.name
        shutil.copy2(child, target)
        shutil.copy2(parent, Path(target_dir) / parent.name)
        return target

    def differencing_image(self, image_id: str) -> Path:
        """Resolve a differencing fixture, skipping if it is absent."""
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(f'fixture not available: {image.path}')
        return image.path

    def composed_golden(self, golden_id: str) -> Path:
        """Resolve a `*-composed.raw` fixture, skipping if it is absent."""
        image = self.get_image(golden_id)
        if not image.path.exists():
            self.skipTest(f'fixture not available: {image.path}')
        return image.path

    def _differing_sectors(self, got: bytes, want: bytes, context: str) -> list:
        """Sector indexes at which two compositions of one chain differ."""
        self.assertEqual(
            len(want), len(got),
            f'{context}: compared {len(got)} bytes against {len(want)}'
        )
        self.assertEqual(
            0, len(got) % self.SECTOR_SIZE,
            f'{context}: {len(got)} bytes is not a whole number of '
            f'{self.SECTOR_SIZE}-byte sectors, so a sector-wise comparison '
            f'would skip the tail'
        )
        if got == want:
            return []
        return [
            sector for sector in range(len(got) // self.SECTOR_SIZE)
            if got[sector * self.SECTOR_SIZE:(sector + 1) * self.SECTOR_SIZE]
            != want[sector * self.SECTOR_SIZE:(sector + 1) * self.SECTOR_SIZE]
        ]

    def _sector(self, data: bytes, sector: int) -> bytes:
        """One sector out of a composition."""
        return data[sector * self.SECTOR_SIZE:(sector + 1) * self.SECTOR_SIZE]

    def _stage_parent(self, image_id: str, workdir, subdirectory=None):
        """Copy a parent fixture under *workdir*; return (path, typed name).

        Copying rather than referencing in place keeps the emitted
        parent path short and relative, and keeps the test from writing
        beside the fixture. The typed name is what goes to `-b`, which
        for the VHD arm is also what `vhdiinfo` must read back.

        An absent fixture fails rather than skips: these are the only
        automated runs of the oracle against instar's own output, so a
        skip here would turn that coverage green while checking
        nothing. `InstarTestBase._load_manifest` already raises in
        `setUpClass` when there is no testdata checkout at all, so this
        covers only a checkout missing this one file.
        """
        source = self.get_image(image_id).path
        self.assertTrue(
            source.exists(),
            f'testdata is present but the parent fixture is not: {source}'
        )
        destination_dir = Path(workdir)
        if subdirectory is not None:
            destination_dir = destination_dir / subdirectory
            destination_dir.mkdir(parents=True)
        destination = destination_dir / source.name
        shutil.copyfile(source, destination)
        typed = source.name
        if subdirectory is not None:
            typed = f'{subdirectory}/{source.name}'
        return destination, typed

    def _create_child(self, workdir, fmt: str, typed_parent: str, child_name: str) -> Path:
        """`instar create -f FMT -b TYPED -F FMT CHILD`, run from *workdir*.

        `-F` is not optional: `create -b` refuses to guess a backing
        format and demands either `-F` or `-u`. Running from *workdir*
        makes the relative `-b` resolve the way a user's would, which
        is also what keeps the emitted parent path relative.
        """
        instar = self.get_instar_binary()
        r = subprocess.run(
            [str(instar), 'create', '-f', fmt, '-b', typed_parent, '-F', fmt,
             child_name],
            capture_output=True, text=True, timeout=60, cwd=str(workdir)
        )
        self.assertEqual(
            0, r.returncode,
            f'creating the {fmt} child failed: stdout={r.stdout!r} '
            f'stderr={r.stderr!r}'
        )
        child = Path(workdir) / child_name
        self.assertTrue(
            child.exists(), f'create -f {fmt} exited 0 but wrote no child'
        )
        return child

    def run_instar_measure(self, *args, timeout=60):
        """Invoke `instar measure`. Returns (stdout, stderr, rc)."""
        return self._run_instar('measure', args, timeout)

    def run_instar_map(self, *args, timeout=60):
        """Invoke `instar map`. Returns (stdout, stderr, rc)."""
        return self._run_instar('map', args, timeout)

    def run_instar_bench(self, *args, timeout=120):
        """Invoke `instar bench`. Returns (stdout, stderr, rc).

        Timeout 120s because bench spins up the guest VMM, matching
        the runner in test_bench.py.
        """
        return self._run_instar('bench', args, timeout)

    def _run_instar(self, subcommand, args, timeout):
        """Run one instar subcommand and capture its output."""
        instar = self.get_instar_binary()
        cmd = [str(instar), subcommand, *[str(a) for a in args]]
        try:
            r = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout
            )
            return r.stdout, r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            return '', f'Timeout after {timeout}s', -1

    def assert_refused(self, op, format_name, stdout, stderr, rc, context,
                       composing=True):
        """Assert one run refused with the message its half of the policy uses.

        `composing` picks the sentence: the composing operations say
        the chain held no parent, the non-composing ones say they read
        an image on its own. Asserting the wrong one is a real failure,
        not a cosmetic one -- the two messages send a user to different
        places.

        The exit code is asserted exactly, not merely as non-zero. For
        `check` in particular that matters: exit 2 means corruption,
        and a differencing source was deliberately classified away
        from corruption, so a future 2 here would be a regression even
        though it is non-zero. `compare` is the exception that proves
        the rule: its exit 1 means "the images differ", so a refusal
        takes qemu-img's exit 2 for an image it could not open
        (issue #807).
        """
        expected = (
            self.expected_refusal(op, format_name) if composing
            else self.expected_non_composing_refusal(op, format_name)
        )
        expected_rc = 2 if op == 'compare' else 1
        self.assertEqual(
            expected_rc, rc,
            f'{context}: expected exit {expected_rc}, got {rc}; '
            f'stdout={stdout[:400]!r} stderr={stderr[:400]!r}'
        )
        self.assertIn(
            expected, stderr,
            f'{context}: expected refusal message on stderr; '
            f'stderr={stderr!r}'
        )
