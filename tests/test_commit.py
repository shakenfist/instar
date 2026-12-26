"""Integration tests for `instar commit`.

Structurally a sibling of `test_rebase.py`:

- ``TestCommitSmoke`` parents the helpers.
- ``TestCommitErrorPaths`` pins the host CLI rejection
  contracts (pre-checks + chain discovery on the backing).
- ``TestCommitBackingAllowlist`` pins that the overlay's recorded
  backing is resolved through the backing-path allowlist before
  commit writes to it.
- ``TestCommitSuccessPaths`` enumerates the end-to-end success
  contracts. qcow2 fixtures are built with ``instar create``;
  the vmdk case uses ``qemu-img create`` because instar's
  vmdk-with-backing create doesn't yet emit matching CIDs
  (same gap as the rebase tests).
- ``TestCommitRoundTrip`` commits byte-identical fixture pairs
  with instar and qemu-img and compares the resulting info JSON.
- ``TestCommitBaselineMatrix`` compares instar's results against
  the cross-version qemu-img baselines in instar-testdata.
- ``TestCommitSnapshotCow`` pins copy-on-write parity with qemu
  when the backing or the overlay carries internal snapshots.
- ``TestCommitBackingClassification`` pins the typed refusals
  for backing shapes commit cannot safely write into, and the
  widened refcount-block capacity.

Tests run on the host's installed `instar` binary. The
success-path tests require ``/dev/kvm`` access; the error
paths don't.
"""

import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase
from helpers.info_json import assert_info_equivalent
from helpers.snapshot_readback import snapshot_readback


# ----------------------------------------------------------------------
# Smoke parent class — owns the runners and any default state.
# ----------------------------------------------------------------------


class TestCommitSmoke(InstarTestBase):
    """Parent class for the commit test families."""

    def run_instar_create(self, *args, timeout=60):
        """Helper: invoke `instar create` with the given args."""
        instar = self.get_instar_binary()
        cmd = [str(instar), 'create', *[str(a) for a in args]]
        try:
            r = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout)
            return r.stdout, r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            return '', f'Timeout after {timeout}s', -1

    @staticmethod
    def _digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()


# ----------------------------------------------------------------------
# Error-path tests — pin the host CLI rejection contracts: the
# pre-checks and chain discovery on the backing, all of which
# run before any guest boots.
# ----------------------------------------------------------------------


class TestCommitErrorPaths(TestCommitSmoke):
    """Host CLI rejection contracts (pre-checks and chain discovery)."""

    def test_overlay_missing_rejected(self):
        """`instar commit` against a non-existent overlay is rejected."""
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / 'does_not_exist.qcow2'
            _, stderr, rc = self.run_instar_commit(missing)
            self.assertNotEqual(rc, 0,
                                'expected missing overlay to be rejected')
            self.assertIn(
                'does not exist', stderr,
                f'unexpected stderr: {stderr}')

    def test_overlay_without_backing_reference_rejected(self):
        """qcow2 overlay with no recorded backing and no `-b` is rejected."""
        with tempfile.TemporaryDirectory() as td:
            overlay = Path(td) / 'foo.qcow2'
            _, _, c_rc = self.run_instar_create(
                '-f', 'qcow2', str(overlay), '1M')
            self.assertEqual(c_rc, 0)
            _, stderr, rc = self.run_instar_commit(overlay)
            self.assertNotEqual(
                rc, 0,
                'expected overlay-without-backing to be rejected')
            self.assertIn(
                'no recorded backing file', stderr,
                f'unexpected stderr: {stderr}')

    def test_missing_backing_file_rejected(self):
        """`-b BASE` pointing at a missing file is rejected."""
        with tempfile.TemporaryDirectory() as td:
            overlay = Path(td) / 'foo.qcow2'
            _, _, c_rc = self.run_instar_create(
                '-f', 'qcow2', str(overlay), '1M')
            self.assertEqual(c_rc, 0)
            missing_backing = Path(td) / 'nope.qcow2'
            _, stderr, rc = self.run_instar_commit(
                overlay, '-b', str(missing_backing))
            self.assertNotEqual(rc, 0,
                                'expected missing backing to be rejected')
            self.assertIn(
                'does not exist', stderr,
                f'unexpected stderr: {stderr}')

    def test_explicit_base_against_non_parent_rejected(self):
        """`-b BASE` not naming the overlay's immediate parent is rejected."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            real_backing = td / 'base.qcow2'
            other_backing = td / 'other.qcow2'
            overlay = td / 'overlay.qcow2'
            for f in (real_backing, other_backing):
                _, _, rc = self.run_instar_create(
                    '-f', 'qcow2', str(f), '1M')
                self.assertEqual(rc, 0)
            _, _, rc = self.run_instar_create(
                '-f', 'qcow2', '-b', 'base.qcow2', '-F', 'qcow2',
                str(overlay), '1M')
            self.assertEqual(rc, 0)

            _, stderr, rc = self.run_instar_commit(
                overlay, '-b', str(other_backing))
            self.assertNotEqual(
                rc, 0,
                'expected -b naming a non-parent to be rejected')
            self.assertIn(
                'intermediate layer is not yet supported', stderr,
                f'unexpected stderr: {stderr}')

    def test_oversized_overlay_rejected(self):
        """Overlay with virtual size larger than the backing is rejected."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            backing = td / 'base.qcow2'
            overlay = td / 'overlay.qcow2'
            _, _, rc = self.run_instar_create(
                '-f', 'qcow2', str(backing), '1M')
            self.assertEqual(rc, 0)
            # Build an overlay larger than the backing.
            _, _, rc = self.run_instar_create(
                '-f', 'qcow2', '-b', 'base.qcow2', '-F', 'qcow2',
                str(overlay), '4M')
            self.assertEqual(rc, 0)

            _, stderr, rc = self.run_instar_commit(overlay)
            self.assertNotEqual(
                rc, 0,
                'expected oversized overlay to be rejected')
            self.assertIn(
                'exceeds backing virtual size', stderr,
                f'unexpected stderr: {stderr}')

    def test_qed_overlay_refused(self):
        """A qed overlay is refused by the format probe, byte-unchanged.

        instar keeps QED read-refused as deliberate policy (see
        docs/quirks/detection.md "QED read-refusal as policy").  QED's
        offset-0 header magic is recognised by the overlay format probe,
        which has no QED arm (commit is qcow2/vmdk only), so the commit
        is refused before any backing byte changes.  Unlike
        resize/rebase -- which render the Debug spelling "Qed" -- commit
        names the format lowercase "qed"; both are pinned as-is.
        qemu-img has no QED commit driver either, so this is not a
        divergence, only a refusal pin.
        """
        image = self.get_image('qed-simple')
        if not image.path.exists():
            self.skipTest(f'fixture not available: {image.path}')
        self.skip_if_hash_mismatch(image)
        with tempfile.TemporaryDirectory() as td:
            overlay = Path(td) / 'overlay.qed'
            shutil.copy(image.path, overlay)
            before = overlay.read_bytes()
            _, stderr, rc = self.run_instar_commit(overlay)
            self.assertNotEqual(rc, 0, f'unexpected stderr: {stderr}')
            self.assertIn(
                "format 'qed' does not support commit (qcow2 and vmdk only)",
                stderr,
                f'unexpected stderr: {stderr}')
            self.assert_bytes_identical(
                overlay.read_bytes(), before,
                'a refused commit must not touch the qed overlay')


class TestCommitBackingAllowlist(TestCommitSmoke):
    """The overlay's recorded backing is resolved inside the allowlist.

    Commit opens the backing for writing, and the overlay's recorded
    backing reference is image data. It must be resolved like every other
    chain operation resolves one, through ``backing-path-allowlist``
    (``$IMAGE_DIR`` by default): an overlay naming a file outside it must
    not get that file written, and the refusal must not depend on whether
    the file exists. Each layout is built at runtime with ``qemu-img
    create -u`` under a resolved temp root, so a TMPDIR reached through a
    symlink does not change the paths instar prints.
    """

    def _create_qcow2(self, path, *args):
        """Create a 1M qcow2 at `path` with ``qemu-img create``."""
        path.parent.mkdir(parents=True, exist_ok=True)
        r = subprocess.run(
            ['qemu-img', 'create', '-f', 'qcow2', *args, str(path), '1M'],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(
            r.returncode, 0, f'qemu-img create failed: {r.stderr!r}')
        return path

    def _create_overlay(self, image_dir, reference):
        """Create `image_dir/overlay.qcow2` recording `reference`, unchecked."""
        return self._create_qcow2(
            image_dir / 'overlay.qcow2', '-u', '-F', 'qcow2', '-b', reference)

    def _seed_overlay(self, overlay):
        """Give a commit something to write, when qemu-io is available.

        A commit that reached the wrong file would then visibly change
        it. The overlay is opened without its backing, which may be
        deliberately missing.
        """
        if shutil.which('qemu-io') is None:
            return
        spec = json.dumps({
            'driver': 'qcow2',
            'file': {'driver': 'file', 'filename': str(overlay)},
            'backing': None,
        })
        r = subprocess.run(
            ['qemu-io', '-c', 'write -P 0xab 0 64k', f'json:{spec}'],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(
            r.returncode, 0, f'qemu-io seed failed: {r.stderr!r}')

    @staticmethod
    def _masked(text, root, image_dir, reference):
        """Replace the per-layout strings with placeholders."""
        return (text.replace(str(image_dir), '<DIR>')
                .replace(reference, '<REF>')
                .replace(str(root), '<ROOT>'))

    def test_recorded_backing_outside_allowlist_not_written(self):
        """A recorded backing outside the allowlist is refused, unwritten."""
        self._require_qemu_img()
        for spelling in ('absolute', 'relative'):
            with self.subTest(spelling=spelling), \
                    tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                image_dir = root / 'images'
                victim = self._create_qcow2(root / 'outside' / 'victim.qcow2')
                if spelling == 'absolute':
                    reference = str(victim)
                else:
                    reference = '../outside/victim.qcow2'
                overlay = self._create_overlay(image_dir, reference)
                self._seed_overlay(overlay)
                before = self._digest(victim)

                _, stderr, rc = self.run_instar_commit(overlay)
                self.assertNotEqual(
                    rc, 0,
                    f'expected a backing outside the allowlist to be refused; '
                    f'stderr={stderr!r}')
                self.assertIn(
                    'outside allowed paths', stderr,
                    f'expected an allowlist refusal; stderr={stderr!r}')
                self.assertEqual(
                    self._digest(victim), before,
                    'a refused commit must not write the file the overlay names')

    def _run_present_absent(self, extra_args):
        """Commit an overlay naming an outside file, present and absent.

        Returns the masked (stdout, stderr, rc) for each layout.
        """
        results = []
        for present in (True, False):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                image_dir = root / 'images'
                target = root / 'outside' / 'target.qcow2'
                if present:
                    self._create_qcow2(target)
                reference = str(target)
                overlay = self._create_overlay(image_dir, reference)
                base = self._create_qcow2(image_dir / 'base.qcow2')
                args = [a.replace('{BASE}', str(base)) for a in extra_args]
                stdout, stderr, rc = self.run_instar_commit(overlay, *args)
                results.append((
                    self._masked(stdout, root, image_dir, reference),
                    self._masked(stderr, root, image_dir, reference),
                    rc,
                ))
        return results

    def _assert_same_refusal(self, results, what):
        (out_p, err_p, rc_p), (out_a, err_a, rc_a) = results
        self.assertNotEqual(rc_p, 0, f'{what}: expected a refusal; stderr={err_p!r}')
        self.assertEqual(rc_p, rc_a, f'{what}: exit status depends on whether the target exists')
        self.assertEqual(out_p, out_a, f'{what}: stdout depends on whether the target exists')
        self.assertEqual(err_p, err_a, f'{what}: stderr depends on whether the target exists')
        self.assertIn(
            'outside allowed paths', err_p,
            f'{what}: expected an allowlist refusal; stderr={err_p!r}')

    def test_implicit_refusal_independent_of_target_existence(self):
        """Without `-b`, the refusal is the same whether the target exists."""
        self._require_qemu_img()
        self._assert_same_refusal(self._run_present_absent([]), 'implicit -b')

    def test_explicit_refusal_independent_of_target_existence(self):
        """With `-b`, the recorded parent's refusal is the same either way."""
        self._require_qemu_img()
        self._assert_same_refusal(
            self._run_present_absent(['-b', '{BASE}']), 'explicit -b')

    def test_explicit_base_naming_absolute_recorded_parent_commits(self):
        """`-b` naming an absolute recorded parent inside the allowlist works."""
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            image_dir = Path(td).resolve() / 'images'
            base = self._create_qcow2(image_dir / 'base.qcow2')
            overlay = self._create_overlay(image_dir, str(base))
            for extra in ([], ['-b', str(base)], ['-b', 'base.qcow2']):
                with self.subTest(args=extra):
                    stdout, stderr, rc = self.run_instar_commit(overlay, *extra)
                    self.assertEqual(rc, 0, f'commit failed: stderr={stderr!r}')
                    self.assertIn('Image committed.', stdout,
                                  f'unexpected stdout: {stdout!r}')

    def test_explicit_base_does_not_reveal_recorded_parent_target(self):
        """With `-b`, a recorded parent outside the allowlist is never resolved.

        The recorded reference runs through a symlink to a directory
        outside the allowlist. The refusal may quote the reference as the
        overlay records it, but must not name where the symlink leads: a
        canonicalised image-derived path would disclose the host layout.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            image_dir = root / 'images'
            hidden = root / 'hidden-target-dir'
            victim = self._create_qcow2(hidden / 'victim.qcow2')
            (root / 'linkdir').symlink_to(hidden)
            reference = str(root / 'linkdir' / 'victim.qcow2')
            overlay = self._create_overlay(image_dir, reference)
            base = self._create_qcow2(image_dir / 'base.qcow2')
            before = self._digest(victim)

            _, stderr, rc = self.run_instar_commit(overlay, '-b', str(base))
            self.assertNotEqual(
                rc, 0, f'expected the recorded parent to be refused; stderr={stderr!r}')
            self.assertIn(
                "the overlay's recorded parent", stderr,
                f'unexpected stderr: {stderr!r}')
            self.assertIn(
                'outside allowed paths', stderr,
                f'expected an allowlist refusal; stderr={stderr!r}')
            self.assertNotIn(
                'hidden-target-dir', stderr,
                f'the refusal must not name a canonicalised recorded parent; '
                f'stderr={stderr!r}')
            self.assertEqual(self._digest(victim), before)

    def test_recorded_backing_never_falls_back_to_same_name(self):
        """A file sharing the recorded backing's name is not written.

        A read of this overlay would take ``base.qcow2`` beside it in
        place of a recorded absolute backing that cannot be used, but
        that file is only a namesake, so commit refuses rather than
        writing into it, and says to name the target with `-b`. Once the
        operator does name it, commit uses it.
        """
        self._require_qemu_img()
        for where in ('outside', 'missing inside'):
            with self.subTest(where=where), \
                    tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                image_dir = root / 'images'
                if where == 'outside':
                    recorded = root / 'bases' / 'base.qcow2'
                else:
                    recorded = image_dir / 'sub' / 'base.qcow2'
                namesake = self._create_qcow2(image_dir / 'base.qcow2')
                overlay = self._create_overlay(image_dir, str(recorded))
                self._seed_overlay(overlay)
                before = self._digest(namesake)

                _, stderr, rc = self.run_instar_commit(overlay)
                self.assertNotEqual(
                    rc, 0,
                    f'expected the recorded backing to be refused; '
                    f'stderr={stderr!r}')
                self.assertIn(
                    'pass -b BASE', stderr,
                    f'expected the refusal to point at -b; stderr={stderr!r}')
                self.assertNotIn(
                    'beside the image', stderr,
                    f'commit must not take the namesake; stderr={stderr!r}')
                self.assertEqual(
                    self._digest(namesake), before,
                    'a refused commit must not write the namesake')

                stdout, stderr, rc = self.run_instar_commit(
                    overlay, '-b', str(namesake))
                self.assertEqual(
                    rc, 0, f'commit with -b failed: stderr={stderr!r}')
                self.assertIn('Image committed.', stdout,
                              f'unexpected stdout: {stdout!r}')

    def test_explicit_base_outside_allowlist_commits(self):
        """`-b` naming a recorded parent in another directory commits.

        The parent is outside the default allowlist, so the overlay alone
        cannot reach it. The operator naming it with `-b`, in the
        spelling the overlay records or through a symlink to that
        directory, is enough: the two spellings are compared without
        looking at the parent.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            image_dir = root / 'images'
            base = self._create_qcow2(root / 'bases' / 'base.qcow2')
            (root / 'bases-link').symlink_to(root / 'bases')
            overlay = self._create_overlay(image_dir, str(base))

            _, stderr, rc = self.run_instar_commit(overlay)
            self.assertNotEqual(
                rc, 0, f'expected an implicit commit to be refused; '
                f'stderr={stderr!r}')
            self.assertIn(
                'outside allowed paths', stderr,
                f'expected an allowlist refusal; stderr={stderr!r}')

            for spelling, supplied in (
                    ('as recorded', base),
                    ('via symlink', root / 'bases-link' / 'base.qcow2')):
                with self.subTest(spelling=spelling):
                    stdout, stderr, rc = self.run_instar_commit(
                        overlay, '-b', str(supplied))
                    self.assertEqual(
                        rc, 0, f'commit with -b failed: stderr={stderr!r}')
                    self.assertIn('Image committed.', stdout,
                                  f'unexpected stdout: {stdout!r}')


# ----------------------------------------------------------------------
# Success-path tests — end-to-end through the host CLI and the
# commit guest lifecycle.
# ----------------------------------------------------------------------


class TestCommitSuccessPaths(TestCommitSmoke):
    """End-to-end commit success paths."""

    def _build_qcow2_overlay_pair(self, td):
        """Create a qcow2 backing + overlay pair.

        commit's success path is end-to-end exercised even for
        an empty overlay: the guest walks the L1, finds every
        entry zero, and reports ``clusters_committed: 0``. That's
        enough for a smoke test of the host CLI + guest plumbing;
        backing-side data parity is verified by
        ``TestCommitRoundTrip`` and ``TestCommitBaselineMatrix``.

        Returns ``(overlay, backing)`` paths.
        """
        td = Path(td)
        backing = td / 'base.qcow2'
        overlay = td / 'overlay.qcow2'

        _, stderr, rc = self.run_instar_create(
            '-f', 'qcow2', str(backing), '4M')
        self.assertEqual(rc, 0, stderr)
        _, stderr, rc = self.run_instar_create(
            '-f', 'qcow2', '-b', 'base.qcow2', '-F', 'qcow2',
            str(overlay), '4M')
        self.assertEqual(rc, 0, stderr)
        return overlay, backing

    def test_qcow2_commit_implicit_base(self):
        """`instar commit FILENAME` resolves the recorded backing."""
        with tempfile.TemporaryDirectory() as td:
            overlay, backing = self._build_qcow2_overlay_pair(td)
            stdout, stderr, rc = self.run_instar_commit(overlay)
            self.assertEqual(
                rc, 0,
                f'commit failed: stderr={stderr!r}')
            self.assertIn('Image committed.', stdout,
                          f'unexpected stdout: {stdout!r}')

            # Overlay's L2 entries should be cleared — qemu-img
            # info should report actual-size much smaller than the
            # overlay's virtual size (the overlay-clear pass
            # zeroes the L2 entries it committed). The backing's
            # data is confirmed by TestCommitRoundTrip.
            stdout, stderr, rc = self.run_instar_info(
                overlay, output_format='json')
            self.assertEqual(rc, 0, f'info failed: stderr={stderr!r}')
            info = json.loads(stdout)
            self.assertEqual(info.get('format'), 'qcow2')

    def test_qcow2_commit_explicit_base_matches_recorded(self):
        """Explicit `-b BASE` matching the recorded backing succeeds."""
        with tempfile.TemporaryDirectory() as td:
            overlay, backing = self._build_qcow2_overlay_pair(td)
            stdout, stderr, rc = self.run_instar_commit(
                overlay, '-b', str(backing))
            self.assertEqual(
                rc, 0,
                f'commit failed: stderr={stderr!r}')
            self.assertIn('Image committed.', stdout,
                          f'unexpected stdout: {stdout!r}')

    def test_qcow2_commit_quiet_suppresses_success(self):
        """`-q` suppresses the `Image committed.` success line."""
        with tempfile.TemporaryDirectory() as td:
            overlay, _ = self._build_qcow2_overlay_pair(td)
            stdout, stderr, rc = self.run_instar_commit(overlay, '-q')
            self.assertEqual(
                rc, 0,
                f'commit failed: stderr={stderr!r}')
            self.assertNotIn('Image committed.', stdout,
                             f'unexpected stdout: {stdout!r}')

    def test_qcow2_commit_json_envelope(self):
        """`--output json` emits the structured envelope."""
        with tempfile.TemporaryDirectory() as td:
            overlay, backing = self._build_qcow2_overlay_pair(td)
            stdout, stderr, rc = self.run_instar_commit(
                overlay, '--output', 'json')
            self.assertEqual(
                rc, 0,
                f'commit failed: stderr={stderr!r}')
            envelope = json.loads(stdout)
            self.assertEqual(envelope['overlay_format'], 'qcow2')
            self.assertEqual(envelope['backing_format'], 'qcow2')
            self.assertIn('clusters_committed', envelope)
            self.assertIn('bytes_committed', envelope)
            self.assertIn('overlay_clusters_cleared', envelope)

    def test_vmdk_commit_smoke(self):
        """vmdk monolithicSparse commit smoke, with an explicit ``-b``.

        The fixtures are built via ``qemu-img create`` rather than
        ``instar create``: instar's vmdk-with-backing create
        records ``parentCID=0xfffffffe`` (the sentinel for "no
        parent"), which makes the chain discovery on the backing
        miss the parent relationship.

        ``test_vmdk_commit_smoke_without_an_explicit_base`` is the
        same commit without the ``-b``, which the info operation's
        ``parentFileNameHint`` gap used to make impossible.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            backing = td / 'base.vmdk'
            overlay = td / 'overlay.vmdk'

            r = subprocess.run(
                ['qemu-img', 'create', '-f', 'vmdk', str(backing), '4M'],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(
                r.returncode, 0,
                f'qemu-img create backing failed: {r.stderr!r}')

            r = subprocess.run(
                ['qemu-img', 'create', '-f', 'vmdk',
                 '-o', 'backing_file=base.vmdk,backing_fmt=vmdk',
                 str(overlay), '4M'],
                capture_output=True, text=True, timeout=30,
                cwd=str(td))
            self.assertEqual(
                r.returncode, 0,
                f'qemu-img create overlay failed: {r.stderr!r}')

            stdout, stderr, rc = self.run_instar_commit(
                overlay, '-b', str(backing))
            self.assertEqual(0, rc, f'commit failed: {stderr!r}')
            self.assertIn('Image committed.', stdout,
                          f'unexpected stdout: {stdout!r}')

    def test_vmdk_commit_smoke_without_an_explicit_base(self):
        """vmdk commit finds the parent its descriptor names.

        qemu-img needs no ``-b`` here: it reads the parent out of the
        descriptor's ``parentFileNameHint``. instar refused every such
        commit until the info operation reported that field as the
        image's backing file, because the host pre-check compares the
        supplied base against the overlay's recorded parent and found
        nothing recorded to compare against.

        The refusal this replaces named the absence rather than the
        format -- "overlay has no recorded backing file; pass -b BASE
        to name one" -- so a regression here is a commit that refuses
        an image whose parent is written in it.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            backing = td / 'base.vmdk'
            overlay = td / 'overlay.vmdk'

            r = subprocess.run(
                ['qemu-img', 'create', '-f', 'vmdk', str(backing), '4M'],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(
                r.returncode, 0,
                f'qemu-img create backing failed: {r.stderr!r}')

            r = subprocess.run(
                ['qemu-img', 'create', '-f', 'vmdk',
                 '-o', 'backing_file=base.vmdk,backing_fmt=vmdk',
                 str(overlay), '4M'],
                capture_output=True, text=True, timeout=30,
                cwd=str(td))
            self.assertEqual(
                r.returncode, 0,
                f'qemu-img create overlay failed: {r.stderr!r}')

            stdout, stderr, rc = self.run_instar_commit(overlay)
            self.assertEqual(
                0, rc,
                f'commit must find the descriptor\'s recorded parent '
                f'without -b; stderr={stderr!r}')
            self.assertIn('Image committed.', stdout,
                          f'unexpected stdout: {stdout!r}')


# ----------------------------------------------------------------------
# Round-trip tests. For every supported
# (format, case) pair, build two byte-identical overlay+backing
# pairs, commit one with `instar commit` and the other with
# `qemu-img commit`, then assert the resulting info JSONs (both
# overlay and backing) are equivalent after the whitelist
# normalisation. Mirrors `TestRebaseRoundTrip`.
# ----------------------------------------------------------------------


class TestCommitRoundTrip(TestCommitSmoke):
    """instar commit output matches qemu-img commit output."""

    def _assert_round_trip(self, target, overlay_size, explicit_base,
                           seed_spec=None):
        """Shared driver: build two byte-identical overlay+backing
        pairs (one for instar, one for qemu-img), commit each with
        its respective binary, then compare the resulting overlay
        and backing info JSONs.

        Each pair lives in its own subdirectory under the shared
        temp dir so the backing can be named `base.<ext>`
        verbatim and explicit `-b base.<ext>` resolves against
        the chain entry's canonicalised basename.
        """
        self._require_qemu_img()
        if seed_spec == 'seed-64k' and shutil.which('qemu-io') is None:
            self.skipTest('system qemu-io not installed')

        ext = {'qcow2': 'qcow2', 'vmdk': 'vmdk'}[target]

        with tempfile.TemporaryDirectory() as td:
            td = Path(td)

            def _build_pair(subdir_name):
                """Create a backing + overlay (+ optional seed) pair
                inside `td / subdir_name`. Returns (overlay, backing).
                """
                pair_dir = td / subdir_name
                pair_dir.mkdir(parents=True, exist_ok=True)
                base = pair_dir / f'base.{ext}'
                overlay = pair_dir / f'overlay.{ext}'

                r = subprocess.run(
                    ['qemu-img', 'create', '-f', target,
                     str(base), overlay_size],
                    capture_output=True, text=True, timeout=30)
                self.assertEqual(
                    r.returncode, 0,
                    f'qemu-img create base failed: {r.stderr!r}')
                r = subprocess.run(
                    ['qemu-img', 'create', '-f', target,
                     '-o',
                     f'backing_file={base.name},backing_fmt={target}',
                     str(overlay), overlay_size],
                    capture_output=True, text=True, timeout=30,
                    cwd=str(pair_dir))
                self.assertEqual(
                    r.returncode, 0,
                    f'qemu-img create overlay failed: {r.stderr!r}')

                if seed_spec == 'seed-64k':
                    r = subprocess.run(
                        ['qemu-io', '-f', target,
                         '-c', 'write -P 0xab 0 64k', str(overlay)],
                        capture_output=True, text=True, timeout=30)
                    self.assertEqual(
                        r.returncode, 0,
                        f'qemu-io seed failed: {r.stderr!r}')

                return overlay, base

            overlay_a, base_a = _build_pair('instar')
            overlay_b, base_b = _build_pair('qemu')

            # --- instar commit on pair A -------------------------
            i_args = []
            if explicit_base is not None:
                i_args += ['-b', explicit_base]
            _, stderr, rc = self.run_instar_commit(
                overlay_a, *i_args, timeout=120)
            if rc != 0:
                # A vmdk overlay with a grain to merge is refused by the
                # guest (#1198). An *empty* vmdk overlay commits, so the
                # escape is the seeded case alone: a blanket vmdk escape
                # reported every vmdk failure as whatever gap was open
                # at the time, which is how #1198 stayed hidden behind
                # #1007's host-side refusal.
                if target == 'vmdk' and seed_spec == 'seed-64k':
                    self.skipTest(
                        f'vmdk round-trip: a seeded vmdk commit is refused '
                        f'by the guest, issue 1198 (stderr={stderr!r})')
                self.fail(f'instar commit failed: stderr={stderr!r}')

            # --- qemu-img commit on pair B -----------------------
            q_args = ['qemu-img', 'commit']
            if explicit_base is not None:
                q_args += ['-b', explicit_base]
            q_args.append(str(overlay_b))
            r = subprocess.run(
                q_args, capture_output=True, text=True, timeout=60,
                cwd=str(overlay_b.parent))
            self.assertEqual(
                r.returncode, 0,
                f'qemu-img commit failed: stderr={r.stderr!r}')

            # --- Compare overlay info JSONs ----------------------
            overlay_a_info = subprocess.run(
                ['qemu-img', 'info', '--output=json', str(overlay_a)],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(overlay_a_info.returncode, 0,
                             overlay_a_info.stderr)
            overlay_b_info = subprocess.run(
                ['qemu-img', 'info', '--output=json', str(overlay_b)],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(overlay_b_info.returncode, 0,
                             overlay_b_info.stderr)

            # Each side has its own absolute paths; let
            # `assert_info_equivalent` substitute the overlay
            # paths to `$FILENAME`, and substitute the backing
            # paths to `$BASE` manually.
            actual_overlay = (overlay_a_info.stdout
                              .replace(str(base_a), '$BASE'))
            expected_overlay = (overlay_b_info.stdout
                                .replace(str(base_b), '$BASE'))
            assert_info_equivalent(
                self, actual_overlay, expected_overlay, target,
                tmp_path=str(overlay_a),
                expected_tmp_path=str(overlay_b),
                msg=f'commit round-trip ({target}, {overlay_size}, '
                    f'explicit_base={explicit_base!r}, '
                    f'seed={seed_spec!r}) overlay')

            # --- Compare backing info JSONs ----------------------
            base_a_info = subprocess.run(
                ['qemu-img', 'info', '--output=json', str(base_a)],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(base_a_info.returncode, 0,
                             base_a_info.stderr)
            base_b_info = subprocess.run(
                ['qemu-img', 'info', '--output=json', str(base_b)],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(base_b_info.returncode, 0,
                             base_b_info.stderr)

            assert_info_equivalent(
                self, base_a_info.stdout, base_b_info.stdout,
                target, tmp_path=str(base_a),
                expected_tmp_path=str(base_b),
                msg=f'commit round-trip ({target}, {overlay_size}, '
                    f'explicit_base={explicit_base!r}, '
                    f'seed={seed_spec!r}) backing')

    def test_qcow2_implicit_empty_round_trip_matches_qemu(self):
        """qcow2 implicit-`-b` commit matches qemu-img's exactly."""
        self._assert_round_trip(
            target='qcow2', overlay_size='1M',
            explicit_base=None)

    def test_qcow2_implicit_seeded_round_trip_matches_qemu(self):
        """qcow2 implicit-`-b` seeded commit matches qemu-img."""
        self._assert_round_trip(
            target='qcow2', overlay_size='1M',
            explicit_base=None, seed_spec='seed-64k')

    def test_qcow2_explicit_seeded_round_trip_matches_qemu(self):
        """qcow2 explicit-`-b` seeded commit matches qemu-img."""
        self._assert_round_trip(
            target='qcow2', overlay_size='1M',
            explicit_base='base.qcow2', seed_spec='seed-64k')

    def test_vmdk_explicit_round_trip_matches_qemu(self):
        """vmdk explicit-`-b` seeded commit matches qemu-img.

        This case was gated on the info operation's vmdk
        `parentFileNameHint` gap, which refused the commit on the
        host before it could be compared against qemu-img's. With
        that closed it reaches the guest and is refused there
        instead, which is #1198 -- a second defect the first was
        hiding. The skip now names it, and the empty vmdk cases,
        which the same escape used to cover, run for real.
        """
        self._assert_round_trip(
            target='vmdk', overlay_size='1M',
            explicit_base='base.vmdk', seed_spec='seed-64k')


# ----------------------------------------------------------------------
# Cross-version baseline matrix. For every
# entry in COMMIT_CASES the test builds the same fixtures the
# generator built, runs ``instar commit``, then asserts both the
# resulting overlay info JSON and the resulting backing info JSON
# match the version-pinned baselines recorded in
# ``instar-testdata/expected-outputs/commit-overlay-info-json/``
# and ``commit-backing-info-json/`` respectively.
# ----------------------------------------------------------------------


# Cases here must mirror COMMIT_CASES in
# `instar-testdata/scripts/generate-baselines.py`. The tuple
# shape is `(case_name, overlay_size, explicit_base_or_None,
# [seed_spec])`. The matrix tests build the same overlay +
# backing fixtures the generator did and run instar commit
# against them.
COMMIT_CASES = {
    'qcow2': [
        ('1M-empty-implicit',  '1M',  None),
        ('1M-empty-explicit',  '1M',  'base.qcow2'),
        ('64M-empty-implicit', '64M', None),
        ('1M-seeded-implicit',  '1M',  None,         'seed-64k'),
        ('1M-seeded-explicit',  '1M',  'base.qcow2', 'seed-64k'),
        ('64M-seeded-implicit', '64M', None,         'seed-64k'),
    ],
    'vmdk': [
        ('1M-empty-explicit',  '1M',  'base.vmdk'),
        ('1M-seeded-explicit', '1M',  'base.vmdk', 'seed-64k'),
    ],
}


def _version_key(v):
    """Sort key for semver-shape version strings like '10.2.0'."""
    return tuple(int(p) for p in v.split('.'))


class TestCommitBaselineMatrix(TestCommitSmoke):
    """Cross-version baseline comparison for every (target, case) pair.

    For each entry in COMMIT_CASES the test builds the same
    backing + overlay (+ optional seed) the generator built,
    runs ``instar commit`` then ``qemu-img info --output=json``
    on both the overlay and the backing, and asserts the
    resulting JSONs match the version-pinned baselines in
    ``instar-testdata/expected-outputs/commit-overlay-info-json/``
    and ``instar-testdata/expected-outputs/commit-backing-info-json/``.

    Mirrors ``TestRebaseBaselineMatrix`` line-for-line, with the
    commit-specific tweaks: two parallel baseline buckets, an
    optional ``qemu-io`` seed step between create and commit,
    and ``explicit_base`` instead of ``rebase_flags``.
    """

    @classmethod
    def _overlay_baseline_root(cls, target):
        return (cls._testdata_root / 'expected-outputs' /
                'commit-overlay-info-json' / target)

    @classmethod
    def _backing_baseline_root(cls, target):
        return (cls._testdata_root / 'expected-outputs' /
                'commit-backing-info-json' / target)

    def _baseline_version_dir(self, target):
        """Pick the version dir under <target>/ matching the installed
        qemu-img. Falls back to the most-recent recorded version.

        Returns the (overlay_dir, backing_dir) tuple, or
        (None, None) if the matrix isn't populated for this
        target.
        """
        overlay_root = self._overlay_baseline_root(target)
        backing_root = self._backing_baseline_root(target)
        if not overlay_root.exists() or not backing_root.exists():
            return None, None
        names = [p.name for p in overlay_root.iterdir() if p.is_dir()]
        if not names:
            return None, None
        # Full-version selection (base helper); the same chosen version
        # dir name indexes both the overlay and backing baseline trees.
        chosen = self._select_version_match(names, self._qemu_version)
        if chosen is None:
            names.sort(key=_version_key)
            chosen = names[-1]
        return overlay_root / chosen, backing_root / chosen

    def _baseline_overlay_stdout(self, target, case_name):
        overlay_dir, _ = self._baseline_version_dir(target)
        if overlay_dir is None:
            return None
        p = overlay_dir / f'{case_name}.stdout.txt'
        return p if p.exists() else None

    def _baseline_backing_stdout(self, target, case_name):
        _, backing_dir = self._baseline_version_dir(target)
        if backing_dir is None:
            return None
        p = backing_dir / f'{case_name}.stdout.txt'
        return p if p.exists() else None

    def _baseline_meta(self, target, case_name):
        overlay_dir, _ = self._baseline_version_dir(target)
        if overlay_dir is None:
            return None
        p = overlay_dir / f'{case_name}.meta.json'
        if not p.exists():
            return None
        with open(p) as f:
            return json.load(f)

    def test_commit_cases_match_baselines(self):
        """Every baseline on disk must have a matching COMMIT_CASES entry.

        Walks <testdata>/expected-outputs/commit-overlay-info-json/<target>/<version>/
        for each known target and asserts the set of <case>.stdout.txt
        filenames matches the case-name set in COMMIT_CASES[target].
        Catches drift between this mirror and the generator.
        """
        for target, cases in COMMIT_CASES.items():
            overlay_dir, _ = self._baseline_version_dir(target)
            if overlay_dir is None:
                self.skipTest(f'no baseline dir for target {target}')
            on_disk = {
                p.stem.rsplit('.stdout', 1)[0]
                for p in overlay_dir.glob('*.stdout.txt')
            }
            in_mirror = {c[0] for c in cases}
            missing_from_mirror = on_disk - in_mirror
            missing_from_disk = in_mirror - on_disk
            self.assertEqual(
                missing_from_mirror, set(),
                f'{target}: baselines on disk not in COMMIT_CASES: '
                f'{missing_from_mirror}'
            )
            self.assertEqual(
                missing_from_disk, set(),
                f'{target}: COMMIT_CASES entries with no baseline: '
                f'{missing_from_disk}. Regenerate baselines via '
                f'instar-testdata/scripts/generate-baselines.py '
                f'--command commit.'
            )


def _make_commit_baseline_test(target, case):
    """Factory: one test method per (target, case)."""
    case_name = case[0]
    overlay_size = case[1]
    explicit_base = case[2]
    seed_spec = case[3] if len(case) > 3 else None

    def test(self):
        overlay_baseline = self._baseline_overlay_stdout(target, case_name)
        backing_baseline = self._baseline_backing_stdout(target, case_name)
        if overlay_baseline is None or backing_baseline is None:
            self.skipTest(
                f'no baseline for {target}/{case_name} '
                f'(installed qemu version not in matrix?)'
            )
        meta = self._baseline_meta(target, case_name)
        if meta is None:
            self.skipTest(f'no meta.json for {target}/{case_name}')
        if meta.get('commit_return_code', 0) != 0:
            self.skipTest(
                f'baseline has commit_return_code='
                f'{meta["commit_return_code"]} (qemu-img rejected case)'
            )
        if meta.get('overlay_info_return_code', 0) != 0:
            self.skipTest(
                f'baseline has overlay_info_return_code='
                f'{meta["overlay_info_return_code"]}'
            )
        if meta.get('backing_info_return_code', 0) != 0:
            self.skipTest(
                f'baseline has backing_info_return_code='
                f'{meta["backing_info_return_code"]}'
            )
        if shutil.which('qemu-img') is None:
            self.skipTest('system qemu-img not installed for info step')
        if seed_spec == 'seed-64k' and shutil.which('qemu-io') is None:
            self.skipTest('system qemu-io not installed for seed step')

        ext = {'qcow2': 'qcow2', 'vmdk': 'vmdk'}[target]
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            base = td / f'base.{ext}'
            overlay = td / f'overlay.{ext}'

            # Mirror the generator's fixture build (per-case
            # subdirectory + `base.<ext>` / `overlay.<ext>` so
            # explicit `-b` matches the chain entry verbatim).
            # Using `qemu-img create` for the fixtures keeps
            # instar's create-side writer divergences out of the
            # commit-output comparison.
            r = subprocess.run(
                ['qemu-img', 'create', '-f', target,
                 str(base), overlay_size],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(
                r.returncode, 0,
                f'qemu-img create base failed: {r.stderr!r}')
            r = subprocess.run(
                ['qemu-img', 'create', '-f', target,
                 '-o', f'backing_file={base.name},backing_fmt={target}',
                 str(overlay), overlay_size],
                capture_output=True, text=True, timeout=30,
                cwd=str(td))
            self.assertEqual(
                r.returncode, 0,
                f'qemu-img create overlay failed: {r.stderr!r}')

            if seed_spec == 'seed-64k':
                r = subprocess.run(
                    ['qemu-io', '-f', target,
                     '-c', 'write -P 0xab 0 64k', str(overlay)],
                    capture_output=True, text=True, timeout=30)
                self.assertEqual(
                    r.returncode, 0,
                    f'qemu-io seed failed: {r.stderr!r}')

            # Run instar commit with the same -b shape the
            # baseline used.
            instar_args = []
            if explicit_base is not None:
                instar_args += ['-b', explicit_base]
            _, stderr, rc = self.run_instar_commit(
                overlay, *instar_args, timeout=120)
            if rc != 0:
                # Seeded only; see the note in
                # `TestCommitRoundTrip._assert_round_trip`.
                if target == 'vmdk' and seed_spec == 'seed-64k':
                    self.skipTest(
                        f'vmdk matrix: a seeded vmdk commit is refused by '
                        f'the guest, issue 1198 (stderr={stderr!r})')
                self.fail(
                    f'instar commit failed for {target}/{case_name}: '
                    f'stderr={stderr!r}')

            # Probe both the overlay and the backing.
            overlay_info = subprocess.run(
                ['qemu-img', 'info', '--output=json', str(overlay)],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(
                overlay_info.returncode, 0,
                f'qemu-img info(overlay) failed for {target}/{case_name}: '
                f'stderr={overlay_info.stderr!r}'
            )
            backing_info = subprocess.run(
                ['qemu-img', 'info', '--output=json', str(base)],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(
                backing_info.returncode, 0,
                f'qemu-img info(backing) failed for {target}/{case_name}: '
                f'stderr={backing_info.stderr!r}'
            )

            # The generator normalises absolute paths in the
            # recorded baselines to `$BASE` / `$FILENAME`. The
            # OVERLAY baseline records the overlay's filename as
            # `$FILENAME` and the backing reference as `$BASE`.
            # The BACKING baseline records the backing's filename
            # as `$BASE` and has no overlay reference.
            #
            # `assert_info_equivalent` handles one absolute-path
            # substitution via its `tmp_path=` arg (replacing
            # `str(path)` with `$FILENAME`). For the OVERLAY
            # comparison we substitute `$BASE` manually and let
            # the helper do `$FILENAME`. For the BACKING
            # comparison we substitute `$BASE` manually and pass
            # `tmp_path=None` so the helper doesn't re-substitute.
            actual_overlay = (overlay_info.stdout
                              .replace(str(base), '$BASE'))
            actual_backing = (backing_info.stdout
                              .replace(str(base), '$BASE'))
            assert_info_equivalent(
                self, actual_overlay, overlay_baseline.read_text(),
                target, tmp_path=str(overlay),
                msg=f'{target}/{case_name} overlay',
            )
            assert_info_equivalent(
                self, actual_backing, backing_baseline.read_text(),
                target, tmp_path=None,
                msg=f'{target}/{case_name} backing',
            )

    test.__name__ = (
        f'test_baseline_{target}_{case_name.replace("-", "_")}'
    )
    test.__doc__ = (
        f'instar commit {target} {case_name} matches the qemu-img baseline.'
    )
    return test


for _target, _cases in COMMIT_CASES.items():
    for _case in _cases:
        _name = (
            f'test_baseline_{_target}_{_case[0].replace("-", "_")}'
        )
        setattr(
            TestCommitBaselineMatrix, _name,
            _make_commit_baseline_test(_target, _case),
        )


# ----------------------------------------------------------------------
# Internal-snapshot COW. Commit merges into a snapshot-bearing
# backing by copy-on-write (GitHub #420) and preserves an
# overlay's internal snapshots by leaving the overlay untouched
# (#423); earlier builds refused both shapes. The proof is
# qemu-parity, NOT before/after byte identity: the placement of
# COW output is unconstrained because qemu's own placement is
# nondeterministic run-to-run at 512-byte clusters. The committed
# backing must be `qemu-img compare`-identical to a `qemu-img
# commit` twin and `qemu-img check`-clean, and every pre-existing
# snapshot's virtual view (via the snapshot read-back oracle) must
# equal the qemu twin's read-back for that op. A backing snapshot fully
# covers the committed extent, so its read-back is additionally
# PRESERVED (== pre-commit); an overlay snapshot may read through
# the freshly-committed backing where it has no allocation, so its
# read-back can change — but always matches the qemu twin exactly.
# ----------------------------------------------------------------------


class TestCommitSnapshotCow(TestCommitSmoke):
    """Backing- and overlay-snapshot COW parity vs qemu (#420/#423)."""

    def _build_fixture(self, fixture_dir, cluster_size=65536,
                       base_snapshot=False,
                       base_post_snapshot_write=False,
                       overlay_snapshot=False,
                       overlay_post_snapshot_write=True):
        """Build the commit-into-snapshot-bearing-backing fixture in `fixture_dir`.

        base.qcow2 (64M, pattern 0xaa at [1M,3M)) at
        `cluster_size`, optional `snapshot -c snap1` on the base,
        overlay.qcow2 backed by it (relative name) with pattern
        0xcc at [1536k,2560k) — the snapshot-shared extent where a
        blind data-cluster overwrite would bleed the committed
        pattern into snap1. `cluster_size=512` drives COW across a
        refcount-refblock boundary, exercising refcount growth
        during COW.

        With `base_post_snapshot_write`, a 0xbb write into the
        base's active layer at [512k,1536k) after snap1 COWs the
        base's active L2 (owned, OFLAG_COPIED set) while the 0xaa
        data clusters stay snapshot-shared — the mixed shape that
        needs data-cluster COW but not L2-table COW.

        With `overlay_snapshot`, the base is left snapshot-free
        and the overlay instead gets `snapshot -c osnap` after
        the 0xcc write, then (unless
        `overlay_post_snapshot_write` is False) a post-snapshot
        0xdd write at [2M,3M). `overlay_post_snapshot_write=False`
        gives the second-order shape: the snapshot taken after
        all overlay writes.
        """
        fixture_dir = Path(fixture_dir)
        fixture_dir.mkdir(parents=True, exist_ok=True)
        opt = f'cluster_size={cluster_size}'
        self._run_tool(
            ['qemu-img', 'create', '-f', 'qcow2', '-o', opt,
             'base.qcow2', '64M'],
            fixture_dir)
        self._run_tool(
            ['qemu-io', '-f', 'qcow2', '-c', 'write -P 0xaa 1M 2M',
             'base.qcow2'],
            fixture_dir)
        if base_snapshot:
            self._run_tool(
                ['qemu-img', 'snapshot', '-c', 'snap1', 'base.qcow2'],
                fixture_dir)
            if base_post_snapshot_write:
                self._run_tool(
                    ['qemu-io', '-f', 'qcow2', '-c', 'write -P 0xbb 512k 1M',
                     'base.qcow2'],
                    fixture_dir)
        self._run_tool(
            ['qemu-img', 'create', '-f', 'qcow2',
             '-o', f'{opt},backing_file=base.qcow2,backing_fmt=qcow2',
             'overlay.qcow2', '64M'],
            fixture_dir)
        self._run_tool(
            ['qemu-io', '-f', 'qcow2', '-c', 'write -P 0xcc 1536k 1M',
             'overlay.qcow2'],
            fixture_dir)
        if overlay_snapshot:
            self._run_tool(
                ['qemu-img', 'snapshot', '-c', 'osnap', 'overlay.qcow2'],
                fixture_dir)
            if overlay_post_snapshot_write:
                self._run_tool(
                    ['qemu-io', '-f', 'qcow2', '-c', 'write -P 0xdd 2M 1M',
                     'overlay.qcow2'],
                    fixture_dir)
        return fixture_dir / 'overlay.qcow2', fixture_dir / 'base.qcow2'

    # -- COW parity helpers ---------------------------------------------

    def _pristine_twin(self, instar_overlay):
        """Copy the fixture dir to a sibling qemu twin, before instar runs.

        Returns the twin's overlay path, to hand to
        `_qemu_commit_twin` after the instar commit. The whole
        directory is copied so the overlay's relative `base.qcow2`
        backing resolves inside the twin.

        Call this *before* `run_instar_commit`. `instar commit`
        modifies the backing in place, so a copy taken afterwards is a
        copy of instar's own output: `qemu-img commit` in it then
        re-commits data that is already there, which is a no-op, and
        the parity assertion compares instar's result against a
        near-copy of itself. These two tests did exactly that until
        #571, and passed.
        """
        src_dir = instar_overlay.parent
        twin_dir = src_dir.parent / (src_dir.name + '_qemu')
        shutil.copytree(src_dir, twin_dir)
        return twin_dir / instar_overlay.name

    def _qemu_commit_twin(self, twin_overlay):
        """`qemu-img commit` the pristine twin. Returns (overlay, base).

        Takes the path `_pristine_twin` returned, and asserts the
        commit actually changed the twin's backing. That is the
        signature of the #571 defect, measured: a twin derived from
        instar's post-commit state gives a byte-identical base before
        and after `qemu-img commit`, because there is nothing left to
        commit. Every fixture here writes data into its overlay, so a
        reference commit that changes nothing means the reference is
        not independent, and the parity assertions that follow would
        be comparing instar against itself.
        """
        twin_dir = twin_overlay.parent
        twin_base = twin_dir / 'base.qcow2'
        before = self._digest(twin_base)
        self._run_tool(['qemu-img', 'commit', twin_overlay.name], twin_dir)
        self.assertNotEqual(
            before, self._digest(twin_base),
            'the reference `qemu-img commit` changed nothing, so the twin '
            'was not pristine: it must be copied before instar commits')
        return twin_overlay, twin_base

    def _assert_compare_identical(self, a, b):
        r = subprocess.run(
            ['qemu-img', 'compare', str(a), str(b)],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(
            r.returncode, 0,
            f'qemu-img compare {a} vs {b}: rc={r.returncode} '
            f'stdout={r.stdout!r} stderr={r.stderr!r}')

    def _assert_check_clean(self, image):
        r = subprocess.run(
            ['qemu-img', 'check', str(image)],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(
            r.returncode, 0,
            f'qemu-img check {image} not clean: rc={r.returncode} '
            f'stdout={r.stdout!r} stderr={r.stderr!r}')

    def test_backing_internal_snapshots_cow(self):
        """Commit into a snapshot-bearing backing COWs and preserves it (#420).

        Before copy-on-write, this shape silently corrupted snap1:
        the blind data-cluster overwrite bled the committed
        pattern into the snapshot's virtual view while `qemu-img
        check` stayed clean. Commit now copies the
        snapshot-shared data clusters and L2 tables instead. Over
        cluster sizes {65536, 512} (the cs=512 leg crossing a
        refblock boundary to exercise refcount growth during
        COW) and with/without a post-snapshot write into the
        base's active layer, assert:

        - the commit succeeds (rc 0);
        - instar's committed backing is `qemu-img compare`-
          identical to a `qemu-img commit` twin and check-clean;
        - snap1's read-back is PRESERVED (== pre-commit) and
          equals the qemu twin's snap1 read-back.
        """
        self._require_qemu_tools()
        for cs in (65536, 512):
            for psw in (False, True):
                with self.subTest(cluster_size=cs, base_post_write=psw), \
                        tempfile.TemporaryDirectory() as td:
                    overlay, base = self._build_fixture(
                        Path(td) / 'fixture', cluster_size=cs,
                        base_snapshot=True,
                        base_post_snapshot_write=psw)
                    snap1_pre = snapshot_readback('qemu-img', base, 'snap1')
                    twin_pristine = self._pristine_twin(overlay)

                    _, stderr, rc = self.run_instar_commit(
                        overlay, timeout=120)
                    self.assertEqual(
                        rc, 0,
                        f'COW commit into snapshot-bearing backing failed; '
                        f'stderr={stderr!r}')

                    twin_overlay, twin_base = self._qemu_commit_twin(
                        twin_pristine)
                    # Active-view parity + check clean.
                    self._assert_compare_identical(base, twin_base)
                    self._assert_check_clean(base)
                    # snap1 preserved and == qemu twin.
                    snap1_post = snapshot_readback('qemu-img', base, 'snap1')
                    snap1_twin = snapshot_readback(
                        'qemu-img', twin_base, 'snap1')
                    self.assertEqual(
                        snap1_post, snap1_pre,
                        'commit must preserve the backing snapshot')
                    self.assertEqual(
                        snap1_post, snap1_twin,
                        'snap1 read-back must equal the qemu twin')

    def test_overlay_internal_snapshots_cow(self):
        """Commit from a snapshot-bearing overlay preserves it (#423).

        The post-commit overlay-clear pass zeroes the active L2
        entries; run on a snapshot-bearing overlay it once dropped
        snapshot-shared clusters' refcounts to 0 without
        accounting for osnap's reference (check-dirty
        `refcount=0 reference=1`). qemu preserves overlay
        snapshots on commit; instar skips the clear pass when the
        overlay carries snapshots, leaving it byte-unchanged. Over
        cluster sizes {65536, 512} × the two overlay-snapshot
        shapes (second-order and post-snapshot-write), assert:

        - the commit succeeds (rc 0);
        - the committed backing and the overlay's active view
          are both `qemu-img compare`-identical to a `qemu-img
          commit` twin, and both images are check-clean;
        - osnap's read-back equals the qemu twin's osnap
          read-back. (Unlike a backing snapshot, an overlay
          snapshot reads through the freshly-committed backing
          where it has no allocation, so its read-back may differ
          from pre-commit — but must match qemu exactly.)
        """
        self._require_qemu_tools()
        for cs in (65536, 512):
            for shape, post_write in (
                    ('second-order', False),
                    ('post-snapshot-write', True)):
                with self.subTest(cluster_size=cs, shape=shape), \
                        tempfile.TemporaryDirectory() as td:
                    overlay, base = self._build_fixture(
                        Path(td) / 'fixture', cluster_size=cs,
                        overlay_snapshot=True,
                        overlay_post_snapshot_write=post_write)
                    twin_pristine = self._pristine_twin(overlay)

                    _, stderr, rc = self.run_instar_commit(
                        overlay, timeout=120)
                    self.assertEqual(
                        rc, 0,
                        f'COW commit from snapshot-bearing overlay ({shape}) '
                        f'failed; stderr={stderr!r}')

                    twin_overlay, twin_base = self._qemu_commit_twin(
                        twin_pristine)
                    # Backing + overlay active views parity, check clean.
                    self._assert_compare_identical(base, twin_base)
                    self._assert_compare_identical(overlay, twin_overlay)
                    self._assert_check_clean(base)
                    self._assert_check_clean(overlay)
                    # osnap read-back == qemu twin (read-through-aware).
                    osnap_post = snapshot_readback(
                        'qemu-img', overlay, 'osnap')
                    osnap_twin = snapshot_readback(
                        'qemu-img', twin_overlay, 'osnap')
                    self.assertEqual(
                        osnap_post, osnap_twin,
                        'osnap read-back must equal the qemu twin')


# ----------------------------------------------------------------------
# Backing classification tests. The commit guest composes its
# backing-side writes with crates/qcow2-write +
# crates/qcow2-write-exec, which changed behaviour on four backing
# shapes relative to the earlier hand-written writer. These tests
# pin each change: typed refusals for unknown/compression
# incompatible feature bits, compressed backing clusters and
# sparse refcount tables, and the deliberate widening of the
# refcount-block staging capacity.
# ----------------------------------------------------------------------


class TestCommitBackingClassification(TestCommitSmoke):
    """Backing-side refusals and refcount-block capacity widening."""

    @staticmethod
    def _refcount_table_entries(path):
        """Return the qcow2 refcount table's u64 BE entries."""
        import struct
        with open(path, 'rb') as f:
            hdr = f.read(64)
            cluster_bits = struct.unpack('>I', hdr[20:24])[0]
            rt_offset = struct.unpack('>Q', hdr[48:56])[0]
            rt_clusters = struct.unpack('>I', hdr[56:60])[0]
            f.seek(rt_offset)
            rt = f.read(rt_clusters * (1 << cluster_bits))
        return [
            struct.unpack('>Q', rt[i:i + 8])[0]
            for i in range(0, len(rt), 8)
        ]

    def test_refuse_compressed_backing(self):
        """Commit into a compressed-cluster backing refuses pre-mutation.

        Before commit's backing writes moved onto the qcow2-write
        crate, this shape was LIVE CORRUPTION — the per-cluster
        loop masked the compressed backing L2 entry with
        `L2_OFFSET_MASK` and wrote raw overlay data over the
        shared host cluster, silently destroying the deflate
        streams of every virtual cluster packed into it
        (`qemu-img check` stays clean; reads fail later). The
        qcow2-write classifier now refuses `CompressedCluster`
        with the existing compressed-cluster wire code before any
        backing byte changes: the overlay commits a single
        cluster, so the refusal precedes every write and the
        backing must be byte-unchanged.
        """
        self._require_qemu_tools()
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            # Backing with 4 compressed clusters, packed into a
            # shared host cluster by qemu-img convert -c.
            self._run_tool(
                ['qemu-img', 'create', '-f', 'qcow2', 'src.qcow2', '1M'],
                td)
            self._run_tool(
                ['qemu-io', '-f', 'qcow2',
                 '-c', 'write -P 0x11 0 64k',
                 '-c', 'write -P 0x22 64k 64k',
                 '-c', 'write -P 0x33 128k 64k',
                 '-c', 'write -P 0x44 192k 64k',
                 'src.qcow2'],
                td)
            self._run_tool(
                ['qemu-img', 'convert', '-c', '-O', 'qcow2',
                 'src.qcow2', 'backing.qcow2'],
                td)
            # Single-cluster overlay write over virtual cluster 1.
            self._run_tool(
                ['qemu-img', 'create', '-f', 'qcow2',
                 '-o', 'backing_file=backing.qcow2,backing_fmt=qcow2',
                 'overlay.qcow2', '1M'],
                td)
            self._run_tool(
                ['qemu-io', '-f', 'qcow2', '-c', 'write -P 0xbb 64k 64k',
                 'overlay.qcow2'],
                td)

            backing = td / 'backing.qcow2'
            overlay = td / 'overlay.qcow2'
            backing_before = self.sha256(backing)
            overlay_before = self.sha256(overlay)

            _, stderr, rc = self.run_instar_commit(overlay, timeout=120)
            self.assertNotEqual(
                rc, 0,
                f'expected compressed backing to be refused; '
                f'stderr={stderr!r}')
            self.assertIn(
                'format does not support commit', stderr,
                f'unexpected stderr: {stderr!r}')
            self.assertEqual(
                self.sha256(backing), backing_before,
                'a refused commit must not touch the backing '
                '(the pre-qcow2-write commit silently corrupted this shape)')
            self.assertEqual(
                self.sha256(overlay), overlay_before,
                'a refused commit must not touch the overlay')

    def test_refuse_backing_unknown_incompatible(self):
        """A backing with the zstd/unknown incompatible bit refuses.

        The qcow2 spec requires refusing unknown
        incompatible feature bits, but commit previously
        proceeded. The qcow2-write envelope now gates the backing
        header before any staging (new wire code 16,
        ERROR_BACKING_UNSUPPORTED). Preferred fixture is a stock
        ``compression_type=zstd`` image; when this qemu-img build
        lacks zstd the test sets an unused incompatible bit in
        the backing header directly.
        """
        self._require_qemu_tools()
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            backing = td / 'backing.qcow2'
            overlay = td / 'overlay.qcow2'

            r = subprocess.run(
                ['qemu-img', 'create', '-f', 'qcow2',
                 '-o', 'compression_type=zstd', str(backing), '1M'],
                capture_output=True, text=True, timeout=30)
            zstd_ok = r.returncode == 0
            if not zstd_ok:
                self._run_tool(
                    ['qemu-img', 'create', '-f', 'qcow2',
                     'backing.qcow2', '1M'],
                    td)
            self._run_tool(
                ['qemu-img', 'create', '-f', 'qcow2',
                 '-o', 'backing_file=backing.qcow2,backing_fmt=qcow2',
                 'overlay.qcow2', '1M'],
                td)
            self._run_tool(
                ['qemu-io', '-f', 'qcow2', '-c', 'write -P 0xbb 0 64k',
                 'overlay.qcow2'],
                td)
            if not zstd_ok:
                # Set an unused incompatible feature bit (bit 8)
                # in the backing header's incompatible_features
                # field (byte offset 72, u64 BE).
                with open(backing, 'r+b') as f:
                    f.seek(72)
                    bits = int.from_bytes(f.read(8), 'big')
                    f.seek(72)
                    f.write((bits | (1 << 8)).to_bytes(8, 'big'))

            backing_before = self.sha256(backing)
            overlay_before = self.sha256(overlay)

            _, stderr, rc = self.run_instar_commit(overlay, timeout=120)
            self.assertNotEqual(
                rc, 0,
                f'expected unsupported-feature backing to be refused; '
                f'stderr={stderr!r}')
            self.assertIn(
                'the backing file uses features instar commit does not '
                'support (unknown or compression feature bits). Fall back '
                'to `qemu-img commit`',
                stderr, f'unexpected stderr: {stderr!r}')
            self.assertEqual(
                self.sha256(backing), backing_before,
                'a refused commit must not touch the backing')
            self.assertEqual(
                self.sha256(overlay), overlay_before,
                'a refused commit must not touch the overlay')

    def _external_data_file_chain(self, td, data_file_on):
        """Build overlay.qcow2 over backing.qcow2, one of them with a data file.

        `data_file_on` is 'backing' or 'overlay': the image that owns
        an external data file. The overlay carries 64 KiB of its own
        data, so a commit that got as far as copying would change the
        backing.
        """
        backing_opts = 'data_file=backing.data' if data_file_on == 'backing' else ''
        argv = ['qemu-img', 'create', '-f', 'qcow2']
        if backing_opts:
            argv += ['-o', backing_opts]
        self._run_tool(argv + ['backing.qcow2', '1M'], td)
        overlay_opts = 'backing_file=backing.qcow2,backing_fmt=qcow2'
        if data_file_on == 'overlay':
            overlay_opts += ',data_file=overlay.data'
        self._run_tool(
            ['qemu-img', 'create', '-f', 'qcow2', '-o', overlay_opts,
             'overlay.qcow2', '1M'],
            td)
        self._run_tool(
            ['qemu-io', '-f', 'qcow2', '-c', 'write -P 0xbb 0 64k',
             'overlay.qcow2'],
            td)

    def _assert_external_data_file_refusal(self, data_file_on, expected):
        self._require_qemu_tools()
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            self._external_data_file_chain(td, data_file_on)
            before = {
                p.name: self.sha256(p) for p in sorted(td.iterdir())}

            _, stderr, rc = self.run_instar_commit(
                td / 'overlay.qcow2', timeout=120)
            self.assertNotEqual(
                rc, 0,
                f'expected a {data_file_on} data file to be refused; '
                f'stderr={stderr!r}')
            self.assertIn(expected, stderr, f'unexpected stderr: {stderr!r}')
            after = {p.name: self.sha256(p) for p in sorted(td.iterdir())}
            self.assertEqual(
                after, before, 'a refused commit must not touch any file')
            return stderr

    def test_refuse_backing_external_data_file(self):
        """A backing that owns an external data file is refused by name.

        The refusal used to share the overlay's code, so it said
        "qcow2 overlays with the external-data-file feature cannot be
        committed" about an overlay that has no data file (issue
        #815). qemu-img 10.0.13 commits this chain; instar refuses it,
        before any byte changes, and now says which image is the
        reason.
        """
        stderr = self._assert_external_data_file_refusal(
            'backing',
            'the backing file uses the qcow2 external-data-file feature; '
            'instar cannot commit into it. Fall back to `qemu-img commit`')
        self.assertNotIn('qcow2 overlays with', stderr)

    def test_refuse_overlay_external_data_file(self):
        """An overlay that owns an external data file keeps its own message."""
        stderr = self._assert_external_data_file_refusal(
            'overlay',
            'qcow2 overlays with the external-data-file feature cannot be '
            'committed')
        self.assertNotIn('the backing file uses', stderr)

    def test_commit_over_a_grandparent_with_a_data_file(self):
        """A data file further down the chain than the backing is no reason to refuse.

        commit reads the overlay and writes the backing; the backing's
        own parent is attached but never read. Chain discovery refuses a
        backing image's external data file for a caller that reads
        through the chain (issue #806), and commit's walk of its
        backing's ancestors must not inherit that refusal, which would
        withdraw a commit that worked.
        """
        self._require_qemu_tools()
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            self._run_tool(
                ['qemu-img', 'create', '-f', 'qcow2',
                 '-o', 'data_file=base.data', 'base.qcow2', '1M'],
                td)
            self._run_tool(
                ['qemu-img', 'create', '-f', 'qcow2',
                 '-o', 'backing_file=base.qcow2,backing_fmt=qcow2',
                 'backing.qcow2', '1M'],
                td)
            self._run_tool(
                ['qemu-img', 'create', '-f', 'qcow2',
                 '-o', 'backing_file=backing.qcow2,backing_fmt=qcow2',
                 'overlay.qcow2', '1M'],
                td)
            self._run_tool(
                ['qemu-io', '-f', 'qcow2', '-c', 'write -P 0xbb 0 64k',
                 'overlay.qcow2'],
                td)
            base_before = {
                name: self.sha256(td / name)
                for name in ('base.qcow2', 'base.data')}

            _, stderr, rc = self.run_instar_commit(
                td / 'overlay.qcow2', timeout=120)
            self.assertEqual(rc, 0, f'commit failed: stderr={stderr!r}')
            self.assertNotIn('external data file', stderr)

            # The overlay's data reached the backing, and the image
            # under it was not touched.
            r = self._run_tool(
                ['qemu-io', '-f', 'qcow2', '-c', 'read -P 0xbb 0 64k',
                 'backing.qcow2'],
                td)
            self.assertNotIn('Pattern verification failed', r.stdout)
            self.assertEqual(
                {name: self.sha256(td / name)
                 for name in ('base.qcow2', 'base.data')},
                base_before)

    def test_refuse_sparse_refcount_table_backing(self):
        """Commit into a holed-refcount-table backing refuses pre-mutation.

        A holed refcount table is stock-producible (discards free
        no refblocks, but ``qemu-img resize --shrink`` frees
        all-zero refblocks anywhere in the table) and passes
        ``qemu-img check`` clean. Before commit's backing writes
        moved onto the qcow2-write crate, commit compacted the
        nonzero RT entries and indexed them as if dense — silent
        refcount corruption (2654 check errors on a probe image).
        The dense-prefix contiguity gate now
        refuses at staging time (wire code 17,
        ERROR_BACKING_INCONSISTENT), before any backing byte
        changes.
        """
        self._require_qemu_tools()
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            self._run_tool(
                ['qemu-img', 'create', '-f', 'qcow2',
                 '-o', 'cluster_size=4096', 'backing.qcow2', '96M'],
                td)
            # Pre-touch 4K every 2M so refblocks 0..1 stay
            # populated, then fill, discard the middle and
            # shrink: qemu's reftable-shrink path frees the
            # all-zero refblocks in the middle of the table.
            touch_cmds = []
            for i in range(48):
                touch_cmds += ['-c', f'write -P 0x01 {i * 2}M 4k']
            self._run_tool(
                ['qemu-io', '-f', 'qcow2'] + touch_cmds + ['backing.qcow2'],
                td, timeout=120)
            self._run_tool(
                ['qemu-io', '-f', 'qcow2', '-c', 'write -P 0x22 0 88M',
                 'backing.qcow2'],
                td, timeout=120)
            self._run_tool(
                ['qemu-io', '-f', 'qcow2', '-c', 'discard 8M 72M',
                 'backing.qcow2'],
                td, timeout=120)
            self._run_tool(
                ['qemu-img', 'resize', '--shrink', 'backing.qcow2', '82M'],
                td)

            backing = td / 'backing.qcow2'
            entries = self._refcount_table_entries(backing)
            populated = [i for i, e in enumerate(entries) if e != 0]
            holed = bool(populated) and (
                populated[-1] - populated[0] + 1 != len(populated))
            if not holed:
                self.skipTest(
                    'fixture did not produce a holed refcount table '
                    f'with this qemu-img (populated indices {populated})')
            # The holed backing passes qemu-img check clean — the
            # whole point of the dense-prefix contiguity gate.
            self._run_tool(['qemu-img', 'check', 'backing.qcow2'], td)

            self._run_tool(
                ['qemu-img', 'create', '-f', 'qcow2',
                 '-o', 'cluster_size=4096,'
                       'backing_file=backing.qcow2,backing_fmt=qcow2',
                 'overlay.qcow2', '82M'],
                td)
            self._run_tool(
                ['qemu-io', '-f', 'qcow2', '-c', 'write -P 0xdd 0 64k',
                 'overlay.qcow2'],
                td)

            overlay = td / 'overlay.qcow2'
            backing_before = self.sha256(backing)
            overlay_before = self.sha256(overlay)

            _, stderr, rc = self.run_instar_commit(overlay, timeout=120)
            self.assertNotEqual(
                rc, 0,
                f'expected holed-RT backing to be refused; '
                f'stderr={stderr!r}')
            self.assertIn(
                "the backing file's metadata is inconsistent (refcounts, "
                'table flags or layout); refusing to write into it. Run '
                '`qemu-img check` on the backing, or fall back to '
                '`qemu-img commit`',
                stderr, f'unexpected stderr: {stderr!r}')
            self.assertEqual(
                self.sha256(backing), backing_before,
                'a refused commit must not touch the backing '
                '(the pre-qcow2-write commit silently corrupted this shape)')
            self.assertEqual(
                self.sha256(overlay), overlay_before,
                'a refused commit must not touch the overlay')

    def test_widened_backing_refblock_capacity_commits(self):
        """A >32-refblock backing now commits (refcount capacity widening).

        A 16M cluster_size=512
        backing with 8M seeded has 66 populated refcount-table
        entries — over the old 32-refblock staging cap, so the
        pre-qcow2-write commit binary refused with wire code 10
        (scratch-too-small). The qcow2-write staging is bounded by
        staged bytes and MAX_REFBLOCKS=2048 instead, so this shape
        must now succeed, check-clean, and match a qemu-img commit
        twin on info-equivalence.
        """
        self._require_qemu_tools()
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)

            def _build_pair(subdir_name):
                pair_dir = td / subdir_name
                pair_dir.mkdir(parents=True, exist_ok=True)
                self._run_tool(
                    ['qemu-img', 'create', '-f', 'qcow2',
                     '-o', 'cluster_size=512', 'base.qcow2', '16M'],
                    pair_dir)
                self._run_tool(
                    ['qemu-io', '-f', 'qcow2', '-c', 'write -P 0x11 0 8M',
                     'base.qcow2'],
                    pair_dir, timeout=120)
                self._run_tool(
                    ['qemu-img', 'create', '-f', 'qcow2',
                     '-o', 'cluster_size=512,'
                           'backing_file=base.qcow2,backing_fmt=qcow2',
                     'overlay.qcow2', '16M'],
                    pair_dir)
                self._run_tool(
                    ['qemu-io', '-f', 'qcow2', '-c', 'write -P 0xbb 0 64k',
                     'overlay.qcow2'],
                    pair_dir)
                return pair_dir / 'overlay.qcow2', pair_dir / 'base.qcow2'

            overlay_a, base_a = _build_pair('instar')
            overlay_b, base_b = _build_pair('qemu')

            stdout, stderr, rc = self.run_instar_commit(
                overlay_a, timeout=120)
            self.assertEqual(
                rc, 0,
                f'widened-capacity commit failed (the old 32-refblock cap '
                f'refused this shape): stderr={stderr!r}')
            self.assertIn('Image committed.', stdout,
                          f'unexpected stdout: {stdout!r}')

            r = subprocess.run(
                ['qemu-img', 'commit', str(overlay_b)],
                capture_output=True, text=True, timeout=120,
                cwd=str(overlay_b.parent))
            self.assertEqual(
                r.returncode, 0,
                f'qemu-img commit failed: stderr={r.stderr!r}')

            # Both results check-clean.
            self._run_tool(['qemu-img', 'check', 'base.qcow2'],
                           base_a.parent)
            self._run_tool(['qemu-img', 'check', 'overlay.qcow2'],
                           overlay_a.parent)

            # Info-equivalence against the qemu twin, overlay and
            # backing (the round-trip driver's comparison shape).
            for a, b, which in ((overlay_a, overlay_b, 'overlay'),
                                (base_a, base_b, 'backing')):
                a_info = subprocess.run(
                    ['qemu-img', 'info', '--output=json', str(a)],
                    capture_output=True, text=True, timeout=30)
                self.assertEqual(a_info.returncode, 0, a_info.stderr)
                b_info = subprocess.run(
                    ['qemu-img', 'info', '--output=json', str(b)],
                    capture_output=True, text=True, timeout=30)
                self.assertEqual(b_info.returncode, 0, b_info.stderr)
                actual = a_info.stdout.replace(str(base_a), '$BASE')
                expected = b_info.stdout.replace(str(base_b), '$BASE')
                assert_info_equivalent(
                    self, actual, expected, 'qcow2',
                    tmp_path=str(a), expected_tmp_path=str(b),
                    msg=f'widened-capacity commit (cs=512, 16M, '
                        f'66 refblocks) {which}')


class TestCommitZeroClusters(TestCommitSmoke):
    """A zero-flag overlay cluster commits zeros into the base (#795).

    ``QCOW_OFLAG_ZERO`` says "this range reads as zeros", whatever the
    entry's host offset. commit decoded the overlay's L2 entries
    itself and never tested the flag, so it got both shapes wrong:

    * a zero-*plain* entry (flag, no host offset) looked unallocated,
      was skipped, and the base kept the bytes the overlay had
      already superseded;
    * a zero-*alloc* entry (flag plus a host offset, which is what
      writing a cluster and then zeroing it leaves) had its stale
      host cluster copied into the base as if it were data.

    Both exited 0, and ``qemu-img compare`` of instar's base against
    qemu-img's reported "Content mismatch at offset 0!".

    One divergence from qemu-img survives this fix and is deliberate.
    qemu's commit *discards* the base cluster and records a zero-flag
    entry, so the base reads as zeros with nothing allocated;
    instar writes a cluster of zeros through the same write planner
    data goes through, so the base reads as zeros with a cluster
    allocated. The content is identical -- which is what these tests
    assert, with qemu-img compare -- but ``qemu-img map`` reports
    ``zero: true, data: false`` for qemu's result and ``data: true``
    for instar's. Emitting a zero-flag entry means a
    write-zeroes/discard planner that ``crates/qcow2-write`` does not
    have, and commit's output is already documented as not matching
    qemu's allocation placement (its COW writes do not either).
    """

    def setUp(self):
        super().setUp()
        # Every case here builds its fixtures with qemu-io and takes
        # qemu-img's commit as the oracle. Without the guard a host
        # with no qemu-io (the RPM legs of the distro matrix install
        # only qemu-img) errors out of subprocess.run instead of
        # skipping; see tests/base.py:_require_qemu_img.
        self._require_qemu_tools()

    def _qemu(self, *cmd, timeout=60):
        r = subprocess.run(['qemu-img', *[str(c) for c in cmd]],
                           capture_output=True, text=True, timeout=timeout)
        return r.stdout, r.stderr, r.returncode

    def _qemu_io(self, image, *commands, timeout=60):
        cmd = ['qemu-io']
        for c in commands:
            cmd += ['-c', c]
        cmd.append(str(image))
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout)
        self.assertEqual(0, r.returncode,
                         'qemu-io failed: {}'.format(r.stderr))

    def _commit_case(self, base_seed, overlay_seed):
        """Build base+overlay twice, commit one with instar and one
        with qemu-img, and require identical base content."""
        with tempfile.TemporaryDirectory() as td:
            results = {}
            for tool in ('instar', 'qemu-img'):
                base = Path(td) / '{}-base.qcow2'.format(tool)
                overlay = Path(td) / '{}-top.qcow2'.format(tool)
                _, err, rc = self._qemu('create', '-q', '-f', 'qcow2',
                                        base, '1M')
                self.assertEqual(rc, 0, 'create failed: {}'.format(err))
                if base_seed:
                    self._qemu_io(base, *base_seed)
                _, err, rc = self._qemu('create', '-q', '-f', 'qcow2', '-b',
                                        base, '-F', 'qcow2', overlay, '1M')
                self.assertEqual(rc, 0, 'overlay create failed: {}'.format(err))
                self._qemu_io(overlay, *overlay_seed)

                if tool == 'instar':
                    _, err, rc = self.run_instar_commit(overlay)
                else:
                    _, err, rc = self._qemu('commit', '-q', overlay)
                self.assertEqual(rc, 0,
                                 '{} commit failed: {}'.format(tool, err))
                results[tool] = base

            # Content parity, which is the defect's measure.
            out, err, rc = self._qemu('compare', results['instar'],
                                      results['qemu-img'])
            self.assertEqual(
                rc, 0,
                'base content differs from qemu-img: {}{}'.format(out, err))

            # And neither image is left inconsistent.
            for tool, path in results.items():
                out, err, rc = self._qemu('check', path)
                self.assertEqual(
                    rc, 0,
                    '{} base not check-clean: {}{}'.format(tool, out, err))

    def test_zero_plain_cluster_zeroes_the_base(self):
        """The base's old bytes must not survive an overlay that says
        the range reads as zeros."""
        self._commit_case(['write -P 0x42 0 64k'], ['write -z -u 0 64k'])

    def test_zero_alloc_cluster_zeroes_the_base(self):
        """The overlay's stale host cluster must not be committed as
        data when the entry carries the zero flag."""
        self._commit_case(
            ['write -P 0x42 0 64k'],
            ['write -P 0x55 0 64k', 'write -z 0 64k'])

    def test_issue_795_mixed_overlay(self):
        """The issue's own fixture: zero-plain, zero-alloc and real
        data in one overlay, over a base filled with 0x42."""
        self._commit_case(
            ['write -P 0x42 0 1M'],
            ['write -z 0 64k',
             'write -P 0x55 64k 64k', 'write -z 64k 64k',
             'write -P 0x66 128k 4k'])

    def test_zero_cluster_over_an_unallocated_base_cluster(self):
        """Nothing to overwrite in the base, so the only risk is
        allocating or refusing where qemu does neither."""
        self._commit_case([], ['write -z -u 0 64k'])

    def test_many_zero_clusters_plan_the_refcount_growth(self):
        """The clusters a zero-flag entry will allocate in the base
        have to be counted before the write starts.

        commit pre-counts the overlay clusters it will commit and
        hands twice that to ``plan_refcount_growth``, which decides
        how many refblocks to add before any data is written. That
        count was "has a host offset", so a zero-flag entry with none
        was not counted -- yet committing it allocates a base cluster
        just as data does. At 64 KiB clusters one refblock covers
        2 GiB of file, so the shortfall is unreachable without a
        multi-GB fixture; at 512-byte clusters one covers 128 KiB, so
        a 1 MiB image needs real growth and the under-count bites.
        """
        with tempfile.TemporaryDirectory() as td:
            results = {}
            for tool in ('instar', 'qemu-img'):
                base = Path(td) / '{}-base.qcow2'.format(tool)
                overlay = Path(td) / '{}-top.qcow2'.format(tool)
                for args in (
                        ('create', '-q', '-f', 'qcow2', '-o',
                         'cluster_size=512', base, '1M'),
                        ('create', '-q', '-f', 'qcow2', '-o',
                         'cluster_size=512', '-b', base, '-F', 'qcow2',
                         overlay, '1M')):
                    _, err, rc = self._qemu(*args)
                    self.assertEqual(rc, 0, 'create failed: {}'.format(err))
                # 768 KiB of zero-flag range = 1536 clusters of 512
                # bytes, none of which names a host cluster.
                self._qemu_io(overlay, 'write -z -u 0 768k')

                if tool == 'instar':
                    _, err, rc = self.run_instar_commit(overlay)
                else:
                    _, err, rc = self._qemu('commit', '-q', overlay)
                self.assertEqual(rc, 0,
                                 '{} commit failed: {}'.format(tool, err))
                results[tool] = base

            out, err, rc = self._qemu('compare', results['instar'],
                                      results['qemu-img'])
            self.assertEqual(
                rc, 0, 'base content differs: {}{}'.format(out, err))
            out, err, rc = self._qemu('check', results['instar'])
            self.assertEqual(
                rc, 0, 'base not check-clean: {}{}'.format(out, err))

    def test_zero_cluster_commit_empties_the_overlay(self):
        """commit's emptying pass must clear a committed zero-flag
        entry, and must not touch the refcount of cluster 0 while
        doing it -- a zero-plain entry's masked host offset is 0, so
        the pass would otherwise decrement the overlay's own header
        (the shape of #794, in this pass)."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / 'base.qcow2'
            overlay = Path(td) / 'top.qcow2'
            _, err, rc = self._qemu('create', '-q', '-f', 'qcow2', base, '1M')
            self.assertEqual(rc, 0, 'create failed: {}'.format(err))
            self._qemu_io(base, 'write -P 0x42 0 64k')
            _, err, rc = self._qemu('create', '-q', '-f', 'qcow2', '-b', base,
                                    '-F', 'qcow2', overlay, '1M')
            self.assertEqual(rc, 0, 'overlay create failed: {}'.format(err))
            self._qemu_io(overlay, 'write -z -u 0 64k')

            _, err, rc = self.run_instar_commit(overlay)
            self.assertEqual(rc, 0, 'commit failed: {}'.format(err))

            # The overlay is consistent and now resolves the range
            # through the base, which reads as zeros.
            out, err, rc = self._qemu('check', overlay)
            self.assertEqual(
                rc, 0, 'overlay not check-clean: {}{}'.format(out, err))
            self.assertNotIn('refcount=0', out)
            out, err, rc = self._qemu('map', '--output=json', overlay)
            self.assertEqual(rc, 0, 'map failed: {}'.format(err))
            first = json.loads(out)[0]
            self.assertEqual(1, first['depth'],
                             'the committed entry was not cleared')
