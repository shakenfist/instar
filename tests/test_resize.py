"""Integration tests for `instar resize`.

Structurally a sibling of `test_create.py`'s baseline matrix: a
top-level `RESIZE_CASES` mirror, factory-generated per-(target,
case) tests, plus a small fixed set of error-path tests pinning
the host CLI rejection contracts (argument parsing, shrink and
preallocation rules, format refusals).

The surfaces are a schema-drift tripwire and the cross-version
baseline matrix (``TestResizeBaselineMatrix``), live
cross-validation against the system qemu-img
(``TestResizeCrossValidation``), a create -> resize -> check
round-trip (``TestResizeRoundTripCheck``), an internal-consistency
suite for the formats qemu-img cannot resize
(``TestResizeConsistency``), and the error paths
(``TestResizeErrorPaths``). ``TestResizeLargeImages`` and
``TestResizeQemuCreatedImages`` cover large qcow2 images and
qcow2 images created by qemu-img.

Tests require `/dev/kvm` access for the non-raw paths.
"""

import json
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase
from helpers import vhdx_structure
from helpers.info_json import assert_info_equivalent


# Cases where `instar create` produces a file that `instar check`
# already rejects (independent of resize). The resize round-trip
# test inherits the failure, so it skips these. Re-stated here
# because the resize case names differ from the create names.
KNOWN_CREATE_CHECK_FAILURES = {
    # (Previously held ('qcow2', '1M-to-64M-rb-64'), the resize mirror of
    # test_create.py's rb-64 check failure. Fixed by deriving
    # refcount_order from refcount_bits and packing sub-byte widths
    # LSB-first — instar #365.)
}


# Cases where the post-resize info JSON diverges from qemu's
# baseline for a documented reason. Three categories:
#
# 1. **Create-time divergence carries forward.** instar's create
#    writer hardcodes compat=1.1 (see KNOWN_WRITER_DIVERGENCES in
#    test_create.py), so the post-resize info reports that value
#    rather than what the -o flag requested. The resize case names
#    differ from the create case names, so we re-list them here.
# 2. **Resize-time planner gaps.** Documented future-work items
#    in docs/resize.md; the resize op rejects rather than
#    silently producing the wrong layout.
#
# A case NOT in this dict that fails the diff is a real
# regression and must be investigated, not silenced.
KNOWN_RESIZE_DIVERGENCES = {
    # Create-time divergence carry-forward
    # ----------------------------------------
    # (Previously held the qcow2 '1M-to-64M-rb-1' / '-rb-64' carry-
    # forwards: instar's build_header hardcoded refcount_order=4 so the
    # post-resize info reported refcount_bits=16. Fixed — build_header now
    # derives the order and sub-byte packing is LSB-first — instar #365.)
    # instar's *create* writer hardcodes compat=1.1, so the
    # -o compat=0.10 this case passes is silently ignored and the
    # image is already v3 before the resize runs. The resize itself
    # no longer forces v3 (#1034, TestResizeQcow2Version below); this
    # entry is the create-side carry-forward only.
    ('qcow2', '1M-to-64M-compat-v2'): 'instar create hardcodes compat=1.1',

    # Resize-time planner gap (future work in docs/resize.md)
    # ----------------------------------------
    # qcow2 + preallocation=metadata on resize is rejected by
    # the planner (PreallocationUnsupported: the metadata-mode
    # L2 population path is not built). qemu accepts it.
    ('qcow2', '1M-to-4M-prealloc-metadata'):
        'qcow2 metadata preallocation deferred (master-plan Future work)',
}


# ----------------------------------------------------------------------
# RESIZE_CASES mirror — keep in sync with
# instar-testdata/scripts/generate-baselines.py:RESIZE_CASES.
# ----------------------------------------------------------------------
#
# Each entry: (case_name, start_size, end_spec, create_opts, prealloc).
# Drift between this mirror and the generator is caught by
# TestResizeBaselineMatrix.test_resize_cases_match_baselines.
RESIZE_CASES = {
    'qcow2': [
        ('1M-to-4M-default',              '1M',  '4M',   [],                                None),
        ('1M-to-64M-default',             '1M',  '64M',  [],                                None),
        ('64M-to-256M-default',           '64M', '256M', [],                                None),
        ('1M-to-64M-cs-512',              '1M',  '64M',  ['cluster_size=512'],              None),
        ('1M-to-64M-cs-4k',               '1M',  '64M',  ['cluster_size=4k'],               None),
        ('1M-to-64M-cs-1M',               '1M',  '64M',  ['cluster_size=1M'],               None),
        ('1M-to-64M-rb-1',                '1M',  '64M',  ['refcount_bits=1'],               None),
        ('1M-to-64M-rb-64',               '1M',  '64M',  ['refcount_bits=64'],              None),
        ('1M-to-64M-extended-l2',         '1M',  '64M',
            ['extended_l2=on,cluster_size=64k'], None),
        ('1M-to-64M-compat-v2',           '1M',  '64M',  ['compat=0.10'],                   None),
        ('1M-to-64M-lazy-refcounts',      '1M',  '64M',  ['lazy_refcounts=on'],             None),
        ('1M-plus-63M-default',           '1M',  '+63M', [],                                None),
        ('64M-minus-32M-shrink',          '64M', '-32M', [],                                None),
        ('1M-to-4M-prealloc-off',         '1M',  '4M',   [],                                'off'),
        ('1M-to-4M-prealloc-metadata',    '1M',  '4M',   [],                                'metadata'),
        ('1M-to-4M-prealloc-falloc',      '1M',  '4M',   [],                                'falloc'),
        ('1M-to-4M-prealloc-full',        '1M',  '4M',   [],                                'full'),
        ('64M-to-64M-noop',               '64M', '64M',  [],                                None),
        ('64M-to-1M-no-shrink',           '64M', '1M',   [],                                None),
    ],
    'vmdk': [
        ('1M-to-64M-default',             '1M',  '64M',  [],                                None),
        ('64M-to-256M-default',           '64M', '256M', [],                                None),
        ('1M-plus-63M-default',           '1M',  '+63M', [],                                None),
    ],
    'vhd': [
        ('1M-to-64M-default',             '1M',  '64M',  [],                                None),
        ('64M-to-256M-default',           '64M', '256M', [],                                None),
        ('1M-to-4M-fixed',                '1M',  '4M',   ['subformat=fixed'],               None),
        ('1M-plus-63M-default',           '1M',  '+63M', [],                                None),
        ('1M-to-4M-prealloc-off',         '1M',  '4M',   [],                                'off'),
        ('1M-to-4M-prealloc-full',        '1M',  '4M',   [],                                'full'),
    ],
    'vhdx': [
        ('1M-to-64M-default',             '1M',  '64M',  [],                                None),
        ('64M-to-256M-default',           '64M', '256M', [],                                None),
        ('1M-to-64M-block-16M',           '1M',  '64M',  ['block_size=16M'],                None),
        ('1M-plus-63M-default',           '1M',  '+63M', [],                                None),
        ('1M-to-4M-prealloc-off',         '1M',  '4M',   [],                                'off'),
    ],
    'raw': [
        ('1M-to-64M-default',             '1M',  '64M',  [],                                None),
        ('64M-to-256M-default',           '64M', '256M', [],                                None),
        ('1M-plus-63M-default',           '1M',  '+63M', [],                                None),
        ('64M-to-1M-shrink',              '64M', '1M',   [],                                None),
        ('1M-to-4M-prealloc-off',         '1M',  '4M',   [],                                'off'),
        ('1M-to-4M-prealloc-falloc',      '1M',  '4M',   [],                                'falloc'),
        ('1M-to-4M-prealloc-full',        '1M',  '4M',   [],                                'full'),
        ('64M-to-1M-no-shrink',           '64M', '1M',   [],                                None),
    ],
}


# qemu-img size-suffix grammar; ported from
# instar-testdata/scripts/generate-baselines.py.
#
# This mirror deliberately leads its upstream: the generator still has
# `b` = 512, the error #900 fixed here, and no baseline case uses a `b`
# suffix, so nothing it generates changes either way. Correcting it
# there is a one-line commit in that repository, which this one cannot
# make; until then the two disagree, and the first `b`-suffixed case
# added to RESIZE_CASES has to be generated with that fixed first or it
# will fail for a reason that looks nothing like the cause.
_SIZE_SUFFIX_MULTIPLIERS = {
    # qemu-img's `b` is one byte (suffix_mul in util/cutils.c), not
    # qemu-io's 512-byte block.
    'B': 1,
    'b': 1,
    'k': 1024,
    'K': 1024,
    'M': 1024 ** 2,
    'G': 1024 ** 3,
    'T': 1024 ** 4,
    'P': 1024 ** 5,
    'E': 1024 ** 6,
}


def parse_qemu_size(size_str):
    """Parse a qemu-img SIZE string to bytes.

    Same grammar as qemu-img: optional integer + single-letter
    suffix (B/b/k/K/M/G/T/P/E). Bare integers are bytes, as is a
    `b` suffix.
    """
    s = size_str.strip()
    if not s:
        raise ValueError('empty size string')
    if s[-1] in _SIZE_SUFFIX_MULTIPLIERS:
        return int(s[:-1]) * _SIZE_SUFFIX_MULTIPLIERS[s[-1]]
    return int(s)


def resolve_resize_end_bytes(start_size, end_spec):
    """Resolve a resize end_spec to an absolute byte count.

    `+N` is additive against start, `-N` is subtractive,
    bare N (with or without suffix) is absolute. Mirrors the
    helper of the same name in the baseline generator so the
    mirror-vs-meta sanity check can recompute byte sizes
    without re-parsing qemu's grammar.
    """
    start_bytes = parse_qemu_size(start_size)
    s = end_spec.strip()
    if s.startswith('+'):
        return start_bytes + parse_qemu_size(s[1:])
    if s.startswith('-'):
        return start_bytes - parse_qemu_size(s[1:])
    return parse_qemu_size(s)


def _instar_target_name(target):
    """Translate the RESIZE_CASES key to instar's CLI -f value.

    The dict uses 'vhd' for symmetry with the on-disk baseline
    directory layout; instar accepts 'vpc' for the VHD format
    (qemu's canonical name).
    """
    return 'vpc' if target == 'vhd' else target


_EXT_FOR_TARGET = {
    'qcow2': 'qcow2',
    'vmdk':  'vmdk',
    'vhd':   'vhd',
    'vhdx':  'vhdx',
    'raw':   'raw',
}


class TestResizeSmoke(InstarTestBase):
    """End-to-end smoke tests for `instar resize`.

    Parent class for the matrix / cross-validation / round-trip /
    consistency subclasses landing in 11b / 11c. The
    `run_instar_resize` and `run_instar_create` helpers here are
    reused by every child class.
    """

    def run_instar_resize(self, *args, timeout=120):
        """Helper: invoke `instar resize` with the given args.

        Returns (stdout, stderr, returncode). Timeout 120s
        because a non-raw resize spins up the guest VMM
        (~5–8 s per case).
        """
        instar = self.get_instar_binary()
        cmd = [str(instar), 'resize', *[str(a) for a in args]]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=timeout)
            return r.stdout, r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            return '', f'Timeout after {timeout}s', -1

    def run_instar_create(self, *args, timeout=60):
        """Helper: invoke `instar create` with the given args.

        Returns (stdout, stderr, returncode). Modelled on the
        identically-named helper in test_create.py.
        """
        instar = self.get_instar_binary()
        cmd = [str(instar), 'create', *[str(a) for a in args]]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=timeout)
            return r.stdout, r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            return '', f'Timeout after {timeout}s', -1

    # ------------------------------------------------------------------
    # Per-case helpers used by 11b / 11c factories.
    # ------------------------------------------------------------------

    @classmethod
    def _baseline_root(cls, target):
        return (cls._testdata_root / 'expected-outputs' /
                'resize-info-json' / target)

    def _baseline_version_dir(self, target):
        """Pick the version dir under <target>/ matching the
        installed qemu-img; fall back to the most-recent
        recorded version. Mirrors the create harness's logic at
        tests/test_create.py:_baseline_version_dir.
        """
        return self._pick_baseline_version_dir(self._baseline_root(target))

    def _baseline_stdout(self, target, case_name):
        v_dir = self._baseline_version_dir(target)
        if v_dir is None:
            return None
        p = v_dir / f'{case_name}.stdout.txt'
        return p if p.exists() else None

    def _baseline_meta(self, target, case_name):
        v_dir = self._baseline_version_dir(target)
        if v_dir is None:
            return None
        p = v_dir / f'{case_name}.meta.json'
        if not p.exists():
            return None
        with open(p) as f:
            return json.load(f)

    def _apply_resize_args_for_case(self, target, case, path):
        """Build the resize CLI argv from a case tuple.

        --shrink is auto-applied when the resolved end is
        smaller than the start (subtractive end_spec always
        implies shrink), except for cases ending '-no-shrink'
        which deliberately exercise the rejection path.
        --preallocation is added when the case sets a non-None
        prealloc.
        """
        case_name, start_size, end_spec, _, prealloc = case
        start_bytes = parse_qemu_size(start_size)
        end_bytes = resolve_resize_end_bytes(start_size, end_spec)
        suppress_shrink = case_name.endswith('-no-shrink')
        apply_shrink = (end_bytes < start_bytes) and not suppress_shrink

        args = ['-f', _instar_target_name(target)]
        if apply_shrink:
            args.append('--shrink')
        if prealloc is not None:
            args.extend(['--preallocation', prealloc])
        args.extend([str(path), end_spec])
        return args, apply_shrink, end_bytes

    def _assert_case_matches_meta(self, target, case, meta):
        """Sanity-check that the in-test mirror agrees with the
        recorded meta. Catches drift between the mirror and the
        baseline generator before more expensive invocations.
        """
        case_name, start_size, end_spec, _, prealloc = case
        start_bytes = parse_qemu_size(start_size)
        end_bytes = resolve_resize_end_bytes(start_size, end_spec)
        suppress_shrink = case_name.endswith('-no-shrink')
        expected_shrink = (end_bytes < start_bytes) and not suppress_shrink

        self.assertEqual(
            meta.get('start_size_str'), start_size,
            f'{target}/{case_name}: mirror start_size '
            f'{start_size!r} != meta {meta.get("start_size_str")!r}',
        )
        self.assertEqual(
            meta.get('end_spec'), end_spec,
            f'{target}/{case_name}: mirror end_spec '
            f'{end_spec!r} != meta {meta.get("end_spec")!r}',
        )
        self.assertEqual(
            meta.get('preallocation'), prealloc,
            f'{target}/{case_name}: mirror prealloc '
            f'{prealloc!r} != meta {meta.get("preallocation")!r}',
        )
        self.assertEqual(
            meta.get('expected_final_size'), end_bytes,
            f'{target}/{case_name}: mirror end_bytes '
            f'{end_bytes} != meta {meta.get("expected_final_size")}',
        )
        self.assertEqual(
            meta.get('applied_shrink_flag'), expected_shrink,
            f'{target}/{case_name}: mirror shrink {expected_shrink} '
            f'!= meta {meta.get("applied_shrink_flag")}',
        )


# ----------------------------------------------------------------------
# Surface 1 + 2: schema-drift tripwire + per-(target, case) baseline diff.
# ----------------------------------------------------------------------

class TestResizeBaselineMatrix(TestResizeSmoke):
    """Cross-version baseline comparison + schema-drift tripwire.

    For each entry in RESIZE_CASES, the per-case factory runs
    `instar create` to produce the start image, then `instar
    resize` with the recorded flag set, then system
    `qemu-img info --output=json` on the post-resize file, and
    asserts byte-equivalence against the version-matched baseline
    (modulo the divergence whitelist already established by
    the create baseline matrix and reused here via
    `KNOWN_WRITER_DIVERGENCES`).

    Bypasses get_output_profiles() and reads the per-target
    bucket directly, matching the create harness's approach in
    tests/test_create.py:TestCreateBaselineMatrix.
    """

    @staticmethod
    def _run_qemu_img_info(path, timeout=30):
        """Run system qemu-img info --output=json. No -f flag so
        the auto-detect path matches what the baseline generator
        recorded. Returns (stdout, stderr, rc).
        """
        try:
            r = subprocess.run(
                ['qemu-img', 'info', '--output=json', str(path)],
                capture_output=True, text=True, timeout=timeout,
            )
            return r.stdout, r.stderr, r.returncode
        except FileNotFoundError:
            return '', 'qemu-img not installed', -1
        except subprocess.TimeoutExpired:
            return '', f'qemu-img info timeout after {timeout}s', -1

    def test_resize_cases_match_baselines(self):
        """Every baseline on disk must have a matching RESIZE_CASES entry.

        Walks <testdata>/expected-outputs/resize-info-json/<target>/<version>/
        for each known target and asserts the on-disk case-name
        set matches the in-test mirror. Catches drift between
        this mirror and the testdata baseline generator.
        """
        for target, cases in RESIZE_CASES.items():
            v_dir = self._baseline_version_dir(target)
            if v_dir is None:
                self.skipTest(f'no baseline dir for target {target}')
            on_disk = {
                p.stem.rsplit('.stdout', 1)[0]
                for p in v_dir.glob('*.stdout.txt')
            }
            in_mirror = {c[0] for c in cases}
            missing_from_mirror = on_disk - in_mirror
            missing_from_disk = in_mirror - on_disk
            self.assertEqual(
                missing_from_mirror, set(),
                f'{target}: baselines on disk not in RESIZE_CASES: '
                f'{missing_from_mirror}'
            )
            self.assertEqual(
                missing_from_disk, set(),
                f'{target}: RESIZE_CASES entries with no baseline: '
                f'{missing_from_disk}. Regenerate baselines via '
                f'instar-testdata.'
            )


def _make_resize_baseline_test(target, case):
    """Factory: one test method per (target, case) tuple.

    Skips the case when:
    - The baseline isn't on disk (matrix not populated for this
      installed qemu version).
    - The baseline records a non-zero qemu-img create / resize /
      info rc (qemu-img couldn't produce a comparable artefact —
      vmdk / vhd / vhdx baselines all land here because qemu
      doesn't support resize on those formats; covered by
      TestResizeConsistency in 11c).
    - The case is a `-no-shrink` rejection (covered by
      TestResizeErrorPaths instead — a baseline-diff on an error
      message is too brittle).
    - The case hits a known instar-vs-qemu create-time writer
      divergence (the divergence carries forward into the post-
      resize info).
    """
    case_name, start_size, end_spec, create_opts, prealloc = case

    def test(self):
        meta = self._baseline_meta(target, case_name)
        if meta is None:
            self.skipTest(
                f'no baseline meta for {target}/{case_name} '
                f'(installed qemu version not in matrix?)'
            )
        if meta.get('create_return_code', 0) != 0:
            self.skipTest(
                f'baseline create_rc={meta["create_return_code"]} '
                f'(qemu rejected create); no comparable artefact'
            )
        if meta.get('resize_return_code', 0) != 0:
            self.skipTest(
                f"qemu-img cannot resize {target} "
                f"(meta resize_rc={meta['resize_return_code']}); "
                f"covered by TestResizeConsistency"
            )
        if meta.get('info_return_code', 0) != 0:
            self.skipTest(
                f'baseline info_rc={meta["info_return_code"]} '
                f'(no comparable JSON)'
            )

        if case_name.endswith('-no-shrink'):
            self.skipTest(
                'rejection case; covered by TestResizeErrorPaths'
            )

        known = KNOWN_RESIZE_DIVERGENCES.get((target, case_name))
        if known is not None:
            self.skipTest(f'known resize divergence: {known}')

        baseline_path = self._baseline_stdout(target, case_name)
        if baseline_path is None:
            self.skipTest(f'no baseline stdout for {target}/{case_name}')

        # Mirror-vs-meta sanity: catches drift between this in-test
        # mirror and the testdata generator before more expensive
        # invocations fire.
        self._assert_case_matches_meta(target, case, meta)

        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / f'image.{_EXT_FOR_TARGET[target]}'

            # 1. Create the start image with instar.
            c_args = ['-f', _instar_target_name(target)]
            for opt in create_opts:
                c_args.extend(['-o', opt])
            c_args.extend([str(path), start_size])
            _, c_stderr, c_rc = self.run_instar_create(*c_args)
            self.assertEqual(
                c_rc, 0,
                f'instar create failed for {target}/{case_name}: '
                f'stderr={c_stderr}'
            )

            # 2. Resize via instar.
            r_args, _, _ = self._apply_resize_args_for_case(target, case, path)
            _, r_stderr, r_rc = self.run_instar_resize(*r_args)
            self.assertEqual(
                r_rc, 0,
                f'instar resize failed for {target}/{case_name}: '
                f'stderr={r_stderr}'
            )

            # 3. Run system qemu-img info and diff against the baseline.
            info_stdout, info_stderr, info_rc = self._run_qemu_img_info(path)
            if info_rc == -1 and 'not installed' in info_stderr:
                self.skipTest('system qemu-img not installed')
            self.assertEqual(
                info_rc, 0,
                f'qemu-img info failed on instar output for '
                f'{target}/{case_name}: stderr={info_stderr}'
            )
            expected = baseline_path.read_text()
            assert_info_equivalent(
                self, info_stdout, expected,
                _instar_target_name(target),
                tmp_path=str(path),
                msg=f'{target}/{case_name}',
            )

    test.__name__ = (
        f'test_baseline_{target}_{case_name.replace("-", "_")}'
    )
    test.__doc__ = (
        f'instar create -f {target} {" ".join(create_opts)} {start_size} '
        f'-> resize {end_spec} (prealloc={prealloc}) matches '
        f'the qemu-img baseline.'
    )
    return test


for _target, _cases in RESIZE_CASES.items():
    for _case in _cases:
        _name = (
            f'test_baseline_{_target}_{_case[0].replace("-", "_")}'
        )
        setattr(
            TestResizeBaselineMatrix, _name,
            _make_resize_baseline_test(_target, _case),
        )


# ----------------------------------------------------------------------
# Surface 6: targeted error-path tests.
# ----------------------------------------------------------------------
#
# Each pins a host CLI rejection contract.
# The baseline matrix skips the shrink-without-flag cases (a
# baseline-diff on an error message is too brittle); these tests pin
# the user-facing stderr substring instead.

class TestResizeErrorPaths(TestResizeSmoke):
    """Host CLI rejection contracts."""

    # ----------- Shrink-without-flag rejections -----------

    def test_shrink_without_flag_rejected_raw(self):
        """`instar resize -f raw foo.raw 1M` on a 64M file requires --shrink."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.raw'
            _, _, c_rc = self.run_instar_create('-f', 'raw', str(path), '64M')
            self.assertEqual(c_rc, 0)
            _, stderr, rc = self.run_instar_resize(
                '-f', 'raw', str(path), '1M')
            self.assertNotEqual(rc, 0,
                                'expected raw shrink without --shrink to fail')
            self.assertIn('shrink', stderr.lower())

    def test_shrink_without_flag_rejected_qcow2(self):
        """qcow2 shrink without --shrink is rejected by the guest planner."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.qcow2'
            _, _, c_rc = self.run_instar_create('-f', 'qcow2', str(path), '64M')
            self.assertEqual(c_rc, 0)
            _, stderr, rc = self.run_instar_resize(
                '-f', 'qcow2', str(path), '1M')
            self.assertNotEqual(rc, 0,
                                'expected qcow2 shrink without --shrink to fail')
            self.assertIn('shrink', stderr.lower())

    def test_subtractive_size_without_shrink_rejected_raw(self):
        """`-32M` end_spec implies shrink; without --shrink, rejected."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.raw'
            _, _, c_rc = self.run_instar_create('-f', 'raw', str(path), '64M')
            self.assertEqual(c_rc, 0)
            _, stderr, rc = self.run_instar_resize(
                '-f', 'raw', str(path), '-32M')
            self.assertNotEqual(rc, 0)
            self.assertIn('shrink', stderr.lower())

    # ----------- Invalid size strings -----------

    def test_invalid_size_string_empty_rejected(self):
        """Empty size is a CLI parse error (clap rejects)."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.raw'
            _, _, c_rc = self.run_instar_create('-f', 'raw', str(path), '4M')
            self.assertEqual(c_rc, 0)
            _, _, rc = self.run_instar_resize(
                '-f', 'raw', str(path), '')
            self.assertNotEqual(rc, 0)

    def test_invalid_size_string_nonsense_rejected(self):
        """`abc` is not a valid SIZE."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.raw'
            _, _, c_rc = self.run_instar_create('-f', 'raw', str(path), '4M')
            self.assertEqual(c_rc, 0)
            _, stderr, rc = self.run_instar_resize(
                '-f', 'raw', str(path), 'abc')
            self.assertNotEqual(rc, 0,
                                f'expected nonsense SIZE to fail; stderr={stderr}')

    # ----------- Preallocation rejections -----------

    def test_metadata_on_raw_rejected(self):
        """`-f raw --preallocation metadata` rejected (no metadata to populate)."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.raw'
            _, _, c_rc = self.run_instar_create('-f', 'raw', str(path), '1M')
            self.assertEqual(c_rc, 0)
            _, stderr, rc = self.run_instar_resize(
                '-f', 'raw', '--preallocation', 'metadata', str(path), '4M')
            self.assertNotEqual(rc, 0)
            self.assertIn('metadata', stderr.lower())
            self.assertIn('raw', stderr.lower())

    def test_preallocation_falloc_with_shrink_rejected_raw(self):
        """`--preallocation falloc` + shrink is rejected as meaningless."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.raw'
            _, _, c_rc = self.run_instar_create('-f', 'raw', str(path), '64M')
            self.assertEqual(c_rc, 0)
            _, stderr, rc = self.run_instar_resize(
                '-f', 'raw', '--preallocation', 'falloc', '--shrink',
                str(path), '1M')
            self.assertNotEqual(rc, 0)
            self.assertIn('meaningless when shrinking', stderr)

    def test_preallocation_full_with_shrink_rejected_qcow2(self):
        """qcow2 + --preallocation full + shrink is rejected."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.qcow2'
            _, _, c_rc = self.run_instar_create('-f', 'qcow2', str(path), '64M')
            self.assertEqual(c_rc, 0)
            _, stderr, rc = self.run_instar_resize(
                '-f', 'qcow2', '--preallocation', 'full', '--shrink',
                str(path), '1M')
            self.assertNotEqual(rc, 0)
            self.assertIn('meaningless when shrinking', stderr)

    # ----------- Persistent dirty bitmaps rejection (data-loss guard) -----------

    def test_resize_refuses_image_with_persistent_bitmaps(self):
        """resize must refuse a qcow2 carrying persistent dirty bitmaps.

        `instar resize` rebuilds the whole qcow2 header cluster via
        build_header, which drops unknown header extensions (including
        the 0x23852875 bitmaps extension) and zeroes autoclear_features.
        Rather than silently orphan the on-disk bitmap clusters, resize
        refuses. This test proves the refusal *and* that the image and
        its bitmap survive untouched.
        """
        def _qemu_img(*cmd):
            try:
                return subprocess.run(
                    ['qemu-img', *cmd],
                    capture_output=True, text=True, timeout=60)
            except FileNotFoundError:
                self.skipTest('system qemu-img not installed')
                raise AssertionError('unreachable: skipTest always raises')

        def _bitmap_names(path):
            r = _qemu_img('info', '--output=json', str(path))
            self.assertEqual(r.returncode, 0,
                             f'qemu-img info failed: {r.stderr}')
            data = json.loads(r.stdout)
            return {
                b.get('name')
                for b in (data.get('format-specific', {})
                          .get('data', {})
                          .get('bitmaps', []) or [])
            }

        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'bm.qcow2'

            # Build the image and add a persistent bitmap with system
            # qemu-img (instar create doesn't add bitmaps).
            r = _qemu_img('create', '-f', 'qcow2', str(path), '4M')
            self.assertEqual(r.returncode, 0,
                             f'qemu-img create failed: {r.stderr}')
            r = _qemu_img('bitmap', '--add', str(path), 'testbm')
            self.assertEqual(r.returncode, 0,
                             f'qemu-img bitmap --add failed: {r.stderr}')

            # Confirm the bitmap is present before we attempt the resize.
            self.assertIn('testbm', _bitmap_names(path),
                          'setup failed: bitmap not present before resize')

            # The actual assertion: resize refuses.
            _, stderr, rc = self.run_instar_resize(
                '-f', 'qcow2', str(path), '8M')
            self.assertNotEqual(
                rc, 0,
                f'expected resize to refuse a bitmapped image; stderr={stderr}')
            self.assertIn('bitmap', stderr.lower(),
                          f'expected a bitmaps-related message; stderr={stderr}')

            # The image must be UNCHANGED: the bitmap survives...
            self.assertIn('testbm', _bitmap_names(path),
                          'bitmap was lost even though resize claimed to refuse')

            # ...and the image still checks clean.
            r = _qemu_img('check', str(path))
            self.assertEqual(
                r.returncode, 0,
                f'qemu-img check failed after refused resize: '
                f'{r.stdout}{r.stderr}')

    # ----------- --object / --image-opts deferral -----------

    def test_object_flag_rejected(self):
        """`--object` is rejected with the documented deferral message."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.raw'
            _, _, c_rc = self.run_instar_create('-f', 'raw', str(path), '4M')
            self.assertEqual(c_rc, 0)
            _, stderr, rc = self.run_instar_resize(
                '-f', 'raw', '--object', 'foo=bar', str(path), '8M')
            self.assertNotEqual(rc, 0)
            self.assertIn('object', stderr.lower())

    def test_image_opts_flag_rejected(self):
        """`--image-opts` is rejected with the documented deferral message."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'foo.raw'
            _, _, c_rc = self.run_instar_create('-f', 'raw', str(path), '4M')
            self.assertEqual(c_rc, 0)
            _, stderr, rc = self.run_instar_resize(
                '--image-opts', f'file.filename={path}', '8M')
            self.assertNotEqual(rc, 0)
            self.assertIn('image-opts', stderr.lower())

    def _assert_differencing_vhdx_refused(self, child):
        """Resize `child` and assert it is refused and left untouched."""
        before = child.read_bytes()
        _, stderr, rc = self.run_instar_resize(str(child), '100M')
        self.assertNotEqual(rc, 0, f'stderr: {stderr!r}')
        self.assertIn('subformat does not support resize', stderr)
        self.assert_bytes_identical(
            child.read_bytes(), before,
            'a refused resize must not touch the differencing child',
        )

    def test_differencing_vhdx_refused(self):
        """resize refuses a qemu-img differencing VHDX (issue #565).

        Growing the child alone would leave it claiming sectors its
        parent cannot describe; qemu-img refuses too. The guard in the
        resize planner existed but the guest op never told it the image
        had a parent, so this used to exit 0 and rewrite the child.
        """
        with tempfile.TemporaryDirectory() as td:
            child = self._copy_fixture('vhdx-diff-child', td, '.vhdx')
            self._assert_differencing_vhdx_refused(child)

    def test_instar_created_differencing_vhdx_refused(self):
        """resize refuses a differencing VHDX instar itself wrote."""
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td) / 'parent.vhdx'
            child = Path(td) / 'child.vhdx'
            _, stderr, rc = self.run_instar_create(
                '-f', 'vhdx', str(parent), '16M')
            self.assertEqual(rc, 0, f'stderr: {stderr!r}')
            _, stderr, rc = self.run_instar_create(
                '-f', 'vhdx', '-b', 'parent.vhdx', '-F', 'vhdx', str(child))
            self.assertEqual(rc, 0, f'stderr: {stderr!r}')
            self._assert_differencing_vhdx_refused(child)

    def test_differencing_vhdx_parent_still_resizes(self):
        """The plain dynamic parent of the fixture chain still grows,
        so the refusal is not over-broad."""
        with tempfile.TemporaryDirectory() as td:
            parent = self._copy_fixture('vhdx-diff-parent', td, '.vhdx')
            _, stderr, rc = self.run_instar_resize(str(parent), '100M')
            self.assertEqual(rc, 0, f'stderr: {stderr!r}')

    # ----------- Fixed VHDX refusal (issue #798) -----------
    #
    # qemu marks every fixed VHDX with the File Parameters
    # LeaveBlocksAllocated flag. Growing one would add BAT entries that
    # are not present, leaving an image flagged fixed that is not, so
    # resize refuses by name. qemu-img refuses to resize any VHDX.

    FIXED_VHDX_REFUSAL = 'refusing to resize a fixed VHDX'

    def _assert_fixed_vhdx_refused(self, image_id, size, *flags):
        """Resize a copy of `image_id` to `size` and assert the refusal left it untouched."""
        with tempfile.TemporaryDirectory() as td:
            path = self._copy_fixture(image_id, td, '.vhdx')
            before = self.sha256(path)
            _, stderr, rc = self.run_instar_resize(*flags, str(path), size)
            self.assertNotEqual(rc, 0, f'stderr: {stderr!r}')
            self.assertIn(self.FIXED_VHDX_REFUSAL, stderr)
            self.assertIn('convert it to a dynamic VHDX', stderr)
            self.assertEqual(
                self.sha256(path), before,
                'a refused resize must not touch the fixed VHDX',
            )

    def test_fixed_vhdx_grow_refused(self):
        """resize refuses to grow a qemu-written fixed VHDX with ZERO blocks."""
        self._assert_fixed_vhdx_refused('vhdx-fixed-16M', '80M')

    def test_fixed_vhdx_with_data_grow_refused(self):
        """resize refuses to grow a qemu-written fixed VHDX with FULLY_PRESENT blocks."""
        self._assert_fixed_vhdx_refused('vhdx-fixed-16M-bsz-off-data', '80M')

    def test_fixed_vhdx_shrink_refused(self):
        """`--shrink` gets the fixed-image refusal, not a shrink-specific one."""
        self._assert_fixed_vhdx_refused('vhdx-fixed-16M', '8M', '--shrink')

    def test_fixed_vhdx_with_data_shrink_refused(self):
        """`--shrink` on the FULLY_PRESENT fixture gets the same refusal."""
        self._assert_fixed_vhdx_refused('vhdx-fixed-16M-bsz-off-data', '8M', '--shrink')

    # ----------- VHDX size ceiling (issue #799) -----------
    #
    # qemu-img creates no VHDX above 64 TiB (vhdx_co_create, qemu 7.0.0
    # block/vhdx.c), so resize refuses to grow one past it, on the host,
    # before the image is opened for writing.

    def test_vhdx_grow_above_64_tib_refused(self):
        """Growing a 64 TiB VHDX to 65 TiB is refused and leaves it byte-identical."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 't.vhdx'
            _, stderr, rc = self.run_instar_create('-f', 'vhdx', str(path), str(64 << 40))
            self.assertEqual(rc, 0, stderr)
            before = self.sha256(path)
            for size in (str(65 << 40), '+1T'):
                _, stderr, rc = self.run_instar_resize(str(path), size)
                self.assertNotEqual(rc, 0, f'resize to {size} succeeded')
                self.assertIn(
                    f'resize: virtual size {65 << 40} exceeds the VHDX maximum of 64 TiB ({64 << 40} bytes)',
                    stderr)
                self.assertEqual(self.sha256(path), before, 'a refused resize must not touch the VHDX')

    def test_vhdx_above_64_tib_is_refused_in_every_direction(self):
        """A VHDX already above 64 TiB is refused a no-op and a shrink too, and is left byte-identical.

        It is still read, as qemu opens one, but the resize guest stages at
        most a 2 MiB BAT region, and above 64 TiB even 256 MiB blocks need
        3 MiB, so the host names the limit rather than letting the guest
        report a scratch buffer it cannot fill. The image is a 64 TiB VHDX
        whose VirtualDiskSize is patched to 65 TiB; 64 MiB blocks leave its
        BAT region room for the larger size.
        """
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 't.vhdx'
            _, stderr, rc = self.run_instar_create('-f', 'vhdx', '-o', 'block_size=64M', str(path), str(64 << 40))
            self.assertEqual(rc, 0, stderr)
            vhdx_structure.patch_virtual_disk_size(path, 65 << 40)
            before = self.sha256(path)
            for size, args in (((65 << 40), ()), (((64 << 40) + 512), ('--shrink',))):
                _, stderr, rc = self.run_instar_resize(*args, str(path), str(size))
                self.assertNotEqual(rc, 0, f'resize to {size} succeeded')
                self.assertIn(
                    f'resize: virtual size {size} exceeds the VHDX maximum of 64 TiB ({64 << 40} bytes)', stderr)
                self.assertEqual(self.sha256(path), before, 'a refused resize must not touch the VHDX')

    def test_qemu_dynamic_vhdx_still_grows(self):
        """A qemu-written dynamic VHDX still grows, so the refusal is not over-broad."""
        with tempfile.TemporaryDirectory() as td:
            path = self._copy_fixture('qemu-vhdx', td, '.vhdx')
            _, stderr, rc = self.run_instar_resize(str(path), '2G')
            self.assertEqual(rc, 0, f'stderr: {stderr!r}')
            self.assertNotIn(self.FIXED_VHDX_REFUSAL, stderr)

    # ----------- Refusals of bochs, cloop, parallels, QED; DMG as raw -----------
    #
    # `probe_resize_target` (main.rs) header-probes the target with
    # `detect_format_from_header`, so bochs, cloop, and parallels land
    # in its default arm and are refused with "format {Variant:?} is
    # not supported for in-place resize". DMG is detected only by its
    # koly trailer, and resize's tail probe is hand-rolled for VHD
    # footers only -- there is no DMG-trailer probe wired into resize,
    # so a DMG source is indistinguishable from raw here and resize
    # succeeds, rewriting it as if it were a raw device. Documents that
    # gap rather than asserting a refusal that does not exist
    # (mirrors the iso quirk pinned for convert/compare/dd).

    def _copy_fixture(self, image_id, td, suffix):
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(f'fixture not available: {image.path}')
        dest = Path(td) / f'{image_id}{suffix}'
        shutil.copy(image.path, dest)
        return dest

    def test_bochs_refused(self):
        """resize refuses a bochs-growing target (header-detected)."""
        with tempfile.TemporaryDirectory() as td:
            path = self._copy_fixture('bochs-growing', td, '.bochs')
            _, stderr, rc = self.run_instar_resize(str(path), '4M')
            self.assertNotEqual(rc, 0, f'stderr: {stderr!r}')
            self.assertIn(
                'format Bochs is not supported for in-place resize',
                stderr,
            )

    def test_cloop_refused(self):
        """resize refuses a cloop-simple target (header-detected)."""
        with tempfile.TemporaryDirectory() as td:
            path = self._copy_fixture('cloop-simple', td, '.cloop')
            _, stderr, rc = self.run_instar_resize(str(path), '4M')
            self.assertNotEqual(rc, 0, f'stderr: {stderr!r}')
            self.assertIn(
                'format Cloop is not supported for in-place resize',
                stderr,
            )

    def test_parallels_refused(self):
        """resize refuses a parallels-v1 target (header-detected)."""
        with tempfile.TemporaryDirectory() as td:
            path = self._copy_fixture('parallels-v1', td, '.parallels')
            _, stderr, rc = self.run_instar_resize(str(path), '4M')
            self.assertNotEqual(rc, 0, f'stderr: {stderr!r}')
            self.assertIn(
                'format Parallels is not supported for in-place resize',
                stderr,
            )

    def test_dmg_refused_and_left_byte_unchanged(self):
        """resize refuses a DMG and does not touch the file.

        This was destruction, not a divergence. A DMG's koly trailer
        must be the file's final 512 bytes, so growing the container
        appends zeros behind the trailer and shrinking cuts it off; in
        either case the file stops being a DMG. Measured before the
        probe existed: an 11,747-byte `dmg-simple.dmg` became
        16,777,216 bytes and `instar info` then reported the result as
        `unknown`. `qemu-img resize` refuses the same image.

        The size assertion is the point. A refusal that still
        truncated or extended the file would pass a check on the exit
        code alone.
        """
        with tempfile.TemporaryDirectory() as td:
            path = self._copy_fixture('dmg-simple', td, '.dmg')
            original = path.read_bytes()
            _, stderr, rc = self.run_instar_resize(str(path), '16M')
            self.assertNotEqual(rc, 0, f'stderr: {stderr!r}')
            self.assertIn('Dmg', stderr)
            self.assertEqual(
                original, path.read_bytes(),
                'a refused resize must leave the image byte-identical')

    def test_dmg_shrink_refused_and_left_byte_unchanged(self):
        """The shrink direction is refused too.

        A shrink reaches the same refusal, which the grow case alone
        would not show: the refusal is raised by the host probe before
        the direction is resolved.
        """
        with tempfile.TemporaryDirectory() as td:
            path = self._copy_fixture('dmg-simple', td, '.dmg')
            original = path.read_bytes()
            _, stderr, rc = self.run_instar_resize(str(path), '4K')
            self.assertNotEqual(rc, 0, f'stderr: {stderr!r}')
            self.assertEqual(
                original, path.read_bytes(),
                'a refused resize must leave the image byte-identical')

    def test_qed_refused(self):
        """resize refuses a qed-simple target and leaves it byte-unchanged.

        instar keeps QED read-refused as deliberate policy (see
        docs/quirks/detection.md "QED read-refusal as policy").  QED's
        offset-0 header magic is recognised by `probe_resize_target`, so
        it lands in the default arm and is refused before any write.

        COSMETIC PIN (as-is, do not normalise): the message renders the
        Rust Debug spelling of the format variant -- capital-Q "Qed" --
        where the chain-gate ops say lowercase "qed".  A wording quirk,
        not a safety issue; it is pinned rather than touching other
        formats' messages for zero user value.
        """
        with tempfile.TemporaryDirectory() as td:
            path = self._copy_fixture('qed-simple', td, '.qed')
            before = path.read_bytes()
            _, stderr, rc = self.run_instar_resize(str(path), '20M')
            self.assertNotEqual(rc, 0, f'stderr: {stderr!r}')
            self.assertIn(
                'format Qed is not supported for in-place resize',
                stderr,
            )
            self.assert_bytes_identical(
                path.read_bytes(), before,
                'a refused resize must not touch the qed file',
            )


# ----------------------------------------------------------------------
# Surface 3: live cross-validation against the system qemu-img.
# ----------------------------------------------------------------------
#
# Curated subset chosen to exercise the qcow2 + raw paths qemu
# actually supports for resize. For each case, run the full
# `create -> resize` pipeline once via instar and once via
# qemu-img, then compare both outputs via `instar info` (not
# qemu info — we're measuring writer agreement, not reader
# agreement). Mirrors TestCreateCrossValidation in
# tests/test_create.py.
RESIZE_CROSS_VALIDATION_CASES = [
    # qcow2 (qemu supports resize)
    ('qcow2', ('1M-to-4M-default',     '1M',  '4M',   [],     None)),
    ('qcow2', ('1M-to-64M-default',    '1M',  '64M',  [],     None)),
    ('qcow2', ('1M-to-4M-prealloc-full', '1M', '4M',   [],     'full')),
    ('qcow2', ('64M-minus-32M-shrink', '64M', '-32M', [],     None)),
    # raw paths
    ('raw',   ('1M-to-64M-default',    '1M',  '64M',  [],     None)),
    ('raw',   ('64M-to-1M-shrink',     '64M', '1M',   [],     None)),
    ('raw',   ('1M-to-4M-prealloc-full', '1M', '4M',   [],     'full')),
]


class TestResizeBackedOverlay(TestResizeSmoke):
    """resize carries a qcow2 overlay's backing reference.

    A backed overlay used to be refused outright. The guest handed the
    planner `backing_file: None` while the planner rebuilds the whole
    header cluster, so a resize would have written
    `backing_file_offset = 0` and orphaned the parent: every
    unallocated cluster would then read as zeros instead of through
    the backing. The reference is now read out of the image and
    carried into the rebuild, and `qemu-img resize` has always allowed
    this -- growing an overlay without touching a shared base is one
    of the commonest resize shapes (#1009).

    Each case compares the composed read of instar's output against a
    twin resized by `qemu-img`, byte for byte, rather than asserting
    that a header field looks plausible.
    """

    def _parent_with_pattern(self, td, fill=0xAA, size=16 * 1024 * 1024):
        """A qcow2 parent whose every byte is `fill`."""
        raw = Path(td) / 'parent.raw'
        raw.write_bytes(bytes([fill]) * size)
        parent = Path(td) / 'parent.qcow2'
        r = subprocess.run(
            ['qemu-img', 'convert', '-f', 'raw', '-O', 'qcow2',
             str(raw), str(parent)],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(0, r.returncode, r.stderr)
        raw.unlink()
        return parent

    def _overlay_pair(self, td, parent):
        """Two identical empty overlays on `parent`: instar's and qemu's."""
        paths = []
        for name in ('child_instar.qcow2', 'child_qemu.qcow2'):
            path = Path(td) / name
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '-b', parent.name, '-F', 'qcow2', str(path))
            self.assertEqual(rc, 0, f'create {name} failed: {stderr!r}')
            paths.append(path)
        return paths

    def _composed_bytes(self, image):
        """The whole image as `qemu-img convert -O raw` renders it."""
        out = image.with_suffix('.composed')
        r = subprocess.run(
            ['qemu-img', 'convert', '-f', 'qcow2', '-O', 'raw',
             str(image), str(out)],
            capture_output=True, text=True, timeout=180)
        self.assertEqual(0, r.returncode, r.stderr)
        data = out.read_bytes()
        out.unlink()
        return data

    def _qemu_resize(self, image, size, *flags):
        """`qemu-img resize [flags] FILE SIZE`, which takes the size last."""
        r = subprocess.run(
            ['qemu-img', 'resize', *flags, str(image), size],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(0, r.returncode, r.stderr)

    def _assert_backing_survives(self, overlay, expect_format='qcow2'):
        """The reference and the format record both survive the rebuild.

        `instar info` answers for the reference, and for the format it
        *detects* for the parent -- which it reports whether or not the
        overlay records one -- so the record itself is asserted from
        `qemu-img info`, which prints `backing file format` only when
        the header carries the `EXT_BACKING_FORMAT` extension.
        """
        stdout, stderr, rc = self.run_instar_info(
            overlay, output_format='json')
        self.assertEqual(rc, 0, f'info failed: {stderr!r}')
        info = json.loads(stdout)
        self.assertEqual(info.get('backing-filename'), 'parent.qcow2')
        self.assertEqual(
            info.get('backing-filename-format'), expect_format)

        stdout, stderr, rc = self.run_qemu_img_info(overlay)
        self.assertEqual(rc, 0, f'qemu-img info failed: {stderr!r}')
        self.assertIn('backing file: parent.qcow2', stdout)
        self.assertIn(f'backing file format: {expect_format}', stdout)

    def test_growing_a_backed_overlay_keeps_its_parent(self):
        """A grown overlay still reads through its backing file."""
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            parent = self._parent_with_pattern(td)
            mine, theirs = self._overlay_pair(td, parent)

            _, stderr, rc = self.run_instar_resize(str(mine), '32M')
            self.assertEqual(
                rc, 0, f'resize of a backed overlay failed: {stderr!r}')
            self._qemu_resize(theirs, '32M')

            self._assert_backing_survives(mine)
            self.assert_bytes_identical(
                self._composed_bytes(mine), self._composed_bytes(theirs),
                'a grown overlay must compose exactly as qemu-img resize '
                'leaves it',
            )

    def test_shrinking_a_backed_overlay_keeps_its_parent(self):
        """`--shrink` on a backed overlay keeps the reference too."""
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            parent = self._parent_with_pattern(td)
            mine, theirs = self._overlay_pair(td, parent)

            _, stderr, rc = self.run_instar_resize(
                '--shrink', str(mine), '8M')
            self.assertEqual(rc, 0, f'shrink failed: {stderr!r}')
            self._qemu_resize(theirs, '8M', '--shrink')

            self._assert_backing_survives(mine)
            self.assert_bytes_identical(
                self._composed_bytes(mine), self._composed_bytes(theirs),
                'a shrunk overlay must compose exactly as qemu-img '
                'resize leaves it',
            )

    def test_an_overlays_own_clusters_survive_the_grow(self):
        """Clusters the overlay owns are still its own afterwards.

        The parent is 0xAA throughout and the overlay owns 128 KiB of
        0x5A at 1 MiB, so the composed read distinguishes three
        things: the overlay's own data, the parent's data behind it,
        and the zeros above the old virtual size.
        """
        self._require_qemu_tools()
        with tempfile.TemporaryDirectory() as td:
            parent = self._parent_with_pattern(td)
            mine, theirs = self._overlay_pair(td, parent)
            for overlay in (mine, theirs):
                r = subprocess.run(
                    ['qemu-io', '-f', 'qcow2', '-c',
                     'write -P 0x5a 1M 128k', str(overlay)],
                    capture_output=True, text=True, timeout=120)
                self.assertEqual(0, r.returncode, r.stderr)

            _, stderr, rc = self.run_instar_resize(str(mine), '32M')
            self.assertEqual(rc, 0, f'resize failed: {stderr!r}')
            self._qemu_resize(theirs, '32M')

            composed = self._composed_bytes(mine)
            self.assertEqual(32 * 1024 * 1024, len(composed))
            self.assertEqual(0xAA, composed[0])
            self.assertEqual(0x5A, composed[1024 * 1024])
            self.assertEqual(0x00, composed[20 * 1024 * 1024])
            self.assert_bytes_identical(
                composed, self._composed_bytes(theirs),
                'an overlay with its own clusters must compose exactly '
                'as qemu-img resize leaves it',
            )

    def test_a_v2_overlay_keeps_its_parent_and_format_record(self):
        """A `compat=0.10` overlay carries its record through a resize.

        A v2 header has no `header_length` field and its extensions
        start at offset 72, where `qemu-img create -o compat=0.10 -F`
        writes the backing-format record. instar never writes a v2
        overlay itself, so the pair is built by qemu-img; reading the
        record from the wrong offset would drop it, or record a format
        that makes a reader open the parent with the wrong driver.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            parent = self._parent_with_pattern(td)
            pair = []
            for name in ('child_instar.qcow2', 'child_qemu.qcow2'):
                path = Path(td) / name
                r = subprocess.run(
                    ['qemu-img', 'create', '-q', '-f', 'qcow2',
                     '-o', 'compat=0.10', '-b', parent.name,
                     '-F', 'qcow2', str(path)],
                    capture_output=True, text=True, timeout=120)
                self.assertEqual(0, r.returncode, r.stderr)
                pair.append(path)
            mine, theirs = pair

            _, stderr, rc = self.run_instar_resize(str(mine), '32M')
            self.assertEqual(
                rc, 0, f'resize of a v2 backed overlay failed: {stderr!r}')
            self._qemu_resize(theirs, '32M')

            self._assert_backing_survives(mine)
            self.assert_bytes_identical(
                self._composed_bytes(mine), self._composed_bytes(theirs),
                'a grown v2 overlay must compose exactly as qemu-img '
                'resize leaves it',
            )

            # The composed bytes are version-blind, so the version the
            # header rebuild writes back (#1034) is pinned here.
            for path, compat in ((mine, '0.10'), (theirs, '0.10')):
                stdout, stderr, rc = self.run_qemu_img_info(path)
                self.assertEqual(rc, 0, f'qemu-img info failed: {stderr!r}')
                self.assertIn(f'compat: {compat}', stdout)

    def _overlay_with_padded_extensions(self, td, parent, name, pad):
        """A v3 overlay whose format record sits behind `pad` bytes.

        qemu writes the backing-format record first, inside the first
        sector, so this rewrites a qemu-built overlay's extension area
        as an unknown extension of `pad` bytes, then the record, then
        the end marker, then the path. The format allows any order, and
        qemu skips an extension type it does not know.
        """
        path = Path(td) / name
        r = subprocess.run(
            ['qemu-img', 'create', '-q', '-f', 'qcow2', '-b', parent.name,
             '-F', 'qcow2', str(path)],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(0, r.returncode, r.stderr)

        with open(path, 'r+b') as f:
            head = bytearray(f.read(65536))
            header_length = struct.unpack('>I', head[100:104])[0]
            padded = (pad + 7) & ~7
            fmt = b'qcow2'
            area = (struct.pack('>II', 0x7a7a7a7a, pad) + b'\0' * padded
                    + struct.pack('>II', 0xE2792ACA, len(fmt)) + fmt + b'\0' * 3
                    + struct.pack('>II', 0, 0))
            path_offset = header_length + len(area)
            backing = parent.name.encode()
            head[8:16] = struct.pack('>Q', path_offset)
            head[16:20] = struct.pack('>I', len(backing))
            head[header_length:] = b'\0' * (len(head) - header_length)
            head[header_length:path_offset] = area
            head[path_offset:path_offset + len(backing)] = backing
            f.seek(0)
            f.write(head)
        return path

    def test_a_format_record_past_the_first_sector_survives(self):
        """A record behind a long earlier extension is still carried.

        The record is read from a staged extension area rather than
        from the first sector alone, so one at byte ~730 is found and
        written into the rebuilt header, not dropped while the path is
        kept.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            parent = self._parent_with_pattern(td)
            mine = self._overlay_with_padded_extensions(
                td, parent, 'child_instar.qcow2', 600)
            theirs = self._overlay_with_padded_extensions(
                td, parent, 'child_qemu.qcow2', 600)
            self._assert_backing_survives(mine)

            _, stderr, rc = self.run_instar_resize(str(mine), '32M')
            self.assertEqual(rc, 0, f'resize failed: {stderr!r}')
            self._qemu_resize(theirs, '32M')

            self._assert_backing_survives(mine)
            self.assert_bytes_identical(
                self._composed_bytes(mine), self._composed_bytes(theirs),
                'an overlay with a late format record must compose '
                'exactly as qemu-img resize leaves it',
            )

    def test_an_old_v2_overlay_with_its_path_after_the_header(self):
        """A v2 overlay with no extensions, its path at byte 72, resizes.

        Early qemu wrote the backing path straight after the v2 header,
        with no extensions and no end marker. The extension walk is
        bounded at the path, as qemu bounds it, so the path's own bytes
        are never read as an extension header and the overlay resizes
        with its reference and no invented format record.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            parent = self._parent_with_pattern(td)
            pair = []
            for name in ('child_instar.qcow2', 'child_qemu.qcow2'):
                path = Path(td) / name
                r = subprocess.run(
                    ['qemu-img', 'create', '-q', '-f', 'qcow2',
                     '-o', 'compat=0.10', '-b', parent.name,
                     '-F', 'qcow2', str(path)],
                    capture_output=True, text=True, timeout=120)
                self.assertEqual(0, r.returncode, r.stderr)
                backing = parent.name.encode()
                with open(path, 'r+b') as f:
                    head = bytearray(f.read(65536))
                    head[8:16] = struct.pack('>Q', 72)
                    head[16:20] = struct.pack('>I', len(backing))
                    head[72:] = b'\0' * (len(head) - 72)
                    head[72:72 + len(backing)] = backing
                    f.seek(0)
                    f.write(head)
                pair.append(path)
            mine, theirs = pair

            _, stderr, rc = self.run_instar_resize(str(mine), '32M')
            self.assertEqual(
                rc, 0, f'resize of an old v2 overlay failed: {stderr!r}')
            self._qemu_resize(theirs, '32M')

            stdout, stderr, rc = self.run_qemu_img_info(mine)
            self.assertEqual(rc, 0, f'qemu-img info failed: {stderr!r}')
            self.assertIn('backing file: parent.qcow2', stdout)
            self.assertNotIn('backing file format', stdout)
            self.assert_bytes_identical(
                self._composed_bytes(mine), self._composed_bytes(theirs),
                'an old v2 overlay must compose exactly as qemu-img '
                'resize leaves it',
            )

    def test_an_extension_area_past_the_staged_bytes_is_refused(self):
        """An extension chain that outruns what is staged is refused.

        With the record behind 5000 bytes of another extension, the walk
        runs off the staged area before reaching it or the end marker,
        so whether the image records a format cannot be told. Carrying
        the path without the record would make a reader probe the
        parent rather than trust the overlay, so the resize refuses and
        leaves the file alone.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            parent = self._parent_with_pattern(td)
            overlay = self._overlay_with_padded_extensions(
                td, parent, 'child_instar.qcow2', 5000)
            before = self.sha256(overlay)

            _, stderr, rc = self.run_instar_resize(str(overlay), '32M')
            self.assertNotEqual(
                rc, 0, f'resize of an unreadable extension area succeeded: {stderr!r}')
            self.assertIn('could not be parsed', stderr)
            self.assertEqual(before, self.sha256(overlay),
                             'a refused resize must leave the image untouched')

    def _qemu_overlay(self, td, parent, name='child_instar.qcow2'):
        """A v3 overlay on `parent` as qemu-img writes one."""
        path = Path(td) / name
        r = subprocess.run(
            ['qemu-img', 'create', '-q', '-f', 'qcow2', '-b', parent.name,
             '-F', 'qcow2', str(path)],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(0, r.returncode, r.stderr)
        return path

    def _assert_refused_untouched(self, overlay, message):
        """The resize fails naming `message`, and the file is unchanged."""
        before = self.sha256(overlay)
        _, stderr, rc = self.run_instar_resize(str(overlay), '32M')
        self.assertNotEqual(rc, 0, f'resize succeeded: {stderr!r}')
        self.assertIn(message, stderr)
        self.assertEqual(before, self.sha256(overlay),
                         'a refused resize must leave the image untouched')

    def _assert_header_length_refused(self, header_length):
        """An overlay declaring `header_length` is refused, untouched."""
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            parent = self._parent_with_pattern(td)
            overlay = self._qemu_overlay(td, parent)
            with open(overlay, 'r+b') as f:
                f.seek(100)
                f.write(struct.pack('>I', header_length))
            self._assert_refused_untouched(overlay, 'could not be parsed')

    def test_a_header_length_past_the_cluster_is_refused(self):
        """A v3 header_length longer than a cluster is refused.

        qemu-img refuses to open one ("qcow2 header exceeds cluster
        size"). The extension walk starts at header_length, so it would
        find no format record past every staged byte and carry the path
        without it.
        """
        self._assert_header_length_refused(65536 + 8)

    def test_a_header_length_inside_the_fixed_header_is_refused(self):
        """A v3 header_length shorter than 104 bytes is refused.

        qemu-img refuses to open one ("qcow2 header too short"), and the
        walk would read the fixed header fields as extensions.
        """
        self._assert_header_length_refused(80)

    def test_a_backing_path_longer_than_a_cluster_is_refused_first(self):
        """A path that cannot fit the header cluster is not staged.

        The length is the image's own, so a header naming a 5 MiB path
        inside a file long enough to hold one would otherwise be staged
        before the planner refused it -- and past the staging limit it
        was refused as a scratch-buffer overflow, not as the reference
        that does not fit.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            parent = self._parent_with_pattern(td)
            overlay = self._qemu_overlay(td, parent)
            path_length = 5 * 1024 * 1024
            with open(overlay, 'r+b') as f:
                path_offset = struct.unpack('>Q', f.read(16)[8:16])[0]
                f.seek(16)
                f.write(struct.pack('>I', path_length))
                f.truncate(max(f.seek(0, 2), path_offset + path_length))
            self._assert_refused_untouched(
                overlay, "backing reference does not fit the header cluster")

    def test_an_overlay_with_no_recorded_format_gains_none(self):
        """No backing format recorded, none invented by the resize.

        `create -b -u` without `-F` writes the reference and no format
        record, which is what `rebase -u` onto an absent file writes
        too. A reader with no record probes the backing; one with a
        wrong record opens it with the wrong driver and refuses the
        overlay, so inventing one here would be worse than leaving it
        out.

        Asserted against `qemu-img info`, because the question is what
        the header records: `instar info` reports the format it
        *detected* for the parent whether or not the overlay names
        one.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            parent = self._parent_with_pattern(td)
            overlay = Path(td) / 'child_instar.qcow2'
            _, stderr, rc = self.run_instar_create(
                '-f', 'qcow2', '-b', parent.name, '-u', str(overlay))
            self.assertEqual(rc, 0, f'create failed: {stderr!r}')

            _, stderr, rc = self.run_instar_resize(str(overlay), '32M')
            self.assertEqual(rc, 0, f'resize failed: {stderr!r}')

            stdout, stderr, rc = self.run_qemu_img_info(overlay)
            self.assertEqual(rc, 0, f'qemu-img info failed: {stderr!r}')
            self.assertIn('backing file: parent.qcow2', stdout)
            self.assertNotIn('backing file format', stdout)


class TestResizeShrinkExactSize(TestResizeSmoke):
    """A qcow2 shrink records the size it was given, not a cluster-aligned one.

    Measured with qemu-img 10.0.13: shrinking a 10 MiB image to
    5 MiB + 4096 leaves a virtual size of 5246976, which is not a
    multiple of the 64 KiB cluster. instar rounded down to 5242880,
    so the disk came out smaller than both the request and qemu's.
    """

    def _qemu(self, *cmd, timeout=60):
        r = subprocess.run(['qemu-img', *[str(c) for c in cmd]],
                           capture_output=True, text=True, timeout=timeout)
        return r.stdout, r.stderr, r.returncode

    def test_shrink_to_a_size_inside_a_cluster(self):
        target = 5 * 1024 ** 2 + 4096
        with tempfile.TemporaryDirectory() as td:
            ours = Path(td) / 'ours.qcow2'
            theirs = Path(td) / 'theirs.qcow2'
            for path in (ours, theirs):
                _, err, rc = self._qemu('create', '-q', '-f', 'qcow2', path, '10M')
                self.assertEqual(rc, 0, f'qemu-img create: {err}')
            _, stderr, rc = self.run_instar_resize(
                '--shrink', '-f', 'qcow2', str(ours), str(target))
            self.assertEqual(rc, 0, f'instar resize --shrink failed: {stderr}')
            _, err, rc = self._qemu('resize', '-q', '--shrink', '-f', 'qcow2',
                                    theirs, str(target))
            self.assertEqual(rc, 0, f'qemu-img resize: {err}')

            for path, tool in ((ours, 'instar'), (theirs, 'qemu-img')):
                out, err, rc = self._qemu('info', '--output=json', path)
                self.assertEqual(rc, 0, f'info on the {tool} result: {err}')
                self.assertEqual(json.loads(out)['virtual-size'], target,
                                 f'{tool} virtual size')
            # instar's result is still a well-formed image.
            _, err, rc = self._qemu('check', ours)
            self.assertEqual(rc, 0, f'qemu-img check on instar result: {err}')

    def test_the_kept_clusters_tail_survives_a_shrink_and_a_grow(self):
        """The tail of the straddling cluster is left as it was.

        A shrink to a size inside a cluster keeps that cluster and
        writes nothing into it, so the bytes above the new size are
        still there and a grow back exposes them again rather than
        zeros. qemu-img does the same -- measured on 10.0.13, which is
        why this is a parity test and not a fix: both tools read 0xa5
        for all 61440 bytes from 5246976 to the end of that cluster.
        A grow past the *old* EOF still reads as zeros on both.
        """
        self._require_qemu_tools()
        target = 5 * 1024 ** 2 + 4096          # 5246976, mid-cluster
        cluster_end = 5 * 1024 ** 2 + 64 * 1024  # 5308416
        with tempfile.TemporaryDirectory() as td:
            ours = Path(td) / 'ours.qcow2'
            theirs = Path(td) / 'theirs.qcow2'
            # 0xa5 across the first 6 MiB, so the cluster holding the
            # new last byte holds data on both sides of it.
            _, err, rc = self._qemu('create', '-q', '-f', 'qcow2', ours, '10M')
            self.assertEqual(rc, 0, f'qemu-img create: {err}')
            r = subprocess.run(
                ['qemu-io', '-f', 'qcow2', '-c',
                 f'write -P 0xa5 0 {6 * 1024 ** 2}', str(ours)],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(0, r.returncode, f'qemu-io write: {r.stderr}')
            shutil.copyfile(ours, theirs)

            _, stderr, rc = self.run_instar_resize(
                '--shrink', '-f', 'qcow2', str(ours), str(target))
            self.assertEqual(rc, 0, f'instar resize --shrink: {stderr}')
            _, stderr, rc = self.run_instar_resize(
                '-f', 'qcow2', str(ours), str(10 * 1024 ** 2))
            self.assertEqual(rc, 0, f'instar resize (grow back): {stderr}')

            _, err, rc = self._qemu('resize', '-q', '--shrink', '-f', 'qcow2',
                                    theirs, str(target))
            self.assertEqual(rc, 0, f'qemu-img resize --shrink: {err}')
            _, err, rc = self._qemu('resize', '-q', '-f', 'qcow2', theirs,
                                    str(10 * 1024 ** 2))
            self.assertEqual(rc, 0, f'qemu-img resize (grow back): {err}')

            tails = {}
            for path, tool in ((ours, 'instar'), (theirs, 'qemu-img')):
                flat = Path(td) / f'{tool}.raw'
                _, err, rc = self._qemu('convert', '-f', 'qcow2', '-O', 'raw',
                                        path, flat)
                self.assertEqual(rc, 0, f'convert of the {tool} result: {err}')
                data = flat.read_bytes()
                self.assertEqual(10 * 1024 ** 2, len(data), tool)
                tails[tool] = data[target:cluster_end]
                # Past the straddling cluster, both read as zeros: that
                # is the grow path's zero-check, not the shrink's.
                self.assertEqual(bytes(64 * 1024), data[cluster_end:cluster_end + 64 * 1024],
                                 f'{tool} should read zeros past the kept cluster')
            self.assertEqual(b'\xa5' * (cluster_end - target), tails['qemu-img'],
                             'qemu-img is expected to leave the tail as it was')
            self.assertEqual(tails['qemu-img'], tails['instar'],
                             'instar and qemu-img disagree about the kept tail')

    def test_shrink_below_one_cluster(self):
        """qemu-img shrinks to 4096 on a 64 KiB-cluster image; instar refused."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'small.qcow2'
            _, err, rc = self._qemu('create', '-q', '-f', 'qcow2', path, '10M')
            self.assertEqual(rc, 0, f'qemu-img create: {err}')
            _, stderr, rc = self.run_instar_resize(
                '--shrink', '-f', 'qcow2', str(path), '4096')
            self.assertEqual(rc, 0, f'instar resize --shrink 4096 failed: {stderr}')
            out, err, rc = self._qemu('info', '--output=json', path)
            self.assertEqual(rc, 0, f'info: {err}')
            self.assertEqual(json.loads(out)['virtual-size'], 4096)
            _, err, rc = self._qemu('check', path)
            self.assertEqual(rc, 0, f'qemu-img check: {err}')

    def test_shrink_to_zero_is_refused(self):
        """qemu-img: "New image size must be positive"."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'z.qcow2'
            _, err, rc = self._qemu('create', '-q', '-f', 'qcow2', path, '10M')
            self.assertEqual(rc, 0, f'qemu-img create: {err}')
            _, _, rc = self.run_instar_resize(
                '--shrink', '-f', 'qcow2', str(path), '0')
            self.assertNotEqual(rc, 0, 'expected a shrink to zero to be refused')
            out, err, rc = self._qemu('info', '--output=json', path)
            self.assertEqual(rc, 0, f'info: {err}')
            self.assertEqual(json.loads(out)['virtual-size'], 10 * 1024 ** 2)


class TestResizeSizeAlignment(TestResizeSmoke):
    """A new size has to be a whole sector, except on raw.

    Measured with qemu-img 10.0.13: a qcow2 resize to 33554433 is
    refused ("The new size must be a multiple of 512") and the image
    is untouched, while a raw file is resized to exactly 33554433
    bytes, because raw has no metadata to keep aligned. qemu-img
    cannot resize vmdk, vhd or vhdx at all, and all three record
    their size in sectors, so instar holds them to the same rule --
    a VHDX to its own logical sector size.
    """

    def test_qcow2_refuses_a_size_that_is_not_a_whole_sector(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'a.qcow2'
            _, c_stderr, c_rc = self.run_instar_create(
                '-f', 'qcow2', str(path), '16M')
            self.assertEqual(c_rc, 0, f'create failed: {c_stderr}')
            _, stderr, rc = self.run_instar_resize(
                '-f', 'qcow2', str(path), '33554433')
            self.assertNotEqual(rc, 0, 'expected 16M + 1 byte to be refused')
            self.assertIn('multiple of 512', stderr)
            # Refused before anything was written.
            info_stdout, info_err, info_rc = self.run_instar_info(
                path, output_format='json')
            self.assertEqual(info_rc, 0, f'info failed: {info_err}')
            self.assertEqual(json.loads(info_stdout)['virtual-size'],
                             16 * 1024 ** 2)

    def test_vhdx_refuses_a_size_that_is_not_a_whole_sector(self):
        """A VHDX's VirtualDiskSize is a multiple of its logical sector size."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'a.vhdx'
            _, c_stderr, c_rc = self.run_instar_create(
                '-f', 'vhdx', str(path), '16M')
            self.assertEqual(c_rc, 0, f'create failed: {c_stderr}')
            _, stderr, rc = self.run_instar_resize(
                '-f', 'vhdx', str(path), '33554433')
            self.assertNotEqual(rc, 0, 'expected 16M + 1 byte to be refused')
            self.assertIn('multiple of 512', stderr)

    def test_vhdx_with_4096_byte_sectors_names_4096(self):
        """The multiple comes from the image, not from a constant.

        `LogicalSectorSize` is the only thing that makes the gate
        anything other than 512, and the VHDX metadata parser accepts
        512 or 4096. Nothing in the tree creates a 4096-sector VHDX --
        neither `instar create` nor `qemu-img create` has an option
        for it -- so the field is patched in place here. The metadata
        region carries no checksum, so a patched image is a valid one:
        `instar info` reads it, and a size that *is* a multiple of
        4096 still resizes.
        """
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'a.vhdx'
            _, c_stderr, c_rc = self.run_instar_create(
                '-f', 'vhdx', str(path), '16M')
            self.assertEqual(c_rc, 0, f'create failed: {c_stderr}')

            summary = vhdx_structure.summarise(vhdx_structure.parse_vhdx(path))
            self.assertEqual(512, summary['logical_sector_size'])
            region = next(r for r in summary['region_table_1']
                          if r['region'] == 'metadata')
            item = summary['metadata_items']['logical_sector_size']
            self.assertEqual(4, item['length'])
            with path.open('r+b') as f:
                f.seek(region['offset'] + item['offset'])
                f.write((4096).to_bytes(4, 'little'))
            self.assertEqual(
                4096,
                vhdx_structure.summarise(
                    vhdx_structure.parse_vhdx(path))['logical_sector_size'])

            # 16 MiB + 512: a whole 512-byte sector, and not a whole
            # 4096-byte one.
            _, stderr, rc = self.run_instar_resize(
                '-f', 'vhdx', str(path), '16777728')
            self.assertNotEqual(rc, 0, 'expected 16M + 512 to be refused')
            self.assertIn('multiple of 4096', stderr)

            # 16 MiB + 4096 is a whole sector for this image.
            _, stderr, rc = self.run_instar_resize(
                '-f', 'vhdx', str(path), '16781312')
            self.assertEqual(rc, 0, f'16M + 4096 should resize: {stderr}')

    def test_vmdk_refuses_a_size_that_is_not_a_whole_sector(self):
        """A VMDK records its capacity in 512-byte sectors."""
        self._assert_non_sector_size_refused('vmdk')

    def test_vpc_refuses_a_size_that_is_not_a_whole_sector(self):
        """A VHD footer records its size and geometry in sectors."""
        self._assert_non_sector_size_refused('vpc')

    def _assert_non_sector_size_refused(self, fmt):
        """create 16M in `fmt`, then refuse a resize to 16 MiB + 1."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / f'a.{fmt}'
            _, c_stderr, c_rc = self.run_instar_create(
                '-f', fmt, str(path), '16M')
            self.assertEqual(c_rc, 0, f'create -f {fmt} failed: {c_stderr}')
            _, stderr, rc = self.run_instar_resize(
                '-f', fmt, str(path), '33554433')
            self.assertNotEqual(rc, 0,
                                f'expected {fmt} 16M + 1 byte to be refused')
            self.assertIn('multiple of 512', stderr)
            # Refused before anything was written: the image still
            # reads back at its created size.
            info_stdout, info_err, info_rc = self.run_instar_info(
                path, output_format='json')
            self.assertEqual(info_rc, 0, f'info failed: {info_err}')
            self.assertEqual(json.loads(info_stdout)['virtual-size'],
                             16 * 1024 ** 2)

    def test_raw_takes_any_byte_count(self):
        """qemu-img resizes a raw file to whatever length is asked for."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'a.raw'
            _, c_stderr, c_rc = self.run_instar_create(
                '-f', 'raw', str(path), '16M')
            self.assertEqual(c_rc, 0, f'create failed: {c_stderr}')
            _, stderr, rc = self.run_instar_resize(
                '-f', 'raw', str(path), '33554433')
            self.assertEqual(rc, 0, f'raw resize refused: {stderr}')
            self.assertEqual(path.stat().st_size, 33554433)


class TestResizeSizeSuffixes(TestResizeSmoke):
    """The size suffixes mean what qemu-img's `suffix_mul` means.

    `b` is the one worth testing: qemu-io reads it as a 512-byte
    block and qemu-img reads it as a single byte, and instar had
    qemu-io's value, so every `b` size was 512 times too large.
    """

    def test_b_suffix_is_one_byte(self):
        """`2097152b` on a 1 MiB image is a grow to exactly 2 MiB.

        With `b` read as 512 this asked for 1 GiB and got it.
        """
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'b.qcow2'
            _, c_stderr, c_rc = self.run_instar_create(
                '-f', 'qcow2', str(path), '1M')
            self.assertEqual(c_rc, 0, f'create failed: {c_stderr}')
            _, r_stderr, r_rc = self.run_instar_resize(
                '-f', 'qcow2', str(path), '2097152b')
            self.assertEqual(r_rc, 0, f'resize failed: {r_stderr}')
            info_stdout, info_err, info_rc = self.run_instar_info(
                path, output_format='json')
            self.assertEqual(info_rc, 0, f'info failed: {info_err}')
            self.assertEqual(json.loads(info_stdout)['virtual-size'],
                             2 * 1024 ** 2)

    def test_b_suffix_shrink_is_refused_without_the_flag(self):
        """`4096b` on a 1 MiB image is a shrink, so it needs --shrink.

        qemu-img refuses the same request with "Use the --shrink
        option". With `b` read as 512 it was a 2 MiB grow and
        instar performed it.
        """
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'b.qcow2'
            _, c_stderr, c_rc = self.run_instar_create(
                '-f', 'qcow2', str(path), '1M')
            self.assertEqual(c_rc, 0, f'create failed: {c_stderr}')
            _, stderr, rc = self.run_instar_resize(
                '-f', 'qcow2', str(path), '4096b')
            self.assertNotEqual(
                rc, 0, 'expected a 4096-byte shrink to need --shrink')
            self.assertIn('shrink', stderr.lower())


class TestResizeCrossValidation(TestResizeSmoke):
    """Live cross-validation against the system qemu-img.

    For each entry in RESIZE_CROSS_VALIDATION_CASES, runs the
    full create -> resize pipeline twice (once via instar, once
    via qemu-img), then `instar info` on both outputs and
    asserts byte-equivalence of the normalised JSONs. Catches
    writer divergences that surface against the *currently
    installed* qemu-img version rather than the frozen baseline
    matrix.
    """

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        try:
            r = subprocess.run(
                ['qemu-img', '--version'],
                capture_output=True, text=True,
            )
            cls._system_qemu_available = (r.returncode == 0)
        except FileNotFoundError:
            cls._system_qemu_available = False

    def _run_qemu_create(self, target, size_str, options_list, out_path,
                         timeout=60):
        qemu_target = 'vpc' if target == 'vhd' else target
        cmd = ['qemu-img', 'create', '-f', qemu_target]
        for opt in options_list:
            cmd.extend(['-o', opt])
        cmd.extend([str(out_path), size_str])
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=timeout)
            return r.stdout, r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            return '', f'qemu-img create timeout after {timeout}s', -1

    def _run_qemu_resize(self, target, end_spec, apply_shrink, prealloc,
                         out_path, timeout=60):
        qemu_target = 'vpc' if target == 'vhd' else target
        cmd = ['qemu-img', 'resize', '-f', qemu_target]
        if apply_shrink:
            cmd.append('--shrink')
        if prealloc is not None:
            cmd.extend(['--preallocation', prealloc])
        cmd.extend([str(out_path), end_spec])
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=timeout)
            return r.stdout, r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            return '', f'qemu-img resize timeout after {timeout}s', -1


def _make_resize_xval_test(target, case):
    case_name, start_size, end_spec, create_opts, prealloc = case

    def test(self):
        if not getattr(type(self), '_system_qemu_available', False):
            self.skipTest('system qemu-img not available')
        known = KNOWN_RESIZE_DIVERGENCES.get((target, case_name))
        if known is not None:
            self.skipTest(f'known resize divergence: {known}')

        ext = _EXT_FOR_TARGET[target]
        with tempfile.TemporaryDirectory() as td_a, \
                tempfile.TemporaryDirectory() as td_b:
            inst_path = Path(td_a) / f'instar.{ext}'
            qemu_path = Path(td_b) / f'qemu.{ext}'

            # instar pipeline
            i_args = ['-f', _instar_target_name(target)]
            for opt in create_opts:
                i_args.extend(['-o', opt])
            i_args.extend([str(inst_path), start_size])
            _, c_stderr, c_rc = self.run_instar_create(*i_args)
            self.assertEqual(
                c_rc, 0,
                f'instar create failed: {c_stderr}'
            )
            r_args, apply_shrink, _ = self._apply_resize_args_for_case(
                target, case, inst_path)
            _, r_stderr, r_rc = self.run_instar_resize(*r_args)
            self.assertEqual(
                r_rc, 0,
                f'instar resize failed: {r_stderr}'
            )

            # qemu pipeline
            _, qc_stderr, qc_rc = self._run_qemu_create(
                target, start_size, create_opts, qemu_path)
            if qc_rc != 0:
                self.skipTest(
                    f'qemu-img create rejected: {qc_stderr.strip()}'
                )
            _, qr_stderr, qr_rc = self._run_qemu_resize(
                target, end_spec, apply_shrink, prealloc, qemu_path)
            if qr_rc != 0:
                self.skipTest(
                    f'qemu-img resize rejected: {qr_stderr.strip()}'
                )

            # Compare via instar info on both outputs.
            inst_info, inst_err, inst_rc = self.run_instar_info(
                inst_path, output_format='json')
            self.assertEqual(
                inst_rc, 0, f'instar info on instar output failed: {inst_err}'
            )
            qemu_info, qemu_err, qemu_rc = self.run_instar_info(
                qemu_path, output_format='json')
            self.assertEqual(
                qemu_rc, 0, f'instar info on qemu output failed: {qemu_err}'
            )

            assert_info_equivalent(
                self, inst_info, qemu_info,
                _instar_target_name(target),
                tmp_path=str(inst_path),
                expected_tmp_path=str(qemu_path),
                msg=(f'cross-validation {target}/{case_name}: '
                     f'instar={inst_path}, qemu={qemu_path}'),
            )

    test.__name__ = f'test_xval_{target}_{case_name.replace("-", "_")}'
    test.__doc__ = (
        f'instar create+resize vs qemu-img create+resize for '
        f'-f {target} {start_size} -> {end_spec} '
        f'(prealloc={prealloc}) agree via instar info.'
    )
    return test


for _target, _case in RESIZE_CROSS_VALIDATION_CASES:
    _name = f'test_xval_{_target}_{_case[0].replace("-", "_")}'
    setattr(TestResizeCrossValidation, _name,
            _make_resize_xval_test(_target, _case))


# ----------------------------------------------------------------------
# Surface 4: round-trip check across the full matrix.
# ----------------------------------------------------------------------
#
# For every (target, case) in RESIZE_CASES, instar create -> resize
# -> check, expect rc==0. Catches a resize emitter regression that
# produces a file qemu-img info accepts but the instar reader flags.
# Skips raw (instar check is a no-op for raw) and the -no-shrink
# rejection cases.


class TestResizeRoundTripCheck(TestResizeSmoke):
    """`instar create -> resize -> check` for every meaningful case."""

    pass


def _make_resize_check_test(target, case):
    case_name, start_size, end_spec, create_opts, prealloc = case

    def test(self):
        if target == 'raw':
            self.skipTest('instar check does not apply to raw images')
        if case_name.endswith('-no-shrink'):
            self.skipTest(
                'rejection case; resize would fail before check could run'
            )
        known = KNOWN_RESIZE_DIVERGENCES.get((target, case_name))
        if known is not None and 'rejected' in known.lower() or \
                known is not None and 'deferred' in known.lower():
            self.skipTest(f'resize itself is rejected: {known}')
        create_check_fail = KNOWN_CREATE_CHECK_FAILURES.get((target, case_name))
        if create_check_fail is not None:
            self.skipTest(create_check_fail)

        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / f'image.{_EXT_FOR_TARGET[target]}'

            c_args = ['-f', _instar_target_name(target)]
            for opt in create_opts:
                c_args.extend(['-o', opt])
            c_args.extend([str(path), start_size])
            _, c_stderr, c_rc = self.run_instar_create(*c_args)
            if c_rc != 0:
                self.skipTest(
                    f'instar create rejected {target}/{case_name}: '
                    f'{c_stderr.strip()}'
                )

            r_args, _, _ = self._apply_resize_args_for_case(target, case, path)
            _, r_stderr, r_rc = self.run_instar_resize(*r_args)
            self.assertEqual(
                r_rc, 0,
                f'instar resize failed for {target}/{case_name}: '
                f'stderr={r_stderr}'
            )

            _, k_stderr, k_rc = self.run_instar_check(path)
            self.assertEqual(
                k_rc, 0,
                f'instar check failed on freshly-resized '
                f'{target}/{case_name}: stderr={k_stderr}'
            )

    test.__name__ = f'test_check_{target}_{case_name.replace("-", "_")}'
    test.__doc__ = (
        f'instar check passes on instar create+resize -f {target} '
        f'{start_size} -> {end_spec} (prealloc={prealloc}).'
    )
    return test


for _target, _cases in RESIZE_CASES.items():
    for _case in _cases:
        _name = (
            f'test_check_{_target}_{_case[0].replace("-", "_")}'
        )
        setattr(TestResizeRoundTripCheck, _name,
                _make_resize_check_test(_target, _case))


# ----------------------------------------------------------------------
# Surface 5: internal-consistency suite for vmdk / vhd / vhdx.
# ----------------------------------------------------------------------
#
# qemu-img can't resize these formats, so the baseline matrix
# (surface 2) skips them entirely. This suite is the substitute:
# create -> resize -> info -> (check), all via instar, asserting
# the post-resize virtual-size matches expected_final_size and
# the file passes integrity checks.
#
# vhd's virtual-size diverges from expected_final_size for *create*
# in some cases (qemu rounds to CHS-aligned multiples; instar uses
# the exact byte count). The resize planner preserves whatever the
# create writer chose, so we assert against the round-trip:
# post-resize virtual-size should equal what instar would have
# produced for a fresh create at the target size. Since we have no
# fresh-create comparison here, we assert the looser invariant that
# virtual-size is non-zero and the file is at least as big as the
# requested final size (modulo format overhead).


class TestResizeConsistency(TestResizeSmoke):
    """Internal consistency for vmdk / vhd / vhdx (qemu rejects)."""

    pass


# Targets where qemu rejects resize; for these the consistency suite
# is the only coverage surface for the cross-tool matrix.
_CONSISTENCY_TARGETS = ('vmdk', 'vhd', 'vhdx')


def _make_resize_consistency_test(target, case):
    case_name, start_size, end_spec, create_opts, prealloc = case

    def test(self):
        # Sanity: only run when the matching baseline meta records
        # a qemu rejection — otherwise the baseline matrix is the
        # right place for this case.
        meta = self._baseline_meta(target, case_name)
        if meta is None:
            self.skipTest(f'no baseline meta for {target}/{case_name}')
        if meta.get('resize_return_code') == 0:
            self.skipTest(
                'qemu supports this resize; covered by baseline matrix'
            )

        end_bytes = resolve_resize_end_bytes(start_size, end_spec)

        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / f'image.{_EXT_FOR_TARGET[target]}'

            c_args = ['-f', _instar_target_name(target)]
            for opt in create_opts:
                c_args.extend(['-o', opt])
            c_args.extend([str(path), start_size])
            _, c_stderr, c_rc = self.run_instar_create(*c_args)
            if c_rc != 0:
                self.skipTest(
                    f'instar create rejected {target}/{case_name}: '
                    f'{c_stderr.strip()}'
                )

            r_args, _, _ = self._apply_resize_args_for_case(target, case, path)
            _, r_stderr, r_rc = self.run_instar_resize(*r_args)
            self.assertEqual(
                r_rc, 0,
                f'instar resize failed for {target}/{case_name}: '
                f'stderr={r_stderr}'
            )

            info_stdout, info_err, info_rc = self.run_instar_info(
                path, output_format='json')
            self.assertEqual(
                info_rc, 0,
                f'instar info failed on post-resize {target}/{case_name}: '
                f'{info_err}'
            )
            info = json.loads(info_stdout)

            # vhd virtual-size may be rounded up to a CHS-aligned
            # multiple by the writer (documented in
            # KNOWN_WRITER_DIVERGENCES). For non-vhd targets, the
            # post-resize virtual-size must equal the requested
            # end_bytes exactly; for vhd, allow >= (the writer may
            # have rounded up).
            actual_vs = info.get('virtual-size')
            self.assertIsNotNone(
                actual_vs,
                f'{target}/{case_name}: info JSON missing virtual-size'
            )
            if target == 'vhd':
                self.assertGreaterEqual(
                    actual_vs, end_bytes,
                    f'{target}/{case_name}: virtual-size {actual_vs} '
                    f'< expected_final_size {end_bytes} (CHS-rounded '
                    f'value should be >=, never <)'
                )
            else:
                self.assertEqual(
                    actual_vs, end_bytes,
                    f'{target}/{case_name}: virtual-size {actual_vs} '
                    f'!= expected_final_size {end_bytes}'
                )

            # Check on vhd / vhdx (vmdk check is a no-op today, same
            # policy as test_create's round-trip check).
            if target in ('vhd', 'vhdx'):
                _, k_stderr, k_rc = self.run_instar_check(path)
                self.assertEqual(
                    k_rc, 0,
                    f'instar check failed on freshly-resized '
                    f'{target}/{case_name}: stderr={k_stderr}'
                )

    test.__name__ = (
        f'test_consistency_{target}_{case_name.replace("-", "_")}'
    )
    test.__doc__ = (
        f'instar create+resize+info+check round-trip for -f {target} '
        f'{start_size} -> {end_spec} (qemu rejects this; consistency '
        f'check is the substitute for baseline diff).'
    )
    return test


for _target in _CONSISTENCY_TARGETS:
    for _case in RESIZE_CASES.get(_target, []):
        _name = (
            f'test_consistency_{_target}_{_case[0].replace("-", "_")}'
        )
        setattr(TestResizeConsistency, _name,
                _make_resize_consistency_test(_target, _case))


# ----------------------------------------------------------------------
# Large-image grows, which the targeted refcount-block pre-pass allows.
# ----------------------------------------------------------------------
#
# Before the targeted pre-pass, the guest staged every non-zero
# refcount block referenced by the refcount table, imposing an
# image-size ceiling of ~128 GiB at the default 64 KiB cluster
# (4 MiB EXISTING_STATE / 64 KiB block size = 64 blocks; 64
# blocks * 2 GiB-per-block coverage = 128 GiB). The targeted
# pre-pass stages only the specific blocks the planner will
# touch — bounded by QCOW2_MAX_REQUIRED_BLOCKS = 16 regardless
# of image size.
#
# These tests exercise grows well past the old ceiling. The files
# are sparse on disk (Preallocation::Off) so they stay tiny — a
# 1 TiB virtual qcow2 occupies a few hundred KiB of metadata
# clusters.


class TestResizeLargeImages(TestResizeSmoke):
    """End-to-end resize of qcow2 images past the old ~128 GiB ceiling.

    All four cases create a sparse qcow2, resize to the target
    size, and read back via `instar info --output=json` to confirm
    the new virtual-size matches. Disk usage stays well under
    1 MiB per case because Preallocation::Off makes the file's
    physical size proportional to the metadata only.
    """

    def _grow(self, start_size, end_size):
        """Helper: create -> resize -> info; return parsed JSON."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'large.qcow2'
            _, c_stderr, c_rc = self.run_instar_create(
                '-f', 'qcow2', str(path), start_size)
            self.assertEqual(
                c_rc, 0,
                f'create {start_size} failed: {c_stderr}'
            )
            _, r_stderr, r_rc = self.run_instar_resize(
                '-f', 'qcow2', str(path), end_size)
            self.assertEqual(
                r_rc, 0,
                f'resize {start_size} -> {end_size} failed: {r_stderr}'
            )
            info_stdout, info_err, info_rc = self.run_instar_info(
                path, output_format='json')
            self.assertEqual(info_rc, 0, f'info failed: {info_err}')
            return json.loads(info_stdout)

    def test_grow_past_old_ceiling_256_gib(self):
        """200 GiB -> 256 GiB at default cluster.

        Past the historic ~128 GiB stage-all ceiling. Pre-followup
        this hit `resize: guest reported error 9: image too large
        for the resize scratch buffer`.
        """
        info = self._grow('200G', '256G')
        self.assertEqual(info['virtual-size'], 256 * 1024 ** 3)

    def test_grow_to_500_gib(self):
        """100 GiB -> 500 GiB. Spans the boundary cleanly."""
        info = self._grow('100G', '500G')
        self.assertEqual(info['virtual-size'], 500 * 1024 ** 3)

    def test_grow_to_1_tib(self):
        """200 GiB -> 1 TiB. An order of magnitude past the old
        ceiling."""
        info = self._grow('200G', '1T')
        self.assertEqual(info['virtual-size'], 1024 ** 4)

    def test_grow_1_tib_to_2_tib(self):
        """1 TiB -> 2 TiB. The headline cloud-disk case the old
        approach could not handle."""
        info = self._grow('1T', '2T')
        self.assertEqual(info['virtual-size'], 2 * 1024 ** 4)


class TestResizeQemuCreatedImages(TestResizeSmoke):
    """Grow qcow2 images created by qemu-img, not instar (issue #373).

    qemu-img truncates a fresh image at the exact end of its L1 table,
    so its file size is usually NOT a multiple of cluster_size. The
    resize planner used to refuse that shape with error 13
    (HeaderMismatch); it must instead append new metadata at the next
    cluster boundary, exactly as qemu's own allocator would. Every
    other resize suite in this file builds its start image with
    `instar create` (cluster-aligned by construction), which is why
    this interop path went untested.
    """

    def _qemu(self, *cmd, timeout=60):
        r = subprocess.run(['qemu-img', *[str(c) for c in cmd]],
                           capture_output=True, text=True, timeout=timeout)
        return r.stdout, r.stderr, r.returncode

    def _grow_case(self, cluster_size, start, target, target_bytes):
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / 'q.qcow2'
            twin = Path(td) / 'twin.qcow2'
            _, err, rc = self._qemu(
                'create', '-f', 'qcow2', '-o',
                f'cluster_size={cluster_size}', img, start)
            self.assertEqual(rc, 0, f'qemu-img create failed: {err}')
            # The fixture must actually exercise the unaligned shape
            # for at least the geometries qemu produces one for.
            file_size = img.stat().st_size
            _, err, rc = self._qemu(
                'create', '-f', 'qcow2', '-o',
                f'cluster_size={cluster_size}', twin, start)
            self.assertEqual(rc, 0, f'twin create failed: {err}')

            _, err, rc = self.run_instar_resize(img, target)
            self.assertEqual(
                rc, 0,
                f'instar resize {start}->{target} cs={cluster_size} '
                f'(file_size={file_size}, unaligned='
                f'{file_size % cluster_size != 0}) failed: {err}')
            _, err, rc = self._qemu('resize', '-f', 'qcow2', twin, target)
            self.assertEqual(rc, 0, f'qemu-img resize failed: {err}')

            # Both results parse to the target virtual size and are
            # check-clean.
            for path, tool in ((img, 'instar'), (twin, 'qemu-img')):
                out, err, rc = self._qemu('info', '--output=json', path)
                self.assertEqual(rc, 0, f'info on {tool} result: {err}')
                self.assertEqual(json.loads(out)['virtual-size'],
                                 target_bytes, f'{tool} virtual size')
                _, err, rc = self._qemu('check', path)
                self.assertEqual(rc, 0,
                                 f'{tool} result not check-clean: {err}')

    def test_grow_qemu_created_matrix_issue_373(self):
        """The issue's failing matrix: cluster sizes 512..1M, three
        grow shapes each. All previously failed with error 13 except
        the accidentally-aligned cs=512 legs."""
        mib = 1024 * 1024
        for cs in (512, 4096, 65536, 1048576):
            for start, target, target_bytes in (
                    ('4M', '8M', 8 * mib),
                    ('1M', '64M', 64 * mib),
                    ('64M', '256M', 256 * mib)):
                with self.subTest(cluster_size=cs, start=start,
                                  target=target):
                    self._grow_case(cs, start, target, target_bytes)


class TestResizeSnapshotBearing(TestResizeSmoke):
    """Resizing a snapshot-bearing qcow2 keeps its snapshots (#1011).

    All three qcow2 resize paths rebuild the whole header cluster
    through ``qcow2::create::build_header``, which zero-fills the
    buffer before writing the fields it knows. ``nb_snapshots``
    (offset 60) and ``snapshots_offset`` (offset 64) are fixed header
    fields rather than a header extension, so nothing in the extension
    machinery carried them: the rebuilt header said the image had no
    snapshots, and the snapshot table was orphaned -- its clusters
    still allocated and still refcounted, pointed at by nothing. Every
    snapshot disappeared and ``qemu-img check`` reported the clusters
    as leaked.

    ``qemu-img resize`` keeps a snapshot-bearing image's snapshots on
    both grow and shrink (measured against 10.0.13), which is why this
    is carried rather than refused as a bitmap-bearing image is. The
    twin comparison is against qemu-img's own result, so the claim is
    parity rather than a reading of the spec.

    Carriage of the table is as far as the parity goes for ``--shrink``
    today. A snapshot shares every L2 table and data cluster with the
    active image, and the shrink planner frees and rewrites them as
    though it owned them: a shrink past a cluster a snapshot holds lost
    the snapshot's copy silently when only a straddling L2 table was
    rewritten, and left ``refcount=0 reference=1`` when a whole L2
    table the snapshot still points at was freed. Until the planner
    copies on write (#1044), such a shrink is refused, and the
    ``test_shrink_past_shared_*`` cases pin that the refusal leaves
    the image as it was. ``test_shrink_keeps_internal_snapshots``
    seeds below the boundary, so it frees nothing and still proceeds.
    """

    def setUp(self):
        super().setUp()
        # The fixtures are seeded with qemu-io and the twin is resized
        # with qemu-img, so both are required; a host with only
        # qemu-img skips rather than erroring out of subprocess.run.
        self._require_qemu_tools()

    def _qemu(self, *cmd, timeout=60):
        r = subprocess.run(['qemu-img', *[str(c) for c in cmd]],
                           capture_output=True, text=True, timeout=timeout)
        return r.stdout, r.stderr, r.returncode

    def _qemu_io(self, *cmd, timeout=60):
        r = subprocess.run(['qemu-io', *[str(c) for c in cmd]],
                           capture_output=True, text=True, timeout=timeout)
        return r.stdout, r.stderr, r.returncode

    def _snapshot_tags(self, path):
        out, err, rc = self._qemu('snapshot', '-l', path)
        self.assertEqual(rc, 0, 'qemu-img snapshot -l failed: {}'.format(err))
        tags = []
        for line in out.splitlines()[2:]:
            parts = line.split()
            if len(parts) >= 2:
                tags.append(parts[1])
        return tags

    def _make_snapshot_image(self, path, virtual_size, tags):
        _, err, rc = self._qemu('create', '-q', '-f', 'qcow2', path,
                                virtual_size)
        self.assertEqual(rc, 0, 'create failed: {}'.format(err))
        _, err, rc = self._qemu_io('-c', 'write -P 0x11 0 64k', str(path))
        self.assertEqual(rc, 0, 'seed write failed: {}'.format(err))
        for tag in tags:
            _, err, rc = self._qemu('snapshot', '-c', tag, path)
            self.assertEqual(rc, 0, 'snapshot -c failed: {}'.format(err))

    def _resize_case(self, start, target, tags, shrink=False):
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / 'snap.qcow2'
            twin = Path(td) / 'twin.qcow2'
            self._make_snapshot_image(img, start, tags)
            shutil.copy(img, twin)
            self.assertEqual(tags, self._snapshot_tags(img),
                             'fixture does not carry its snapshots')

            instar_args = ['--shrink', img, target] if shrink \
                else [img, target]
            _, err, rc = self.run_instar_resize(*instar_args)
            self.assertEqual(rc, 0, 'instar resize failed: {}'.format(err))
            qemu_cmd = ['resize']
            if shrink:
                qemu_cmd.append('--shrink')
            _, err, rc = self._qemu(*qemu_cmd, '-f', 'qcow2', twin, target)
            self.assertEqual(rc, 0, 'qemu-img resize failed: {}'.format(err))

            # Same snapshots as qemu-img leaves, and the same ones the
            # image started with.
            self.assertEqual(tags, self._snapshot_tags(img),
                             'instar lost the snapshot table')
            self.assertEqual(self._snapshot_tags(twin),
                             self._snapshot_tags(img),
                             'instar and qemu-img disagree')

            # No orphaned clusters: the pre-fix failure showed up here
            # as "Leaked cluster N refcount=2 reference=1".
            out, err, rc = self._qemu('check', img)
            self.assertEqual(
                rc, 0,
                'instar result not check-clean: {}{}'.format(out, err))
            self.assertNotIn('Leaked', out)

            # The snapshot still resolves, and resolves to the same
            # thing qemu-img's twin resolves to: applying it restores
            # the virtual size the snapshot was taken at, which is the
            # pre-resize size for both tools.
            sizes = {}
            for path, tool in ((img, 'instar'), (twin, 'qemu-img')):
                _, err, rc = self._qemu('snapshot', '-a', tags[0], path)
                self.assertEqual(
                    rc, 0, '{}: snapshot -a failed: {}'.format(tool, err))
                out, err, rc = self._qemu('info', '--output=json', path)
                self.assertEqual(rc, 0,
                                 '{}: info failed: {}'.format(tool, err))
                sizes[tool] = json.loads(out)['virtual-size']
            self.assertEqual(sizes['qemu-img'], sizes['instar'],
                             'applied snapshot restores a different size')

    def test_grow_keeps_internal_snapshots(self):
        """The grow path's header rebuild carries the table."""
        self._resize_case('16M', '32M', ['s1', 's2'])

    def test_shrink_keeps_internal_snapshots(self):
        """The shrink path builds its header at its own call site."""
        self._resize_case('64M', '32M', ['s1'], shrink=True)

    SNAPSHOT_SHRINK_REFUSAL = 'refusing to shrink past allocated data'

    def _refused_shrink_case(self, create_opts, virtual_size, seed_at,
                             target):
        """Seed data at `seed_at`, snapshot it, and require a shrink to
        `target` to be refused without touching the image."""
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / 'snap.qcow2'
            _, err, rc = self._qemu('create', '-q', '-f', 'qcow2',
                                    *create_opts, img, virtual_size)
            self.assertEqual(rc, 0, 'create failed: {}'.format(err))
            for offset in ('0', seed_at):
                _, err, rc = self._qemu_io(
                    '-c', 'write -P 0x11 {} 4k'.format(offset), str(img))
                self.assertEqual(rc, 0, 'seed write failed: {}'.format(err))
            _, err, rc = self._qemu('snapshot', '-c', 's1', img)
            self.assertEqual(rc, 0, 'snapshot -c failed: {}'.format(err))
            before = self.sha256(img)

            _, err, rc = self.run_instar_resize('--shrink', img, target)
            self.assertNotEqual(rc, 0, 'shrink was not refused')
            self.assertIn(self.SNAPSHOT_SHRINK_REFUSAL, err)
            self.assertEqual(self.sha256(img), before,
                             'a refused shrink must not touch the image')
            self.assertEqual(['s1'], self._snapshot_tags(img))

    def test_shrink_past_shared_data_in_a_straddling_l2_is_refused(self):
        """The case that used to lose the snapshot's data silently: one
        L2 table covers the whole image, and is rewritten in place."""
        self._refused_shrink_case([], '64M', '48M', '32M')

    def test_shrink_past_shared_data_in_a_discarded_l2_is_refused(self):
        """The case that used to leave ``refcount=0 reference=1``: at 4
        KiB clusters one L2 table covers 2 MiB, so a shrink from 8 MiB
        to 2 MiB frees whole tables the snapshot still points at."""
        self._refused_shrink_case(['-o', 'cluster_size=4096'], '8M', '6M',
                                  '2M')


class TestResizeQcow2UnsafeShapes(TestResizeSmoke):
    """qcow2 shapes resize cannot yet handle are refused, untouched.

    Each was an exit-0 resize that damaged the image. A legacy AES
    qcow2 would come out with ``crypt_method`` 0, since the header
    rebuild can only write 0 or 2 (LUKS, which is carried -- see
    ``TestResizeLuksQcow2``), so nothing could decrypt its payload
    (#1043). A shrink past a compressed cluster skipped the entry,
    since a compressed descriptor names a byte range rather than a
    cluster, and leaked the range -- and zlib compression sets no
    incompatible-features bit, so nothing earlier refused the image.
    """

    def setUp(self):
        super().setUp()
        self._require_qemu_tools()

    def _qemu(self, *cmd, timeout=60):
        r = subprocess.run(['qemu-img', *[str(c) for c in cmd]],
                           capture_output=True, text=True, timeout=timeout)
        return r.stdout, r.stderr, r.returncode

    def _assert_refused(self, img, expected, *args):
        before = self.sha256(img)
        _, err, rc = self.run_instar_resize(*args)
        self.assertNotEqual(rc, 0, 'resize was not refused')
        self.assertIn(expected, err)
        self.assertEqual(self.sha256(img), before,
                         'a refused resize must not touch the image')

    def test_aes_encrypted_qcow2_is_refused(self):
        """Grow and shrink alike: the gate runs before the dispatch.
        The fixture is 1 MiB, so 512k is a real shrink."""
        image = self.get_image('qcow2-encrypted-aes')
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / 'enc.qcow2'
            shutil.copy(image.path, img)
            for args in ([img, '20M'], ['--shrink', img, '512k']):
                with self.subTest(args=args):
                    self._assert_refused(
                        img, 'refusing to resize a qcow2 encrypted other '
                        'than with LUKS', *args)

    def test_shrink_past_a_compressed_cluster_is_refused(self):
        """``qemu-img convert -c`` writes zlib clusters, which is the
        common way a compressed qcow2 comes to exist."""
        with tempfile.TemporaryDirectory() as td:
            raw = Path(td) / 'src.raw'
            img = Path(td) / 'c.qcow2'
            _, err, rc = self._qemu('create', '-q', '-f', 'raw', raw, '64M')
            self.assertEqual(rc, 0, 'create failed: {}'.format(err))
            with open(raw, 'r+b') as f:
                f.seek(48 << 20)
                f.write(b'\x5a' * 65536)
            _, err, rc = self._qemu('convert', '-c', '-O', 'qcow2', raw, img)
            self.assertEqual(rc, 0, 'convert -c failed: {}'.format(err))
            self._assert_refused(
                img, 'refusing to shrink past compressed clusters',
                '--shrink', img, '32M')
            # Below the compressed data there is nothing to discard.
            _, err, rc = self.run_instar_resize('--shrink', img, '56M')
            self.assertEqual(rc, 0, 'shrink above the data failed: {}'.format(
                err))
            out, err, rc = self._qemu('check', img)
            self.assertEqual(rc, 0, 'not check-clean: {}{}'.format(out, err))


class TestResizeQcow2Version(TestResizeSmoke):
    """A resize leaves the qcow2 version alone (#1034).

    Every qcow2 resize path rebuilds the whole header cluster, and the
    create writer it uses wrote ``QCOW2_VERSION_3`` unconditionally, so
    a ``compat=0.10`` image came out ``compat=1.1``. ``qemu-img
    resize`` leaves the version where it found it.

    Nothing is lost by the upgrade -- qemu reads the result, and
    ``instar amend -o compat=1.1`` is the supported way to ask for
    exactly it -- but an operator keeping an image at v2 deliberately,
    for a reader that predates v3, lost that by resizing it.

    The fixtures come from qemu-img because ``instar create`` still
    writes v3 whatever ``-o compat=`` says, which is a create-side
    divergence of its own (recorded in ``KNOWN_RESIZE_DIVERGENCES``
    and ``test_create.py``), and an instar-created fixture would
    therefore never be v2 to begin with.

    A v2 header's extension chain starts at offset 72, where v3 keeps
    its feature words, so a v2 *overlay* is what proves the rebuild
    lays the backing-format record out at the right place end to end.
    That case is a backed overlay and lives with the others, in
    ``TestResizeBackedOverlay.test_a_v2_overlay_keeps_its_parent_and_format_record``;
    ``qcow2::create::tests::v2_header_round_trips_through_parser`` pins
    the same layout at the crate level.
    """

    def setUp(self):
        super().setUp()
        # `_version_case` seeds with qemu-io and compares against a
        # qemu-img-resized twin, so both tools are required.
        self._require_qemu_tools()

    def _qemu(self, *cmd, timeout=60):
        r = subprocess.run(['qemu-img', *[str(c) for c in cmd]],
                           capture_output=True, text=True, timeout=timeout)
        return r.stdout, r.stderr, r.returncode

    def _compat(self, path):
        out, err, rc = self._qemu('info', '--output=json', path)
        self.assertEqual(rc, 0, 'info failed: {}'.format(err))
        return json.loads(out)['format-specific']['data']['compat']

    def _version_case(self, compat, start, target, shrink=False):
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / 'v.qcow2'
            twin = Path(td) / 'twin.qcow2'
            _, err, rc = self._qemu('create', '-q', '-f', 'qcow2', '-o',
                                    'compat={}'.format(compat), img, start)
            self.assertEqual(rc, 0, 'create failed: {}'.format(err))
            r = subprocess.run(
                ['qemu-io', '-c', 'write -P 0x11 0 64k', str(img)],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(0, r.returncode,
                             'seed write failed: {}'.format(r.stderr))
            shutil.copy(img, twin)
            self.assertEqual(compat, self._compat(img),
                             'fixture is not the version under test')

            instar_args = ['--shrink', img, target] if shrink \
                else [img, target]
            _, err, rc = self.run_instar_resize(*instar_args)
            self.assertEqual(rc, 0, 'instar resize failed: {}'.format(err))
            qemu_cmd = ['resize'] + (['--shrink'] if shrink else [])
            _, err, rc = self._qemu(*qemu_cmd, '-f', 'qcow2', twin, target)
            self.assertEqual(rc, 0, 'qemu-img resize failed: {}'.format(err))

            # The version qemu-img leaves, which is the one it found.
            self.assertEqual(compat, self._compat(twin),
                             'qemu-img changed the version')
            self.assertEqual(compat, self._compat(img),
                             'instar changed the version')

            # A v2 header is not a v3 one with the version word
            # changed, so prove the result is actually readable and
            # holds the same bytes qemu-img's twin does.
            out, err, rc = self._qemu('check', img)
            self.assertEqual(rc, 0,
                             'not check-clean: {}{}'.format(out, err))
            out, err, rc = self._qemu('compare', img, twin)
            self.assertEqual(rc, 0,
                             'content differs from qemu: {}'.format(out))

    def test_grow_keeps_compat_v2(self):
        self._version_case('0.10', '16M', '32M')

    def test_shrink_keeps_compat_v2(self):
        self._version_case('0.10', '64M', '32M', shrink=True)

    def test_grow_keeps_compat_v3(self):
        """The v3 path is unchanged by the version carriage."""
        self._version_case('1.1', '16M', '32M')

    @staticmethod
    def _extension_types(path):
        """The header extension types of a v2 image, in chain order."""
        with open(path, 'rb') as f:
            header = f.read(65536)
        types, off = [], 72
        while off + 8 <= len(header):
            ext_type, ext_len = struct.unpack('>II', header[off:off + 8])
            if ext_type == 0:
                break
            types.append(ext_type)
            off += 8 + ((ext_len + 7) & ~7)
        return types

    def _leaks(self, path):
        """qemu-img check's leaked clusters. It prints them on stderr,
        the first run on from a warning with no newline, so they are
        matched rather than split into lines."""
        out, err, _ = self._qemu('check', path)
        self.assertNotIn('ERROR', out + err)
        return sorted(re.findall(r'Leaked cluster \d+', out + err))

    def test_v2_bitmaps_record_is_dropped_as_qemu_drops_it(self):
        """No autoclear word means a v2 bitmaps record is inconsistent,
        so the bitmaps gate does not refuse it and the rebuild drops
        it. qemu-img does the same, and its check reports the bitmap's
        clusters leaked both before and after; instar's result must
        report exactly those leaks, no more. qemu will not write
        bitmaps into a v2 image, so the fixture is a v3 one with its
        chain moved down to offset 72 and the version word set to 2.
        """
        bitmaps = 0x23852875
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / 'v2bm.qcow2'
            twin = Path(td) / 'twin.qcow2'
            _, err, rc = self._qemu('create', '-q', '-f', 'qcow2', '-o',
                                    'compat=1.1', img, '4M')
            self.assertEqual(rc, 0, 'create failed: {}'.format(err))
            _, err, rc = self._qemu('bitmap', '--add', img, 'b0')
            self.assertEqual(rc, 0, 'bitmap add failed: {}'.format(err))
            with open(img, 'r+b') as f:
                header = bytearray(f.read(65536))
                start = struct.unpack('>I', header[100:104])[0]
                end = start
                while struct.unpack('>I', header[end:end + 4])[0] != 0:
                    ext_len = struct.unpack('>I', header[end + 4:end + 8])[0]
                    end += 8 + ((ext_len + 7) & ~7)
                chain = bytes(header[start:end + 8])
                header[72:end + 8] = chain + bytes(end + 8 - 72 - len(chain))
                header[4:8] = struct.pack('>I', 2)
                f.seek(0)
                f.write(header)
            self.assertEqual('0.10', self._compat(img))
            self.assertIn(bitmaps, self._extension_types(img))
            leaks = self._leaks(img)
            self.assertTrue(leaks, 'fixture has no leaked bitmap clusters')
            shutil.copy(img, twin)

            _, err, rc = self.run_instar_resize(img, '8M')
            self.assertEqual(rc, 0, 'instar resize failed: {}'.format(err))
            _, err, rc = self._qemu('resize', '-f', 'qcow2', twin, '8M')
            self.assertEqual(rc, 0, 'qemu-img resize failed: {}'.format(err))

            for path, who in ((twin, 'qemu-img'), (img, 'instar')):
                self.assertNotIn(bitmaps, self._extension_types(path),
                                 '{} kept the bitmaps record'.format(who))
                self.assertEqual(leaks, self._leaks(path),
                                 '{} changed the leaks'.format(who))
            out, _, rc = self._qemu('compare', img, twin)
            self.assertEqual(rc, 0, 'content differs from qemu: {}'.format(out))


class TestResizeShrinkZeroClusters(TestResizeSmoke):
    """`--shrink` past a zero-flag cluster does not corrupt the image.

    A qcow2 v3 zero-plain entry -- the all-zeroes flag with no host
    offset, which is what ``qemu-io -c 'write -z -u ...'`` leaves -- is
    a *non-zero* L2 word whose masked host offset is 0. The shrink
    planner read that offset and freed "its" cluster without
    classifying the entry, so it decremented cluster 0: the image
    header. instar reported a successful resize and left an image
    whose header had refcount 0, where the next allocation that reuses
    free clusters could place data (#794).

    A zero-*alloc* entry -- the flag plus a real host offset -- does
    name a cluster, and qemu frees it, so both halves are pinned here.
    """

    def setUp(self):
        super().setUp()
        # The zero-flag fixtures only exist as qemu-io writes them
        # (`write -z -u`), and the twin is shrunk with qemu-img.
        self._require_qemu_tools()

    def _qemu(self, *cmd, timeout=60):
        r = subprocess.run(['qemu-img', *[str(c) for c in cmd]],
                           capture_output=True, text=True, timeout=timeout)
        return r.stdout, r.stderr, r.returncode

    def _qemu_io(self, *cmd, timeout=60):
        r = subprocess.run(['qemu-io', *[str(c) for c in cmd]],
                           capture_output=True, text=True, timeout=timeout)
        self.assertEqual(0, r.returncode,
                         'qemu-io failed: {}'.format(r.stderr))
        return r.stdout

    def _shrink_case(self, seed_commands):
        """Seed an image, shrink it with instar and with qemu-img, and
        require instar's result to be check-clean and byte-equivalent
        to the twin."""
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / 'z.qcow2'
            twin = Path(td) / 'twin.qcow2'
            _, err, rc = self._qemu('create', '-q', '-f', 'qcow2', img, '4M')
            self.assertEqual(rc, 0, 'create failed: {}'.format(err))
            for cmd in seed_commands:
                self._qemu_io('-c', cmd, str(img))
            shutil.copy(img, twin)

            _, err, rc = self.run_instar_resize('--shrink', img, '2M')
            self.assertEqual(rc, 0, 'instar resize failed: {}'.format(err))
            _, err, rc = self._qemu('resize', '--shrink', '-f', 'qcow2',
                                    twin, '2M')
            self.assertEqual(rc, 0, 'qemu-img resize failed: {}'.format(err))

            # The defect surfaced as a check error, not a wrong byte.
            out, err, rc = self._qemu('check', img)
            self.assertEqual(
                rc, 0, 'instar result not check-clean: {}{}'.format(out, err))
            self.assertNotIn('refcount=0', out)
            out, err, rc = self._qemu('compare', img, twin)
            self.assertEqual(rc, 0,
                             'content differs from qemu: {}'.format(out))

    def test_shrink_past_zero_plain_cluster(self):
        """The issue's own case: one zeroed cluster above the target."""
        self._shrink_case(['write -z -u 3M 64k'])

    def test_shrink_past_zero_alloc_cluster(self):
        """The flag over a cluster that was written first, so the entry
        keeps its host offset and the cluster is still freed."""
        self._shrink_case(['write -P 0x55 3M 64k', 'write -z 3M 64k'])

    def test_shrink_past_mixed_zero_and_data_clusters(self):
        """Zero-flag and ordinary entries in the same discarded range,
        so the classification has to be per entry rather than per
        range."""
        self._shrink_case([
            'write -z -u 2112k 64k',
            'write -P 0x66 3M 64k',
            'write -P 0x77 3200k 64k',
            'write -z 3200k 64k',
        ])


class TestResizeLuksQcow2(TestResizeSmoke):
    """Preserve LUKS encryption metadata across qcow2 resize (#1043).

    Resizing a LUKS-encrypted qcow2 only mutates qcow2 metadata (L1,
    refcounts, header) and never decrypts guest clusters, so it works
    without a passphrase as long as `crypt_method = 2` and the
    `EXT_ENCRYPT_HEADER` pointer survive the header rebuild. Uses the
    prebuilt `qcow2-luks` and `qcow2-encrypted-aes` fixtures rather
    than creating LUKS images at runtime.
    """

    _LUKS_PASS = 'test-passphrase'
    _SECRET_OBJ = f'secret,id=sec0,data={_LUKS_PASS}'

    def _image_opts(self, path):
        return f'driver=qcow2,file.filename={path},encrypt.key-secret=sec0'

    def _run(self, *cmd, timeout=60):
        r = subprocess.run([str(c) for c in cmd],
                           capture_output=True, text=True, timeout=timeout)
        return r.stdout, r.stderr, r.returncode

    def _copy_fixture(self, fixture_id, dst):
        image = self.get_image(fixture_id)
        if not image.path.exists():
            self.skipTest(f'Image not found: {image.path}')
        shutil.copy2(image.path, dst)

    def _assert_luks_healthy(self, path, expected_vsize):
        out, err, rc = self._run('qemu-img', 'info', '--output=json', path)
        self.assertEqual(rc, 0, f'qemu-img info failed: {err}')
        qinfo = json.loads(out)
        self.assertEqual(qinfo['virtual-size'], expected_vsize)
        self.assertTrue(qinfo.get('encrypted'), f'lost encrypted flag: {qinfo}')
        enc = qinfo.get('format-specific', {}).get('data', {}).get('encrypt', {})
        self.assertEqual(enc.get('format'), 'luks', f'lost luks format: {qinfo}')

        i_out, i_err, i_rc = self.run_instar_info(path, output_format='json')
        self.assertEqual(i_rc, 0, f'instar info failed: {i_err}')
        iinfo = json.loads(i_out)
        self.assertEqual(iinfo['virtual-size'], expected_vsize)
        self.assertTrue(iinfo.get('encrypted'), f'instar info lost encrypted: {iinfo}')

        _, c_err, c_rc = self._run(
            'qemu-img', 'check', '--object', self._SECRET_OBJ,
            '--image-opts', self._image_opts(path))
        self.assertEqual(c_rc, 0, f'qemu-img check failed: {c_err}')

    def _assert_decrypted_matches_twin(self, img, twin, tmp_dir):
        img_raw = Path(tmp_dir) / 'img.raw'
        twin_raw = Path(tmp_dir) / 'twin.raw'
        for src, raw, label in ((img, img_raw, 'instar'), (twin, twin_raw, 'qemu-img')):
            _, err, rc = self._run(
                'qemu-img', 'convert', '--object', self._SECRET_OBJ,
                '--image-opts', self._image_opts(src), '-O', 'raw', raw)
            self.assertEqual(rc, 0, f'decrypt convert of {label} failed: {err}')
        self.assertEqual(img_raw.read_bytes(), twin_raw.read_bytes(),
                         'decrypted content diverges from qemu-img resize twin')

    def test_grow_luks_qcow2_preserves_encryption_and_payload(self):
        """Grow 10M -> 64M keeps crypt_method=2, LUKS pointer, and data."""
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / 'enc.qcow2'
            twin = Path(td) / 'twin.qcow2'
            self._copy_fixture('qcow2-luks', img)
            shutil.copy2(img, twin)

            _, r_err, r_rc = self.run_instar_resize(img, '64M')
            self.assertEqual(r_rc, 0, f'instar resize grow failed: {r_err}')
            _, q_err, q_rc = self._run(
                'qemu-img', 'resize', '-q', '--object', self._SECRET_OBJ,
                '--image-opts', self._image_opts(twin), '64M')
            self.assertEqual(q_rc, 0, f'qemu-img resize grow failed: {q_err}')

            self._assert_luks_healthy(img, 64 * 1024 * 1024)
            self._assert_decrypted_matches_twin(img, twin, td)

    def test_shrink_luks_qcow2_preserves_encryption_and_payload(self):
        """Shrink 10M -> 4M keeps crypt_method=2, LUKS pointer, and kept data."""
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / 'enc.qcow2'
            twin = Path(td) / 'twin.qcow2'
            self._copy_fixture('qcow2-luks', img)
            shutil.copy2(img, twin)

            _, r_err, r_rc = self.run_instar_resize('--shrink', img, '4M')
            self.assertEqual(r_rc, 0, f'instar resize shrink failed: {r_err}')
            _, q_err, q_rc = self._run(
                'qemu-img', 'resize', '-q', '--shrink',
                '--object', self._SECRET_OBJ,
                '--image-opts', self._image_opts(twin), '4M')
            self.assertEqual(q_rc, 0, f'qemu-img resize shrink failed: {q_err}')

            self._assert_luks_healthy(img, 4 * 1024 * 1024)
            self._assert_decrypted_matches_twin(img, twin, td)

    def test_refuses_missing_luks_extension(self):
        """crypt_method=2 without its header pointer fails closed rather
        than being rebuilt unencrypted. Legacy AES is refused in
        TestResizeQcow2UnsafeShapes."""
        with tempfile.TemporaryDirectory() as td:
            corrupt = Path(td) / 'missing_ext.qcow2'
            self._copy_fixture('qcow2-luks', corrupt)
            data = bytearray(corrupt.read_bytes())
            ext_idx = data.find(b'\x05\x37\xbe\x77')
            self.assertGreaterEqual(ext_idx, 104)
            data[ext_idx:ext_idx + 8] = b'\x00' * 8
            corrupt.write_bytes(data)
            _, _, c_rc = self.run_instar_resize(corrupt, '64M')
            self.assertNotEqual(c_rc, 0, 'crypt_method=2 without extension must fail')
            self.assertEqual(int.from_bytes(corrupt.read_bytes()[32:36], 'big'), 2)

    def test_refuses_luks_header_length_out_of_range(self):
        """A header_length inside the fixed fields or past the cluster
        puts the extension walk where it can match a record that is not
        one, so the LUKS pointer is not read from there.

        96 is the one start inside the fixed fields that does not read
        as EXT_END: it decodes refcount_order (4) as a record type and
        header_length itself (96) as its length, so the next record is
        at 200. A copy of the real LUKS record is planted there, which a
        walk without the range check would accept."""
        for header_length in (96, 65536 + 8):
            with self.subTest(header_length=header_length), \
                    tempfile.TemporaryDirectory() as td:
                corrupt = Path(td) / 'bad_header_length.qcow2'
                self._copy_fixture('qcow2-luks', corrupt)
                data = bytearray(corrupt.read_bytes())
                ext_idx = data.find(b'\x05\x37\xbe\x77')
                self.assertGreaterEqual(ext_idx, 104)
                data[200:224] = data[ext_idx:ext_idx + 24]
                data[224:232] = b'\x00' * 8
                data[100:104] = struct.pack('>I', header_length)
                corrupt.write_bytes(data)
                _, _, c_rc = self.run_instar_resize(corrupt, '64M')
                self.assertNotEqual(c_rc, 0, f'header_length {header_length} must be refused')
                self.assertEqual(corrupt.read_bytes(), bytes(data),
                                 'a refused resize must not touch the image')
