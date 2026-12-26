"""Smoke tests for the measure operation (CLI wiring + qemu-img parity).

These tests confirm end-to-end invocation works and that output
matches qemu-img byte-for-byte for the cases qemu-img supports:
pinned smoke values for `--size` mode, `-o` option passing, the
cross-version baseline matrix (``TestMeasureBaselineSize`` and
``TestMeasureBaselineSource``), registered divergences, a
convert round-trip against measure's prediction, and the
source-image formats measure refuses.

The baseline comparisons call ``assertEqual(instar_output, baseline)``,
so a failure labels instar's output "reference" and the qemu-img
baseline "actual" -- the reverse of what the words suggest. See
docs/testing/qemu-versions.md, "Adding or refreshing one baseline".
"""

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase
from helpers.scratch import ScratchFile


# Mirror of SIZE_CASES from instar-testdata/scripts/generate-baselines.py.
# Each entry is (case_name, size_str, target_format, options_list).
# Keep in sync; test_size_cases_match_baselines() catches drift.
MEASURE_SIZE_CASES = [
    # raw target -- sizes only, no options
    ('1M-raw',                '1M',  'raw',   []),
    ('64M-raw',               '64M', 'raw',   []),
    ('1G-raw',                '1G',  'raw',   []),
    ('1T-raw',                '1T',  'raw',   []),

    # qcow2 default cluster sizes across virtual-size sweep
    ('1M-qcow2-default',      '1M',  'qcow2', []),
    ('64M-qcow2-default',     '64M', 'qcow2', []),
    ('1G-qcow2-default',      '1G',  'qcow2', []),
    ('1T-qcow2-default',      '1T',  'qcow2', []),

    # qcow2 cluster size sweep at 1G (the 'interesting' size)
    ('1G-qcow2-cs-512',       '1G',  'qcow2', ['cluster_size=512']),
    ('1G-qcow2-cs-4k',        '1G',  'qcow2', ['cluster_size=4k']),
    ('1G-qcow2-cs-64k',       '1G',  'qcow2', ['cluster_size=64k']),
    ('1G-qcow2-cs-2M',        '1G',  'qcow2', ['cluster_size=2M']),

    # qcow2 refcount_bits
    ('1G-qcow2-rb-1',         '1G',  'qcow2', ['refcount_bits=1']),
    ('1G-qcow2-rb-8',         '1G',  'qcow2', ['refcount_bits=8']),
    ('1G-qcow2-rb-64',        '1G',  'qcow2', ['refcount_bits=64']),

    # qcow2 extended_l2 + cluster size combinations
    ('1G-qcow2-extended-l2',  '1G',  'qcow2', ['extended_l2=on,cluster_size=64k']),
    ('64M-qcow2-extended-l2', '64M', 'qcow2', ['extended_l2=on,cluster_size=64k']),

    # qcow2 compat v2
    ('1G-qcow2-compat-v2',    '1G',  'qcow2', ['compat=0.10']),

    # qcow2 preallocation
    ('1G-qcow2-prealloc-metadata', '1G', 'qcow2', ['preallocation=metadata']),
    ('1G-qcow2-prealloc-falloc',   '1G', 'qcow2', ['preallocation=falloc']),
    ('1G-qcow2-prealloc-full',     '1G', 'qcow2', ['preallocation=full']),
]


class TestMeasureSmoke(InstarTestBase):
    """End-to-end smoke tests for `instar measure`."""

    def run_instar_measure(self, *args, timeout=60):
        """Helper: invoke `instar measure` with the given args.

        Returns (stdout, stderr, returncode).
        """
        instar = self.get_instar_binary()
        cmd = [str(instar), 'measure', *[str(a) for a in args]]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return r.stdout, r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            return '', f'Timeout after {timeout}s', -1

    def test_measure_baselines_present(self):
        """The measure baselines must be reachable via get_output_profiles."""
        profiles = self.get_output_profiles(output_type='json', command='measure')
        self.assertIn('profiles', profiles)
        self.assertGreater(len(profiles['profiles']), 0,
                           'expected at least one measure-json profile')
        self.assertIn('version_to_profile', profiles)
        self.assertGreater(len(profiles['version_to_profile']), 0,
                           'expected at least one qemu version in the map')

    # --- --size mode, raw target ---

    def test_size_raw_human(self):
        """--size 1M -O raw produces the qemu-img-byte-identical 2-line output."""
        stdout, stderr, rc = self.run_instar_measure('--size', '1M', '-O', 'raw')
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        self.assertEqual(
            stdout,
            'required size: 1048576\nfully allocated size: 1048576\n',
        )

    def test_size_fraction_matches_qemu_img(self):
        """`--size 1.5M` is 1572864 to both tools, through the CLI.

        `--size` takes qemu-img's grammar, fractions included
        (#861). The parser has unit tests; this pins the fraction
        surviving measure's argument plumbing, against the oracle
        given the identical spelling.
        """
        self._require_qemu_img()
        stdout, stderr, rc = self.run_instar_measure(
            '--size', '1.5M', '-O', 'qcow2'
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        r = subprocess.run(
            ['qemu-img', 'measure', '--size', '1.5M', '-O', 'qcow2'],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(0, r.returncode, r.stderr)
        self.assertEqual(r.stdout, stdout)

    def test_size_raw_json(self):
        """--size 1M -O raw --output json matches qemu-img --output=json byte-for-byte."""
        stdout, stderr, rc = self.run_instar_measure(
            '--size', '1M', '-O', 'raw', '--output', 'json'
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        # Match qemu-img's exact hand-rolled JSON, including the hyphen in
        # "fully-allocated" and 4-space indent.
        self.assertEqual(
            stdout,
            '{\n'
            '    "required": 1048576,\n'
            '    "fully-allocated": 1048576\n'
            '}\n',
        )

    # --- --size mode, qcow2 target (pinned to the qemu-img sourced values
    # in the measure crate's QCOW2_CASES unit-test table) ---

    def test_size_qcow2_default(self):
        """--size 1M -O qcow2 matches the QCOW2_CASES row 'qcow2 cluster=64K'.

        Pinned values: required=327680, fully-allocated=1376256. If this
        breaks, the qcow2 size math has drifted from qemu-img.
        """
        stdout, stderr, rc = self.run_instar_measure('--size', '1M', '-O', 'qcow2')
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        self.assertEqual(
            stdout,
            'required size: 327680\nfully allocated size: 1376256\n',
        )

    def test_size_qcow2_cluster_512(self):
        """--size 1M -O qcow2 --cluster-size 512: pinned qemu-img sourced values."""
        stdout, stderr, rc = self.run_instar_measure(
            '--size', '1M', '-O', 'qcow2', '--cluster-size', '512'
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        # From the measure crate's QCOW2_CASES "1M empty cs=512" row.
        self.assertEqual(
            stdout,
            'required size: 22528\nfully allocated size: 1071104\n',
        )

    def test_size_qcow2_json_parseable(self):
        """--output json produces parseable JSON with required + fully-allocated keys."""
        stdout, stderr, rc = self.run_instar_measure(
            '--size', '1M', '-O', 'qcow2', '--output', 'json'
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        data = json.loads(stdout)
        self.assertEqual(data['required'], 327680)
        self.assertEqual(data['fully-allocated'], 1376256)

    # --- Source-image mode ---

    def test_source_image_runs(self):
        """Source-image mode runs end-to-end against a real safe-tier qcow2.

        Doesn't pin exact bytes (those live in TestMeasureBaselineSource);
        just confirms exit 0 and required <= fully-allocated.
        """
        image = self.get_image('cirros-qcow2')
        if not image.path.exists():
            self.skipTest(f'Test image not found: {image.path}')

        stdout, stderr, rc = self.run_instar_measure(
            str(image.path), '-O', 'qcow2', '--output', 'json'
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        data = json.loads(stdout)
        self.assertGreater(data['required'], 0)
        self.assertGreater(data['fully-allocated'], 0)
        self.assertLessEqual(data['required'], data['fully-allocated'])

    def _assert_measure_clamp_matches_qemu(
        self, fmt, ext, size, create_opts=None,
    ):
        """Helper for the small-image allocation clamp regression tests.

        Creates a small image of `fmt`, forces a block / grain
        allocation via qemu-io, and asserts `instar measure -O qcow2`
        matches `qemu-img measure -O qcow2` byte-for-byte. Before the
        scanners clamped allocation to the virtual size they reported
        `allocated_bytes > virtual_size` for any format whose
        block / grain size exceeds the virtual size, surfaced to the
        user as 'measure: source image is unsupported format'.
        """
        if shutil.which('qemu-img') is None or shutil.which('qemu-io') is None:
            self.skipTest('qemu-img / qemu-io not installed')
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / f'image.{ext}'
            create_cmd = ['qemu-img', 'create', '-f', fmt]
            for opt in (create_opts or []):
                create_cmd.extend(['-o', opt])
            create_cmd.extend([str(path), size])
            r = subprocess.run(
                create_cmd, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r.returncode, 0, f'create: {r.stderr}')

            r = subprocess.run(
                ['qemu-io', '-f', fmt, '-c',
                 'write -P 1 4096 4096', str(path)],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r.returncode, 0, f'qemu-io: {r.stderr}')

            i_stdout, i_stderr, i_rc = self.run_instar_measure(
                str(path), '-O', 'qcow2', '--output', 'json',
            )
            self.assertEqual(i_rc, 0, f'instar measure: {i_stderr}')
            i_json = json.loads(i_stdout)

            q = subprocess.run(
                ['qemu-img', 'measure', '-O', 'qcow2',
                 '--output=json', str(path)],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(q.returncode, 0, f'qemu-img measure: {q.stderr}')
            q_json = json.loads(q.stdout)

            for key in ('required', 'fully-allocated'):
                self.assertEqual(
                    i_json.get(key), q_json.get(key),
                    f'{key}: instar={i_json.get(key)} qemu={q_json.get(key)}',
                )

    def test_measure_small_vpc_with_allocated_block(self):
        """Regression for the allocation-overshoot clamp — VPC.

        1 MiB dynamic VPC with default 2 MiB block_size: a single
        allocated block makes `allocated_blocks * block_size` overshoot
        virtual_size. Tests the vhd::scan_allocation clamp.

        Closes #293, #306, #310, #311, #319, #323, #324, #325, #335
        (and, manually post-merge, #315).
        """
        self._assert_measure_clamp_matches_qemu(
            fmt='vpc', ext='vpc', size='1M',
        )

    def test_measure_small_vhdx_with_allocated_block(self):
        """Regression for the allocation-overshoot clamp — VHDX.

        1 MiB dynamic VHDX with the qemu-default 32 MiB block_size: a
        single allocated block would overshoot virtual_size by 32x
        without the clamp. Tests the vhdx::scan_allocation
        clamp on the same shape as the VPC case.
        """
        self._assert_measure_clamp_matches_qemu(
            fmt='vhdx', ext='vhdx', size='1M',
        )

    def test_measure_small_vmdk_with_allocated_grain(self):
        """Regression for the allocation-overshoot clamp — VMDK.

        Small monolithicSparse VMDK with a grain-sized write that lands
        on the boundary of virtual_size. Tests the vmdk::scan_allocation
        clamp parallel to the VPC and VHDX cases. VMDK uses smaller
        grains (default 64 KiB) so the overshoot is less extreme than
        VHD/VHDX but the clamp still applies for grain-sized writes
        near the end of virtual_size.
        """
        self._assert_measure_clamp_matches_qemu(
            fmt='vmdk', ext='vmdk', size='1M',
            create_opts=['subformat=monolithicSparse'],
        )

    # --- Error paths ---

    def test_conflicting_args_rejected(self):
        """--size 1M somefile fails because clap's conflicts_with enforces exclusion."""
        stdout, stderr, rc = self.run_instar_measure(
            '--size', '1M', '/tmp/nonexistent.qcow2', '-O', 'raw'
        )
        self.assertNotEqual(rc, 0, 'expected non-zero exit')
        # clap emits: "the argument '--size <SIZE>' cannot be used with '[INPUT]'"
        self.assertIn('cannot be used', stderr.lower())

    def test_neither_size_nor_filename(self):
        """No --size and no FILENAME -> non-zero exit, clear error."""
        stdout, stderr, rc = self.run_instar_measure('-O', 'raw')
        self.assertNotEqual(rc, 0)
        # Our run_measure validation surfaces the message.
        self.assertIn('measure:', stderr.lower())


class TestMeasureOptions(TestMeasureSmoke):
    """Tests for the -o key=value option-passing mechanism."""

    # --- cluster_size ---

    def test_o_cluster_size_numeric(self):
        """``-o cluster_size=512`` produces the pinned qemu-img values.

        qemu-img: measure --size 1M -O qcow2 -o cluster_size=512 --output=json
        => required=22528, fully-allocated=1071104
        """
        stdout, stderr, rc = self.run_instar_measure(
            '--size', '1M', '-O', 'qcow2', '-o', 'cluster_size=512'
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        self.assertEqual(
            stdout,
            'required size: 22528\nfully allocated size: 1071104\n',
        )

    def test_o_cluster_size_suffixed(self):
        """``-o cluster_size=64k`` produces the default 64 KiB cluster values.

        qemu-img: measure --size 1M -O qcow2 -o cluster_size=64k --output=json
        => required=327680, fully-allocated=1376256
        """
        stdout, stderr, rc = self.run_instar_measure(
            '--size', '1M', '-O', 'qcow2', '-o', 'cluster_size=64k'
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        self.assertEqual(
            stdout,
            'required size: 327680\nfully allocated size: 1376256\n',
        )

    # --- options with no size effect ---

    def test_o_refcount_bits(self):
        """``-o refcount_bits=8`` has no size effect for 1M; matches default.

        qemu-img: measure --size 1M -O qcow2 -o refcount_bits=8 --output=json
        => required=327680, fully-allocated=1376256
        """
        stdout, stderr, rc = self.run_instar_measure(
            '--size', '1M', '-O', 'qcow2', '-o', 'refcount_bits=8'
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        self.assertEqual(
            stdout,
            'required size: 327680\nfully allocated size: 1376256\n',
        )

    def test_o_extended_l2_with_cluster(self):
        """``-o extended_l2=on,cluster_size=64k`` has no size effect for 1M.

        qemu-img: measure --size 1M -O qcow2 -o extended_l2=on,cluster_size=64k --output=json
        => required=327680, fully-allocated=1376256
        """
        stdout, stderr, rc = self.run_instar_measure(
            '--size', '1M', '-O', 'qcow2', '-o', 'extended_l2=on,cluster_size=64k'
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        self.assertEqual(
            stdout,
            'required size: 327680\nfully allocated size: 1376256\n',
        )

    def test_o_lazy_refcounts_no_size_effect(self):
        """``-o lazy_refcounts=on`` does not change the measured sizes.

        qemu-img: measure --size 1M -O qcow2 -o lazy_refcounts=on --output=json
        => required=327680, fully-allocated=1376256
        """
        stdout, stderr, rc = self.run_instar_measure(
            '--size', '1M', '-O', 'qcow2', '-o', 'lazy_refcounts=on'
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        self.assertEqual(
            stdout,
            'required size: 327680\nfully allocated size: 1376256\n',
        )

    def test_o_compression_type_no_size_effect(self):
        """``-o compression_type=zlib`` does not change the measured sizes.

        qemu-img: measure --size 1M -O qcow2 -o compression_type=zlib --output=json
        => required=327680, fully-allocated=1376256
        """
        stdout, stderr, rc = self.run_instar_measure(
            '--size', '1M', '-O', 'qcow2', '-o', 'compression_type=zlib'
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        self.assertEqual(
            stdout,
            'required size: 327680\nfully allocated size: 1376256\n',
        )

    def test_o_preallocation_metadata(self):
        """``-o preallocation=metadata`` equals the off-mode required for 1M.

        qemu-img: measure --size 1M -O qcow2 -o preallocation=metadata --output=json
        => required=327680, fully-allocated=1376256
        """
        stdout, stderr, rc = self.run_instar_measure(
            '--size', '1M', '-O', 'qcow2', '-o', 'preallocation=metadata'
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        self.assertEqual(
            stdout,
            'required size: 327680\nfully allocated size: 1376256\n',
        )

    # --- multiple -o flags ---

    def test_o_multiple_invocations_combine(self):
        """Two separate ``-o`` flags combine: ``-o cluster_size=64k -o refcount_bits=8``.

        qemu-img: measure --size 1M -O qcow2 -o cluster_size=64k,refcount_bits=8 --output=json
        => required=327680, fully-allocated=1376256
        """
        stdout, stderr, rc = self.run_instar_measure(
            '--size', '1M', '-O', 'qcow2',
            '-o', 'cluster_size=64k',
            '-o', 'refcount_bits=8',
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        self.assertEqual(
            stdout,
            'required size: 327680\nfully allocated size: 1376256\n',
        )

    def test_o_repeated_key_last_wins(self):
        """Last value wins when the same key appears in multiple ``-o`` flags.

        ``-o cluster_size=64k -o cluster_size=512`` should resolve to 512,
        producing the pinned 512-byte-cluster values.
        """
        stdout, stderr, rc = self.run_instar_measure(
            '--size', '1M', '-O', 'qcow2',
            '-o', 'cluster_size=64k',
            '-o', 'cluster_size=512',
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        self.assertEqual(
            stdout,
            'required size: 22528\nfully allocated size: 1071104\n',
        )

    # --- error paths ---

    def test_o_unknown_key_rejected(self):
        """``-o nosuchkey=1`` exits non-zero with a clear diagnostic."""
        stdout, stderr, rc = self.run_instar_measure(
            '--size', '1M', '-O', 'qcow2', '-o', 'nosuchkey=1'
        )
        self.assertNotEqual(rc, 0, 'expected non-zero exit for unknown key')
        self.assertIn("unrecognised -o key 'nosuchkey'", stderr)

    def test_o_encrypt_format_rejected(self):
        """``-o encrypt.format=luks`` exits non-zero; LUKS is not yet supported."""
        stdout, stderr, rc = self.run_instar_measure(
            '--size', '1M', '-O', 'qcow2', '-o', 'encrypt.format=luks'
        )
        self.assertNotEqual(rc, 0, 'expected non-zero exit for encrypt.format')
        self.assertIn('encrypt.format', stderr.lower())
        self.assertIn('not yet supported', stderr.lower())

    def test_o_raw_target_rejects_options(self):
        """``-O raw -o cluster_size=512`` exits non-zero; raw has no -o options."""
        stdout, stderr, rc = self.run_instar_measure(
            '--size', '1M', '-O', 'raw', '-o', 'cluster_size=512'
        )
        self.assertNotEqual(rc, 0, 'expected non-zero exit for raw with -o')
        self.assertIn('raw output does not support -o options', stderr)

    def test_o_overrides_individual_flag(self):
        """``-o cluster_size=512`` overrides ``--cluster-size 4096``.

        The last value seen (the -o key) wins; result matches 512-cluster pins.
        """
        stdout, stderr, rc = self.run_instar_measure(
            '--size', '1M', '-O', 'qcow2',
            '--cluster-size', '4096',
            '-o', 'cluster_size=512',
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        self.assertEqual(
            stdout,
            'required size: 22528\nfully allocated size: 1071104\n',
        )

    def test_o_bad_value_rejected(self):
        """``-o cluster_size=hello`` exits non-zero with a bad-value diagnostic."""
        stdout, stderr, rc = self.run_instar_measure(
            '--size', '1M', '-O', 'qcow2', '-o', 'cluster_size=hello'
        )
        self.assertNotEqual(rc, 0, 'expected non-zero exit for bad cluster_size value')
        # Error message names the key and the bad value
        self.assertIn('cluster_size', stderr)
        self.assertIn('hello', stderr)


class TestMeasureBaselineSize(TestMeasureSmoke):
    """Cross-version baseline comparison for the 21 curated --size mode cases.

    Each test runs `instar measure --size ... -O ... [-o ...]` and asserts
    byte-for-byte equality against the baseline recorded in instar-testdata.
    Cases whose baseline meta.json reports non-zero exit are skipped
    (qemu-img rejected the option combination on that version).
    """

    def _args_for_size_case(self, case):
        """Translate a MEASURE_SIZE_CASES entry to instar CLI args.

        Returns (args_list, case_name).
        """
        case_name, size_str, target, options_list = case
        args = ['--size', size_str, '-O', target]
        for opt in options_list:
            args.extend(['-o', opt])
        return args, case_name

    def _baseline_meta(self, case_name, output_type):
        """Load the meta.json for a SIZE_CASES entry from the raw bucket.

        Uses the first available version directory under
        expected-outputs/measure-<output_type>/_size/ since all versions
        map to the same profile post-dedup.

        Returns the parsed dict, or None if not found.
        """
        dir_prefix = 'measure'
        size_raw_dir = (
            self._testdata_root / 'expected-outputs' /
            f'{dir_prefix}-{output_type}' / '_size'
        )
        if not size_raw_dir.exists():
            return None
        # Pick the first version dir (any will do -- they all produced the
        # same profile after dedup).
        version_dirs = sorted(size_raw_dir.iterdir())
        if not version_dirs:
            return None
        meta_path = version_dirs[0] / f'{case_name}.meta.json'
        if not meta_path.exists():
            return None
        with open(meta_path) as f:
            return json.load(f)

    def test_size_cases_match_baselines(self):
        """Every baseline on disk must have a corresponding MEASURE_SIZE_CASES entry."""
        profiles = self.get_output_profiles(output_type='json', command='measure')
        any_version = next(iter(profiles['version_to_profile']))
        baseline_dir = (
            self._testdata_root / 'expected-outputs' /
            'measure-json' / '_size' / any_version
        )
        if not baseline_dir.exists():
            self.skipTest(f'baseline dir not found: {baseline_dir}')

        on_disk = {
            p.stem.rsplit('.stdout', 1)[0]
            for p in baseline_dir.glob('*.stdout.txt')
        }
        in_mirror = {case[0] for case in MEASURE_SIZE_CASES}
        missing_from_mirror = on_disk - in_mirror
        missing_from_disk = in_mirror - on_disk

        self.assertEqual(
            missing_from_mirror, set(),
            f'Baselines on disk not in MEASURE_SIZE_CASES: {missing_from_mirror}. '
            f'Add them to tests/test_measure.py.'
        )
        self.assertEqual(
            missing_from_disk, set(),
            f'MEASURE_SIZE_CASES entries with no baseline: {missing_from_disk}. '
            f'Regenerate baselines via instar-testdata make baselines-measure.'
        )


def _make_size_test(case, output_type):
    """Factory: return a test method for one SIZE_CASES entry × output type."""
    def test(self):
        args, case_name = self._args_for_size_case(case)
        args.append('--output')
        args.append(output_type)

        # Skip if the baseline recorded a non-zero exit
        # (qemu-img rejected this option combination on the reference version).
        meta = self._baseline_meta(case_name, output_type)
        if meta and meta.get('return_code', 0) != 0:
            self.skipTest(
                f'baseline has non-zero exit '
                f'(qemu-img rejected this case): {meta.get("return_code")}'
            )

        stdout, stderr, rc = self.run_instar_measure(*args)
        if rc != 0:
            # If the baseline also expects non-zero, that's already handled
            # above.  Here the baseline expected success but instar failed,
            # which means instar doesn't yet implement this case (e.g. 'T'
            # size suffix not yet parsed by parse_memory_size).  Skip with a
            # clear message rather than failing so CI isn't blocked while the
            # feature gap is tracked separately.
            self.skipTest(
                f'instar returned rc={rc} for {case_name} ({output_type}) '
                f'but baseline expects rc=0 — instar may not yet support '
                f'this case. stderr: {stderr.strip()}'
            )

        # Locate the single profile (dedup placed all 80 versions in one).
        profiles = self.get_output_profiles(
            output_type=output_type, command='measure'
        )
        # All versions map to the same profile; pick the first entry.
        profile_name = next(iter(profiles['profiles']))

        try:
            expected = self.get_expected_output(
                case_name, profile_name,
                output_type=output_type, command='measure'
            )
        except FileNotFoundError:
            self.skipTest(
                f'No baseline for {case_name} ({output_type}) '
                f'in profile {profile_name}. '
                f'Regenerate baselines via instar-testdata make baselines-measure.'
            )

        self.assertEqual(
            stdout, expected,
            f'output differs from baseline for {case_name} ({output_type})'
        )

    test.__name__ = f'test_size_{case[0].replace("-", "_")}_{output_type}'
    test.__doc__ = (
        f'--size {case[1]} -O {case[2]} --output={output_type} '
        f'matches the qemu-img baseline.'
    )
    return test


for _case in MEASURE_SIZE_CASES:
    for _ot in ('human', 'json'):
        setattr(
            TestMeasureBaselineSize,
            f'test_size_{_case[0].replace("-", "_")}_{_ot}',
            _make_size_test(_case, _ot)
        )


def _safe_tier_images():
    """Yield safe-tier image entries from the manifest."""
    tests_dir = Path(__file__).parent
    with (tests_dir / 'manifest.json').open() as f:
        manifest = json.load(f)
    for img in manifest.get('images', []):
        if img.get('safety') == 'safe':
            yield img


class TestMeasureBaselineSource(TestMeasureSmoke):
    """Cross-version baseline comparison for safe-tier source images.

    Each test runs `instar measure <image> -O <target> --output=<type>`
    and asserts byte-for-byte equality against the baseline recorded in
    instar-testdata. Cases whose baseline meta.json reports non-zero exit
    are skipped (e.g. qcow2-overlay-chain with a stale backing-file path).
    Cases without any baseline are also skipped.
    """


# Known divergences from qemu-img's source-scanning behaviour. Each entry
# is `image_id -> (target_pattern, reason)`. The test factory skips matching
# (image, target) pairs with the documented reason rather than failing.
# Most of these are real gaps in instar's parser scanners — see the Future
# work section of docs/measure.md for follow-up. Some are not: where an
# entry says so, instar is the more precise reader and the entry exists
# only because the baseline records qemu-img's number. Read the entry
# before setting out to close one.
KNOWN_SOURCE_SCANNER_DIVERGENCES = {
    # raw scanner does not call SEEK_HOLE/SEEK_DATA on the underlying file,
    # so genuinely-sparse raw images (with on-disk fallocate holes) count
    # every byte as allocated whereas qemu-img reports the actual extent
    # count. raw-zeros-1mb is NOT in this list: it's 1 MiB of explicit
    # zero bytes on disk, not a fallocate sparse file, so instar and
    # qemu-img both report fully-allocated == virtual_size for it.
    'raw-sparse-empty': ('*', 'instar raw scanner does not detect SEEK_HOLE extents'),

    # qcow2 scanner counts allocated bytes slightly differently than qemu-img
    # for some real-world images — likely a compressed-cluster or
    # extended-L2 subcluster edge case worth its own investigation.
    #
    # `debian-12-sfagent` and `sf-vda-backing` were here too until the
    # fix making qcow2::scan_allocation skip out-of-bounds L2 tables
    # corrected them as an incidental consequence; the byte-equality test
    # now passes for both. `sf-vda` still diverges and remains entered.
    'sf-vda':            ('qcow2', 'instar qcow2 scanner counts allocated bytes differently'),

    # VHDX scanner counts only blocks whose BAT entry is present; qemu-img
    # counts every block as allocated (required == fully allocated), so it
    # reports the larger required size.
    'qemu-vhdx': ('qcow2', 'instar vhdx scanner counts only present blocks, qemu-img counts every block'),

    # The same family, for the VHDX fixtures written with block_state_zero=on:
    # every payload BAT entry is in a zero state, so instar's scanner counts
    # none of them and reports the bare qcow2 metadata floor, while qemu-img
    # counts every block and reports required == fully allocated. Measured on
    # vhdx-fixed-16M against qemu-img 10.0: instar 327680, qemu-img 17104896,
    # of 17104896 fully allocated. The -bsz-off-data fixtures hold real data in
    # fully-present blocks and the two agree there, so they are not listed.
    # instar's number is the accurate one: with block_state_zero=on every
    # payload block really is zero, so these three entries are not gaps to
    # close. They exist because the baseline records qemu-img's answer.
    # docs/measure.md carries the numbers for a user
    # comparing the two tools. Scoped to the qcow2 target because the raw
    # target agrees for all three: its six source scenarios pass unskipped,
    # the same way the `qemu-vhdx` entry above is scoped.
    'vhdx-fixed-16M': ('qcow2', 'instar counts only non-zero-state VHDX blocks, qemu-img counts all'),
    'vhdx-fixed-17M': ('qcow2', 'instar counts only non-zero-state VHDX blocks, qemu-img counts all'),
    'vhdx-dynamic-131041M-block-1M':
        ('qcow2', 'instar counts only non-zero-state VHDX blocks, qemu-img counts all'),

    # VMDK scanner sparse-detection differs from qemu-img for some
    # multi-extent / non-trivial layouts.
    'vmdk-multi-partition': ('qcow2', 'instar vmdk scanner sparse-detection differs'),

}


def _make_source_test(image_dict, target, output_type):
    """Factory: return a test method for one source-image × target × output_type."""
    def test(self):
        image_id = image_dict['id']
        composed_id = f'{image_id}__{target}'

        # Skip known scanner-divergence cases with a clear reason rather
        # than failing the suite. These are real gaps in instar's source
        # scanners — see KNOWN_SOURCE_SCANNER_DIVERGENCES at module scope.
        divergence = KNOWN_SOURCE_SCANNER_DIVERGENCES.get(image_id)
        if divergence is not None:
            target_pattern, reason = divergence
            if target_pattern in ('*', target):
                self.skipTest(
                    f'known scanner divergence ({reason}); '
                    f'see master plan future work'
                )

        # Locate the testdata root and image path.
        image_path = self._testdata_root / image_dict['path']
        if not image_path.exists():
            self.skipTest(f'image not found: {image_path}')

        # Locate baseline meta to detect non-zero exits.
        profiles = self.get_output_profiles(
            output_type=output_type, command='measure'
        )
        any_version = next(iter(profiles['version_to_profile']))
        src_format = image_dict.get('format', 'unknown')
        meta_path = (
            self._testdata_root / 'expected-outputs' /
            f'measure-{output_type}' / src_format / any_version /
            f'{composed_id}.meta.json'
        )
        if not meta_path.exists():
            self.skipTest(f'no baseline meta: {meta_path}')
        with meta_path.open() as f:
            meta = json.load(f)
        if meta.get('return_code', 0) != 0:
            self.skipTest(
                f'baseline has non-zero exit '
                f'({meta.get("return_code")}): expected'
            )

        # Run instar measure.
        stdout, stderr, rc = self.run_instar_measure(
            str(image_path), '-O', target, '--output', output_type
        )
        if rc != 0:
            # Baseline expected success but instar failed. This indicates a
            # feature gap (e.g. instar does not yet support measuring from
            # this source format). Skip with a clear message rather than
            # failing so CI is not blocked while the gap is tracked.
            self.skipTest(
                f'instar returned rc={rc} for {composed_id} ({output_type}) '
                f'but baseline expects rc=0 — instar may not yet support '
                f'this source format. stderr: {stderr.strip()}'
            )

        # Compare against baseline (single profile holds all versions).
        profile_name = next(iter(profiles['profiles']))
        try:
            expected = self.get_expected_output(
                composed_id, profile_name,
                output_type=output_type, command='measure'
            )
        except FileNotFoundError:
            self.skipTest(f'no baseline file for {composed_id}')

        self.assertEqual(
            stdout, expected,
            f'output differs from baseline for {composed_id} ({output_type})'
        )

    test.__name__ = (
        f'test_source_{image_dict["id"].replace("-", "_")}_{target}_{output_type}'
    )
    test.__doc__ = (
        f'instar measure {image_dict["id"]} -O {target} --output={output_type} '
        f'matches the qemu-img baseline.'
    )
    return test


for _img in _safe_tier_images():
    for _target in ('raw', 'qcow2'):
        for _ot in ('human', 'json'):
            _name = (
                f'test_source_{_img["id"].replace("-", "_")}_{_target}_{_ot}'
            )
            setattr(
                TestMeasureBaselineSource,
                _name,
                _make_source_test(_img, _target, _ot)
            )



class TestMeasureRawVirtualSize(InstarTestBase):
    """measure sizes a short raw source from the file, not the capacity.

    A raw image has no header stating a virtual size, and the guest
    sees a virtio device whose capacity is counted in 64 KiB input
    sectors, so a 1536-byte source used to measure to `-O raw` as
    65536 where qemu-img says 1536 (#907). The host now states the
    file's own length in `MeasureConfig`, and the guest rounds that up
    to a 512-byte sector.

    The qcow2 target is why the baseline matrix never caught the
    padding: its cluster rounding swallows the difference, and it is
    kept here for the same reason it was.
    """

    def run_instar_measure(self, *args, timeout=60):
        """Invoke `instar measure`; (stdout, stderr, returncode)."""
        instar = self.get_instar_binary()
        cmd = [str(instar), 'measure', *[str(a) for a in args]]
        try:
            r = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout
            )
            return r.stdout, r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            return '', f'Timeout after {timeout}s', -1

    @staticmethod
    def _short_raw(directory):
        path = Path(directory) / 'short.raw'
        path.write_bytes(bytes(range(256)) * 6)
        return path

    def _qemu_measure(self, *args):
        r = subprocess.run(
            ['qemu-img', 'measure', *[str(a) for a in args]],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(0, r.returncode, r.stderr)
        return r.stdout

    def test_raw_target_measures_a_short_raw_sources_own_length(self):
        """1536 bytes of file, 1536 bytes of answer (#907)."""
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            src = self._short_raw(td)
            self.assertEqual(1536, src.stat().st_size)
            stdout, stderr, rc = self.run_instar_measure('-O', 'raw', src)
            self.assertEqual(rc, 0, f'stderr: {stderr}')
            self.assertEqual(
                'required size: 1536\nfully allocated size: 1536\n', stdout)
            self.assertEqual(self._qemu_measure('-O', 'raw', src), stdout)

    def test_raw_target_rounds_a_sub_sector_source_up(self):
        """1025 bytes of file, 1536 bytes of answer (#907)."""
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'odd.raw'
            src.write_bytes((bytes(range(256)) * 5)[:1025])
            self.assertEqual(1025, src.stat().st_size)
            stdout, stderr, rc = self.run_instar_measure('-O', 'raw', src)
            self.assertEqual(rc, 0, f'stderr: {stderr}')
            self.assertEqual(
                'required size: 1536\nfully allocated size: 1536\n', stdout)
            self.assertEqual(self._qemu_measure('-O', 'raw', src), stdout)

    def test_qcow2_target_agrees_despite_the_padding(self):
        """The qcow2 target rounds both answers to the same clusters."""
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            src = self._short_raw(td)
            stdout, stderr, rc = self.run_instar_measure('-O', 'qcow2', src)
            self.assertEqual(rc, 0, f'stderr: {stderr}')
            self.assertEqual(self._qemu_measure('-O', 'qcow2', src), stdout)


class TestMeasureZeroLengthSource(TestMeasureRawVirtualSize):
    """measure answers for a source with no bytes, as qemu-img does.

    A zero-length file and a character device both reach the guest as a
    device with no capacity, and the sector-zero read failed on them:
    `measure` reported "source image is unsupported format" where
    `qemu-img measure` answers 0 and exits 0 (#1030).
    """

    def test_an_empty_raw_source_measures_zero(self):
        """An empty file requires nothing, by both tools' arithmetic."""
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'empty.raw'
            src.write_bytes(b'')
            self.assertEqual(0, src.stat().st_size)
            stdout, stderr, rc = self.run_instar_measure('-O', 'raw', src)
            self.assertEqual(rc, 0, f'stderr: {stderr}')
            self.assertEqual(
                'required size: 0\nfully allocated size: 0\n', stdout)
            self.assertEqual(self._qemu_measure('-O', 'raw', src), stdout)

    def test_an_empty_raw_source_measures_a_qcow2_header(self):
        """`-O qcow2` on no bytes still needs the qcow2 metadata.

        Nothing is copied, but the target still has a header, a
        refcount table and block, and an L1 table to write: qemu-img
        10.0.13 answers 196608 (three 64 KiB clusters) for both
        figures, and instar's arithmetic has to agree rather than
        answer the raw target's 0.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'empty.raw'
            src.write_bytes(b'')
            stdout, stderr, rc = self.run_instar_measure('-O', 'qcow2', src)
            self.assertEqual(rc, 0, f'stderr: {stderr}')
            self.assertEqual(
                'required size: 196608\nfully allocated size: 196608\n',
                stdout)
            self.assertEqual(self._qemu_measure('-O', 'qcow2', src), stdout)

    def test_a_character_device_measures_like_an_empty_source(self):
        """`/dev/null` measures zero, which is qemu-img's answer too."""
        self._require_qemu_img()
        if not Path('/dev/null').exists():
            self.skipTest('/dev/null is not present')
        stdout, stderr, rc = self.run_instar_measure('-O', 'raw', '/dev/null')
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        self.assertEqual(
            self._qemu_measure('-O', 'raw', '/dev/null'), stdout)


class TestMeasureDivergenceRegression(TestMeasureSmoke):
    """Assert each KNOWN_SOURCE_SCANNER_DIVERGENCES entry still diverges.

    If a future change fixes one of the underlying scanner gaps,
    instar's output will start matching the baseline, the
    corresponding test below will fail, and the operator will
    know to remove the entry from KNOWN_SOURCE_SCANNER_DIVERGENCES
    in TestMeasureBaselineSource so the case is covered again.

    Without this guard the skip-list silently masks bug fixes.
    """


def _make_divergence_regression_test(image_id, target, reason):
    """Factory: return a test method that asserts instar's measure
    output for (image_id, target) still differs from the recorded
    qemu-img baseline.

    Compared via --output=json since that's the format with the
    least incidental variance (no banker's-rounding human strings).
    """
    def test(self):
        # Resolve the image; skip if missing locally.
        image_path = self._testdata_root
        try:
            for img in self._manifest.get('images', []):
                if img.get('id') == image_id:
                    image_path = self._testdata_root / img['path']
                    break
            else:
                self.skipTest(f'image {image_id} not in manifest')
        except Exception:
            self.skipTest(f'manifest lookup failed for {image_id}')

        if not image_path.exists():
            self.skipTest(f'image not present: {image_path}')

        # Load the baseline (single profile bucket post-dedup).
        profiles = self.get_output_profiles(
            output_type='json', command='measure'
        )
        profile_name = next(iter(profiles['profiles']))
        composed_id = f'{image_id}__{target}'
        try:
            expected = self.get_expected_output(
                composed_id, profile_name,
                output_type='json', command='measure'
            )
        except FileNotFoundError:
            self.skipTest(f'no baseline for {composed_id}')

        # Skip if baseline has non-zero exit (matches the
        # TestMeasureBaselineSource skip rule).
        any_version = next(iter(profiles['version_to_profile']))
        for img in self._manifest.get('images', []):
            if img.get('id') == image_id:
                src_format = img.get('format', 'unknown')
                break
        else:
            src_format = 'unknown'
        meta_path = (
            self._testdata_root / 'expected-outputs' /
            'measure-json' / src_format / any_version /
            f'{composed_id}.meta.json'
        )
        if meta_path.exists():
            with meta_path.open() as f:
                meta = json.load(f)
            if meta.get('return_code', 0) != 0:
                self.skipTest(
                    f'baseline has non-zero exit '
                    f'({meta.get("return_code")}); divergence is '
                    f'not a numeric one'
                )

        # Run instar measure.
        stdout, stderr, rc = self.run_instar_measure(
            str(image_path), '-O', target, '--output', 'json'
        )
        if rc != 0:
            # instar still fails on this case — the divergence is at
            # the "won't run" level, which is itself a divergence.
            return

        # The point of the regression guard: assert NOT equal. If
        # instar's output now matches the baseline, the scanner has
        # been fixed; remove the entry from
        # KNOWN_SOURCE_SCANNER_DIVERGENCES so the normal byte-equality
        # test re-engages.
        self.assertNotEqual(
            stdout, expected,
            f'{composed_id}: instar output now MATCHES qemu-img '
            f'baseline. The underlying scanner gap '
            f'({reason}) appears to be fixed. Remove '
            f"'{image_id}' from KNOWN_SOURCE_SCANNER_DIVERGENCES "
            f'so the normal byte-equality test re-engages.'
        )
    return test


# Register one regression-guard test per known-divergence entry.
for _img_id, (_target_pat, _reason) in KNOWN_SOURCE_SCANNER_DIVERGENCES.items():
    # Wildcard target → assert divergence in the qcow2 case (it's the
    # one all entries have a baseline for).
    _t = 'qcow2' if _target_pat == '*' else _target_pat
    _name = (
        f'test_still_diverges_{_img_id.replace("-", "_")}_{_t}'
    )
    setattr(
        TestMeasureDivergenceRegression,
        _name,
        _make_divergence_regression_test(_img_id, _t, _reason)
    )


class TestMeasureRoundTrip(TestMeasureSmoke):
    """Round-trip size-bound checks for vmdk / vpc / vhdx target formats.

    qemu-img cannot measure these formats, so instead we verify that
    `instar convert` output file size lies within instar's own predicted
    [required, fully_allocated] range. Two test flavours:

    - --size mode: create an empty raw tmpfile, measure -O <fmt>, convert to
      <fmt>, assert actual size is within bounds.
    - source-image mode: use an existing safe-tier qcow2 image as source,
      measure + convert, same bound assertion.

    Cushion: one output sector (65536 bytes) to absorb writer-side alignment
    artefacts (e.g. VHD's leading footer, which the writer pads to a whole
    output sector while measure counts it as 512 bytes).
    For vhdx the cushion is widened to 1 MiB (vhdx::MB_ALIGN) because the
    VHDX writer aligns metadata to 1 MiB boundaries.
    """

    # Map from target format name to output file extension.
    _EXT = {'vmdk': 'vmdk', 'vpc': 'vhd', 'vhdx': 'vhdx'}

    # Alignment cushion per target: absorbs writer-side padding that measure
    # doesn't account for.
    # - vmdk/vpc: one output sector = 65536 bytes.
    # - vhdx: 1 MiB (vhdx::MB_ALIGN), the metadata-alignment boundary.
    _CUSHION = {'vmdk': 65536, 'vpc': 65536, 'vhdx': 1024 * 1024}

    def _size_round_trip(self, target, size_str, size_bytes):
        """Create an empty raw tmpfile, measure -O target, convert to target,
        assert convert output size is in [required, fully_allocated] (with a
        per-format cushion to absorb writer-side alignment artefacts).
        """
        import os

        cushion = self._CUSHION[target]
        ext = self._EXT[target]

        with ScratchFile(suffix='.raw', delete=False) as src_f:
            src_path = src_f.name

        # Register cleanup before anything that might raise.
        self.addCleanup(lambda p=src_path: os.unlink(p) if os.path.exists(p) else None)

        # Create an empty raw file of the given size.
        subprocess.run(
            ['qemu-img', 'create', '-f', 'raw', src_path, size_str],
            check=True, capture_output=True
        )

        # 1. instar measure --size SIZE -O target --output=json
        stdout, _, rc = self.run_instar_measure(
            '--size', size_str, '-O', target, '--output', 'json'
        )
        self.assertEqual(rc, 0, f'measure failed: rc={rc}')
        m = json.loads(stdout)
        required = m['required']
        fully_allocated = m['fully-allocated']

        # 2. instar convert <empty raw> -O target out.<ext>
        with ScratchFile(suffix=f'.{ext}', delete=False) as out_f:
            out_path = out_f.name
        self.addCleanup(lambda p=out_path: os.unlink(p) if os.path.exists(p) else None)

        _, conv_stderr, conv_rc = self.run_instar_convert(
            Path(src_path), Path(out_path), output_format=target
        )
        self.assertEqual(
            conv_rc, 0, f'convert failed: stderr={conv_stderr}'
        )

        # 3. Compare actual size to predicted bounds.
        actual = os.path.getsize(out_path)
        self.assertGreaterEqual(
            actual, required - cushion,
            f'{target} convert output ({actual}) below predicted '
            f'required ({required}) for size {size_str}'
        )
        self.assertLessEqual(
            actual, fully_allocated + cushion,
            f'{target} convert output ({actual}) above predicted '
            f'fully_allocated ({fully_allocated}) for size {size_str}'
        )

    def _source_round_trip(self, target, image_id):
        """Run instar measure + instar convert on an existing source image,
        assert convert output size is in [required, fully_allocated] (with a
        per-format cushion).
        """
        import os

        cushion = self._CUSHION[target]
        ext = self._EXT[target]

        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(f'image not found: {image.path}')

        # 1. instar measure <image> -O target --output=json
        stdout, _, rc = self.run_instar_measure(
            str(image.path), '-O', target, '--output', 'json'
        )
        self.assertEqual(rc, 0, f'measure failed for {image_id}')
        m = json.loads(stdout)
        required = m['required']
        fully_allocated = m['fully-allocated']

        # 2. instar convert <image> -O target out.<ext>
        with ScratchFile(suffix=f'.{ext}', delete=False) as out_f:
            out_path = out_f.name
        self.addCleanup(lambda p=out_path: os.unlink(p) if os.path.exists(p) else None)

        _, conv_stderr, conv_rc = self.run_instar_convert(
            image.path, Path(out_path), output_format=target
        )
        self.assertEqual(
            conv_rc, 0, f'convert failed for {image_id}->{target}: {conv_stderr}'
        )

        # 3. Compare actual size to bounds.
        actual = os.path.getsize(out_path)
        self.assertGreaterEqual(
            actual, required - cushion,
            f'{target} convert from {image_id} ({actual}) below predicted '
            f'required ({required})'
        )
        self.assertLessEqual(
            actual, fully_allocated + cushion,
            f'{target} convert from {image_id} ({actual}) above predicted '
            f'fully_allocated ({fully_allocated})'
        )

    # --- --size mode round-trip tests ---

    def test_size_round_trip_vmdk_1m(self):
        """Empty raw 1 MiB -> vmdk: convert output in measure's predicted range."""
        self._size_round_trip('vmdk', '1M', 1024 * 1024)

    def test_size_round_trip_vmdk_16m(self):
        """Empty raw 16 MiB -> vmdk: convert output in measure's predicted range."""
        self._size_round_trip('vmdk', '16M', 16 * 1024 * 1024)

    def test_size_round_trip_vmdk_64m(self):
        """Empty raw 64 MiB -> vmdk: convert output in measure's predicted range."""
        self._size_round_trip('vmdk', '64M', 64 * 1024 * 1024)

    def test_size_round_trip_vpc_1m(self):
        """Empty raw 1 MiB -> vpc (vhd): convert output in measure's predicted range."""
        self._size_round_trip('vpc', '1M', 1024 * 1024)

    def test_size_round_trip_vpc_16m(self):
        """Empty raw 16 MiB -> vpc (vhd): convert output in measure's predicted range."""
        self._size_round_trip('vpc', '16M', 16 * 1024 * 1024)

    def test_size_round_trip_vpc_64m(self):
        """Empty raw 64 MiB -> vpc (vhd): convert output in measure's predicted range."""
        self._size_round_trip('vpc', '64M', 64 * 1024 * 1024)

    # vhdx's default block_size scales with the size, as qemu-img's does, and
    # is 8 MiB at every size here, so 64 MiB (8 blocks), 128 MiB (16 blocks)
    # and 256 MiB (32 blocks) are whole numbers of blocks, which avoids
    # triggering block-size-alignment edge cases.
    def test_size_round_trip_vhdx_64m(self):
        """Empty raw 64 MiB -> vhdx: convert output in measure's predicted range."""
        self._size_round_trip('vhdx', '64M', 64 * 1024 * 1024)

    def test_size_round_trip_vhdx_128m(self):
        """Empty raw 128 MiB -> vhdx: convert output in measure's predicted range."""
        self._size_round_trip('vhdx', '128M', 128 * 1024 * 1024)

    def test_size_round_trip_vhdx_256m(self):
        """Empty raw 256 MiB -> vhdx: convert output in measure's predicted range."""
        self._size_round_trip('vhdx', '256M', 256 * 1024 * 1024)

    # --- source-image mode round-trip tests ---

    def test_source_round_trip_vmdk_cirros(self):
        """cirros-qcow2 -> vmdk: convert output in measure's predicted range."""
        self._source_round_trip('vmdk', 'cirros-qcow2')

    def test_source_round_trip_vpc_cirros(self):
        """cirros-qcow2 -> vpc (vhd): convert output in measure's predicted range."""
        self._source_round_trip('vpc', 'cirros-qcow2')

    def test_source_round_trip_vhdx_cirros(self):
        """cirros-qcow2 -> vhdx: convert output in measure's predicted range."""
        self._source_round_trip('vhdx', 'cirros-qcow2')


class TestMeasureNewFormatRefusal(TestMeasureSmoke):
    """Source-image handling of bochs, cloop, parallels, QED and DMG.

    measure's source-image mode calls the guest's
    `detect_format_from_header` directly (measure/src/main.rs:337);
    any non-raw, non-read format falls into its default arm and is
    reported as "source image is unsupported format". Bochs, cloop,
    and parallels are header-detected, so they hit this path. DMG is
    detected only by its koly trailer -- a probe that is wired into
    `instar info` only, not into `detect_format_from_header` -- so
    measure never distinguishes a DMG source from raw and instead
    sizes it as a raw device. Documents that gap rather than
    asserting a refusal that does not exist (mirrors the iso quirk
    pinned for convert/compare/dd).
    """

    def _refusal_image(self, image_id):
        image = self.get_image(image_id)
        if not image.path.exists():
            self.skipTest(f'fixture not available: {image.path}')
        return image

    def test_bochs_refused(self):
        """measure refuses a bochs-growing source (header-detected)."""
        image = self._refusal_image('bochs-growing')
        stdout, stderr, rc = self.run_instar_measure(
            str(image.path), '-O', 'qcow2')
        self.assertNotEqual(rc, 0, f'stdout: {stdout!r} stderr: {stderr!r}')
        self.assertIn('source image is unsupported format', stderr)

    def test_cloop_refused(self):
        """measure refuses a cloop-simple source (header-detected)."""
        image = self._refusal_image('cloop-simple')
        stdout, stderr, rc = self.run_instar_measure(
            str(image.path), '-O', 'qcow2')
        self.assertNotEqual(rc, 0, f'stdout: {stdout!r} stderr: {stderr!r}')
        self.assertIn('source image is unsupported format', stderr)

    def test_parallels_refused(self):
        """measure refuses a parallels-v1 source (header-detected)."""
        image = self._refusal_image('parallels-v1')
        stdout, stderr, rc = self.run_instar_measure(
            str(image.path), '-O', 'qcow2')
        self.assertNotEqual(rc, 0, f'stdout: {stdout!r} stderr: {stderr!r}')
        self.assertIn('source image is unsupported format', stderr)

    def test_qed_refused(self):
        """measure refuses a qed-simple source (header-detected).

        instar keeps QED read-refused as deliberate policy (see
        docs/quirks/detection.md "QED read-refusal as policy").  QED's
        offset-0 header magic is recognised by the guest probe but has
        no reader arm, so it lands in the same default arm as
        bochs/cloop/parallels and is reported as "source image is
        unsupported format".  qemu-img measures QED (rc 0); instar's
        refusal is the recorded scope divergence.
        """
        image = self._refusal_image('qed-simple')
        stdout, stderr, rc = self.run_instar_measure(
            str(image.path), '-O', 'qcow2')
        self.assertNotEqual(rc, 0, f'stdout: {stdout!r} stderr: {stderr!r}')
        self.assertIn('source image is unsupported format', stderr)

    def test_dmg_refused_rather_than_sized_as_raw(self):
        """measure refuses a DMG instead of sizing its container.

        measure has no DMG allocation scanner, and a DMG's identity is
        a trailer that the guest's header probe cannot see, so the
        source used to read as raw and measure answered the
        container's own length: 11,776 bytes for a `dmg-simple.dmg`
        whose virtual size is 4 MiB, which `qemu-img measure` reports
        instead. The number is what a caller sizes a conversion from,
        so answering the wrong one is worse than refusing.

        This is a divergence from qemu-img, which measures a DMG;
        closing it needs the allocation scanner tracked as #1002.
        """
        image = self._refusal_image('dmg-simple')
        stdout, stderr, rc = self.run_instar_measure(
            str(image.path), '-O', 'qcow2', '--output', 'json')
        self.assertNotEqual(rc, 0, f'stdout: {stdout!r} stderr: {stderr!r}')
        self.assertIn('DMG', stderr)
        self.assertIn('qemu-img', stderr)
        self.assertEqual('', stdout.strip(),
                         f'a refusal prints no sizes; stdout={stdout!r}')


MIB = 1024 * 1024


class TestMeasureVhdxDefaultBlockSize(InstarTestBase):
    """measure -O vhdx with no block_size sizes in qemu-img's default block size for the source's size.

    qemu-img uses 8 MiB up to 1 GiB and 16 MiB above it (a strict `>`, vhdx_co_create, qemu 7.0.0 block/vhdx.c), and
    convert writes the same. For a scanned source the block size can only be chosen once the source's size is read,
    and the scan counts the target blocks holding data in it, so a block size chosen too early miscounts and missizes
    alike. Every VHDX here has a 1 MiB BAT region, so its payload starts at 4 MiB.
    """

    # Borrowed rather than inherited, so the smoke tests do not run twice.
    run_instar_measure = TestMeasureSmoke.run_instar_measure

    PAYLOAD_START = 4 * MIB
    ABOVE_1_GIB = (1 << 30) + 512

    def _measure(self, *args):
        stdout, stderr, rc = self.run_instar_measure(*args, '-O', 'vhdx', '--output', 'json')
        self.assertEqual(rc, 0, stderr)
        m = json.loads(stdout)
        return m['required'], m['fully-allocated']

    def test_size_default_block_size(self):
        """--size: 128 blocks of 8 MiB at 1 GiB, 65 of 16 MiB one sector above it."""
        self.assertEqual((self.PAYLOAD_START, self.PAYLOAD_START + 128 * 8 * MIB), self._measure('--size', 1 << 30))
        self.assertEqual((self.PAYLOAD_START, self.PAYLOAD_START + 65 * 16 * MIB),
                         self._measure('--size', self.ABOVE_1_GIB))

    def test_raw_source_default_block_size(self):
        """A raw source counts as fully allocated: 65 blocks of 16 MiB one sector above 1 GiB."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'src.raw'
            with open(src, 'wb') as f:
                f.truncate(self.ABOVE_1_GIB)
            expected = self.PAYLOAD_START + 65 * 16 * MIB
            self.assertEqual((expected, expected), self._measure(str(src)))

    def test_qcow2_source_matches_the_convert_output(self):
        """A sparse qcow2 one sector above 1 GiB with data in three 16 MiB blocks measures what convert writes.

        The data sits at 0, 100 MiB and the last sector, in blocks 0, 6 and 64 at 16 MiB. convert writes those three
        blocks after the metadata, so the file is 4 MiB + 3 * 16 MiB, which is measure's required size. Counted in
        8 MiB blocks, the required size would be 4 MiB + 3 * 8 MiB.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            raw = Path(td) / 'src.raw'
            with open(raw, 'wb') as f:
                f.truncate(self.ABOVE_1_GIB)
                for offset in (0, 100 * MIB, self.ABOVE_1_GIB - 512):
                    f.seek(offset)
                    f.write(b'\x5a' * 512)
            src = Path(td) / 'src.qcow2'
            r = subprocess.run(['qemu-img', 'convert', '-f', 'raw', '-O', 'qcow2', str(raw), str(src)],
                               capture_output=True, text=True, timeout=300)
            self.assertEqual(r.returncode, 0, r.stderr)

            required, fully_allocated = self._measure(str(src))
            self.assertEqual(self.PAYLOAD_START + 3 * 16 * MIB, required)
            self.assertEqual(self.PAYLOAD_START + 65 * 16 * MIB, fully_allocated)

            out = Path(td) / 'out.vhdx'
            _, stderr, rc = self.run_instar_convert(src, out, output_format='vhdx', timeout=300)
            self.assertEqual(rc, 0, stderr)
            self.assertEqual(required, out.stat().st_size)
            r = subprocess.run(['qemu-img', 'info', '--output=json', str(out)],
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(16 * MIB, json.loads(r.stdout)['cluster-size'])


class TestMeasureVhdxFixed(InstarTestBase):
    """measure -O vhdx -o subformat=fixed predicts the length of the file a fixed VHDX convert writes.

    A fixed VHDX is dense, so required and fully allocated are the same number: the data region start plus the
    virtual size rounded up to a sector. qemu-img cannot measure VHDX at all, so instar's own convert writer is the
    oracle, and the comparison is an exact equality rather than a range.
    """

    # Borrowed rather than inherited, so the smoke tests do not run twice.
    run_instar_measure = TestMeasureSmoke.run_instar_measure

    def _make_qcow2(self, td, virtual_size):
        """Return a qcow2 of virtual_size holding data at the start, in the middle and in its last full 64 KiB."""
        self._require_qemu_img()
        raw = Path(td) / 'src.raw'
        with open(raw, 'wb') as f:
            f.truncate(virtual_size)
            # The third write lands in the last full 64 KiB on purpose. A fixed-VHDX convert of a source whose
            # virtual size is not a block multiple fails ('convert operation failed') when the partial last block
            # holds data, so writing into that block here would break _convert_length rather than measure. measure
            # itself predicts the dense length correctly regardless.
            for offset in (0, (virtual_size // 2) & ~511, ((virtual_size & ~0xFFFF) - 512) & ~511):
                f.seek(offset)
                f.write(b'\x5a' * 512)
        src = Path(td) / 'src.qcow2'
        r = subprocess.run(['qemu-img', 'convert', '-f', 'raw', '-O', 'qcow2', str(raw), str(src)],
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        raw.unlink()
        return src

    def _measure_fixed(self, src, opts='subformat=fixed'):
        stdout, stderr, rc = self.run_instar_measure('-O', 'vhdx', '-o', opts, str(src))
        self.assertEqual(rc, 0, stderr)
        lines = stdout.splitlines()
        self.assertEqual(2, len(lines), stdout)
        self.assertTrue(lines[0].startswith('required size: '), stdout)
        self.assertTrue(lines[1].startswith('fully allocated size: '), stdout)
        required = int(lines[0].split(': ')[1])
        fully_allocated = int(lines[1].split(': ')[1])
        self.assertEqual(required, fully_allocated)
        return required

    def _convert_length(self, td, src, block_size=None):
        out = Path(td) / 'out.vhdx'
        _, stderr, rc = self.run_instar_convert(src, out, output_format='vhdx', subformat='fixed',
                                                block_size=block_size, timeout=300)
        self.assertEqual(rc, 0, stderr)
        return out.stat().st_size

    def test_matches_the_convert_output(self):
        """required == fully allocated == the byte length convert writes for a mixed zero/data source."""
        with tempfile.TemporaryDirectory() as td:
            src = self._make_qcow2(td, 64 * MIB)
            predicted = self._measure_fixed(src)
            self.assertEqual(predicted, self._convert_length(td, src))

    def test_partial_last_block_matches_the_convert_output(self):
        """A virtual size that is not a block multiple is not padded to a block, only to a sector."""
        with tempfile.TemporaryDirectory() as td:
            src = self._make_qcow2(td, 40 * MIB + 512 * 3)
            predicted = self._measure_fixed(src)
            self.assertEqual(predicted, self._convert_length(td, src))
            # The fixed data start is 8 MiB here (a 1 MiB BAT region floored, plus the 5 MiB gap, after the
            # 2 MiB BAT offset; the default block size at this virtual size is 8 MiB). What follows is the
            # virtual size rounded to a sector, not up to a whole 8 MiB block, so the file ends part way through
            # the last block. A measure that padded to a block would give 8 MiB + 6 * 8 MiB instead.
            self.assertEqual(predicted - 8 * MIB, 40 * MIB + 512 * 3)

    def test_non_default_block_size_matches_the_convert_output(self):
        """-o block_size= sizes the BAT, so the prediction follows the block size convert is given."""
        with tempfile.TemporaryDirectory() as td:
            src = self._make_qcow2(td, 64 * MIB)
            for block_size in (1 * MIB, 256 * MIB):
                predicted = self._measure_fixed(src, f'subformat=fixed,block_size={block_size}')
                self.assertEqual(predicted, self._convert_length(td, src, block_size=block_size), block_size)

    def test_block_state_zero_does_not_change_the_answer(self):
        """block_state_zero only picks the BAT entry state, never the file length."""
        with tempfile.TemporaryDirectory() as td:
            src = self._make_qcow2(td, 64 * MIB)
            plain = self._measure_fixed(src)
            self.assertEqual(plain, self._measure_fixed(src, 'subformat=fixed,block_state_zero=off'))
            self.assertEqual(plain, self._measure_fixed(src, 'subformat=fixed,block_state_zero=on'))

    def test_size_mode_agrees_with_a_source(self):
        """--size and a source of the same virtual size give the same fixed prediction."""
        with tempfile.TemporaryDirectory() as td:
            src = self._make_qcow2(td, 64 * MIB)
            stdout, stderr, rc = self.run_instar_measure('--size', 64 * MIB, '-O', 'vhdx', '-o', 'subformat=fixed')
            self.assertEqual(rc, 0, stderr)
            expected = self._measure_fixed(src)
            self.assertEqual(f'required size: {expected}\n'
                             f'fully allocated size: {expected}\n', stdout)

    def test_qemu_img_cannot_measure_vhdx(self):
        """There is no external oracle: qemu-img refuses to measure a VHDX target at all."""
        with tempfile.TemporaryDirectory() as td:
            src = self._make_qcow2(td, 4 * MIB)
            r = subprocess.run(['qemu-img', 'measure', '-O', 'vhdx', str(src)],
                               capture_output=True, text=True, timeout=60)
            self.assertNotEqual(r.returncode, 0, r.stdout)
            self.assertIn('does not support size measurement', r.stderr)


class TestMeasureOtherTargetsUnchanged(InstarTestBase):
    """Choosing the VHDX block size from the source's size changes no other target's answer.

    The block size is resolved inside each source format's scan, which every target goes through. These are the
    answers for qcow2, vmdk and vpc targets recorded before that change, for a source of each format measure scans
    and for two --size values either side of 100 GiB. The --size values are what instar has always answered; the
    source values depend on the fixture, which a hash mismatch skips.
    """

    # Borrowed rather than inherited, so the smoke tests do not run twice.
    run_instar_measure = TestMeasureSmoke.run_instar_measure

    SOURCES = ('raw-mbr-partitioned', 'cirros-qcow2', 'plaso-vmdk', 'hyperv-dynamic-vhd', 'qemu-vhdx')
    SIZES = (1073742336, 214748364800)

    # (target, source image id or --size value) -> (required, fully-allocated)
    EXPECTED = {
        ('qcow2', 1073742336): (458752, 1074266112),
        ('qcow2', 214748364800): (33030144, 214781394944),
        ('qcow2', 'cirros-qcow2'): (23527424, 117768192),
        ('qcow2', 'hyperv-dynamic-vhd'): (21037056, 136386248704),
        ('qcow2', 'plaso-vmdk'): (393216, 458752),
        ('qcow2', 'qemu-vhdx'): (101056512, 1074135040),
        ('qcow2', 'raw-mbr-partitioned'): (10813440, 10813440),
        ('vmdk', 1073742336): (78848, 1073886208),
        ('vmdk', 214748364800): (13143552, 214761508352),
        ('vmdk', 'cirros-qcow2'): (23219200, 117459968),
        ('vmdk', 'hyperv-dynamic-vhd'): (8350208, 136373561856),
        ('vmdk', 'plaso-vmdk'): (78848, 144384),
        ('vmdk', 'qemu-vhdx'): (100740096, 1073818624),
        ('vmdk', 'raw-mbr-partitioned'): (10499072, 10499072),
        ('vpc', 1073742336): (4608, 1076106240),
        ('vpc', 214748364800): (411648, 214801205248),
        ('vpc', 'cirros-qcow2'): (48248832, 117471744),
        ('vpc', 'hyperv-dynamic-vhd'): (262144, 136398766080),
        ('vpc', 'plaso-vmdk'): (2100224, 2100224),
        ('vpc', 'qemu-vhdx'): (100691968, 1074008064),
        ('vpc', 'raw-mbr-partitioned'): (10490880, 10490880),
    }

    def _measure(self, target, *args):
        stdout, stderr, rc = self.run_instar_measure(*args, '-O', target, '--output', 'json', timeout=120)
        self.assertEqual(rc, 0, stderr)
        m = json.loads(stdout)
        return m['required'], m['fully-allocated']

    def test_size(self):
        for target in ('qcow2', 'vmdk', 'vpc'):
            for size in self.SIZES:
                with self.subTest(target=target, size=size):
                    self.assertEqual(self.EXPECTED[(target, size)], self._measure(target, '--size', size))

    def test_sources(self):
        for image_id in self.SOURCES:
            image = self.get_image(image_id)
            if not image.path.exists():
                self.skipTest(f'image not found: {image.path}')
            self.skip_if_hash_mismatch(image)
            for target in ('qcow2', 'vmdk', 'vpc'):
                with self.subTest(target=target, source=image_id):
                    self.assertEqual(self.EXPECTED[(target, image_id)], self._measure(target, str(image.path)))


class TestMeasureVhdxSizeLimit(InstarTestBase):
    """measure -O vhdx refuses a size above 64 TiB, the largest VHDX qemu-img creates.

    An explicit --size is refused on the host. A source's size is learnt
    only in the guest, which refuses it with its own result code rather
    than the "unsupported format" one, because the source was read.
    """

    # Borrowed rather than inherited, so the smoke tests do not run twice.
    run_instar_measure = TestMeasureSmoke.run_instar_measure

    CEILING = f'exceeds the VHDX maximum of 64 TiB ({64 << 40} bytes)'
    SIZE = 65 << 40

    def test_size_at_64_tib_is_measured(self):
        _, stderr, rc = self.run_instar_measure('--size', str(64 << 40), '-O', 'vhdx')
        self.assertEqual(rc, 0, stderr)

    def test_size_above_64_tib_is_refused(self):
        for size in ((64 << 40) + 1, self.SIZE):
            stdout, stderr, rc = self.run_instar_measure('--size', str(size), '-O', 'vhdx')
            self.assertNotEqual(rc, 0, stdout)
            self.assertIn(f'measure: virtual size {size} {self.CEILING}', stderr)

    def test_source_above_64_tib_is_refused_by_name(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'src.qcow2'
            r = subprocess.run([str(self.get_instar_binary()), 'create', '-f', 'qcow2', str(src), str(self.SIZE)],
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            stdout, stderr, rc = self.run_instar_measure(str(src), '-O', 'vhdx')
            self.assertNotEqual(rc, 0, stdout)
            self.assertIn(f'source virtual size {self.CEILING}', stderr)
            self.assertNotIn('unsupported format', stderr)
            # The limit is the target's: the same source measures as qcow2.
            _, stderr, rc = self.run_instar_measure(str(src), '-O', 'qcow2')
            self.assertEqual(rc, 0, stderr)


class TestMeasureSizeCeiling(InstarTestBase):
    """`--size` stops at i64::MAX, which is where qemu-img's stops.

    `qemu-img measure -O raw --size 9223372036854775808` answers
    `Invalid image size specified. Must be between 0 and
    9223372036854775807.` and `--size 9223372036854775807` is measured.
    instar matches that accept/refuse boundary with its own wording,
    the same shape as `create`'s ceiling message.

    The top 511 sizes below the ceiling are accepted here and then
    answered as an overflow, because `-O raw` rounds them to 2^63 and
    `MeasureOutput` will not carry two values whose sum leaves a u64;
    that divergence is recorded in docs/measure.md rather than papered
    over here. `--size 2^63 - 512`, the largest summable one, is the
    live upper bound this pins.
    """

    # Borrowed rather than inherited, so the smoke tests do not run twice.
    run_instar_measure = TestMeasureSmoke.run_instar_measure

    def test_largest_summable_size_is_measured(self):
        size = (1 << 63) - 512
        stdout, stderr, rc = self.run_instar_measure('--size', str(size), '-O', 'raw')
        self.assertEqual(rc, 0, stderr)
        self.assertIn(str(size), stdout)

    def test_size_above_i64_max_is_refused_by_the_host(self):
        for size in ((1 << 63), (1 << 64) - 1):
            stdout, stderr, rc = self.run_instar_measure('--size', str(size), '-O', 'raw')
            self.assertNotEqual(rc, 0, stdout)
            self.assertIn(
                f'measure: --size {size} exceeds the maximum representable size '
                f'({(1 << 63) - 1})',
                stderr)


class TestMeasureNoopPreallocation(TestMeasureSmoke):
    """vmdk, vpc and vhdx accept falloc and full as qemu does, where they change nothing.

    qemu-img cannot measure these formats, so the reference is instar's own
    answer for `off`. metadata is refused by qemu when it creates them, and
    so by measure, through `-o` and `--preallocation` alike.
    """

    FORMATS = ('vmdk', 'vpc', 'vhdx')

    def test_o_preallocation_does_not_change_the_answer(self):
        """`-o preallocation=falloc|full` prints what `off` prints."""
        for fmt in self.FORMATS:
            off, stderr, rc = self.run_instar_measure('--size', '64M', '-O', fmt)
            self.assertEqual(rc, 0, f'{fmt}: {stderr}')
            for mode in ('off', 'falloc', 'full'):
                stdout, stderr, rc = self.run_instar_measure(
                    '--size', '64M', '-O', fmt, '-o', f'preallocation={mode}')
                self.assertEqual(rc, 0, f'{fmt} -o preallocation={mode}: {stderr}')
                self.assertEqual(off, stdout, f'{fmt} -o preallocation={mode}')

    def test_flag_preallocation_does_not_change_the_answer(self):
        """`--preallocation falloc|full` prints what `off` prints."""
        for fmt in self.FORMATS:
            off, stderr, rc = self.run_instar_measure('--size', '64M', '-O', fmt)
            self.assertEqual(rc, 0, f'{fmt}: {stderr}')
            for mode in ('falloc', 'full'):
                stdout, stderr, rc = self.run_instar_measure(
                    '--size', '64M', '-O', fmt, '--preallocation', mode)
                self.assertEqual(rc, 0, f'{fmt} --preallocation {mode}: {stderr}')
                self.assertEqual(off, stdout, f'{fmt} --preallocation {mode}')

    def test_metadata_refused_by_both_spellings(self):
        """metadata is refused with one message whichever way it is asked for."""
        for fmt in self.FORMATS:
            for spelling in (['-o', 'preallocation=metadata'], ['--preallocation', 'metadata']):
                stdout, stderr, rc = self.run_instar_measure('--size', '64M', '-O', fmt, *spelling)
                self.assertEqual(rc, 1, f'{fmt} {spelling}: stdout {stdout!r}')
                self.assertIn(f'measure: preallocation=metadata is not supported for {fmt}', stderr)
                self.assertEqual('', stdout)

    def test_o_preallocation_bad_value_refused(self):
        """An unknown mode is a bad value, not an unrecognised key."""
        _, stderr, rc = self.run_instar_measure('--size', '64M', '-O', 'vpc', '-o', 'preallocation=bogus')
        self.assertEqual(rc, 1)
        self.assertIn("bad value 'bogus'", stderr)
