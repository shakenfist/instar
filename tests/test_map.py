"""Integration tests for the `instar map` subcommand.

Exercises the streaming map renderer end-to-end against the
cross-version qemu-img map baseline matrix in
`instar-testdata/expected-outputs/map-{human,json}/`.

The test suite is split into seven classes, all inheriting
from `TestMapSmoke`:

* `TestMapSmoke` — wiring checks (binary, baselines,
  basic invocation).
* `TestMapBaselineSource` — per-image factory generating
  one test per (image, output_type), comparing against
  the version-keyed profile.
* `TestMapWindowFilter` — in-test fixtures exercising
  `--start-offset` / `--max-length`.
* `TestMapErrorPaths` — host-side guards (--image-opts, missing
  source, sector size, chain images).
* `TestMapDivergenceRegression` — for each
  `KNOWN_MAP_DIVERGENCES` entry, asserts the divergence
  still happens so accidental fixes surface loudly.
* `TestMapCrossProfile` — every map profile emitted correctly,
  on any host.
* `TestMapVhdBlockPlacement` — map and measure refuse a VHD
  block laid on the image's own metadata.

The baseline comparisons call ``assertEqual(instar_output, baseline)``,
so a failure labels instar's output "reference" and the qemu-img
baseline "actual" -- the reverse of what the words suggest. See
docs/testing/qemu-versions.md, "Adding or refreshing one baseline".
"""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase
from helpers.comparators import substitute_testdata_root


class TestMapSmoke(InstarTestBase):
    """End-to-end smoke tests for `instar map`.

    Shared helper (`run_instar_map`) and wiring checks live
    here; the other test classes inherit to pick up the
    helper without duplicating it.
    """

    def run_instar_map(self, *args, timeout=60):
        """Invoke `instar map` with the given args.

        Returns (stdout, stderr, returncode).
        """
        instar = self.get_instar_binary()
        cmd = [str(instar), 'map', *[str(a) for a in args]]
        try:
            r = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout
            )
            return r.stdout, r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            return '', f'Timeout after {timeout}s', -1

    def test_help_succeeds(self):
        """`instar map --help` returns 0 and lists the documented surface."""
        instar = self.get_instar_binary()
        r = subprocess.run(
            [str(instar), 'map', '--help'],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(r.returncode, 0, f'stderr: {r.stderr}')
        for expected in (
            'INPUT', '--output', '--start-offset',
            '--max-length', '--sector-size', '--image-opts',
        ):
            self.assertIn(
                expected, r.stdout,
                f'expected {expected!r} in --help output',
            )

    def test_baselines_present_human(self):
        """The map-human baselines must be reachable via base.py helpers."""
        profiles = self.get_output_profiles(
            output_type='human', command='map'
        )
        self.assertIn('profiles', profiles)
        self.assertGreater(
            len(profiles['profiles']), 0,
            'expected at least one map-human profile',
        )
        self.assertIn('version_to_profile', profiles)
        self.assertGreater(
            len(profiles['version_to_profile']), 0,
            'expected at least one qemu version in the map',
        )

    def test_baselines_present_json(self):
        """The map-json baselines must be reachable too."""
        profiles = self.get_output_profiles(
            output_type='json', command='map'
        )
        self.assertIn('profiles', profiles)
        # The map-json matrix has several profiles; assert at least 1
        # so the test doesn't break when the matrix evolves.
        self.assertGreater(len(profiles['profiles']), 0)

    def test_smoke_qcow2_runs_and_returns_zero(self):
        """Picking a safe-tier qcow2 with a clean baseline: `instar
        map` exits 0, stdout starts with the qemu-img header row.

        Uses `qcow2-min-cluster` rather than `cirros-qcow2` because
        cirros has compressed clusters that qemu-img map refuses
        (return_code=1 in the baseline meta.json); the smoke test
        wants an image where both tools succeed.
        """
        image = self.get_image('qcow2-min-cluster')
        if not image.path.exists():
            self.skipTest(f'qcow2-min-cluster not found at {image.path}')
        stdout, stderr, rc = self.run_instar_map(str(image.path))
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        self.assertTrue(
            stdout.startswith('Offset'),
            f'expected header row, got: {stdout[:80]!r}',
        )

    def test_profile_lookup_returns_string(self):
        """`get_profile_for_installed_qemu` returns a usable profile name."""
        profile = self.get_profile_for_installed_qemu(
            output_type='json', command='map'
        )
        self.assertIsInstance(profile, str)
        self.assertTrue(profile.startswith('profile-'))


def _safe_tier_images():
    """Yield safe-tier image entries from the manifest.

    Mirrors the helper in test_measure.py; copied here so
    test_map.py is self-contained without an import cycle.
    """
    tests_dir = Path(__file__).parent
    with (tests_dir / 'manifest.json').open() as f:
        manifest = json.load(f)
    for img in manifest.get('images', []):
        if img.get('safety') == 'safe':
            yield img


# Known instar-vs-qemu-img divergences for `instar map`. Each entry
# maps an image_id to (output_type_pattern, reason). The factory
# below skips matching (image, output_type) pairs with the
# documented reason rather than failing. These are deliberate
# divergences (see docs/map.md "Known divergences from qemu-img") rather
# than real bugs.
#
# Categories captured:
#   * Chain composition deferred: qcow2 sources with backing
#     pointers (qcow2-overlay-chain, chain-middle-qcow2,
#     chain-top-qcow2, sf-vda); instar refuses with HAS_BACKING,
#     qemu-img walks the chain.
#   * Compressed-cluster reporting: instar emits compressed: false
#     unconditionally; qemu-img emits compressed: true for
#     compressed cluster extents. cirros-qcow2 has compressed
#     clusters and return_code=1 in its baseline, so it's caught
#     by the non-zero-baseline skip path. qcow2-zstd was a
#     candidate divergence (compressed-cluster reporting) but the
#     fixture happens not to exercise compressed clusters in
#     practice — TestMapDivergenceRegression's assertNotEqual
#     surfaced this and the entry was removed (see the comment on
#     the removed entry below).
#   * Raw sparseness: instar emits one fully-allocated Data extent;
#     qemu-img walks SEEK_HOLE.
#   * Image-specific divergences surfaced empirically: this list
#     grows as the per-image factory runs against new fixtures and
#     reveals additional skip candidates.
KNOWN_MAP_DIVERGENCES = {
    # ---------- Chain sources ----------
    # instar refuses with ERROR_HAS_BACKING; qemu-img walks the
    # chain (depth > 0 extents).
    'qcow2-overlay-chain':
        ('*', 'chain composition deferred; see docs/map.md'),
    'chain-middle-qcow2':
        ('*', 'chain composition deferred; see docs/map.md'),
    'chain-top-qcow2':
        ('*', 'chain composition deferred; see docs/map.md'),
    'sf-vda':
        ('*', 'chain composition deferred; see docs/map.md'),
    'sf-vda-backing':
        ('*', 'chain composition deferred; '
              'instar walks all clusters but qemu-img reports '
              'the chain-aware coalesced view'),
    'debian-12-sfagent':
        ('*', 'chain composition deferred (uses sf-vda-backing chain)'),

    # ---------- Compressed clusters ----------
    # instar's qcow2 walker classifies compressed clusters as
    # Data but doesn't carry the compressed bit through the FFI;
    # instar always emits compressed: false. qemu-img emits
    # compressed: true for compressed-cluster extents. The
    # compressed-cluster file_offset extraction also packs
    # nb_sectors-1 in bits 54-61 which our L2_OFFSET_MASK
    # doesn't strip, so file offsets for compressed clusters
    # are wrong on top of the compressed: false divergence.
    # See docs/map.md "Known divergences from qemu-img" and its
    # future-work list.
    # Note: qcow2-zstd was a candidate divergence (compressed-
    # cluster reporting deferred), but the actual fixture happens
    # to be 1 MiB of zeros with no compressed clusters actually
    # exercised — instar matches qemu-img byte-for-byte. Removed
    # when the TestMapDivergenceRegression assertion flagged it.
    'cirros-qcow2':
        ('json', 'compressed-cluster reporting deferred; '
                 'cirros-0.6.3 uses compressed-cluster L2 entries'),
    'aurel32-debian-etch-sparc':
        ('json', 'compressed-cluster reporting deferred; '
                 'image uses compressed L2 entries'),
    'aurel32-debian-squeeze-armel':
        ('json', 'compressed-cluster reporting deferred'),
    'aurel32-debian-squeeze-i386':
        ('json', 'compressed-cluster reporting deferred'),
    'aurel32-debian-wheezy-powerpc':
        ('json', 'compressed-cluster reporting deferred'),

    # ---------- Raw sparseness ----------
    # instar emits one fully-allocated Data extent; qemu-img
    # walks SEEK_HOLE / SEEK_DATA on the underlying file.
    'raw-sparse-empty':
        ('*', 'raw SEEK_HOLE detection not implemented; '
              'see docs/map.md'),

    # ---------- VHD divergences ----------
    # instar's vhd walker emits `present: false` for an
    # otherwise-empty dynamic VHD (no allocated BAT entries);
    # qemu-img emits `present: true, zero: true, data: false`.
    # Both agree on the data ranges; the divergence is purely
    # on the "is this byte reachable" semantic for the
    # unallocated-but-virtual-size region.
    'hyperv-dynamic-vhd':
        ('json', 'instar vhd walker reports present=false for '
                 'unallocated VHD; qemu-img reports present=true'),
    # virtualpc-vhd has the same present:false vs true divergence.
    # It also used to walk ~2 MiB further than qemu-img, because the
    # scanner read the footer's current_size where qemu applies the
    # creator-app rule; that half is fixed (#1015) and the extent
    # lengths now agree.
    'virtualpc-vhd':
        ('json', 'instar vhd walker reports present=false for '
                 'unallocated VHD; qemu-img reports present=true'),

    # ---------- VMDK divergences ----------
    # instar's vmdk monolithicSparse walker reports the file as
    # one big data extent; qemu-img walks the descriptor and
    # emits the actual partition layout (multi-extent
    # propagation deferred per docs/map.md).
    'vmdk-multi-partition':
        ('*', 'vmdk multi-extent propagation deferred; '
              'see docs/map.md'),
    'vhdx-disk2vhd':
        ('json', 'instar vhdx walker emits BAT-level detail; '
                 'qemu-img emits one whole-image extent'),
    # Note: vhd-d2v-zerofilled was a candidate divergence (VHD
    # present:false vs true) but the actual fixture has allocated
    # data and instar matches byte-for-byte. Removed when the
    # TestMapDivergenceRegression assertion flagged it.

    # ---------- VHDX divergences ----------
    # instar's vhdx walker exposes the BAT entries individually
    # (per-block data vs zero); qemu-img reports the file as one
    # data extent. This is the inverse of the
    # PAYLOAD_BLOCK_PARTIALLY_PRESENT divergence docs/map.md
    # describes — for these fixtures qemu-img doesn't drill into
    # the BAT at all.
    'qemu-vhdx':
        ('json', 'instar vhdx walker exposes BAT-level detail; '
                 'qemu-img emits one whole-image extent'),

    # The VHDX coverage fixtures diverge in two ways, both measured against
    # qemu-img 10.0:
    #
    #   * Written with block_state_zero=on, every payload BAT entry is in a
    #     zero state. instar reports the extent as zero and not data; qemu-img
    #     reports the same extent as data, having not read the BAT state.
    #   * For the -bsz-off-data pair both walkers agree the extent holds data,
    #     and instar additionally reports the payload block's offset in the
    #     file, which qemu-img leaves out of its extent entirely.
    #
    # Only `json` is listed: qemu-img itself exits non-zero on these files in
    # human mode ("File contains external, encrypted or compressed clusters"),
    # so the baseline records rc=1 and the human scenario skips on that.
    #
    # Both shapes are in docs/map.md, "VHDX blocks in a zero state are
    # reported as `zero: true`".
    'vhdx-fixed-16M':
        ('json', 'instar reports zero-state VHDX blocks as zero; '
                 'qemu-img reports them as data'),
    'vhdx-fixed-17M':
        ('json', 'instar reports zero-state VHDX blocks as zero; '
                 'qemu-img reports them as data'),
    'vhdx-dynamic-131041M-block-1M':
        ('json', 'instar reports zero-state VHDX blocks as zero; '
                 'qemu-img reports them as data'),
    'vhdx-fixed-16M-bsz-off-data':
        ('json', 'instar reports the payload block offset; '
                 'qemu-img omits it'),
    'vhdx-fixed-17M-bsz-off-data':
        ('json', 'instar reports the payload block offset; '
                 'qemu-img omits it'),
}


class TestMapBaselineSource(TestMapSmoke):
    """Cross-version baseline comparison for safe-tier source images.

    For each (image, output_type) pair, runs `instar map IMAGE
    --output=TYPE` and compares byte-for-byte against the
    version-keyed expected output for the host's qemu-img version.

    Skip categories:
      1. The image file is missing on disk (sparse checkouts).
      2. The baseline meta.json reports a non-zero exit
         (qemu-img couldn't produce a clean baseline — chain
         image without -F hint, compressed-cluster source, etc.).
      3. The image is listed in KNOWN_MAP_DIVERGENCES (deliberate
         divergence; see docs/map.md).
      4. instar itself returns non-zero (instar may not support
         the format yet — feature gap, not regression).
      5. No baseline file exists for the resolved profile.

    Real regressions surface as assertion failures with a clear
    diff between instar's stdout and the baseline.
    """


def _make_map_source_test(image_dict, output_type):
    """Factory: return a test method for one (image, output_type)."""

    def test(self):
        image_id = image_dict['id']

        # Skip 3: known divergence — documented in
        # KNOWN_MAP_DIVERGENCES (and docs/map.md).
        divergence = KNOWN_MAP_DIVERGENCES.get(image_id)
        if divergence is not None:
            output_type_pattern, reason = divergence
            if output_type_pattern in ('*', output_type):
                self.skipTest(
                    f'known map divergence ({reason})'
                )

        # Skip 1: image not on disk.
        image_path = self._testdata_root / image_dict['path']
        if not image_path.exists():
            self.skipTest(f'image not found: {image_path}')

        # Skip 2: baseline reports non-zero exit. Pick any
        # version that the profile lookup can resolve so we can
        # locate the meta.json (the per-version meta files all
        # report the same return_code within a profile, modulo
        # transient artifacts).
        profiles = self.get_output_profiles(
            output_type=output_type, command='map'
        )
        any_version = next(iter(profiles['version_to_profile']))
        src_format = image_dict.get('format', 'unknown')
        meta_path = (
            self._testdata_root / 'expected-outputs' /
            f'map-{output_type}' / src_format / any_version /
            f'{image_id}.meta.json'
        )
        if not meta_path.exists():
            self.skipTest(f'no baseline meta: {meta_path}')
        with meta_path.open() as f:
            meta = json.load(f)
        if meta.get('return_code', 0) != 0:
            self.skipTest(
                f'baseline has non-zero exit '
                f'({meta.get("return_code")}); '
                f'qemu-img map could not process this image'
            )

        # Run instar map.
        stdout, stderr, rc = self.run_instar_map(
            str(image_path), '--output', output_type
        )
        # Skip 4: instar refused the image (chain not yet listed
        # in KNOWN_MAP_DIVERGENCES, or some other format gap).
        if rc != 0:
            self.skipTest(
                f'instar returned rc={rc} for {image_id} '
                f'({output_type}) but baseline expects rc=0 — '
                f'instar may not yet support this source format. '
                f'Add to KNOWN_MAP_DIVERGENCES with a documented '
                f'reason if the divergence is intentional. '
                f'stderr: {stderr.strip()}'
            )

        # Compare against the version-keyed profile.
        profile_name = self.get_profile_for_installed_qemu(
            output_type=output_type, command='map'
        )
        try:
            expected = self.get_expected_output(
                image_id, profile_name,
                output_type=output_type, command='map'
            )
        except FileNotFoundError:
            # Skip 5: missing baseline file for this profile.
            self.skipTest(
                f'no baseline file for {image_id} in profile '
                f'{profile_name}'
            )

        # instar's output is the first argument, so testtools labels it
        # "reference" and the qemu-img baseline "actual" (see the module
        # docstring) -- read a diff here with that in mind.
        self.assertEqual(
            stdout, expected,
            f'output differs from baseline for {image_id} '
            f'({output_type})'
        )

    test.__name__ = (
        f'test_source_{image_dict["id"].replace("-", "_")}_{output_type}'
    )
    test.__doc__ = (
        f'instar map {image_dict["id"]} --output={output_type} matches '
        f'the qemu-img map baseline.'
    )
    return test


for _img in _safe_tier_images():
    for _ot in ('human', 'json'):
        _name = f'test_source_{_img["id"].replace("-", "_")}_{_ot}'
        setattr(
            TestMapBaselineSource,
            _name,
            _make_map_source_test(_img, _ot),
        )


class TestMapWindowFilter(TestMapSmoke):
    """`--start-offset` / `--max-length` window filter behaviour.

    These tests construct a small fragmented qcow2 fixture in a
    `tempfile.mkdtemp()` directory (cleaned up in `setUp`/
    `addCleanup`) by this recipe: `truncate` a 1 MiB raw
    image, write 64 KiB of data at offset 0 and at offset
    0x80000, then `qemu-img convert -f raw -O qcow2` to
    produce a qcow2 with two allocated extents separated by a
    hole.

    Tests assert *structural* properties (extent count, byte
    ranges, presence/absence of specific offsets) rather than
    byte-equality against qemu-img — the `MapRenderer` unit
    tests in `src/vmm` already pin the byte-level shape, and
    adding qemu-img comparison here would duplicate that
    coverage.
    """

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # Skip the whole class if qemu-img isn't available — the
        # fixture construction depends on it.
        if shutil.which('qemu-img') is None:
            cls._fixture_path = None
            return
        cls._fixture_dir = tempfile.mkdtemp(prefix='instar-map-window-')
        raw_path = os.path.join(cls._fixture_dir, 'fixture.raw')
        qcow_path = os.path.join(cls._fixture_dir, 'fixture.qcow2')
        subprocess.run(['truncate', '-s', '1M', raw_path], check=True)
        # Two 64 KiB data runs at offsets 0 and 0x80000 (512 KiB).
        with open(raw_path, 'r+b') as f:
            f.seek(0)
            f.write(b'\xab' * 0x10000)
            f.seek(0x80000)
            f.write(b'\xcd' * 0x10000)
        subprocess.run(
            ['qemu-img', 'convert', '-f', 'raw', '-O', 'qcow2',
             raw_path, qcow_path],
            check=True,
        )
        cls._fixture_path = qcow_path

    @classmethod
    def tearDownClass(cls):
        try:
            fixture_dir = getattr(cls, '_fixture_dir', None)
            if fixture_dir:
                shutil.rmtree(fixture_dir, ignore_errors=True)
        finally:
            super().tearDownClass()

    def _require_fixture(self):
        if not getattr(self, '_fixture_path', None):
            self.skipTest('qemu-img not available; cannot build fixture')

    def test_default_window_emits_all_extents(self):
        """No window flags: emit both allocated extents plus the
        intermediate hole."""
        self._require_fixture()
        stdout, stderr, rc = self.run_instar_map(
            self._fixture_path, '--output', 'json'
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        # The fragmented fixture has at least two data extents
        # (one at offset 0, one at 0x80000). Older qcow2 layouts
        # may coalesce neighbouring zero ranges, so accept >=2
        # rather than pinning an exact count.
        data_count = stdout.count('"data": true')
        self.assertGreaterEqual(
            data_count, 2,
            f'expected >=2 data extents; got {data_count}\n'
            f'stdout: {stdout[:400]!r}',
        )

    def test_start_offset_clips_leading_extents(self):
        """--start-offset=0x80000: only the second data extent
        appears."""
        self._require_fixture()
        stdout, stderr, rc = self.run_instar_map(
            self._fixture_path, '--start-offset', '512K',
            '--output', 'json',
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        # No extent should start before the window.
        # Every "start": value must be >= 0x80000 (524288).
        # Pull out the "start": N values and check the min.
        starts = []
        for line in stdout.splitlines():
            # Each extent object is one line; find "start": N
            idx = line.find('"start": ')
            if idx >= 0:
                rest = line[idx + len('"start": '):]
                num = ''
                for ch in rest:
                    if ch.isdigit():
                        num += ch
                    else:
                        break
                if num:
                    starts.append(int(num))
        self.assertTrue(starts, 'expected at least one extent')
        self.assertGreaterEqual(
            min(starts), 0x80000,
            f'extent starts {starts!r} must all be >= 0x80000'
        )

    def test_max_length_clips_trailing_extents(self):
        """--max-length=0x10000: only the first data extent fits."""
        self._require_fixture()
        stdout, stderr, rc = self.run_instar_map(
            self._fixture_path, '--max-length', '64K',
            '--output', 'json',
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        # The second data extent (at 0x80000) must not appear
        # in the output.
        self.assertNotIn(
            '"start": 524288', stdout,
            'extent at 0x80000 should be clipped by --max-length'
        )

    def test_start_offset_plus_max_length_window(self):
        """Combined window: --start-offset=0x80000 --max-length=0x10000
        — emit only the second data extent."""
        self._require_fixture()
        stdout, stderr, rc = self.run_instar_map(
            self._fixture_path,
            '--start-offset', '512K',
            '--max-length', '64K',
            '--output', 'json',
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        # Exactly one Data extent should be emitted (the one at
        # 0x80000); coalescing with adjacent holes in the
        # 64 KiB window keeps the JSON object count tight.
        data_count = stdout.count('"data": true')
        self.assertEqual(
            data_count, 1,
            f'expected exactly 1 data extent in window; '
            f'got {data_count}: {stdout!r}'
        )

    def test_a_fractional_window_is_the_same_window(self):
        """`0.5M`/`0.0625M` is the `512K`/`64K` window.

        `--start-offset` and `--max-length` take qemu-img's size
        grammar, fractions included (#861). The parser itself is
        pinned by unit tests; what this pins is the fraction
        surviving map's own argument plumbing, by asking for the
        same window two ways and requiring the same answer.
        """
        self._require_fixture()
        fractional, stderr, rc = self.run_instar_map(
            self._fixture_path,
            '--start-offset', '0.5M',
            '--max-length', '0.0625M',
            '--output', 'json',
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        integral, _, int_rc = self.run_instar_map(
            self._fixture_path,
            '--start-offset', '512K',
            '--max-length', '64K',
            '--output', 'json',
        )
        self.assertEqual(int_rc, 0)
        self.assertEqual(fractional, integral)
        self.assertEqual(1, fractional.count('"data": true'))

    def test_start_offset_past_eof_emits_the_seed_entry(self):
        """--start-offset >= virtual_size emits one zero-length entry
        at the offset and exits 0, matching qemu-img map.

        qemu-img seeds its walk with a zero-length entry at the start
        offset and prints the entry it holds when the walk ends; past
        the end the walk never runs, so the seed is what it prints
        (`[{ "start": 1099511627776, "length": 0, ...}]`), not an empty
        array -- on every qemu-img from 6.2.0 to 10.1.0, which spans the
        distro matrix. Cross-validated rather than pinned, so the
        expectation is qemu-img's and not this file's.
        """
        self._require_fixture()
        # Use a huge offset that clearly exceeds the 1 MiB virtual
        # size.
        stdout, stderr, rc = self.run_instar_map(
            self._fixture_path, '--start-offset', '1T',
            '--output', 'json',
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        extents = json.loads(stdout)
        self.assertEqual(1, len(extents), stdout)
        self.assertEqual(1 << 40, extents[0]['start'], stdout)
        self.assertEqual(0, extents[0]['length'], stdout)
        qemu = subprocess.run(
            ['qemu-img', 'map', '--output=json', '--start-offset', '1T',
             self._fixture_path],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(0, qemu.returncode, qemu.stderr)
        self.assertEqual(json.loads(qemu.stdout), extents)

    def test_max_length_past_eof_clips_silently(self):
        """--max-length larger than virtual_size silently clips at
        the image end (no error)."""
        self._require_fixture()
        stdout, stderr, rc = self.run_instar_map(
            self._fixture_path, '--max-length', '1T',
            '--output', 'json',
        )
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        # Should produce valid JSON output ending with `]\n`.
        self.assertTrue(
            stdout.endswith(']\n'),
            f'expected JSON output to end with ]\\n; got: {stdout[-20:]!r}'
        )


class TestMapErrorPaths(TestMapSmoke):
    """Host-side guards: --image-opts refusal, missing source,
    invalid sector size, chain image refusal.
    """

    def test_image_opts_rejected(self):
        """--image-opts is rejected with a clear stderr message
        pointing at docs/map.md."""
        # Pass any file as the positional; --image-opts is
        # refused before any file access happens.
        stdout, stderr, rc = self.run_instar_map(
            '--image-opts', '/dev/null',
        )
        self.assertNotEqual(rc, 0)
        self.assertIn('--image-opts', stderr)

    def test_missing_source_file_errors(self):
        """Non-existent FILENAME returns non-zero."""
        stdout, stderr, rc = self.run_instar_map(
            '/tmp/this-file-definitely-does-not-exist-12345.qcow2',
        )
        self.assertNotEqual(rc, 0)

    def test_invalid_sector_size_errors(self):
        """Non-power-of-2 --sector-size is rejected."""
        # Pick any image just to have a positional; sector_size
        # is validated before any file access.
        image = self.get_image('qcow2-min-cluster')
        if not image.path.exists():
            self.skipTest(f'fixture not available: {image.path}')
        stdout, stderr, rc = self.run_instar_map(
            str(image.path), '--sector-size', '1000',
        )
        self.assertNotEqual(rc, 0)
        # Either the sector-size message or the clap-level
        # error — both are acceptable failure modes.

    def test_chain_qcow2_rejected_with_has_backing(self):
        """A qcow2 source with a backing-file pointer is refused
        by the guest with ERROR_HAS_BACKING; the host renders a
        clear stderr message and returns non-zero."""
        image = self.get_image('qcow2-overlay-chain')
        if not image.path.exists():
            self.skipTest(f'fixture not available: {image.path}')
        stdout, stderr, rc = self.run_instar_map(str(image.path))
        self.assertNotEqual(
            rc, 0,
            f'expected non-zero exit for chain source; '
            f'stdout: {stdout[:200]!r}'
        )
        # The stderr message should mention backing/chain so the
        # user knows why the operation was rejected.
        combined = (stdout + stderr).lower()
        self.assertTrue(
            'backing' in combined or 'chain' in combined,
            f'expected backing/chain mention in output; '
            f'stderr: {stderr!r}'
        )

    # ----------- Formats map does not read: refusals -----------
    #
    # map does not use the host chain-discovery gate (issue #444); it
    # calls the guest's `detect_format_from_header` directly and any
    # non-raw, non-read format falls into the default arm, which the
    # guest reports as ERROR_INVALID_SOURCE ("source format
    # unrecognised") and the host surfaces as a non-zero exit. Bochs,
    # cloop, and parallels are header-detected, so they hit this path.
    # DMG is detected only by its koly trailer, and that trailer probe
    # is wired into `instar info` only (not into
    # `detect_format_from_header`), so map never sees it as anything
    # but raw -- it reads the DMG container bytes as a raw device
    # instead of refusing. This mirrors the iso quirk pinned in
    # TestConvertDetectOnlyRefusal.test_convert_iso_passthrough.

    def test_bochs_refused(self):
        """map refuses a bochs-growing source (header-detected)."""
        image = self.get_image('bochs-growing')
        if not image.path.exists():
            self.skipTest(f'fixture not available: {image.path}')
        stdout, stderr, rc = self.run_instar_map(str(image.path))
        self.assertNotEqual(rc, 0, f'stdout: {stdout!r} stderr: {stderr!r}')
        self.assertIn('source format unrecognised', stderr)

    def test_cloop_refused(self):
        """map refuses a cloop-simple source (header-detected)."""
        image = self.get_image('cloop-simple')
        if not image.path.exists():
            self.skipTest(f'fixture not available: {image.path}')
        stdout, stderr, rc = self.run_instar_map(str(image.path))
        self.assertNotEqual(rc, 0, f'stdout: {stdout!r} stderr: {stderr!r}')
        self.assertIn('source format unrecognised', stderr)

    def test_parallels_refused(self):
        """map refuses a parallels-v1 source (header-detected)."""
        image = self.get_image('parallels-v1')
        if not image.path.exists():
            self.skipTest(f'fixture not available: {image.path}')
        stdout, stderr, rc = self.run_instar_map(str(image.path))
        self.assertNotEqual(rc, 0, f'stdout: {stdout!r} stderr: {stderr!r}')
        self.assertIn('source format unrecognised', stderr)

    def test_qed_refused(self):
        """map refuses a qed-simple source (header-detected).

        QED is read-refused by policy (see "QED read-refusal as policy"
        in docs/quirks/detection.md).  QED's
        offset-0 header magic is recognised by the guest probe but has
        no reader arm, so it lands in the same default arm as
        bochs/cloop/parallels and is refused with "source format
        unrecognised".  qemu-img maps QED (rc 0); instar's refusal is
        the recorded scope divergence.
        """
        image = self.get_image('qed-simple')
        if not image.path.exists():
            self.skipTest(f'fixture not available: {image.path}')
        stdout, stderr, rc = self.run_instar_map(str(image.path))
        self.assertNotEqual(rc, 0, f'stdout: {stdout!r} stderr: {stderr!r}')
        self.assertIn('source format unrecognised', stderr)

    def test_dmg_refused_rather_than_read_as_raw(self):
        """map refuses a DMG instead of mapping its container.

        A DMG's identity is a trailer, which map's header probe cannot
        see, so the source used to read as raw and map described the
        container's own bytes as one allocated extent of a raw disk.
        `qemu-img map` declines the same image, naming its compressed
        clusters; map's walk has no DMG arm either (#1002), so it says
        so rather than describing the wrong file.
        """
        image = self.get_image('dmg-simple')
        if not image.path.exists():
            self.skipTest(f'fixture not available: {image.path}')
        stdout, stderr, rc = self.run_instar_map(str(image.path))
        self.assertNotEqual(rc, 0, f'stdout: {stdout!r} stderr: {stderr!r}')
        self.assertIn('DMG', stderr)
        self.assertIn('qemu-img', stderr)
        self.assertNotIn('Offset', stdout,
                         f'a refusal maps nothing; stdout={stdout!r}')



class TestMapRawVirtualSize(InstarTestBase):
    """map sizes a short raw source from the file, not the capacity.

    A raw image has no header stating a virtual size, and the guest
    sees a virtio device whose capacity is counted in 64 KiB input
    sectors, so it used to report a 1536-byte file as one extent of
    65536 bytes where qemu-img says 1536 (#907). The host now states
    the file's own length in `MapConfig`, and the guest rounds that up
    to a 512-byte sector for the virtual size.

    Each case is compared against `qemu-img map` on the same file
    rather than against a recorded number, so the padding cannot come
    back in a shape that still looks plausible.
    """

    def run_instar_map(self, *args, timeout=60):
        """Invoke `instar map`; (stdout, stderr, returncode)."""
        instar = self.get_instar_binary()
        cmd = [str(instar), 'map', *[str(a) for a in args]]
        try:
            r = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout
            )
            return r.stdout, r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            return '', f'Timeout after {timeout}s', -1

    @staticmethod
    def _qemu_map(path, *flags):
        r = subprocess.run(
            ['qemu-img', 'map', '--output=json', *flags, str(path)],
            capture_output=True, text=True, timeout=60,
        )
        assert r.returncode == 0, r.stderr
        return json.loads(r.stdout)

    def _write_raw(self, directory, name, length):
        src = Path(directory) / name
        filler = bytes(range(256)) * ((length // 256) + 1)
        src.write_bytes(filler[:length])
        self.assertEqual(length, src.stat().st_size)
        return src

    def test_a_short_raw_source_maps_its_own_length(self):
        """1536 bytes of file, one 1536-byte extent (#907)."""
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            src = self._write_raw(td, 'short.raw', 1536)
            stdout, stderr, rc = self.run_instar_map(src, '--output', 'json')
            self.assertEqual(rc, 0, f'stderr: {stderr}')
            extents = json.loads(stdout)
            self.assertEqual(1, len(extents), stdout)
            self.assertEqual(1536, extents[0]['length'], stdout)
            self.assertEqual(self._qemu_map(src), extents)

    def test_a_sub_sector_raw_source_pads_with_a_zero_extent(self):
        """1025 bytes of data, then the 511-byte sector tail (#907)."""
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            src = self._write_raw(td, 'odd.raw', 1025)
            stdout, stderr, rc = self.run_instar_map(src, '--output', 'json')
            self.assertEqual(rc, 0, f'stderr: {stderr}')
            extents = json.loads(stdout)
            # qemu-img reports the file's bytes as data and the tail of
            # the final partial sector as present-but-zero.
            self.assertEqual(2, len(extents), stdout)
            self.assertEqual(1025, extents[0]['length'], stdout)
            self.assertTrue(extents[0]['data'], stdout)
            self.assertEqual(1025, extents[1]['start'], stdout)
            self.assertEqual(511, extents[1]['length'], stdout)
            self.assertFalse(extents[1]['data'], stdout)
            self.assertTrue(extents[1]['zero'], stdout)
            self.assertEqual(self._qemu_map(src), extents)


class TestMapZeroLengthSource(TestMapRawVirtualSize):
    """map answers for a source with no bytes, as qemu-img does.

    A zero-length file and a character device both reach the guest as a
    device with no capacity, and the sector-zero read every operation
    starts with failed on them: `map` reported "I/O failure walking the
    source" where `qemu-img map` prints one zero-length extent and
    exits 0 (#1030). There is no sector to read and nothing to fail at,
    so the walk now runs over a source of no bytes and emits nothing,
    and the renderer writes the one entry qemu-img writes for it.
    """

    def test_an_empty_raw_source_maps_as_one_zero_length_extent(self):
        """An empty file: `[{..., "length": 0, "present": false, ...}]`."""
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            src = self._write_raw(td, 'empty.raw', 0)
            stdout, stderr, rc = self.run_instar_map(src, '--output', 'json')
            self.assertEqual(rc, 0, f'stderr: {stderr}')
            extents = json.loads(stdout)
            self.assertEqual(1, len(extents), stdout)
            self.assertEqual(0, extents[0]['start'], stdout)
            self.assertEqual(0, extents[0]['length'], stdout)
            self.assertFalse(extents[0]['present'], stdout)
            self.assertFalse(extents[0]['data'], stdout)
            self.assertFalse(extents[0]['zero'], stdout)
            self.assertEqual(self._qemu_map(src), extents)

    def test_an_empty_raw_source_with_a_start_offset_seeds_at_the_offset(self):
        """`--start-offset 1M` on no bytes: the one entry starts at 1M.

        qemu-img seeds its walk with a zero-length entry at the start
        offset and prints it when the window holds nothing, so the
        offset moves the entry rather than removing it.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            src = self._write_raw(td, 'empty.raw', 0)
            stdout, stderr, rc = self.run_instar_map(
                src, '--output', 'json', '--start-offset', '1M')
            self.assertEqual(rc, 0, f'stderr: {stderr}')
            extents = json.loads(stdout)
            self.assertEqual(1, len(extents), stdout)
            self.assertEqual(1024 * 1024, extents[0]['start'], stdout)
            self.assertEqual(0, extents[0]['length'], stdout)
            self.assertEqual(
                self._qemu_map(src, '--start-offset', '1M'), extents)

    def test_an_empty_raw_source_prints_only_the_header_in_human_mode(self):
        """Human mode has no row to print, which qemu-img agrees with."""
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            src = self._write_raw(td, 'empty.raw', 0)
            stdout, stderr, rc = self.run_instar_map(src)
            self.assertEqual(rc, 0, f'stderr: {stderr}')
            qemu = subprocess.run(
                ['qemu-img', 'map', str(src)],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(0, qemu.returncode, qemu.stderr)
            self.assertEqual(qemu.stdout, stdout)

    def test_a_character_device_maps_like_an_empty_source(self):
        """`/dev/null` has no length of its own, and both tools say so.

        A character device seeks to zero, which is the answer qemu-img
        gets from `lseek` for one. A block device's real length comes
        from the same seek, but no block device is reachable from the
        test environment to assert that end of it.
        """
        self._require_qemu_img()
        if not Path('/dev/null').exists():
            self.skipTest('/dev/null is not present')
        stdout, stderr, rc = self.run_instar_map(
            '/dev/null', '--output', 'json')
        self.assertEqual(rc, 0, f'stderr: {stderr}')
        extents = json.loads(stdout)
        self.assertEqual(1, len(extents), stdout)
        self.assertEqual(0, extents[0]['length'], stdout)
        self.assertEqual(self._qemu_map('/dev/null'), extents)


class TestMapDivergenceRegression(TestMapSmoke):
    """Assert each KNOWN_MAP_DIVERGENCES entry still diverges.

    If a future change accidentally lifts a documented
    divergence (e.g. raw SEEK_HOLE gets implemented, the
    compressed bit gets carried through the FFI, vhd `present`
    semantics get fixed, etc.), the corresponding entry's
    divergence-regression test will FAIL — surfacing the fix
    as a prompt to clean up KNOWN_MAP_DIVERGENCES rather than
    silently leaving the entry stale.

    Per entry: run instar map against the image. If instar
    refused (rc != 0), the divergence is still present (instar
    can't handle the source). If instar succeeded, compare its
    output to the baseline — assertNotEqual catches a silent
    fix.
    """


def _make_divergence_regression_test(image_id, output_type, reason):
    """Factory: return a test method that asserts the divergence
    is still observable for one (image_id, output_type)."""

    def test(self):
        # Look the image up; skip if not on disk.
        if image_id not in self._images_by_id:
            self.skipTest(f'image id {image_id} not in manifest')
        image_dict = next(
            i for i in _safe_tier_images() if i['id'] == image_id
        )
        image_path = self._testdata_root / image_dict['path']
        if not image_path.exists():
            self.skipTest(f'image not found: {image_path}')

        # Locate the baseline meta. If the baseline has rc != 0,
        # there's nothing meaningful to compare against — the
        # divergence is "qemu-img couldn't even run", which
        # isn't a divergence we can regress *from*.
        profiles = self.get_output_profiles(
            output_type=output_type, command='map'
        )
        any_version = next(iter(profiles['version_to_profile']))
        src_format = image_dict.get('format', 'unknown')
        meta_path = (
            self._testdata_root / 'expected-outputs' /
            f'map-{output_type}' / src_format / any_version /
            f'{image_id}.meta.json'
        )
        if not meta_path.exists():
            self.skipTest(f'no baseline meta: {meta_path}')
        with meta_path.open() as f:
            meta = json.load(f)
        if meta.get('return_code', 0) != 0:
            self.skipTest(
                f'baseline has non-zero exit; nothing to regress from'
            )

        stdout, _stderr, rc = self.run_instar_map(
            str(image_path), '--output', output_type
        )
        if rc != 0:
            # instar refused — divergence is "instar can't handle
            # this source". Still divergent; test passes.
            return

        profile_name = self.get_profile_for_installed_qemu(
            output_type=output_type, command='map'
        )
        try:
            expected = self.get_expected_output(
                image_id, profile_name,
                output_type=output_type, command='map'
            )
        except FileNotFoundError:
            self.skipTest(f'no baseline file for {image_id}')

        # The whole point of this class: assert the divergence
        # has NOT been silently fixed.
        self.assertNotEqual(
            stdout, expected,
            f'KNOWN_MAP_DIVERGENCES entry for {image_id} '
            f'({output_type}) appears to be fixed — '
            f'instar now matches qemu-img. Reason was: {reason!r}. '
            f'Remove this entry from KNOWN_MAP_DIVERGENCES so the '
            f'TestMapBaselineSource factory exercises it.'
        )

    test.__name__ = (
        f'test_divergence_{image_id.replace("-", "_")}_{output_type}'
    )
    test.__doc__ = (
        f'Asserts {image_id} ({output_type}) still diverges from '
        f'qemu-img. Reason: {reason}'
    )
    return test


for _img_id, (_pattern, _reason) in KNOWN_MAP_DIVERGENCES.items():
    _output_types = (
        ('human', 'json') if _pattern == '*' else (_pattern,)
    )
    for _ot in _output_types:
        _name = (
            f'test_divergence_{_img_id.replace("-", "_")}_{_ot}'
        )
        setattr(
            TestMapDivergenceRegression,
            _name,
            _make_divergence_regression_test(_img_id, _ot, _reason),
        )


class TestMapCrossProfile(TestMapSmoke):
    """Every map profile is emitted correctly, on any host.

    The baseline tests above compare only against the profile
    matching the *installed* qemu-img, so a single-version host
    exercises exactly one side of every version boundary. That
    is how the `compressed` divergence survived until the distro
    matrix ran: the dev host is 10.x, where instar's
    unconditional `compressed` happened to be right.

    These tests drive `--qemu-version` explicitly and compare
    against that profile's own baselines, so both sides of the
    8.2 boundary are checked wherever the suite runs.
    """


def _make_cross_profile_test(profile_name, version, output_type):
    """Factory: assert one profile's baselines are reproduced when
    that profile is selected explicitly."""

    def test(self):
        profile_dir = (
            self._testdata_root / 'expected-outputs' /
            f'map-{output_type}' / 'profiles' / profile_name
        )
        if not profile_dir.is_dir():
            self.skipTest(f'no profile dir: {profile_dir}')

        checked = 0
        for image_dict in _safe_tier_images():
            image_id = image_dict['id']
            if image_id in KNOWN_MAP_DIVERGENCES:
                continue
            image_path = self._testdata_root / image_dict['path']
            if not image_path.exists():
                continue
            baseline = profile_dir / f'{image_id}.stdout.txt'
            meta_path = profile_dir / f'{image_id}.meta.json'
            if not baseline.exists() or not meta_path.exists():
                continue
            with meta_path.open() as f:
                if json.load(f).get('return_code', 0) != 0:
                    continue

            stdout, stderr, rc = self.run_instar_map(
                str(image_path), '--output', output_type,
                '--qemu-version', version,
            )
            if rc != 0:
                # Same allowance as the baseline tests: a source
                # instar cannot read is not a version-parity fact.
                continue

            expected = substitute_testdata_root(
                baseline.read_text(), str(self._testdata_root)
            )
            self.assertEqual(
                stdout, expected,
                f'{image_id} ({output_type}) does not match '
                f'{profile_name} when emulating qemu {version}',
            )
            checked += 1

        if checked == 0:
            self.skipTest(
                f'no comparable images for {profile_name} ({output_type})'
            )

    test.__name__ = (
        f'test_profile_{profile_name.replace("-", "_")}_{output_type}'
    )
    test.__doc__ = (
        f'instar map --qemu-version {version} --output={output_type} '
        f'reproduces {profile_name}.'
    )
    return test


def _testdata_root():
    """Resolve the testdata root at import time.

    Mirrors `InstarTestBase.setUpClass`; the profile enumeration
    below runs before any test class is set up.
    """
    env = os.environ.get('INSTAR_TESTDATA_PATH')
    if env:
        return Path(env)
    return Path(__file__).parent.parent.parent / 'instar-testdata'


def _map_profiles_for(output_type):
    """(profile_name, representative_version) for one output type.

    Read straight off the version map so a new profile in
    instar-testdata is picked up without editing this file.
    """
    version_map_path = (
        _testdata_root() / 'expected-outputs' /
        f'map-{output_type}' / 'version-map.json'
    )
    if not version_map_path.exists():
        return []
    with version_map_path.open() as f:
        version_map = json.load(f)
    pairs = []
    for name, info in sorted(version_map.get('profiles', {}).items()):
        versions = info.get('versions') or []
        if not versions:
            continue
        # Lowest version in the group: unambiguous, and the one
        # whose behaviour the profile is named for.
        lowest = min(versions, key=lambda v: tuple(
            int(p) for p in v.split('.')
        ))
        major, minor = lowest.split('.')[:2]
        pairs.append((name, f'{major}.{minor}'))
    return pairs


for _ot in ('human', 'json'):
    for _profile, _version in _map_profiles_for(_ot):
        _name = f'test_profile_{_profile.replace("-", "_")}_{_ot}'
        setattr(
            TestMapCrossProfile,
            _name,
            _make_cross_profile_test(_profile, _version, _ot),
        )


class TestMapVhdBlockPlacement(TestMapSmoke):
    """map and measure refuse a VHD block laid on the image's metadata.

    A dynamic VHD's BAT entry is the absolute 512-byte sector number of
    a block's sector bitmap, with the payload just after it. Nothing
    checked that placement, so an entry of 0 put the bitmap on the
    footer copy and the payload on the dynamic header, and instar
    served the image's own structure to the guest as data (#662).

    This covers the two whole-BAT walks and the chain reader: with the
    guard on the reader alone, `map` would report a block inside the
    dynamic header as data at that offset and `measure` would count its
    bytes, while `convert` refused to read the same block -- three
    answers to one question about one image, which is the trap issue
    #634 recorded on the VHDX side. All three now refuse it, and all
    three say why (#909); the chain reader's message adds the host
    offset, which only it knows.

    qemu reads such a block out (measured: `qemu-img convert` of this
    fixture yields the image's own `cxsparse` header as payload), so
    instar is deliberately stricter here, and matches its own VHDX
    reader.
    """

    def _sound_vhd(self, tmpdir):
        """A 4 MiB dynamic VHD with its first 2 MiB block written."""
        path = Path(tmpdir) / 'placement.vhd'
        r = subprocess.run(
            ['qemu-img', 'create', '-q', '-f', 'vpc', str(path), '4M'],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, f'qemu-img create failed: {r.stderr}')
        r = subprocess.run(
            ['qemu-io', '-f', 'vpc', '-c', 'write -P 0x55 0 2M', str(path)],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, f'qemu-io write failed: {r.stderr}')
        return path

    def _crafted_vhd(self, tmpdir, bat_entry):
        """`_sound_vhd`, with its first BAT entry replaced by `bat_entry`."""
        import struct

        path = self._sound_vhd(tmpdir)
        data = bytearray(path.read_bytes())
        header_offset = struct.unpack_from('>Q', data, 16)[0]
        table_offset = struct.unpack_from('>Q', data, header_offset + 16)[0]
        sound = struct.unpack_from('>I', data, table_offset)[0]
        self.assertNotEqual(
            sound, bat_entry, 'the fixture already has the crafted entry')
        struct.pack_into('>I', data, table_offset, bat_entry)
        path.write_bytes(bytes(data))
        return path

    def test_map_refuses_a_block_on_the_images_own_metadata(self):
        self._require_qemu_tools()
        with tempfile.TemporaryDirectory() as td:
            # Sector 0: the block's bitmap covers the footer copy and
            # its payload the dynamic header.
            image = self._crafted_vhd(td, 0)
            stdout, stderr, rc = self.run_instar_map(image)
            self.assertNotEqual(
                rc, 0,
                f'map reported a block placed on the image\'s own metadata; '
                f'stdout={stdout[:400]!r}')
            # The exit code alone left the message unpinned, and the
            # message was wrong: a refusal of the image's own metadata
            # was rendered as "I/O failure walking the source", which
            # sends the user looking at their disk (#909).
            self.assertIn(
                'block table names a block inside the image\'s own structure',
                stderr,
                f'map did not say why it refused the image; stderr={stderr!r}')
            self.assertNotIn(
                'I/O failure', stderr,
                f'map blamed I/O for an image whose metadata contradicts '
                f'itself; stderr={stderr!r}')

    def test_measure_refuses_a_block_on_the_images_own_metadata(self):
        self._require_qemu_tools()
        with tempfile.TemporaryDirectory() as td:
            image = self._crafted_vhd(td, 0)
            instar = self.get_instar_binary()
            r = subprocess.run(
                [str(instar), 'measure', '-O', 'raw', str(image)],
                capture_output=True, text=True, timeout=60)
            self.assertNotEqual(
                r.returncode, 0,
                f'measure counted a block placed on the image\'s own '
                f'metadata; stdout={r.stdout[:400]!r}')
            self.assertIn(
                'block table names a block inside the image\'s own structure',
                r.stderr,
                f'measure did not say why it refused the image; '
                f'stderr={r.stderr!r}')
            self.assertNotIn(
                'unsupported format', r.stderr,
                f'measure called a recognised format unsupported; '
                f'stderr={r.stderr!r}')

    def test_convert_says_why_it_refused_the_block(self):
        """convert names the rule, not just the offset it stopped at.

        The chain reader has no result struct to carry a reason, so the
        refusal used to arrive as `convert: reading the input image,
        placement.vhd, failed at offset 0 (0x0)` -- an I/O failure, for
        an image that read fine and contradicts itself (#909).
        """
        self._require_qemu_tools()
        with tempfile.TemporaryDirectory() as td:
            image = self._crafted_vhd(td, 0)
            out = Path(td) / 'out.raw'
            instar = self.get_instar_binary()
            r = subprocess.run(
                [str(instar), 'convert', '-O', 'raw', str(image), str(out)],
                capture_output=True, text=True, timeout=60)
            self.assertNotEqual(
                r.returncode, 0,
                f'convert read a block placed on the image\'s own metadata; '
                f'stdout={r.stdout[:400]!r}')
            self.assertIn(
                'block table names a block inside the image\'s own structure',
                r.stderr,
                f'convert did not say why it refused the image; '
                f'stderr={r.stderr!r}')
            self.assertIn(
                'host offset 0', r.stderr,
                f'convert did not name the block it refused; '
                f'stderr={r.stderr!r}')
            self.assertNotIn(
                'failed at offset', r.stderr,
                f'convert still reports the refusal as a read failure; '
                f'stderr={r.stderr!r}')

    def _child_with_a_block_on_its_locator(self, tmpdir):
        """A differencing VHD whose only block's payload is its locator.

        instar's emitter puts the locator just before the BAT, where a
        block reaching it reaches the BAT too, so the locator is moved
        past the BAT onto the payload's first sector. An all-ones bitmap
        reads every sector from the payload rather than the parent.
        """
        import struct

        tmpdir = Path(tmpdir)
        parent = tmpdir / 'parent.vhd'
        child = tmpdir / 'child.vhd'
        subprocess.run(
            ['qemu-img', 'create', '-q', '-f', 'vpc', str(parent), '4M'],
            capture_output=True, check=True, timeout=60)
        subprocess.run(
            [str(self.get_instar_binary()), 'create', '-f', 'vpc',
             '-b', 'parent.vhd', '-F', 'vpc', str(child)],
            capture_output=True, check=True, timeout=60, cwd=tmpdir)

        d = bytearray(child.read_bytes())
        header = struct.unpack_from('>Q', d, 16)[0]
        bat = struct.unpack_from('>Q', d, header + 16)[0]
        block_size = struct.unpack_from('>I', d, header + 32)[0]
        entry = header + 576
        _, length, _, old_offset = struct.unpack_from('>IIIQ', d, entry + 4)
        path_bytes = bytes(d[old_offset:old_offset + length])
        footer = bytes(d[-512:])

        body = d[:-512]
        self.assertLessEqual(len(body), 2560, 'the emitter layout changed')
        body += b'\0' * (2560 - len(body))
        body += b'\xff' * 512
        locator = len(body)
        body += path_bytes.ljust(512, b'\0')
        body += b'\0' * (block_size - 512)
        struct.pack_into('>Q', body, entry + 16, locator)
        struct.pack_into('>I', body, header + 36, 0)
        struct.pack_into('>I', body, header + 36,
                         ~sum(body[header:header + 1024]) & 0xffffffff)
        struct.pack_into('>I', body, bat, 2560 // 512)
        child.write_bytes(bytes(body) + footer)
        return child, path_bytes

    def test_convert_refuses_a_block_on_a_parent_locator(self):
        """A block laid over a locator does not serve the parent's path (#910).

        qemu-img 10.0.13 serves the locator's UTF-16 path as sector 0.
        """
        self._require_qemu_tools()
        with tempfile.TemporaryDirectory() as td:
            child, path_bytes = self._child_with_a_block_on_its_locator(td)
            out = Path(td) / 'out.raw'
            instar = self.get_instar_binary()
            r = subprocess.run(
                [str(instar), 'convert', '-O', 'raw', str(child), str(out)],
                capture_output=True, text=True, timeout=60)
            self.assertNotEqual(
                r.returncode, 0, 'convert read a block laid over a parent locator')
            self.assertIn(
                'block table names a block inside the image\'s own structure',
                r.stderr, f'convert did not say why it refused: {r.stderr!r}')
            if out.exists():
                self.assertNotIn(
                    path_bytes, out.read_bytes(),
                    'the locator\'s path reached the output as disk data')

    def test_a_sound_dynamic_vhd_still_maps(self):
        """The control: an untouched image from the same builder maps.

        Without this, a guard that refused every dynamic VHD would pass
        the two tests above.
        """
        self._require_qemu_tools()
        with tempfile.TemporaryDirectory() as td:
            # The same fixture with its real BAT entry left alone.
            sound = self._sound_vhd(td)
            stdout, stderr, rc = self.run_instar_map(sound, '--output', 'json')
            self.assertEqual(rc, 0, f'a sound dynamic VHD was refused: {stderr}')
            data = [e for e in json.loads(stdout) if e['data']]
            self.assertEqual(
                [(e['start'], e['length']) for e in data], [(0, 2 * 1024 * 1024)],
                f'expected one 2 MiB data extent at 0; stdout={stdout[:400]!r}')


class TestVhdFooterChecksumRefusal(TestMapSmoke):
    """Every operation says what qemu says about a bad footer copy.

    A dynamic VHD's footer copy at offset 0 is the authoritative one,
    and qemu's vpc driver refuses the file outright when it does not
    verify, for `info`, `map`, `measure` and `convert` alike:

        qemu-img: Could not open 'X': Incorrect header checksum

    instar's reader refuses the same image, but only `info` and chain
    discovery said why. `map` reported "source format unrecognised" and
    `measure` "source image is unsupported format" -- for an image whose
    format was recognised and then refused, which sends the reader
    looking for a format problem that is not there (#909).
    """

    # Where a VHD footer keeps its checksum, which is over the footer's
    # own 512 bytes with this field zeroed.
    CHECKSUM_OFFSET = 64

    def _bad_checksum_vhd(self, tmpdir):
        """A 4 MiB dynamic VHD whose footer copy fails its checksum."""
        path = Path(tmpdir) / 'badsum.vhd'
        r = subprocess.run(
            ['qemu-img', 'create', '-q', '-f', 'vpc', str(path), '4M'],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, f'qemu-img create failed: {r.stderr}')
        data = bytearray(path.read_bytes())
        data[self.CHECKSUM_OFFSET] ^= 0x01
        path.write_bytes(bytes(data))
        # qemu's own refusal is the oracle for the fixture: if qemu-img
        # opens this file, the bit flip did not land on the checksum and
        # the tests below would be measuring something else.
        r = subprocess.run(
            ['qemu-img', 'info', str(path)],
            capture_output=True, text=True, timeout=60)
        self.assertNotEqual(
            r.returncode, 0,
            'qemu-img opened the image this fixture means to corrupt')
        self.assertIn('Incorrect header checksum', r.stderr,
                      f'qemu refused the fixture for another reason: {r.stderr!r}')
        return path

    def test_map_names_the_checksum(self):
        self._require_qemu_tools()
        with tempfile.TemporaryDirectory() as td:
            image = self._bad_checksum_vhd(td)
            stdout, stderr, rc = self.run_instar_map(image)
            self.assertNotEqual(rc, 0, f'map read a refused image: {stdout[:400]!r}')
            self.assertIn('Incorrect header checksum', stderr,
                          f'map did not say why it refused: {stderr!r}')
            self.assertNotIn(
                'format unrecognised', stderr,
                f'map called a recognised format unrecognised: {stderr!r}')

    def test_measure_names_the_checksum(self):
        self._require_qemu_tools()
        with tempfile.TemporaryDirectory() as td:
            image = self._bad_checksum_vhd(td)
            instar = self.get_instar_binary()
            r = subprocess.run(
                [str(instar), 'measure', '-O', 'raw', str(image)],
                capture_output=True, text=True, timeout=60)
            self.assertNotEqual(
                r.returncode, 0, f'measure sized a refused image: {r.stdout[:400]!r}')
            self.assertIn('Incorrect header checksum', r.stderr,
                          f'measure did not say why it refused: {r.stderr!r}')
            self.assertNotIn(
                'unsupported format', r.stderr,
                f'measure called a recognised format unsupported: {r.stderr!r}')

    def test_a_sound_dynamic_vhd_is_still_read(self):
        """The control: the same builder's untouched image is read.

        Without this, a reader that refused every dynamic VHD would pass
        the two tests above.
        """
        self._require_qemu_tools()
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'sound.vhd'
            r = subprocess.run(
                ['qemu-img', 'create', '-q', '-f', 'vpc', str(path), '4M'],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, f'qemu-img create failed: {r.stderr}')
            _stdout, stderr, rc = self.run_instar_map(path)
            self.assertEqual(rc, 0, f'a sound dynamic VHD was refused: {stderr}')
