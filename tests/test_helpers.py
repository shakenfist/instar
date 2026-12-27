"""Unit tests for tests/helpers/ pure-Python utilities.

These tests don't touch the binary or testdata — they exercise
helper functions in isolation, mainly the info_json
normalisation that the info JSON comparisons rely on, and the pure
parts of the qemu-img create pins (grouping, the pin file's folded BAT
lists, the preallocation byte comparison, and the normalisers).
"""

import gc
import json
import os
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from helpers import comparators
from helpers import qemu_pins
from helpers.info_json import (
    FILENAME_PLACEHOLDER,
    FLAT_EXTENT_NAMES,
    assert_info_equivalent,
    normalise_info_json,
)
from helpers.scratch import ScratchFile
from helpers.testdata import testdata_root


class TestNormaliseInfoJsonStripsDivergence(unittest.TestCase):
    """`normalise_info_json` removes divergent fields per target."""

    def test_universal_actual_size_stripped(self):
        obj = {'format': 'qcow2', 'virtual-size': 1024, 'actual-size': 200704}
        norm = normalise_info_json(obj, 'qcow2')
        self.assertNotIn('actual-size', norm)
        self.assertEqual(norm['virtual-size'], 1024)

    def test_vmdk_cid_stripped(self):
        obj = {
            'format': 'vmdk',
            'virtual-size': 1024,
            'format-specific': {
                'type': 'vmdk',
                'data': {
                    'cid': 3735928559,
                    'parent-cid': 4294967295,
                    'create-type': 'monolithicSparse',
                },
            },
        }
        norm = normalise_info_json(obj, 'vmdk')
        data = norm['format-specific']['data']
        self.assertNotIn('cid', data)
        self.assertNotIn('parent-cid', data)
        self.assertEqual(data['create-type'], 'monolithicSparse')

    def test_vhdx_log_size_stripped(self):
        obj = {
            'format': 'vhdx',
            'format-specific': {'data': {'log-size': 1048576, 'block-size': 33554432}},
        }
        norm = normalise_info_json(obj, 'vhdx')
        self.assertNotIn('log-size', norm['format-specific']['data'])
        self.assertEqual(norm['format-specific']['data']['block-size'], 33554432)

    def test_qcow2_keeps_format_specific(self):
        obj = {
            'format': 'qcow2',
            'format-specific': {
                'data': {
                    'compat': '1.1',
                    'lazy-refcounts': False,
                    'refcount-bits': 16,
                    'extended-l2': False,
                },
            },
            'actual-size': 200704,
        }
        norm = normalise_info_json(obj, 'qcow2')
        self.assertEqual(norm['format-specific']['data']['compat'], '1.1')
        self.assertEqual(norm['format-specific']['data']['refcount-bits'], 16)
        self.assertNotIn('actual-size', norm)

    def test_cache_hint_fields_stripped(self):
        obj = {
            'format': 'qcow2',
            'format-specific': {
                'data': {
                    'compat': '1.1',
                    'refcount-block-cache-size': 1048576,
                    'l2-cache-size': 1048576,
                },
            },
        }
        norm = normalise_info_json(obj, 'qcow2')
        data = norm['format-specific']['data']
        self.assertNotIn('refcount-block-cache-size', data)
        self.assertNotIn('l2-cache-size', data)
        self.assertEqual(data['compat'], '1.1')

    def test_nested_actual_size_stripped(self):
        """children[*].info.actual-size also gets stripped."""
        obj = {
            'format': 'qcow2',
            'children': [
                {'name': 'file', 'info': {'format': 'file', 'actual-size': 4096}},
            ],
            'actual-size': 200704,
        }
        norm = normalise_info_json(obj, 'qcow2')
        self.assertNotIn('actual-size', norm)
        self.assertNotIn('actual-size', norm['children'][0]['info'])

    def test_nested_virtual_size_stripped_but_top_preserved(self):
        """children[*].info.virtual-size (physical file size) stripped;
        top-level virtual-size (format virtual size) preserved.
        """
        obj = {
            'format': 'qcow2',
            'virtual-size': 1048576,
            'children': [
                {'name': 'file', 'info': {'format': 'file',
                                          'virtual-size': 262144}},
            ],
        }
        norm = normalise_info_json(obj, 'qcow2')
        self.assertEqual(norm['virtual-size'], 1048576)
        self.assertNotIn('virtual-size', norm['children'][0]['info'])

    def test_tmp_path_substitution(self):
        obj = {
            'format': 'qcow2',
            'filename': '/tmp/abc/foo.qcow2',
            'children': [
                {'name': 'file', 'info': {'filename': '/tmp/abc/foo.qcow2'}},
            ],
        }
        norm = normalise_info_json(obj, 'qcow2', tmp_path='/tmp/abc/foo.qcow2')
        self.assertEqual(norm['filename'], FILENAME_PLACEHOLDER)
        self.assertEqual(norm['children'][0]['info']['filename'],
                         FILENAME_PLACEHOLDER)

    def test_flat_extent_sibling_substitution(self):
        """A file written beside tmp_path keeps what its stem adds."""
        obj = {
            'format': 'vmdk',
            'filename': '/tmp/abc/image.vmdk',
            'children': [
                {'name': 'extents.0',
                 'info': {'filename': '/tmp/abc/image-flat.vmdk'}},
                {'name': 'file', 'info': {'filename': '/tmp/abc/image.vmdk'}},
            ],
            'format-specific': {
                'type': 'vmdk',
                'data': {
                    'create-type': 'monolithicFlat',
                    'extents': [{'filename': '/tmp/abc/image-flat.vmdk'}],
                },
            },
        }
        norm = normalise_info_json(obj, 'vmdk', tmp_path='/tmp/abc/image.vmdk')
        self.assertEqual(norm['filename'], FILENAME_PLACEHOLDER)
        self.assertEqual(norm['children'][0]['info']['filename'],
                         FILENAME_PLACEHOLDER + '-flat')
        self.assertEqual(norm['children'][1]['info']['filename'],
                         FILENAME_PLACEHOLDER)
        self.assertEqual(
            norm['format-specific']['data']['extents'][0]['filename'],
            FILENAME_PLACEHOLDER + '-flat')

    def test_unrelated_sibling_not_substituted(self):
        """A neighbour whose name does not extend the stem is left alone."""
        obj = {
            'format': 'qcow2',
            'filename': '/tmp/abc/overlay.qcow2',
            'backing-filename': '/tmp/abc/base.qcow2',
            'children': [
                {'name': 'file', 'info': {'filename': '/tmp/abc/base.qcow2'}},
            ],
        }
        norm = normalise_info_json(obj, 'qcow2',
                                   tmp_path='/tmp/abc/overlay.qcow2')
        self.assertEqual(norm['filename'], FILENAME_PLACEHOLDER)
        self.assertEqual(norm['children'][0]['info']['filename'],
                         '/tmp/abc/base.qcow2')

    def test_every_flat_extent_name_is_recognised(self):
        """Each shape in the writer's extent-naming table normalises.

        FLAT_EXTENT_NAMES is what qemu-img and instar name the extent
        for a given output name, including the suffixless and dotfile
        shapes where `PurePath.stem` and `.suffix` do not describe the
        split qemu-img made. A name missing here would leave an
        absolute path in the comparison.
        """
        for primary, extent in FLAT_EXTENT_NAMES:
            obj = {
                'format': 'vmdk',
                'filename': f'/tmp/abc/{primary}',
                'children': [{'name': 'extents.0',
                              'info': {'filename': f'/tmp/abc/{extent}'}}],
            }
            norm = normalise_info_json(obj, 'vmdk',
                                       tmp_path=f'/tmp/abc/{primary}')
            self.assertEqual(norm['filename'], FILENAME_PLACEHOLDER)
            self.assertEqual(
                norm['children'][0]['info']['filename'],
                FILENAME_PLACEHOLDER + '-flat',
                f'extent {extent} of {primary} was not recognised')

    def test_split_extent_names_are_recognised(self):
        """A twoGbMaxExtent image's numbered extents normalise, and near-misses do not.

        The number is the extent's own, so the rule is a pattern and not a
        table: the padding is a floor, which `-s1000` is what breaks a rule
        that reads it as a width. The rejected names are the shapes a
        pattern that reached too far would swallow -- a one-letter kind no
        writer uses, a number too short to be padded, and the unnumbered
        stem itself.
        """
        recognised = (
            ('image.vmdk', 'image-s001.vmdk', '-s001'),
            ('image.vmdk', 'image-s042.vmdk', '-s042'),
            ('image.vmdk', 'image-s1000.vmdk', '-s1000'),
            ('image.vmdk', 'image-f001.vmdk', '-f001'),
            ('image.vmdk', 'image-f011.vmdk', '-f011'),
            ('out', 'out-s001', '-s001'),
            ('.hid', '-s001.hid', '-s001'),
        )
        for primary, extent, token in recognised:
            obj = {'format': 'vmdk', 'filename': f'/tmp/abc/{primary}',
                   'format-specific': {'type': 'vmdk',
                                       'data': {'extents': [{'filename': f'/tmp/abc/{extent}'}]}}}
            norm = normalise_info_json(obj, 'vmdk', tmp_path=f'/tmp/abc/{primary}')
            self.assertEqual(FILENAME_PLACEHOLDER + token,
                             norm['format-specific']['data']['extents'][0]['filename'],
                             f'extent {extent} of {primary} was not recognised')

        for neighbour in ('/tmp/abc/image-x001.vmdk', '/tmp/abc/image-s01.vmdk',
                          '/tmp/abc/image-s.vmdk', '/tmp/abc/image-s001x.vmdk'):
            obj = {'format': 'vmdk', 'filename': '/tmp/abc/image.vmdk',
                   'children': [{'name': 'file', 'info': {'filename': neighbour}}]}
            norm = normalise_info_json(obj, 'vmdk', tmp_path='/tmp/abc/image.vmdk')
            self.assertEqual(neighbour, norm['children'][0]['info']['filename'],
                             f'{neighbour} should not have been substituted')

    def test_sibling_substitution_boundaries(self):
        """Only a known writer-added suffix in the same directory matches.

        These are the three conditions the sibling rule is made of, each
        broken in turn. Normalising any of them would hide a real path
        difference instead of comparing it; leaving the absolute path in
        makes the comparison fail visibly.
        """
        tmp_path = '/tmp/abc/image.vmdk'
        neighbours = (
            # Stem merely starts with the primary's: not a writer suffix.
            '/tmp/abc/image2.vmdk',
            # Dash-prefixed, but not a suffix either repository knows.
            '/tmp/abc/image-backing.vmdk',
            # Same stem, different suffix: a different image entirely.
            '/tmp/abc/image.qcow2',
            # Known suffix, but in another directory.
            '/tmp/other/image-flat.vmdk',
        )
        for neighbour in neighbours:
            obj = {
                'format': 'vmdk',
                'filename': tmp_path,
                'children': [{'name': 'file',
                              'info': {'filename': neighbour}}],
            }
            norm = normalise_info_json(obj, 'vmdk', tmp_path=tmp_path)
            self.assertEqual(norm['filename'], FILENAME_PLACEHOLDER)
            self.assertEqual(
                norm['children'][0]['info']['filename'], neighbour,
                f'{neighbour} should not have been substituted')

    def test_input_unchanged(self):
        """normalise_info_json must not mutate its input."""
        obj = {'format': 'qcow2', 'actual-size': 1234}
        normalise_info_json(obj, 'qcow2')
        self.assertEqual(obj['actual-size'], 1234)


class TestAssertInfoEquivalent(unittest.TestCase):
    """`assert_info_equivalent` passes on whitelist-only differences."""

    def test_pass_when_only_divergent_fields_differ(self):
        actual = json.dumps({
            'format': 'vmdk',
            'virtual-size': 1024,
            'actual-size': 999,
            'format-specific': {
                'data': {'cid': 11111111, 'create-type': 'monolithicSparse'},
            },
        })
        expected = json.dumps({
            'format': 'vmdk',
            'virtual-size': 1024,
            'actual-size': 200704,
            'format-specific': {
                'data': {'cid': 22222222, 'create-type': 'monolithicSparse'},
            },
        })
        assert_info_equivalent(self, actual, expected, 'vmdk')

    def test_fail_when_non_whitelist_field_differs(self):
        actual = json.dumps({'format': 'qcow2', 'virtual-size': 1024})
        expected = json.dumps({'format': 'qcow2', 'virtual-size': 2048})
        with self.assertRaises(AssertionError):
            assert_info_equivalent(self, actual, expected, 'qcow2')


def _run(first_index, count, kind, state, first_offset, stride):
    return [first_index, count, kind, state, first_offset, stride]


def _interleaved_bat(groups, chunk, state, data_start, block):
    """A summarise()-style BAT: `groups` payload runs of `chunk` entries, each followed by a bitmap slot."""
    runs = []
    index = 0
    for g in range(groups):
        offset = data_start + g * chunk * block if state == 6 else 0
        runs.append(_run(index, chunk, 'payload', state, offset, block if state == 6 else 0))
        runs.append(_run(index + chunk, 1, 'sector_bitmap', 0, 0, 0))
        index += chunk + 1
    runs.append(_run(index, 5, 'payload', state, 0, 0))
    runs.append(_run(index + 5, 100, 'padding', 0, 0, 0))
    return runs


def _pin(results_by_version):
    """A pin as load_pin returns it, built from `{version: {case: result}}`."""
    encoded = qemu_pins.encode_pin(list(results_by_version), qemu_pins.group_results(results_by_version))
    return qemu_pins.decode_pin(json.loads(qemu_pins.dump_pin(encoded)))


class TestQemuPinCases(unittest.TestCase):
    """The case table is well formed."""

    def test_names_unique_and_kinds_known(self):
        names = [case['name'] for case in qemu_pins.CASES]
        self.assertEqual(len(names), len(set(names)))
        for case in qemu_pins.CASES:
            self.assertIn(case['kind'], qemu_pins.RUNNERS, case['name'])

    def test_base_placeholder_only_with_base(self):
        for case in qemu_pins.CASES:
            uses = '{base}' in case.get('args', [])
            self.assertEqual(uses, bool(case.get('base')), case['name'])


class TestQemuPinVersions(unittest.TestCase):
    """Versions sort numerically, not as strings."""

    def test_version_key_numeric(self):
        versions = ['8.2.10', '10.0.0', '8.2.9', '6.0.0']
        self.assertEqual(sorted(versions, key=qemu_pins.version_key), ['6.0.0', '8.2.9', '8.2.10', '10.0.0'])

    def test_newest_pinned_at_or_below(self):
        pin = _pin({'6.0.0': {}, '8.2.9': {}, '8.2.10': {}, '10.2.0': {}})
        self.assertEqual(qemu_pins.newest_pinned_at_or_below('10.0.13', pin), '8.2.10')
        self.assertEqual(qemu_pins.newest_pinned_at_or_below('10.2.0', pin), '10.2.0')
        self.assertIsNone(qemu_pins.newest_pinned_at_or_below('5.2.0', pin))

    def test_qemu_img_version_drops_distro_suffix(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / 'qemu-img'
            fake.write_text('#!/bin/sh\necho "qemu-img version 10.0.13 (Debian 1:10.0.13+ds-0+deb13u1)"\n')
            fake.chmod(0o755)
            self.assertEqual(qemu_pins.qemu_img_version(fake), '10.0.13')


class TestQemuPinGrouping(unittest.TestCase):
    """Versions with identical results share a group; `expected` refuses a boundary."""

    def setUp(self):
        same = {'rc': 0, 'stderr': ''}
        self.pin = _pin({
            '10.2.0': {'stable': same, 'moved': {'rc': 1, 'stderr': 'b'}},
            '6.0.0': {'stable': same, 'moved': {'rc': 1, 'stderr': 'a'}},
            '6.2.0': {'stable': same, 'moved': {'rc': 1, 'stderr': 'b'}},
        })

    def test_groups(self):
        self.assertEqual(self.pin['versions'], ['6.0.0', '6.2.0', '10.2.0'])
        self.assertEqual([g['versions'] for g in self.pin['cases']['stable']], [['6.0.0', '6.2.0', '10.2.0']])
        self.assertEqual([g['versions'] for g in self.pin['cases']['moved']], [['6.0.0'], ['6.2.0', '10.2.0']])

    def test_expected_single_group(self):
        self.assertEqual(qemu_pins.expected('stable', pin=self.pin), {'rc': 0, 'stderr': ''})

    def test_expected_raises_on_boundary(self):
        pattern = r'moved has 2 results .*6\.0\.0 to 6\.0\.0; 6\.2\.0 to 10\.2\.0'
        with self.assertRaisesRegex(qemu_pins.PinError, pattern):
            qemu_pins.expected('moved', pin=self.pin)

    def test_expected_by_version(self):
        self.assertEqual(qemu_pins.expected('moved', '6.2.0', pin=self.pin)['stderr'], 'b')
        self.assertEqual(qemu_pins.expected('moved', '6.0.0', pin=self.pin)['stderr'], 'a')

    def test_expected_unknown(self):
        with self.assertRaises(qemu_pins.PinError):
            qemu_pins.expected('moved', '7.0.0', pin=self.pin)
        with self.assertRaises(qemu_pins.PinError):
            qemu_pins.expected('absent', pin=self.pin)

    def test_expected_returns_a_copy(self):
        qemu_pins.expected('stable', pin=self.pin)['rc'] = 99
        self.assertEqual(qemu_pins.expected('stable', pin=self.pin)['rc'], 0)

    def test_load_pin_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'pin.json'
            bat = _interleaved_bat(50, 128, 2, 0, 0)
            results = {'6.0.0': {'c': {'rc': 0, 'summary': {'file_length': 1, 'bat': bat}}}}
            encoded = qemu_pins.encode_pin(['6.0.0'], qemu_pins.group_results(results))
            path.write_text(qemu_pins.dump_pin(encoded))
            loaded = qemu_pins.load_pin(path)
            self.assertEqual(loaded['cases']['c'][0]['result']['summary']['bat'], bat)
            self.assertLess(len(json.loads(path.read_text())['cases']['c'][0]['result']['summary']['bat']), 5)


class TestQemuPinBatFolding(unittest.TestCase):
    """`compact_bat` folds periodic runs and `expand_bat` restores them exactly."""

    def test_zero_state_interleave(self):
        runs = _interleaved_bat(1000, 64, 2, 0, 0)
        folded = qemu_pins.compact_bat(runs)
        self.assertEqual(len(folded), 3)
        self.assertEqual(folded[0]['repeat'], 1000)
        self.assertEqual(folded[0]['index_step'], 65)
        self.assertEqual(qemu_pins.expand_bat(folded), runs)

    def test_fully_present_offsets_advance_per_run(self):
        runs = _interleaved_bat(31, 4096, 6, 8 << 20, 1 << 20)
        folded = qemu_pins.compact_bat(runs)
        self.assertEqual(folded[0]['offset_steps'], [4096 << 20, 0])
        self.assertEqual(qemu_pins.expand_bat(folded), runs)

    def test_short_lists_unchanged(self):
        runs = [_run(0, 8, 'payload', 2, 0, 0), _run(8, 131064, 'padding', 0, 0, 0)]
        self.assertEqual(qemu_pins.compact_bat(runs), runs)
        irregular = [_run(0, 1, 'payload', 2, 0, 0), _run(1, 1, 'payload', 6, 75497472, 0),
                     _run(2, 1, 'payload', 2, 0, 0), _run(3, 1, 'payload', 6, 83886080, 0),
                     _run(4, 2, 'payload', 2, 0, 0), _run(6, 1, 'payload', 6, 92274688, 0)]
        self.assertEqual(qemu_pins.expand_bat(qemu_pins.compact_bat(irregular)), irregular)


class TestQemuPinNormalisers(unittest.TestCase):
    """What a result keeps of stderr and of a VMDK descriptor."""

    def test_stderr_directory_replaced(self):
        self.assertEqual(
            qemu_pins.normalise_stderr('qemu-img: /tmp/x/case-abc/image.vhdx: Image size too large\n',
                                       Path('/tmp/x/case-abc')),
            'qemu-img: $DIR/image.vhdx: Image size too large\n')

    def test_descriptor(self):
        text = ('version=1\nCID=8432577\nparentCID=ffffffff\n'
                'RW 131072 FLAT "image-flat.vmdk" 0\nRW 131072 SPARSE "image.vmdk"\n')
        self.assertEqual(qemu_pins.normalise_descriptor(text),
                         'version=1\nCID=$CID\nparentCID=ffffffff\n'
                         'RW 131072 FLAT "$EXTENT1" 0\nRW 131072 SPARSE "$EXTENT2"\n')

    def test_descriptor_numbers_non_rw_extents_too(self):
        # The same access modes helpers.vmdk_structure parses. A line left
        # unnumbered here would keep its literal filename while still being
        # counted in extent_names, so the two would disagree on which
        # extent sits at which index.
        text = ('createType="twoGbMaxExtentFlat"\n'
                'RW 4194304 FLAT "image-f001.vmdk" 0\n'
                'RDONLY 2048 FLAT "image-f002.vmdk" 0\n'
                'NOACCESS 4096 FLAT "image-f003.vmdk" 0\n')
        self.assertEqual(qemu_pins.normalise_descriptor(text),
                         'createType="twoGbMaxExtentFlat"\n'
                         'RW 4194304 FLAT "$EXTENT1" 0\n'
                         'RDONLY 2048 FLAT "$EXTENT2" 0\n'
                         'NOACCESS 4096 FLAT "$EXTENT3" 0\n')

    def test_an_extent_without_a_filename_still_takes_a_number(self):
        # descriptor_extents returns an entry for a ZERO extent, so the
        # numbering here has to count it. Skipping it would put $EXTENT2 on
        # the third extent while extent_names[1] held the second.
        text = ('createType="twoGbMaxExtentSparse"\n'
                'RW 2048 SPARSE "image-s001.vmdk"\n'
                'RW 4096 ZERO\n'
                'RW 2048 SPARSE "image-s002.vmdk"\n')
        self.assertEqual(qemu_pins.normalise_descriptor(text),
                         'createType="twoGbMaxExtentSparse"\n'
                         'RW 2048 SPARSE "$EXTENT1"\n'
                         'RW 4096 ZERO\n'
                         'RW 2048 SPARSE "$EXTENT3"\n')

    def test_descriptor_numbers_every_extent(self):
        text = ('version=1\nCID=8432577\nparentCID=ffffffff\ncreateType="twoGbMaxExtentSparse"\n\n'
                '# Extent description\n'
                'RW 4194304 SPARSE "image-s001.vmdk"\n'
                'RW 4194304 SPARSE "image-s002.vmdk"\n'
                'RW 2097152 SPARSE "image-s003.vmdk"\n')
        self.assertEqual(qemu_pins.normalise_descriptor(text),
                         'version=1\nCID=$CID\nparentCID=ffffffff\ncreateType="twoGbMaxExtentSparse"\n\n'
                         '# Extent description\n'
                         'RW 4194304 SPARSE "$EXTENT1"\n'
                         'RW 4194304 SPARSE "$EXTENT2"\n'
                         'RW 2097152 SPARSE "$EXTENT3"\n')


class TestQemuPinExtentHelpers(unittest.TestCase):
    """The extent name and length helpers, without a qemu-img anywhere."""

    def setUp(self):
        self.workdir = Path(tempfile.mkdtemp(prefix='instar-extent-helpers-'))
        self.addCleanup(shutil.rmtree, self.workdir, ignore_errors=True)

    def test_a_name_built_from_the_stem_is_placeheld(self):
        self.assertEqual(f'{qemu_pins.STEM_PLACEHOLDER}-s001.vmdk',
                         qemu_pins._extent_name(f'{qemu_pins.IMAGE_STEM}-s001.vmdk'))

    def test_a_name_not_built_from_the_stem_is_kept(self):
        # What a descriptor pointing somewhere else looks like; recording it
        # verbatim is what makes that visible in the pin.
        self.assertEqual('elsewhere.vmdk', qemu_pins._extent_name('elsewhere.vmdk'))

    def test_a_present_extent_reports_its_length(self):
        (self.workdir / 'image-s001.vmdk').write_bytes(b'\0' * 2048)

        self.assertEqual(2048, qemu_pins._extent_length(self.workdir, 'image-s001.vmdk'))

    def test_an_extent_that_was_never_created_is_none(self):
        self.assertIsNone(qemu_pins._extent_length(self.workdir, 'image-s001.vmdk'))

    def test_a_name_leaving_the_directory_is_refused_not_missing(self):
        # Both the directory the name escapes from and the file it reaches
        # live under this test's own scratch directory, so nothing here
        # shares a path with another test or another run.
        inner = self.workdir / 'descriptor'
        inner.mkdir()
        outside = self.workdir / 'outside.raw'
        outside.write_bytes(b'\0' * 512)

        for name in ('/etc/hostname', f'../{outside.name}'):
            with self.subTest(name=name):
                self.assertEqual(qemu_pins.REFUSED_EXTENT, qemu_pins._extent_length(inner, name))

    def test_no_filename_is_none(self):
        self.assertIsNone(qemu_pins._extent_length(self.workdir, None))


# A stand-in `qemu-img create` for a fixed VHD. It reads the preallocation
# mode from its own options: an off image's footer timestamp sits just below
# a 256-second boundary, alternating in its low byte from call to call so
# the off images are seen to differ there, and every other mode's sits just
# past the boundary. So the mode images differ from the off images in the
# timestamp's next byte up, on the first measurement and on the retry in
# `_run_prealloc`, as in #939's merge-queue occurrence, however many off
# images or modes the measurement makes. Each call gets a fresh UUID and
# checksum.
_FAKE_VPC_QEMU_IMG = '''#!$PYTHON -I
import os, struct, sys
counter = os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), 'calls')
calls = int(open(counter).read()) if os.path.exists(counter) else 0
open(counter, 'w').write(str(calls + 1))
options = sys.argv[sys.argv.index('-o') + 1].split(',')
footer = bytearray(512)
footer[0:8] = b'conectix'
timestamp = (0x12345FE + calls % 2) if 'preallocation=off' in options else 0x1234601
struct.pack_into('>I', footer, 24, timestamp)
struct.pack_into('>Q', footer, 48, 64 * 1024 * 1024)
struct.pack_into('>I', footer, 60, 2)
footer[68:84] = os.urandom(16)
struct.pack_into('>I', footer, 64, (~sum(footer)) & 0xFFFFFFFF)
with open(sys.argv[-2], 'wb') as f:
    f.write(bytes(64 * 1024) + bytes(footer))
'''


class TestQemuPinVolatileMask(unittest.TestCase):
    """The preallocation comparison ignores volatile bytes and nothing else."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, name, data):
        path = self.dir / name
        path.write_bytes(data)
        return path

    def _offs(self):
        # 200 KiB so the comparison spans several chunks; bytes 10-13 and
        # 140000 vary between runs, as a timestamp and a GUID byte would.
        paths = []
        for i in range(4):
            data = bytearray(b'\x11' * (200 * 1024))
            data[10:14] = struct.pack('<I', 1000 + i)
            data[140000] = i
            paths.append(self._write(f'off{i}', bytes(data)))
        return paths

    def test_mask_is_the_varying_bytes(self):
        mask = qemu_pins.volatile_mask(self._offs())
        self.assertEqual(mask, {10, 140000})

    def test_same_outside_mask(self):
        offs = self._offs()
        mask = qemu_pins.volatile_mask(offs)
        mode = bytearray(offs[0].read_bytes())
        mode[10] = 0xFF
        mode[140000] = 0xFF
        self.assertTrue(qemu_pins.same_content(offs[0], self._write('mode', bytes(mode)), mask))

    def test_unmasked_difference(self):
        offs = self._offs()
        mask = qemu_pins.volatile_mask(offs)
        mode = bytearray(offs[0].read_bytes())
        mode[150000] = 0
        self.assertFalse(qemu_pins.same_content(offs[0], self._write('mode', bytes(mode)), mask))

    def test_length_difference(self):
        offs = self._offs()
        mask = qemu_pins.volatile_mask(offs)
        self.assertFalse(qemu_pins.same_content(offs[0], self._write('mode', offs[0].read_bytes() + b'\0'), mask))

    def _vmdk(self, name, descriptor):
        header = b'KDMV' + struct.pack('<IIQQQQ', 1, 3, 131072, 128, 1, 20)
        data = bytearray(64 * 1024)
        data[:len(header)] = header
        data[512:512 + len(descriptor)] = descriptor
        return self._write(name, bytes(data))

    # A VHD footer as qemu writes one: the fields at +24 (timestamp), +60
    # (disk type), +64 (checksum) and +68 (UUID) are the ones that matter here.
    def _vhd_footer(self, disk_type, timestamp, uuid_byte=0, current_size=64 * 1024 * 1024):
        footer = bytearray(512)
        footer[0:8] = b'conectix'
        struct.pack_into('>I', footer, 24, timestamp)
        struct.pack_into('>Q', footer, 48, current_size)
        struct.pack_into('>I', footer, 60, disk_type)
        footer[68:84] = bytes([uuid_byte]) * 16
        struct.pack_into('>I', footer, 64, (~sum(footer)) & 0xFFFFFFFF)
        return bytes(footer)

    def _vhd(self, name, disk_type, timestamp, **kwargs):
        footer = self._vhd_footer(disk_type, timestamp, **kwargs)
        if disk_type == 3:
            # Footer copy, a dynamic header and BAT stand-in, then the footer.
            return self._write(name, footer + b'\x22' * 1536 + footer)
        return self._write(name, bytes(4096) + footer)

    def test_vhd_footer_fields_are_known_volatile(self):
        fields = set(range(24, 28)) | set(range(64, 68)) | set(range(68, 84))
        dynamic = self._vhd('dynamic', 3, 1000)
        self.assertEqual(qemu_pins.known_volatile(dynamic), fields | {2048 + i for i in fields})
        fixed = self._vhd('fixed', 2, 1000)
        self.assertEqual(qemu_pins.known_volatile(fixed), {4096 + i for i in fields})

    def test_fixed_vhd_leading_data_is_not_a_footer(self):
        # A fixed image whose first sector happens to hold the cookie is guest
        # data, not a footer copy; the disk type says so.
        data = bytearray(self._vhd('fixed', 2, 1000).read_bytes())
        data[0:8] = b'conectix'
        fields = set(range(24, 28)) | set(range(64, 68)) | set(range(68, 84))
        self.assertEqual(qemu_pins.known_volatile(self._write('fixed', bytes(data))), {4096 + i for i in fields})

    def test_not_a_vhd_has_no_known_volatile_bytes(self):
        self.assertEqual(qemu_pins.known_volatile(self._offs()[0]), set())
        self.assertEqual(qemu_pins.known_volatile(self._write('tiny', b'conectix')), set())

    def test_vhd_timestamp_wrap_is_not_a_difference(self):
        # #939: the off images are made within a second or two, so only the
        # timestamp's low byte (and the checksum's) is seen to move. A mode
        # image made after a 256-second boundary differs in the next byte up.
        for disk_type in (2, 3):
            with self.subTest(disk_type=disk_type):
                offs = [self._vhd(f'off{i}', disk_type, 0x12345F0 + min(i, 1), uuid_byte=i) for i in range(4)]
                observed = qemu_pins.volatile_mask(offs)
                mode = self._vhd('mode', disk_type, 0x1234601, uuid_byte=9)
                self.assertFalse(qemu_pins.same_content(offs[0], mode, observed),
                                 'the observed mask alone should miss the wrap, or this test proves nothing')
                # What `_prealloc_measure` computes: the reference's offsets
                # alone, since a footer is where it is in both files.
                self.assertTrue(qemu_pins.same_content(offs[0], mode, observed | qemu_pins.known_volatile(offs[0])))
                mask = observed | qemu_pins.known_volatile(offs[0]) | qemu_pins.known_volatile(mode)
                self.assertTrue(qemu_pins.same_content(offs[0], mode, mask))

    def test_vhd_other_footer_fields_are_still_compared(self):
        for disk_type in (2, 3):
            with self.subTest(disk_type=disk_type):
                off = self._vhd('off', disk_type, 1000)
                mode = self._vhd('mode', disk_type, 1000, current_size=32 * 1024 * 1024)
                mask = qemu_pins.known_volatile(off) | qemu_pins.known_volatile(mode)
                self.assertFalse(qemu_pins.same_content(off, mode, mask))

    def test_prealloc_measure_survives_a_timestamp_wrap(self):
        # The whole preallocation measurement, against a stand-in qemu-img
        # that writes a fixed VHD whose clock crosses a 256-second boundary
        # between the four off images and the mode images, as in #939.
        def measure(name):
            fakedir = self.dir / name
            fakedir.mkdir()
            fake = fakedir / 'qemu-img'
            fake.write_text(_FAKE_VPC_QEMU_IMG.replace('$PYTHON', sys.executable))
            fake.chmod(0o755)
            workdir = fakedir / 'work'
            workdir.mkdir()
            return qemu_pins.run_case(fake, 'prealloc-vpc-fixed', workdir)

        # Without the format's mask the stand-in must reproduce #939, or the
        # assertions below would pass without exercising `known_volatile`.
        with mock.patch.object(qemu_pins, 'known_volatile', return_value=set()):
            unmasked = measure('unmasked')
        self.assertIn(False, [entry['same_bytes_as_off'] for entry in unmasked['modes'].values()],
                      'the observed mask alone should miss the wrap, or this test proves nothing')

        for mode, entry in measure('masked')['modes'].items():
            with self.subTest(mode=mode):
                self.assertEqual(entry['rc'], 0, entry['stderr'])
                self.assertIs(entry['same_bytes_as_off'], True)

    def test_vmdk_descriptor_compared_as_text(self):
        a = self._vmdk('a', b'CID=45edb770\nparentCID=ffffffff\ncreateType="monolithicSparse"\n')
        b = self._vmdk('b', b'CID=8432577\nparentCID=ffffffff\ncreateType="monolithicSparse"\n')
        c = self._vmdk('c', b'CID=8432577\nparentCID=ffffffff\ncreateType="streamOptimized"\n')
        self.assertEqual(qemu_pins.text_regions(a), [(512, 20 * 512)])
        self.assertTrue(qemu_pins.same_content(a, b, set()))
        self.assertFalse(qemu_pins.same_content(a, c, set()))


class TestQemuPinResultDiff(unittest.TestCase):
    """`result_diff` names the field, the pinned value and the measured one."""

    def test_nested_field(self):
        pinned = {'modes': {'full': {'rc': 0, 'same_bytes_as_off': True}}}
        measured = {'modes': {'full': {'rc': 0, 'same_bytes_as_off': False}}}
        self.assertEqual(qemu_pins.result_diff(pinned, measured), ['modes.full.same_bytes_as_off: True != False'])

    def test_summary_uses_structural_diff(self):
        pinned = {'rc': 0, 'summary': {'file_length': 75497472, 'bat': [_run(0, 8, 'payload', 2, 0, 0)]}}
        measured = {'rc': 0, 'summary': {'file_length': 75497472, 'bat': [_run(0, 8, 'payload', 6, 8388608, 8388608)]}}
        self.assertEqual(qemu_pins.result_diff(pinned, measured), [
            'summary: bat run 0: 8 x payload ZERO from entry 0, offset 0 stride 0 != '
            '8 x payload FULLY_PRESENT from entry 0, offset 8388608 stride 8388608'])

    def test_equal(self):
        self.assertEqual(qemu_pins.result_diff({'rc': 1, 'stderr': 'x'}, {'rc': 1, 'stderr': 'x'}), [])


class TestDiskSizeSubstitution(unittest.TestCase):
    """The allocation oracle the output comparisons rest on.

    Three ways it could report the wrong answer without saying so were
    filed as #928, all in code added by #925 and none reachable by a
    fixture in the tree, which is why they landed green. The third --
    an unsupported-image test that passed on any failure -- went with
    the `instar_unsupported` flag it checked, in 6fa5ab2d. These hold
    the other two.
    """

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _file(self, name, size):
        path = os.path.join(self.tmp, name)
        with open(path, 'wb') as f:
            f.write(b'\xab' * size)
        return path

    # --- An extent that does not resolve must not be summed around ---

    def test_no_named_path_uses_the_fallback(self):
        # The ordinary single-file case, where the output names nothing
        # that exists and the caller's own figure is the answer.
        self.assertEqual(4096, comparators._sum_named_files([], 4096, 'x'))

    def test_every_named_path_missing_uses_the_fallback(self):
        self.assertEqual(4096, comparators._sum_named_files(
            ['/nonexistent/a.vmdk', '/nonexistent/b.vmdk'], 4096, 'x'
        ))

    def test_all_named_paths_are_summed(self):
        first = self._file('a.vmdk', 8192)
        second = self._file('b.vmdk', 16384)
        self.assertEqual(
            comparators.get_disk_size(first)
            + comparators.get_disk_size(second),
            comparators._sum_named_files([first, second], 4096, 'x'),
        )

    def test_a_partly_resolving_set_is_refused(self):
        # The defect: this used to drop the unresolved extent and sum
        # the rest, so the total was quietly short and the test failed
        # on a size difference that pointed at the allocation logic.
        present = self._file('a.vmdk', 8192)
        with self.assertRaises(AssertionError) as caught:
            comparators._sum_named_files(
                [present, '/nonexistent/b.vmdk'], 4096, 'human output'
            )
        message = str(caught.exception)
        self.assertIn('/nonexistent/b.vmdk', message)
        self.assertIn('human output', message)
        # Not a bare mismatch: the message has to say why summing the
        # rest is not an option, or the next reader will make it one.
        self.assertIn('short total', message)

    def test_zero_renders_with_its_unit_like_qemu(self):
        # The substitution rewrites every `disk size:` line with its own
        # rendering of the measured allocation, so the baseline's value
        # for that field is discarded and what has to agree is this
        # rendering against instar's. They disagreed at zero: qemu-img
        # and instar say `0 B`, and this said `0`, which is what hid
        # #941 -- the comparison passed whichever one instar emitted.
        #
        # No baseline fixture catches it. A zero only arises for a
        # sparse image, and a test image is sparse only where the
        # filesystem kept it that way: sparse-empty.raw measures
        # 104861696 allocated bytes on an ext4 checkout and 0 on a CI
        # runner after the resparsify step, so the branch is unreachable
        # on the machine most likely to be running this.
        self.assertEqual('0 B', comparators._format_human_size(0))
        # The neighbouring values, so a fix by special case is visible.
        self.assertEqual('512 B', comparators._format_human_size(512))
        self.assertEqual('1 KiB', comparators._format_human_size(1024))

    def test_duplicate_names_are_counted_once(self):
        # A single-file image is named as both the image and its '/file'
        # protocol child, and each VMDK extent as both a child and an
        # extents entry, so the sum has to deduplicate.
        path = self._file('a.vmdk', 8192)
        self.assertEqual(
            comparators.get_disk_size(path),
            comparators._sum_named_files([path, path], 4096, 'x'),
        )

    def test_json_output_refuses_a_partly_resolving_image(self):
        # End to end through the JSON substitution, so the all-or-
        # nothing rule is reached the way the comparison reaches it.
        present = self._file('a.vmdk', 8192)
        text = json.dumps({
            'filename': present,
            'actual-size': 0,
            'children': [
                {'filename': present},
                {'filename': '/nonexistent/b-f002.vmdk'},
            ],
        })
        with self.assertRaises(AssertionError):
            comparators.substitute_actual_size(text, 4096)

    # --- One image's structure must not carry into the next ---

    def _chain_text(self, first, second):
        return '\n'.join([
            f'image: {first}',
            'file format: vmdk',
            'virtual size: 1 MiB (1048576 bytes)',
            'disk size: 0 B',
            "Child node '/file':",
            f'    filename: {first}',
            '    file length: 1 MiB (1048576 bytes)',
            '    disk size: 0 B',
            f'image: {second}',
            'file format: vmdk',
            'virtual size: 1 MiB (1048576 bytes)',
            'disk size: 0 B',
            "Child node '/file':",
            f'    filename: {second}',
            '    file length: 1 MiB (1048576 bytes)',
            '    disk size: 0 B',
        ])

    def test_each_image_in_a_chain_reports_its_own_allocation(self):
        # The concatenated form `info --chain` prints. `in_child_node`
        # was never cleared, so every image after the first inherited
        # the previous one's child path, and the first image's
        # `disk size:` was the sum over the whole chain's files.
        first = self._file('a.vmdk', 8192)
        second = self._file('b.vmdk', 65536)
        first_size = comparators.get_disk_size(first)
        second_size = comparators.get_disk_size(second)
        self.assertNotEqual(first_size, second_size)

        out = comparators._substitute_human_disk_size(
            self._chain_text(first, second), 4096
        ).split('\n')

        want_first = comparators._format_human_size(first_size)
        want_second = comparators._format_human_size(second_size)
        # Lines 3 and 7 are the two images' own `disk size:` lines.
        self.assertEqual(f'disk size: {want_first}', out[3])
        self.assertEqual(f'disk size: {want_second}', out[11])
        # And each child node reports its own file, not its neighbour's.
        self.assertEqual(f'    disk size: {want_first}', out[7])
        self.assertEqual(f'    disk size: {want_second}', out[15])

    def test_a_chain_total_is_not_summed_across_images(self):
        first = self._file('a.vmdk', 8192)
        second = self._file('b.vmdk', 65536)
        combined = comparators._format_human_size(
            comparators.get_disk_size(first)
            + comparators.get_disk_size(second)
        )
        out = comparators._substitute_human_disk_size(
            self._chain_text(first, second), 4096
        )
        self.assertNotIn(combined, out)

    def test_a_single_image_is_unchanged_by_the_split(self):
        # The case every other format takes, which the sectioning must
        # not disturb: one image, one file, one total.
        path = self._file('a.vmdk', 8192)
        want = comparators._format_human_size(
            comparators.get_disk_size(path)
        )
        text = '\n'.join([
            f'image: {path}',
            'file format: vmdk',
            'disk size: 0 B',
            "Child node '/file':",
            f'    filename: {path}',
            '    disk size: 0 B',
        ])
        out = comparators._substitute_human_disk_size(text, 4096).split('\n')
        self.assertEqual(f'disk size: {want}', out[2])
        self.assertEqual(f'    disk size: {want}', out[5])

    def test_the_split_loses_no_line(self):
        lines = ['preamble', 'image: a', 'x', 'image: b', 'y', '']
        sections = comparators._split_image_sections(lines)
        self.assertEqual(
            lines, [line for section in sections for line in section]
        )
        # The leading group is its own, so the first image's section
        # starts at its own `image:` line.
        self.assertEqual(['preamble'], sections[0])


class TestScratchFile(unittest.TestCase):
    """`ScratchFile` cleans up like the stdlib's, but tolerates a vanished file.

    A failed convert removes an output it left empty (#849); on Python 3.10 and
    3.11 the stdlib's named temporary file raises from its exit when its file is
    gone (#959). These pass on every Python only if ScratchFile's cleanup does.
    """

    def test_removed_while_open_is_not_an_error(self):
        with ScratchFile(suffix='.raw') as out:
            os.unlink(out.name)

    def test_removed_then_closed_by_hand_is_not_an_error(self):
        out = ScratchFile(suffix='.raw')
        os.unlink(out.name)
        out.close()
        out.close()

    def test_removed_on_exit(self):
        with ScratchFile(suffix='.raw') as out:
            out.write(b'data')
            out.flush()
            self.assertEqual(Path(out.name).read_bytes(), b'data')
        self.assertFalse(Path(out.name).exists())

    def test_removed_on_close(self):
        out = ScratchFile(suffix='.qcow2')
        self.assertTrue(out.name.endswith('.qcow2'))
        self.assertTrue(Path(out.name).exists())
        out.close()
        self.assertFalse(Path(out.name).exists())

    def test_delete_false_keeps_the_file(self):
        with ScratchFile(suffix='.raw', delete=False) as out:
            pass
        try:
            self.assertTrue(Path(out.name).exists())
        finally:
            os.unlink(out.name)

    def test_delete_false_removed_is_not_an_error(self):
        out = ScratchFile(suffix='.raw', delete=False)
        os.unlink(out.name)
        out.close()

    def test_unclosed_is_removed_when_collected(self):
        def make():
            return ScratchFile(suffix='.raw').name

        name = make()
        gc.collect()
        self.assertFalse(Path(name).exists())

    def test_delete_flag_reports_the_wrappers_choice(self):
        with ScratchFile() as out:
            self.assertTrue(out.delete)
        with ScratchFile(delete=False) as out:
            self.assertFalse(out.delete)
        os.unlink(out.name)

    def test_delete_on_close_is_refused(self):
        with self.assertRaises(TypeError) as ctx:
            ScratchFile(delete_on_close=False)
        self.assertIn('delete_on_close', str(ctx.exception))

    def test_failed_construction_raises_its_own_error(self):
        # A half-built instance must not recurse in __getattr__.
        out = ScratchFile.__new__(ScratchFile)
        with self.assertRaises(AttributeError):
            out._file
        with self.assertRaises(AttributeError):
            out.read

    def test_arguments_pass_through(self):
        with tempfile.TemporaryDirectory() as d:
            with ScratchFile(mode='w+', prefix='scratch-', suffix='.txt', dir=d) as out:
                self.assertEqual(os.path.dirname(out.name), d)
                self.assertTrue(os.path.basename(out.name).startswith('scratch-'))
                self.assertTrue(out.name.endswith('.txt'))
                out.write('one\ntwo\n')
                out.flush()
                out.seek(0)
                self.assertEqual(list(out), ['one\n', 'two\n'])
                out.seek(0)
                self.assertEqual(out.read(), 'one\ntwo\n')

    def test_read_mode_handle_is_readable(self):
        # tests/test_bench.py opens one with mode='r' for strace to write.
        with ScratchFile(mode='r', suffix='.strace', delete=False) as out:
            Path(out.name).write_text('trace\n')
            self.assertEqual(out.read(), 'trace\n')
        os.unlink(out.name)


if __name__ == '__main__':
    unittest.main()


class TestTestdataRoot(unittest.TestCase):
    """`testdata_root` resolves the checkout the way every caller needs it."""

    def test_environment_override_wins(self):
        """`INSTAR_TESTDATA_PATH` is used verbatim, existing or not."""
        with mock.patch.dict(os.environ, {'INSTAR_TESTDATA_PATH': '/nowhere/td'}):
            self.assertEqual(Path('/nowhere/td'), testdata_root())

    def test_sibling_of_the_repository_without_an_override(self):
        """With no override the checkout is a sibling of the repository.

        `make test` sets no environment variable, so an env-only lookup
        would fail for the whole suite. The expected path is derived
        from this file rather than from the helper, so that a helper
        that walked the wrong number of parents would fail here.
        """
        repository = Path(__file__).parent.parent
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(repository.parent / 'instar-testdata', testdata_root())

    def test_require_raises_when_the_checkout_is_absent(self):
        """`require` turns a missing checkout into an error naming it."""
        with mock.patch.dict(os.environ, {'INSTAR_TESTDATA_PATH': '/nowhere/td'}):
            with self.assertRaises(RuntimeError) as caught:
                testdata_root(require=True)
        self.assertIn('/nowhere/td', str(caught.exception))
        self.assertIn('INSTAR_TESTDATA_PATH', str(caught.exception))

    def test_require_returns_the_root_when_it_is_present(self):
        """A present checkout is returned rather than raising."""
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {'INSTAR_TESTDATA_PATH': tmp}):
                self.assertEqual(Path(tmp), testdata_root(require=True))

    def test_absent_checkout_is_not_an_error_without_require(self):
        """Import-time callers get the path and decide for themselves.

        `test_info_safe` and `test_map` enumerate fixtures at import
        time and must not raise during collection, which is the reason
        `require` is not the default.
        """
        with mock.patch.dict(os.environ, {'INSTAR_TESTDATA_PATH': '/nowhere/td'}):
            self.assertFalse(testdata_root().exists())
