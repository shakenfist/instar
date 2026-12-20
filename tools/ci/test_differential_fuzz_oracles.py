#!/usr/bin/env python3
"""Unit tests for the differential fuzzer's oracle detection.

Runs with plain `python3 -m unittest` (stdlib only, no venv), like the
other `test_*.py` files next to it, in the `ci-tooling` job.

The libyal tools are the only independent reference for VHD, VHDX and
VMDK, and every consumer in the fuzzer guards on their presence, so a
missing one removes that format's cross-check and the run still reports
"N iterations, 0 divergences" (#590). These tests hold the guard that
stops that being silent in CI: with INSTAR_REQUIRE_LIBYAL set, a
missing tool raises; without it, the run degrades as before.

`shutil.which` is replaced rather than relying on what this host has
installed, so the tests give the same answer on a developer machine and
in the container. It is patched through `unittest.mock.patch` on
`shutil.which` itself: the fuzzer holds the stdlib module, not a
module-local alias, so assigning to `df.shutil.which` would replace
`shutil.which` for every other test in the same `unittest discover`
run. Patching it by name says so, and restores it on error as well as
on success.
"""

import io
import pathlib
import random
import shutil
import tempfile
import os
import types
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_DF_PATH = os.path.join(_HERE, '..', '..', 'scripts', 'differential-fuzz.py')


def _load(path, name):
    """Execute a hyphenated script as a module, compiling from source.

    Compiled from the text every time rather than imported, for the
    reason test_extract_fuzz_corpus.py gives: the bytecode cache can
    serve a same-size edit made within the same second, which is what a
    mutation check of this file looks like.
    """
    module = types.ModuleType(name)
    module.__file__ = path
    with open(path, encoding='utf-8') as f:
        source = f.read()
    exec(compile(source, path, 'exec'), module.__dict__)
    return module


df = _load(_DF_PATH, 'differential_fuzz')
# The detector warns about every missing tool, which is right in a run
# and only noise in a test.
df.logger.disabled = True

# Derived, not written out: a fourth tool added to the format map must
# appear in these tests without anyone remembering to add it here.
ALL_TOOLS = tuple(sorted(set(df.LIBYAL_TOOLS.values())))

# Written out, not derived from the fuzzer's own tables: the guard exists
# to fail when the picker stops drawing one of these, and a list read back
# out of the picker could not notice that.
SPLIT_VMDK_SUBFORMATS = ('twoGbMaxExtentFlat', 'twoGbMaxExtentSparse')
MIB = 1024 * 1024
# The pinned split create sizes the arm draws. 21 GiB is pinned too but is
# deliberately not drawn: it is eleven extent files per iteration. A new
# pinned size at or under the arm's cap is drawn without any change to the
# fuzzer, and is expected to fail SplitVmdkDrawTest until it is added here:
# that edit is the record that the wider draw was meant.
SPLIT_VMDK_DRAWN_SIZES = frozenset(
    {1 * MIB, 2048 * MIB, 2049 * MIB, 4096 * MIB, 5120 * MIB})
SPLIT_VMDK_UNDRAWN_SIZE = 21 * 1024 * MIB


class WhichStub:
    """Stand in for shutil.which over a fixed set of installed tools.

    Records what it was asked for, so a test can assert which tools the
    detector actually probed rather than only what it returned.
    """

    def __init__(self, installed):
        self.installed = set(installed)
        self.queried = []

    def __call__(self, name):
        self.queried.append(name)
        return f'/usr/bin/{name}' if name in self.installed else None


class DetectLibyalToolsTest(unittest.TestCase):

    def setUp(self):
        self.real_environ = dict(os.environ)
        self.addCleanup(self._restore_environ)
        self.stub = None

    def _restore_environ(self):
        os.environ.clear()
        os.environ.update(self.real_environ)

    def _detect(self, installed, **kwargs):
        self.stub = WhichStub(installed)
        with mock.patch('shutil.which', self.stub):
            return df.detect_libyal_tools(**kwargs)

    def test_all_present_returns_every_path(self):
        tools = self._detect(ALL_TOOLS, require=True)
        self.assertEqual(sorted(tools), sorted(ALL_TOOLS))
        self.assertEqual(tools['vhdiinfo'], '/usr/bin/vhdiinfo')

    def test_missing_tool_degrades_when_not_required(self):
        tools = self._detect(('vmdkinfo', 'qcowinfo'), require=False)
        self.assertEqual(sorted(tools), ['qcowinfo', 'vmdkinfo'])
        self.assertNotIn('vhdiinfo', tools)

    def test_missing_tool_raises_when_required(self):
        with self.assertRaises(df.MissingOracleError) as caught:
            self._detect(('vmdkinfo', 'qcowinfo'), require=True)
        message = str(caught.exception)
        # The message has to name the tool, the package that provides
        # it and the formats that lost their cross-check, because the
        # person reading it is looking at a red nightly and nothing
        # else says what broke.
        self.assertIn('vhdiinfo', message)
        self.assertIn('libvhdi-utils', message)
        self.assertIn('vpc', message)
        self.assertIn('vhdx', message)
        self.assertIn(df.REQUIRE_LIBYAL_ENV, message)

    def test_every_missing_tool_is_named(self):
        with self.assertRaises(df.MissingOracleError) as caught:
            self._detect((), require=True)
        message = str(caught.exception)
        for tool in ALL_TOOLS:
            self.assertIn(tool, message)
        for package in ('libvmdk-utils', 'libvhdi-utils', 'libqcow-utils'):
            self.assertIn(package, message)

    def test_environment_variable_makes_the_tools_mandatory(self):
        os.environ[df.REQUIRE_LIBYAL_ENV] = '1'
        with self.assertRaises(df.MissingOracleError):
            self._detect(('vmdkinfo', 'qcowinfo'))

    def test_unset_environment_variable_leaves_the_run_degrading(self):
        os.environ.pop(df.REQUIRE_LIBYAL_ENV, None)
        tools = self._detect(('vmdkinfo', 'qcowinfo'))
        self.assertNotIn('vhdiinfo', tools)

    def test_every_tool_in_the_format_map_has_a_package(self):
        # A new format arm that names a tool with no package entry
        # would raise KeyError while building the error message, in the
        # one code path that only runs when something is already wrong.
        for tool in set(df.LIBYAL_TOOLS.values()):
            self.assertIn(tool, df.LIBYAL_PACKAGES)

    def test_every_tool_in_the_format_map_is_probed(self):
        # The other half of that relationship, and the one with teeth: a
        # tool the detector never looks for is never reported missing,
        # so a format would lose its only independent cross-check and
        # the run would still print "0 divergences". Asserted on what
        # `which` was asked for, not on what came back, because an
        # unprobed tool and an installed one both leave no complaint.
        self._detect(ALL_TOOLS, require=True)
        for tool in set(df.LIBYAL_TOOLS.values()):
            self.assertIn(tool, self.stub.queried)


class TestStructuralOracleCounters(unittest.TestCase):
    """The counters the structural comparison keeps, and who reads them.

    `STRUCTURAL_OUTCOMES` was written, logged and put in the run summary
    with no reader, so a run whose every comparison ended
    `no_pin_for_geometry` -- the risk that code's own comment names --
    logged one INFO line and exited 0 with the oracle comparing nothing
    (#892). These tests hold the reader.
    """

    def setUp(self):
        super().setUp()
        self.addCleanup(df.reset_run_counters)
        df.reset_run_counters()

    def test_no_outcomes_is_not_a_problem(self):
        # A run that never reached the comparison, which a short run or
        # one that generated no vhdx target legitimately does not.
        self.assertEqual([], df.structural_oracle_problems({}))

    def test_a_run_that_compared_nothing_is_a_problem(self):
        problems = df.structural_oracle_problems(
            {'convert:no_pin_for_geometry': 40}
        )
        self.assertEqual(1, len(problems))
        self.assertIn('convert', problems[0])
        self.assertIn('none compared', problems[0])
        # The reasons are named, because "compared nothing" without them
        # does not say whether the pin stopped matching or the probe
        # stopped answering.
        self.assertIn('no_pin_for_geometry x40', problems[0])

    def test_one_comparison_is_enough(self):
        # The rule is zero, not a ratio: how many iterations land on a
        # pinned geometry depends on the seed, so any fraction would
        # need tuning and would eventually be tuned down.
        self.assertEqual([], df.structural_oracle_problems(
            {'convert:compared': 1, 'convert:no_pin_for_geometry': 999}
        ))

    def test_each_operation_is_judged_on_its_own(self):
        # The counters are keyed by operation, and the oracle being
        # wired to convert and not to create is the shape of #893. One
        # healthy operation must not vouch for another.
        problems = df.structural_oracle_problems({
            'convert:compared': 12,
            'create:no_pin_for_geometry': 8,
        })
        self.assertEqual(1, len(problems))
        self.assertIn('create', problems[0])
        self.assertNotIn('convert', problems[0])

    def test_the_counters_feed_the_reader(self):
        # End to end over the real counter writer, so a renamed outcome
        # string cannot leave the reader looking for a key nothing
        # writes. 'compared' is the one name the rule depends on.
        df._count_structural_outcome('convert', 'no_pin_for_geometry')
        self.assertEqual(
            1, len(df.structural_oracle_problems(df.STRUCTURAL_OUTCOMES))
        )
        df._count_structural_outcome('convert', 'compared')
        self.assertEqual(
            [], df.structural_oracle_problems(df.STRUCTURAL_OUTCOMES)
        )

    def test_requirement_follows_the_environment(self):
        os.environ.pop(df.REQUIRE_STRUCTURAL_ENV, None)
        self.addCleanup(os.environ.pop, df.REQUIRE_STRUCTURAL_ENV, None)
        self.assertFalse(df.structural_comparison_required())
        os.environ[df.REQUIRE_STRUCTURAL_ENV] = '1'
        self.assertTrue(df.structural_comparison_required())

    def test_an_explicit_requirement_overrides_the_environment(self):
        os.environ.pop(df.REQUIRE_STRUCTURAL_ENV, None)
        self.addCleanup(os.environ.pop, df.REQUIRE_STRUCTURAL_ENV, None)
        self.assertTrue(df.structural_comparison_required(require=True))
        os.environ[df.REQUIRE_STRUCTURAL_ENV] = '1'
        self.assertFalse(df.structural_comparison_required(require=False))

    def _report(self, problems, require, divergence_count=0):
        stream = io.StringIO()
        failed = df.report_structural_problems(
            problems, '/logs', divergence_count,
            require=require, stream=stream,
        )
        return failed, stream.getvalue()

    def test_a_degraded_oracle_fails_a_run_that_required_it(self):
        failed, output = self._report(['convert: none compared'], True)
        self.assertTrue(failed)
        self.assertIn('compared nothing', output)
        self.assertIn('convert: none compared', output)
        # The remedy, not just the complaint: the message has to say
        # what usually caused it or the next reader starts from nothing.
        self.assertIn('pin set that has stopped matching', output)

    def test_a_degraded_oracle_only_warns_where_it_is_not_required(self):
        failed, output = self._report(['convert: none compared'], False)
        self.assertFalse(failed)
        self.assertEqual('', output)

    def test_a_healthy_oracle_says_nothing(self):
        failed, output = self._report([], True)
        self.assertFalse(failed)
        self.assertEqual('', output)

    def test_divergences_are_named_alongside(self):
        # Both reasons, because this check runs before the divergence
        # report and would otherwise hide it.
        failed, output = self._report(
            ['convert: none compared'], True, divergence_count=3
        )
        self.assertTrue(failed)
        self.assertIn('3 divergence(s) were also found', output)


class CreateStructuralShapeTest(unittest.TestCase):
    """The create arm's decision about whether a pin can referee a draw.

    `op_create` compared exit codes and `qemu-img info` output only, so
    instar's *created* fixed VHDX had no qemu-backed structural oracle
    (#893). What it compares against is the pin, and the pin does not
    hold a case for every draw, so the picker says up front which draws
    are refereeable. These tests hold that decision, because getting it
    wrong in either direction is quiet: too permissive reports the
    wrong pin's BAT as a divergence on every iteration, too strict
    leaves the arm comparing nothing with the run still green.
    """

    def test_a_fixed_draw_with_block_state_zero_off_is_refereed(self):
        shape = df._create_vhdx_structural_shape('fixed', '16M', 'off', '64M')
        self.assertEqual(shape['subformat'], 'fixed')
        self.assertEqual(shape['block_size'], 16 * 1024 * 1024)
        self.assertEqual(shape['virtual_size'], 64 * 1024 * 1024)

    def test_a_fixed_draw_with_block_state_zero_on_is_not_refereed(self):
        # The pin keeps the fixed cases written with
        # block_state_zero=off, because that is the BAT layout instar's
        # writer copies. The `on` draw's every payload entry is
        # PAYLOAD_BLOCK_ZERO instead, so judging it against that pin
        # would report a BAT difference every time.
        self.assertIsNone(
            df._create_vhdx_structural_shape('fixed', '16M', 'on', '64M')
        )

    def test_an_unset_subformat_is_refereed_as_dynamic(self):
        shape = df._create_vhdx_structural_shape(None, None, None, '256M')
        self.assertEqual(shape['subformat'], 'dynamic')
        self.assertIsNone(shape['block_size'])

    def test_an_unset_block_size_is_left_for_the_image_to_answer(self):
        # None means "the tool's own default picked it", which the
        # comparator reads back out of the image rather than keying the
        # pin on a value nobody asked for.
        shape = df._create_vhdx_structural_shape('dynamic', None, None, '1G')
        self.assertIsNone(shape['block_size'])
        self.assertEqual(shape['virtual_size'], 1024 ** 3)

    def test_every_vhdx_draw_carries_a_shape_or_a_reason(self):
        # Over the whole draw space, not a sampled one: a vhdx create
        # either has a pinned case to judge it or is one of the draws
        # named above. A new option that silently removed the shape
        # from every draw would leave the arm comparing nothing.
        refereed = 0
        for subformat in (None, 'dynamic', 'fixed'):
            for bsz in (None, 'on', 'off'):
                shape = df._create_vhdx_structural_shape(
                    subformat, '16M', bsz, '64M'
                )
                if shape is None:
                    self.assertEqual(subformat, 'fixed')
                    self.assertNotEqual(bsz, 'off')
                    continue
                refereed += 1
        self.assertGreater(refereed, 0)

    def test_a_target_no_pin_describes_gets_no_structural_shape(self):
        # The picker returns four values for every target, and only two
        # arms fill the fourth: vhdx, for its pinned draws, and the split
        # vmdk subformats. Everything else -- qcow2, raw, and the vmdk
        # subformats that write one file -- must come back with no shape,
        # because a draw whose structure no pin describes that reached the
        # comparator would count a certain `no_pin_for_geometry` against
        # the arm. Named per target rather than "anything but vhdx", so a
        # target that starts carrying a shape it should not fails here.
        rng = random.Random(7)
        seen = set()
        shaped = set()
        for _ in range(2000):
            target, _size, options, shape = df._create_option_picker(rng)
            seen.add(target)
            if target in ('qcow2', 'raw'):
                self.assertIsNone(shape, target)
            elif target == 'vmdk':
                subformat = next(o.split('=', 1)[1] for o in options
                                 if o.startswith('subformat='))
                if subformat in SPLIT_VMDK_SUBFORMATS:
                    self.assertIsNotNone(shape, subformat)
                    shaped.add(subformat)
                else:
                    self.assertIsNone(shape, subformat)
            elif shape is not None:
                shaped.add(target)
        self.assertEqual(seen, {'qcow2', 'vmdk', 'vhdx', 'raw'})
        # The positive half: the targets that do carry a shape are drawn
        # with one, so the negative checks above are not vacuously true of
        # a picker that returned None everywhere.
        self.assertEqual(shaped, {'vhdx', *SPLIT_VMDK_SUBFORMATS})

    def test_the_picker_returns_the_shape_alongside_the_command(self):
        # The signature itself, because op_create unpacks four values
        # and a three-value return from a new arm is a TypeError in a
        # nightly rather than in a test.
        rng = random.Random(11)
        for _ in range(200):
            self.assertEqual(len(df._create_option_picker(rng)), 4)


class SplitVmdkDrawTest(unittest.TestCase):
    """The create arm's split VMDK draws, enumerated and sampled.

    An option the picker never draws is not coverage: the arm can be
    written, wired and green while a subformat it was built to referee
    is never produced. The picker takes its geometries from the pin, so
    two things can silently thin it out -- the pin stops matching and the
    table empties, or the draw stops reaching a subformat -- and neither
    makes a run fail by itself.
    """

    def _vmdk_draws(self, count=2000, seed=20261219):
        rng = random.Random(seed)
        draws = []
        for _ in range(count):
            target, size, options, shape = df._create_option_picker(rng)
            if target != 'vmdk':
                continue
            subformat = next(o.split('=', 1)[1] for o in options
                             if o.startswith('subformat='))
            draws.append((subformat, size, shape))
        return draws

    def test_the_split_draw_space_is_both_subformats_at_the_pinned_sizes(self):
        # The whole space, enumerated from the table the picker draws
        # from: every split subformat has every drawn size and no other,
        # and the size the arm leaves out stays out.
        geometries = df._vmdk_split_pin_geometries()
        self.assertEqual(sorted(geometries), sorted(SPLIT_VMDK_SUBFORMATS))
        for subformat in SPLIT_VMDK_SUBFORMATS:
            sizes = set(geometries[subformat])
            self.assertEqual(sizes, SPLIT_VMDK_DRAWN_SIZES, subformat)
            self.assertNotIn(SPLIT_VMDK_UNDRAWN_SIZE, sizes, subformat)

    def test_both_split_subformats_are_drawn_at_every_pinned_size(self):
        # Sampled over a fixed number of seeded draws, where the test
        # above reads the table: this is the one that notices the picker
        # no longer reaching a subformat, or a size, that the table holds.
        drawn = set()
        for subformat, size, shape in self._vmdk_draws():
            if subformat in SPLIT_VMDK_SUBFORMATS:
                drawn.add((subformat, shape['virtual_size']))
        expected = {(subformat, size)
                    for subformat in SPLIT_VMDK_SUBFORMATS
                    for size in SPLIT_VMDK_DRAWN_SIZES}
        self.assertEqual(drawn, expected)

    def test_the_single_file_subformats_are_still_drawn(self):
        # The split subformats were added beside these, not instead of
        # them; losing one would thin the arm the same way.
        subformats = {subformat for subformat, _size, _shape in self._vmdk_draws()}
        self.assertEqual(
            subformats,
            {'monolithicSparse', 'streamOptimized', 'monolithicFlat',
             *SPLIT_VMDK_SUBFORMATS})

    def test_a_split_draw_names_the_geometry_it_asks_for(self):
        # The shape is what the comparator keys the pin on, so it has to
        # agree with the draw it came from: a shape for a different size
        # or subformat than the command asks for would referee one image
        # against another's pin.
        for subformat, size, shape in self._vmdk_draws(count=400):
            if subformat not in SPLIT_VMDK_SUBFORMATS:
                continue
            self.assertEqual(shape['subformat'], subformat)
            self.assertEqual(shape['virtual_size'], df._resize_parse_qemu_size(size))


class CreateReachesTheComparatorTest(unittest.TestCase):
    """`op_create` calls the structural comparator, and only when told to.

    This is #893 itself. Everything else about the create arm can be
    right -- a pinned geometry drawn, a shape returned, the pin
    readable -- and the arm still compare nothing, because the
    comparator had one call site and it was in `op_create`'s sibling.
    So the call is asserted here rather than left to a nightly to
    discover, with the subprocesses stubbed because the claim is about
    the wiring and not about what the tools write.
    """

    def setUp(self):
        self.compared = []
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _run(self, shape, info=None):
        info = info or '{"virtual-size": 67108864, "format": "vhdx"}'

        def fake_instar(_bin, _argv, _args, timeout=None):
            return '', '', 0

        def fake_qemu(argv, _args, timeout=None):
            return (info, '', 0) if 'info' in argv else ('', '', 0)

        def fake_compare(image, subformat, virtual_size, operation,
                         context, block_size=None):
            self.compared.append({
                'image': image, 'subformat': subformat,
                'virtual_size': virtual_size, 'operation': operation,
                'block_size': block_size, 'context': context,
            })
            return None

        with mock.patch.object(df, '_create_option_picker',
                               lambda rng: ('vhdx', '64M', ['subformat=fixed'], shape)), \
                mock.patch.object(df, 'run_instar', fake_instar), \
                mock.patch.object(df, 'run_qemu_img', fake_qemu), \
                mock.patch.object(df, 'normalise_info_json',
                                  lambda j, t, p: {'format': t}), \
                mock.patch.object(df, 'compare_vhdx_structure', fake_compare):
            return df.op_create(
                'instar', pathlib.Path(self.tmp) / 'i.img',
                pathlib.Path(self.tmp) / 'q.img', 'vhdx', 30,
                random.Random(1),
            )

    def test_a_refereeable_draw_reaches_the_comparator(self):
        shape = {'subformat': 'fixed', 'block_size': 16 * 1024 * 1024,
                 'virtual_size': 64 * 1024 * 1024}
        self.assertIsNone(self._run(shape))
        self.assertEqual(len(self.compared), 1)
        call = self.compared[0]
        self.assertEqual(call['subformat'], 'fixed')
        self.assertEqual(call['block_size'], 16 * 1024 * 1024)
        self.assertEqual(call['virtual_size'], 64 * 1024 * 1024)
        # The op name reaches the divergence `type` and the outcome
        # counters, which are per-operation: naming it 'convert' here
        # would credit the convert arm with this arm's comparisons and
        # leave `structural_oracle_problems` unable to see the create
        # arm at all.
        self.assertEqual(call['operation'], 'create')
        # instar's own output, not qemu's: the pin is the other side.
        self.assertTrue(
            call['image'].endswith('create-instar.vhdx'), call['image']
        )

    def test_a_draw_with_no_referee_does_not_reach_the_comparator(self):
        self.assertIsNone(self._run(None))
        self.assertEqual(self.compared, [])

    def test_a_structural_divergence_is_returned(self):
        shape = {'subformat': 'fixed', 'block_size': None,
                 'virtual_size': 64 * 1024 * 1024}

        def fake_compare(*_a, **_k):
            return {'type': 'create_vhdx_structure_divergence'}

        with mock.patch.object(df, '_create_option_picker',
                               lambda rng: ('vhdx', '64M', [], shape)), \
                mock.patch.object(df, 'run_instar',
                                  lambda *_a, **_k: ('', '', 0)), \
                mock.patch.object(
                    df, 'run_qemu_img',
                    lambda argv, _args, timeout=None:
                    ('{"virtual-size": 1}', '', 0) if 'info' in argv
                    else ('', '', 0)), \
                mock.patch.object(df, 'normalise_info_json',
                                  lambda j, t, p: {'format': t}), \
                mock.patch.object(df, 'compare_vhdx_structure', fake_compare):
            div = df.op_create(
                'instar', pathlib.Path(self.tmp) / 'i.img',
                pathlib.Path(self.tmp) / 'q.img', 'vhdx', 30,
                random.Random(1),
            )
        self.assertEqual(div['type'], 'create_vhdx_structure_divergence')


class CreateReachesTheSplitVmdkComparatorTest(unittest.TestCase):
    """A split VMDK draw reaches `compare_vmdk_structure`, from its own directory.

    The VHDX test above is #893's guard; this is the same guard for the
    second arm, whose branch in `op_create` the picker tests cannot see: a
    shape can be drawn correctly and never reach the comparator.
    """

    SHAPE = {'subformat': 'twoGbMaxExtentSparse', 'virtual_size': 2049 * MIB}

    def setUp(self):
        self.compared = []
        self.leftovers = []
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _run(self, shape, compare_result=None):
        def fake_instar(_bin, _argv, args, timeout=None):
            # What the split directory held when instar was asked to write
            # into it: an earlier draw's extents must already be gone.
            out_dir = pathlib.Path(args[-2]).parent
            self.leftovers.append(sorted(p.name for p in out_dir.iterdir()))
            return '', '', 0

        def fake_qemu(argv, _args, timeout=None):
            return ('{"virtual-size": 1}', '', 0) if 'info' in argv else ('', '', 0)

        def fake_compare(image, subformat, virtual_size, operation, context):
            self.compared.append({
                'image': image, 'subformat': subformat,
                'virtual_size': virtual_size, 'operation': operation,
                'context': context,
            })
            return compare_result

        options = ['subformat=twoGbMaxExtentSparse']
        with mock.patch.object(df, '_create_option_picker',
                               lambda rng: ('vmdk', '2049M', options, shape)), \
                mock.patch.object(df, 'run_instar', fake_instar), \
                mock.patch.object(df, 'run_qemu_img', fake_qemu), \
                mock.patch.object(df, 'normalise_info_json',
                                  lambda j, t, p: {'format': t}), \
                mock.patch.object(df, 'compare_vmdk_structure', fake_compare), \
                mock.patch.object(df, 'compare_vhdx_structure',
                                  lambda *_a, **_k: self.fail('the VHDX comparator was called')):
            return df.op_create('instar', self.tmp / 'i.img', self.tmp / 'q.img',
                                'vmdk', 30, random.Random(1))

    def test_a_split_draw_reaches_the_comparator(self):
        self.assertIsNone(self._run(self.SHAPE))
        self.assertEqual(len(self.compared), 1)
        call = self.compared[0]
        self.assertEqual(call['subformat'], 'twoGbMaxExtentSparse')
        self.assertEqual(call['virtual_size'], 2049 * MIB)
        # The comparator derives the counter key from this, so 'create'
        # here is what files it under `create_vmdk_split`.
        self.assertEqual(call['operation'], 'create')
        # instar's own output, in the per-draw directory, not qemu's.
        image = pathlib.Path(call['image'])
        self.assertEqual(image.name, 'create-instar.vmdk')
        self.assertEqual(image.parent, self.tmp / 'create-split')

    def test_an_earlier_draws_extents_are_cleared_first(self):
        split_dir = self.tmp / 'create-split'
        split_dir.mkdir()
        (split_dir / 'create-instar-s001.vmdk').write_bytes(b'stale')
        self._run(self.SHAPE)
        self.assertEqual(self.leftovers, [[]])

    def test_a_single_file_vmdk_draw_stays_in_the_iteration_directory(self):
        self.assertIsNone(self._run(None))
        self.assertEqual(self.compared, [])
        self.assertFalse((self.tmp / 'create-split').exists())

    def test_a_split_divergence_is_returned(self):
        div = {'type': 'create_vmdk_split_structure_divergence'}
        self.assertEqual(self._run(self.SHAPE, compare_result=div), div)


def _pinned_result(names, lengths, structure=None):
    return {'rc': 0, 'extent_names': names, 'extent_lengths': lengths,
            'structure': structure}


class SplitVmdkWantTest(unittest.TestCase):
    """What `_vmdk_split_want` takes out of one pinned result.

    A None is "this result pins no image", which drops the case from the
    draw table; anything else is the expectation an image is held to. So
    a result that should be None and is not referees images against
    nothing in particular, and one wrongly None silently narrows the arm.
    """

    HEADER = {'capacity_sectors': 2048, 'grain_size_sectors': 128}

    def _sparse_structure(self, count):
        return {'extents': [{'header': dict(self.HEADER, n=i)} for i in range(count)]}

    def test_a_failed_create_pins_nothing(self):
        result = _pinned_result(['$STEM-f001.vmdk'], [MIB])
        result['rc'] = 1
        self.assertIsNone(df._vmdk_split_want(result))

    def test_names_and_lengths_of_different_lengths_pin_nothing(self):
        result = _pinned_result(['$STEM-f001.vmdk', '$STEM-f002.vmdk'], [MIB])
        self.assertIsNone(df._vmdk_split_want(result))

    def test_no_extents_pins_nothing(self):
        self.assertIsNone(df._vmdk_split_want(_pinned_result([], [])))

    def test_a_structure_that_failed_to_parse_pins_nothing(self):
        # With an extent list that would otherwise pass, so it is the
        # parse_error the result is refused for and not the count.
        structure = dict(self._sparse_structure(1), parse_error='bad magic')
        result = _pinned_result(['$STEM-s001.vmdk'], [65536], structure)
        self.assertIsNone(df._vmdk_split_want(result))

    def test_a_structure_with_another_extent_count_pins_nothing(self):
        result = _pinned_result(['$STEM-s001.vmdk'], [65536], self._sparse_structure(2))
        self.assertIsNone(df._vmdk_split_want(result))

    def test_a_flat_result_compares_no_header(self):
        # The pin records no structure for a flat layout: no header to
        # compare, which is not the same as no pin.
        want = df._vmdk_split_want(
            _pinned_result(['$STEM-f001.vmdk', '$STEM-f002.vmdk'], [2048 * MIB, MIB]))
        self.assertEqual(want, {'extent_count': 2, 'extents': [
            {'filename': '$STEM-f001.vmdk', 'file_length': 2048 * MIB},
            {'filename': '$STEM-f002.vmdk', 'file_length': MIB},
        ]})

    def test_a_sparse_result_compares_each_extents_header(self):
        want = df._vmdk_split_want(_pinned_result(
            ['$STEM-s001.vmdk', '$STEM-s002.vmdk'], [327680, 65536],
            self._sparse_structure(2)))
        self.assertEqual(want['extent_count'], 2)
        self.assertEqual([e['header']['n'] for e in want['extents']], [0, 1])
        self.assertEqual([e['file_length'] for e in want['extents']], [327680, 65536])


class SplitVmdkGotTest(unittest.TestCase):
    """`_vmdk_split_got` reduces instar's names to the pin's scheme, and only those."""

    def _summary(self, *names):
        return {'extent_count': len(names), 'extents': [
            {'filename': name, 'file_length': 10 * i, 'header': {'n': i}}
            for i, name in enumerate(names)]}

    def test_names_built_from_the_stem_are_reduced(self):
        got = df._vmdk_split_got(
            self._summary('create-instar-s001.vmdk', 'create-instar-s002.vmdk'),
            '/work/create-split/create-instar.vmdk', True)
        self.assertEqual([e['filename'] for e in got['extents']],
                         ['$STEM-s001.vmdk', '$STEM-s002.vmdk'])
        self.assertEqual([e['header'] for e in got['extents']], [{'n': 0}, {'n': 1}])

    def test_a_name_not_built_from_the_stem_is_kept_verbatim(self):
        # That difference is the finding: reducing it would hide it.
        got = df._vmdk_split_got(
            self._summary('create-instar-s001.vmdk', 'elsewhere-s002.vmdk'),
            '/work/create-instar.vmdk', True)
        self.assertEqual(got['extents'][1]['filename'], 'elsewhere-s002.vmdk')

    def test_headers_are_left_out_when_the_pin_has_none(self):
        got = df._vmdk_split_got(self._summary('create-instar-f001.vmdk'),
                                 '/work/create-instar.vmdk', False)
        self.assertEqual(got, {'extent_count': 1, 'extents': [
            {'filename': '$STEM-f001.vmdk', 'file_length': 0}]})

    def test_the_round_trip_against_the_pin_is_clean(self):
        # A got reduced from the pin's own names equals the want built
        # from them, so an image matching qemu compares clean.
        want = df._vmdk_split_want(
            _pinned_result(['$STEM-f001.vmdk'], [MIB]))
        got = df._vmdk_split_got(
            {'extent_count': 1, 'extents': [
                {'filename': 'out-f001.vmdk', 'file_length': MIB}]},
            '/work/out.vmdk', False)
        self.assertEqual(df.vmdk_structural_diff(got, want), [])


class CompareVmdkStructureTest(unittest.TestCase):
    """The split comparator's verdicts and the counters each one files.

    The helpers that read an image are stubbed: what is under test is
    which outcome each answer becomes, and that it is filed under
    `create_vmdk_split` rather than the VHDX arm's `create`.
    """

    WANT = {'extent_count': 1, 'extents': [
        {'filename': '$STEM-f001.vmdk', 'file_length': MIB}]}
    IMAGE = '/work/create-split/create-instar.vmdk'

    def setUp(self):
        self.addCleanup(df.reset_run_counters)
        df.reset_run_counters()

    def _compare(self, findings=(), summary=None, raises=None, pinned=True):
        report = types.SimpleNamespace(findings=tuple(findings), unchecked=())

        def fake_parse(_image):
            if raises is not None:
                raise raises
            return 'parsed'

        summary = summary or {'extent_count': 1, 'extents': [
            {'filename': 'create-instar-f001.vmdk', 'file_length': MIB}]}
        geometries = {'twoGbMaxExtentFlat': {MIB: {
            'case': 'vmdk-multi-flat-1M', 'size': '1M', 'want': self.WANT}}} if pinned else {}
        with mock.patch.object(df, 'check_consistency', lambda _i: report), \
                mock.patch.object(df, 'parse_vmdk', fake_parse), \
                mock.patch.object(df, 'vmdk_summarise', lambda _p: summary), \
                mock.patch.object(df, '_vmdk_split_pin_geometries', lambda: geometries):
            return df.compare_vmdk_structure(self.IMAGE, 'twoGbMaxExtentFlat', MIB,
                                             'create', {'size': '1M'})

    def test_an_image_matching_the_pin_compares_clean(self):
        self.assertIsNone(self._compare())
        self.assertEqual(df.STRUCTURAL_OUTCOMES, {'create_vmdk_split:compared': 1})

    def test_a_pin_mismatch_is_a_structure_divergence(self):
        div = self._compare(summary={'extent_count': 1, 'extents': [
            {'filename': 'create-instar-f001.vmdk', 'file_length': MIB - 512}]})
        self.assertEqual(div['type'], 'create_vmdk_split_structure_divergence')
        self.assertEqual(div['pin_case'], 'vmdk-multi-flat-1M')
        self.assertEqual(div['size'], '1M')
        self.assertTrue(div['differences'])
        self.assertEqual(df.STRUCTURAL_OUTCOMES, {'create_vmdk_split:compared': 1})

    def test_an_inconsistent_image_is_reported_as_that_first(self):
        div = self._compare(findings=['extent 1 is short'])
        self.assertEqual(div['type'], 'create_vmdk_split_inconsistent')
        self.assertEqual(div['findings'], ['extent 1 is short'])
        self.assertEqual(df.STRUCTURAL_OUTCOMES, {'create_vmdk_split:inconsistent': 1})

    def test_an_unpinned_geometry_is_counted_not_diverged(self):
        self.assertIsNone(self._compare(pinned=False))
        self.assertEqual(df.STRUCTURAL_OUTCOMES,
                         {'create_vmdk_split:no_pin_for_geometry': 1})

    def test_an_unparseable_image_is_a_parse_failure(self):
        div = self._compare(raises=df.VmdkParseError('truncated'))
        self.assertEqual(div['type'], 'create_vmdk_split_parse_failure')
        self.assertEqual(df.STRUCTURAL_OUTCOMES, {'create_vmdk_split:parse_failure': 1})


class CreatePinnedGeometryTest(unittest.TestCase):
    """Half the vhdx draws take their geometry from the pin.

    Without that, every structural outcome the create arm recorded
    would be `no_pin_for_geometry` -- the state #892 was filed over --
    and `structural_oracle_problems` would fail a CI run that was
    otherwise fine.
    """

    def test_the_free_draw_is_kept_for_half_the_iterations(self):
        # The free draw is the half above the threshold. Its value is
        # the geometries the pin does not cover: a default block size
        # at an unpinned virtual size is exactly where a size-scaled
        # default goes wrong.
        class Rng:
            def __init__(self, value):
                self.value = value

            def random(self):
                return self.value

            def choice(self, seq):
                return sorted(seq)[0]

        self.assertIsNone(df._create_vhdx_pinned_geometry(Rng(0.5), 'fixed'))
        self.assertIsNone(df._create_vhdx_pinned_geometry(Rng(0.9), 'fixed'))
        self.assertIsNotNone(df._create_vhdx_pinned_geometry(Rng(0.0), 'fixed'))

    def test_an_unreadable_pin_falls_back_to_the_free_draw(self):
        class Rng:
            def random(self):
                return 0.0

            def choice(self, seq):
                return sorted(seq)[0]

        with mock.patch.object(
            df, '_vhdx_pin_geometries', lambda: {'fixed': {}, 'dynamic': {}}
        ):
            self.assertIsNone(df._create_vhdx_pinned_geometry(Rng(), 'fixed'))

    def test_a_pinned_geometry_is_returned_as_qemu_size_strings(self):
        class Rng:
            def random(self):
                return 0.0

            def choice(self, seq):
                return sorted(seq)[0]

        pinned = {
            'fixed': {(64 * 1024 * 1024, 16 * 1024 * 1024): 'case'},
            'dynamic': {},
        }
        with mock.patch.object(df, '_vhdx_pin_geometries', lambda: pinned):
            size, block = df._create_vhdx_pinned_geometry(Rng(), 'fixed')
        self.assertEqual(df._resize_parse_qemu_size(size), 64 * 1024 * 1024)
        self.assertEqual(df._resize_parse_qemu_size(block), 16 * 1024 * 1024)

    def test_a_partial_last_block_geometry_is_not_drawn(self):
        # Issue #879: `--subformat fixed` fails when the partial last
        # block holds data, so such a geometry would report a known bug
        # rather than coverage.
        class Rng:
            def random(self):
                return 0.0

            def choice(self, seq):
                return sorted(seq)[0]

        pinned = {
            'fixed': {(65 * 1024 * 1024, 16 * 1024 * 1024): 'case'},
            'dynamic': {},
        }
        with mock.patch.object(df, '_vhdx_pin_geometries', lambda: pinned):
            self.assertIsNone(df._create_vhdx_pinned_geometry(Rng(), 'fixed'))


if __name__ == '__main__':
    unittest.main()
