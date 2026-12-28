#!/usr/bin/env python3
"""Tests for tools/ci/check-run-guest.py.

The guard's whole value is that it fails, so each property it claims to
enforce is broken here on a copy of the real VMM source and the guard is
required to notice. Reading the guard cannot distinguish "this holds" from
"this cannot fail": only mutation can.
"""

import re

from vmm_source_guard import GuardTestCase, VCPU_FUNCTION

LOOP_CALL = '        match run_guest(&mut vcpu, &io_thread)? {\n'
HELPER = re.compile(r'fn run_guest<.*?\n\}\n', re.S)
SIGNATURE = (
    "fn run_guest<'vcpu>(\n"
    "    vcpu: &'vcpu mut VcpuFd,\n"
    '    io_thread: &Option<io_thread::IoThread>,\n'
    ") -> Result<VcpuExit<'vcpu>, Box<dyn std::error::Error>> {\n"
)


class RunGuestGuardTest(GuardTestCase):
    guard = 'check-run-guest.py'

    def test_the_current_source_passes(self):
        self.assert_accepted(self.source)

    def test_one_loop_entering_the_guest_itself(self):
        # Only the first of the loops is changed, so the guard has to report
        # the one rather than notice that run_guest is called somewhere.
        output = self.assert_rejected(
            self.replace_first(LOOP_CALL, '        match vcpu.run()? {\n'))
        self.assertEqual(output.count('rather than run_guest'), 1, output)

    def test_a_commented_out_call_does_not_count(self):
        output = self.assert_rejected(self.replace_first(
            LOOP_CALL,
            '        // match run_guest(&mut vcpu, &io_thread)? {\n'
            '        match vcpu.run()? {\n'))
        self.assertEqual(output.count('rather than run_guest'), 1, output)

    def test_a_helper_that_never_enters_the_guest(self):
        output = self.assert_rejected(self.replace_match(
            HELPER,
            SIGNATURE +
            '    if let Some(failure) = io_thread.as_ref().and_then(|t| t.fatal_error()) {\n'
            '        return Err(failure.into());\n'
            '    }\n'
            '    unreachable!()\n'
            '}\n'))
        self.assertIn('no longer enters the guest', output)

    def test_a_helper_that_reports_no_recorded_failure(self):
        # Defeats a guard which only counts call sites: every run loop is
        # correct and every interrupted KVM_RUN is a bare EINTR again.
        output = self.assert_rejected(self.replace_match(
            HELPER,
            SIGNATURE +
            '    let _ = io_thread;\n'
            '    Ok(vcpu.run()?)\n'
            '}\n'))
        self.assertIn('no longer consults', output)

    def test_a_source_with_no_run_loops(self):
        # The loops leave the crate and run_guest stays: no line that is
        # left enters the guest wrongly, and nothing is being guarded either.
        output = self.assert_rejected(self.replace_everywhere('run_guest(', 'other_fn('))
        self.assertIn('no run loop calls run_guest', output)

    def test_a_missing_helper(self):
        # The body goes too. Dropping the signature line alone would leave
        # its vcpu.run() to be rejected as a stray call site, and the
        # missing-definition path would never be reached.
        output = self.assert_rejected(self.replace_match(HELPER, ''))
        self.assertIn('run_guest is not defined', output)

    def test_a_loop_on_a_differently_named_vcpu(self):
        # The receiver pattern does not match this name, so only the rule
        # that a function runs the vCPU it creates can catch it.
        output = self.assert_rejected(
            self.replace_first(LOOP_CALL, '        match fd.run()? {\n'))
        self.assertIn('enters the guest some other way', output)

    def test_an_unguarded_vcpu_in_a_second_file(self):
        output = self.assert_rejected(self.with_file(
            'ops/extra.rs', VCPU_FUNCTION.replace('run_guest(&mut vcpu, &io_thread)', 'vcpu.run()')))
        self.assertIn('ops/extra.rs:6: this run loop enters the guest through vcpu.run()', output)
        self.assertIn('ops/extra.rs:2: run_extra_guest creates 1 vCPU(s) but makes 0', output)

    def test_a_correct_vcpu_in_a_second_file_is_counted(self):
        before = self.assert_accepted(self.source)
        after = self.assert_accepted(self.with_file('ops/extra.rs', VCPU_FUNCTION))
        self.assertEqual(after, before + 1)

    def test_a_helper_in_a_different_file_from_its_callers(self):
        before = self.assert_accepted(self.source)
        after = self.assert_accepted(self.with_file(
            'guest/vcpu.rs', 'pub(crate) ' + self.matched_text(HELPER),
            self.replace_match(HELPER, '')))
        self.assertEqual(after, before)

    def test_a_helper_defined_twice(self):
        # Both copies are sound, so only their number is wrong.
        output = self.assert_rejected(self.with_file(
            'guest/vcpu.rs', self.matched_text(HELPER)))
        self.assertIn('run_guest is defined 2 times', output)
        self.assertIn('guest/vcpu.rs:1', output)
        self.assertNotIn('no longer enters', output)
        self.assertNotIn('no longer consults', output)

    def test_a_helper_with_no_readable_end(self):
        helper = self.matched_text(HELPER)
        output = self.assert_rejected(self.with_file(
            'guest/vcpu.rs', helper.removesuffix('}\n') + ' }\n', self.replace_match(HELPER, '')))
        self.assertIn('run_guest has no closing brace at its own indentation', output)

    def test_the_definition_is_not_counted_as_a_call(self):
        # The lifetime between the name and the parenthesis hides this today.
        before = self.assert_accepted(self.source)
        after = self.assert_accepted(self.replace_first("fn run_guest<'vcpu>(", 'fn run_guest('))
        self.assertEqual(after, before)

    def test_a_spare_call_does_not_offset_a_missing_one(self):
        # As many run_guest calls as vCPUs across the crate, in the wrong
        # functions, and a receiver name the first rule does not match.
        output = self.assert_rejected(self.with_file(
            'extra.rs',
            'fn spare() {\n'
            '    run_guest(&mut vcpu, &io_thread)?;\n'
            '}\n',
            self.replace_first(LOOP_CALL, '        match fd.run()? {\n')))
        self.assertEqual(output.count('enters the guest some other way'), 1, output)

    def test_one_loop_does_not_cover_two_vcpus(self):
        create = '    let mut vcpu = vm.create_vcpu(0)?;\n'
        output = self.assert_rejected(self.with_file(
            'extra.rs', VCPU_FUNCTION.replace(create, create + create)))
        self.assertIn('extra.rs:2: run_extra_guest creates 2 vCPU(s) but makes 1', output)

    def test_a_call_broken_over_lines(self):
        output = self.assert_rejected(self.with_file(
            'extra.rs',
            'fn enter(vcpu: &mut VcpuFd) {\n'
            '    vcpu\n'
            '        .run()\n'
            '        .expect("an exit");\n'
            '}\n'))
        self.assertIn('extra.rs:2: this run loop enters the guest through vcpu.run()', output)

    def test_a_run_outside_any_function(self):
        output = self.assert_rejected(self.with_file(
            'extra.rs',
            'macro_rules! enter {\n'
            '    ($vcpu:expr) => {\n'
            '        $vcpu.run()\n'
            '    };\n'
            '}\n'))
        self.assertIn('extra.rs:3: this run loop enters the guest through vcpu.run()', output)

    def test_a_vcpu_outside_any_function(self):
        output = self.assert_rejected(self.with_file(
            'extra.rs',
            'macro_rules! start {\n'
            '    ($vm:expr) => {\n'
            '        $vm.create_vcpu(0)?\n'
            '    };\n'
            '}\n'))
        self.assertIn('extra.rs:3: this vCPU is created outside any function', output)

    def test_a_vcpu_in_a_function_with_no_readable_end(self):
        output = self.assert_rejected(self.with_file(
            'extra.rs', VCPU_FUNCTION.removesuffix('}\n') + ' }\n'))
        self.assertIn('extra.rs:2: this vCPU is created outside any function', output)

    def test_a_crate_with_no_vcpu(self):
        output = self.assert_rejected(self.replace_everywhere('create_vcpu(', 'other_fn('))
        self.assertIn('no vCPU is created here', output)
