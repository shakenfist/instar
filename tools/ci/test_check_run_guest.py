#!/usr/bin/env python3
"""Tests for tools/ci/check-run-guest.py.

The guard's whole value is that it fails, so each property it claims to
enforce is broken here on a copy of the real VMM source and the guard is
required to notice. Reading the guard cannot distinguish "this holds" from
"this cannot fail": only mutation can, and nothing else in the pull-request
gate starts a guest to find out.
"""

import re

from vmm_source_guard import GuardTestCase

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
        # The loops move to another file and run_guest stays: nothing is
        # wrong in what is left, and nothing is being guarded either.
        self.assertIn('run_guest(', self.source)
        output = self.assert_rejected(self.source.replace('run_guest(', 'other_fn('))
        self.assertIn('no run loop calls run_guest', output)

    def test_a_missing_helper(self):
        # The body goes too. Dropping the signature line alone would leave
        # its vcpu.run() to be rejected as a stray call site, and the
        # missing-definition path would never be reached.
        output = self.assert_rejected(self.replace_match(HELPER, ''))
        self.assertIn('run_guest is not defined', output)

    def test_a_loop_on_a_differently_named_vcpu(self):
        # The receiver pattern does not match this name, so only the
        # call-site count can catch it.
        output = self.assert_rejected(
            self.replace_first(LOOP_CALL, '        match fd.run()? {\n'))
        self.assertIn('enters the guest some other way', output)
