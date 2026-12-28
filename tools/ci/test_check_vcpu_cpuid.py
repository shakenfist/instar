#!/usr/bin/env python3
"""Tests for tools/ci/check-vcpu-cpuid.py.

Each property the guard claims to enforce is broken here on a copy of the
real VMM source and the guard is required to notice, for the reason
test_check_run_guest.py gives.
"""

import re

from vmm_source_guard import GuardTestCase, VCPU_FUNCTION

CALL = '    setup_cpuid(&kvm, &vcpu)?;\n'
HELPER = re.compile(r'fn setup_cpuid\b.*?\n}\n', re.S)
HOLLOW = (
    'fn setup_cpuid(kvm: &Kvm, vcpu: &VcpuFd) -> Result<(), kvm_ioctls::Error> {\n'
    '    Ok(())\n'
    '}\n'
)


class VcpuCpuidGuardTest(GuardTestCase):
    guard = 'check-vcpu-cpuid.py'

    def test_the_current_source_passes(self):
        self.assert_accepted(self.source)

    def test_one_vcpu_without_the_call(self):
        # Only the first call goes, so the guard has to report the one
        # rather than notice that the helper is used somewhere.
        output = self.assert_rejected(self.replace_first(CALL, ''))
        self.assertEqual(output.count('without a setup_cpuid call'), 1, output)

    def test_a_commented_out_call_does_not_count(self):
        output = self.assert_rejected(
            self.replace_first(CALL, '    // setup_cpuid(&kvm, &vcpu)?;\n'))
        self.assertEqual(output.count('without a setup_cpuid call'), 1, output)

    def test_a_helper_that_sets_nothing(self):
        output = self.assert_rejected(self.replace_match(HELPER, HOLLOW))
        self.assertIn('no longer calls set_cpuid2', output)

    def test_a_hollow_helper_is_not_vouched_for_by_a_later_function(self):
        # A body scan reading a fixed window past the helper would find the
        # neighbour's set_cpuid2 and accept a helper that makes no call.
        output = self.assert_rejected(self.replace_match(
            HELPER,
            HOLLOW +
            '\n'
            'fn decoy(kvm: &Kvm, vcpu: &VcpuFd) -> Result<(), kvm_ioctls::Error> {\n'
            '    let cpuid = kvm.get_supported_cpuid(KVM_MAX_CPUID_ENTRIES)?;\n'
            '    vcpu.set_cpuid2(&cpuid)\n'
            '}\n'))
        self.assertIn('no longer calls set_cpuid2', output)

    def test_a_missing_helper(self):
        output = self.assert_rejected(self.replace_match(HELPER, ''))
        self.assertIn('setup_cpuid is not defined', output)

    def test_an_unguarded_vcpu_in_a_second_file(self):
        output = self.assert_rejected(self.with_file(
            'ops/extra.rs', VCPU_FUNCTION.replace(CALL, '')))
        self.assertEqual(output.count('without a setup_cpuid call'), 1, output)
        self.assertIn('ops/extra.rs:2: run_extra_guest ', output)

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

    def test_a_hollow_helper_in_a_different_file(self):
        output = self.assert_rejected(self.with_file(
            'guest/vcpu.rs', HOLLOW, self.replace_match(HELPER, '')))
        self.assertIn('guest/vcpu.rs:1: setup_cpuid no longer calls set_cpuid2', output)

    def test_a_helper_defined_twice(self):
        # Both copies are sound, so only their number is wrong.
        output = self.assert_rejected(self.with_file(
            'guest/vcpu.rs', self.matched_text(HELPER)))
        self.assertIn('setup_cpuid is defined 2 times', output)
        self.assertIn('guest/vcpu.rs:1', output)
        self.assertNotIn('no longer calls', output)

    def test_a_helper_with_no_readable_end(self):
        helper = self.matched_text(HELPER)
        output = self.assert_rejected(self.with_file(
            'guest/vcpu.rs', helper.removesuffix('}\n') + ' }\n', self.replace_match(HELPER, '')))
        self.assertIn('setup_cpuid has no closing brace at its own indentation', output)

    def test_a_vcpu_vouched_for_only_by_a_later_function(self):
        # The first function never reaches set_sregs, so a scan that runs on
        # past its end finds the second function's setup_cpuid first.
        output = self.assert_rejected(self.with_file(
            'extra.rs',
            'fn forgetful() {\n'
            '    let mut vcpu = vm.create_vcpu(0)?;\n'
            '}\n'
            '\n' + VCPU_FUNCTION))
        self.assertEqual(output.count('without a setup_cpuid call'), 1, output)
        self.assertIn('extra.rs:2: forgetful ', output)

    def test_a_call_after_set_sregs_is_too_late(self):
        sregs = '    vcpu.set_sregs(&sregs)?;\n'
        self.assertIn(CALL + sregs, VCPU_FUNCTION)
        output = self.assert_rejected(self.with_file(
            'extra.rs', VCPU_FUNCTION.replace(CALL + sregs, sregs + CALL)))
        self.assertIn('extra.rs:2: run_extra_guest takes this vCPU to set_sregs without', output)

    def test_set_sregs_made_somewhere_else(self):
        output = self.assert_rejected(self.with_file(
            'extra.rs', VCPU_FUNCTION.replace('vcpu.set_sregs(&sregs)', 'enter_long_mode(&vcpu)')))
        self.assertIn('extra.rs:2: run_extra_guest does not call set_sregs', output)

    def test_one_call_does_not_cover_two_vcpus(self):
        create = '    let mut vcpu = vm.create_vcpu(0)?;\n'
        output = self.assert_rejected(self.with_file(
            'extra.rs', VCPU_FUNCTION.replace(create, create + create)))
        self.assertEqual(output.count('without a setup_cpuid call'), 1, output)
        self.assertIn('extra.rs:2: ', output)

    def test_a_nested_function_does_not_vouch_for_the_one_around_it(self):
        output = self.assert_rejected(self.with_file(
            'extra.rs', VCPU_FUNCTION.replace(
                CALL,
                '    fn never_called(kvm: &Kvm, vcpu: &VcpuFd) {\n'
                '        setup_cpuid(&kvm, &vcpu)?;\n'
                '    }\n')))
        self.assertIn('extra.rs:2: run_extra_guest takes this vCPU to set_sregs without', output)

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
