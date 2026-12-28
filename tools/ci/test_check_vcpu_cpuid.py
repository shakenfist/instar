#!/usr/bin/env python3
"""Tests for tools/ci/check-vcpu-cpuid.py.

Each property the guard claims to enforce is broken here on a copy of the
real VMM source and the guard is required to notice, for the reason
test_check_run_guest.py gives.
"""

import re

from vmm_source_guard import GuardTestCase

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
