"""Test case for the guards that read the VMM crate.

Shared by test_check_run_guest.py and test_check_vcpu_cpuid.py, which
mutate a copy of the crate and run the guard over it. A crate here is a
dict of file text by path relative to src/vmm/src, so a test can move code
between files or add one. The mutation helpers search every file, so a test
does not depend on which file holds the code it breaks.

This is test support. The module the guards themselves import is
vmm_source.py.
"""

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = Path(HERE).parent.parent / 'src' / 'vmm' / 'src'

# What a function that starts a guest has to do, and all of it.
VCPU_FUNCTION = (
    'pub(crate) fn run_extra_guest() -> Result<(), Box<dyn std::error::Error>> {\n'
    '    let mut vcpu = vm.create_vcpu(0)?;\n'
    '    setup_cpuid(&kvm, &vcpu)?;\n'
    '    vcpu.set_sregs(&sregs)?;\n'
    '    loop {\n'
    '        match run_guest(&mut vcpu, &io_thread)? {\n'
    '            VcpuExit::Hlt => return Ok(()),\n'
    '            _ => {}\n'
    '        }\n'
    '    }\n'
    '}\n'
)


class GuardTestCase(unittest.TestCase):
    guard = None

    @classmethod
    def setUpClass(cls):
        cls.source = {path.relative_to(SOURCE).as_posix(): path.read_text(encoding='utf-8')
                      for path in sorted(SOURCE.rglob('*.rs'))}

    def run_guard(self, crate):
        with tempfile.TemporaryDirectory() as work:
            for name, text in crate.items():
                path = Path(work, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding='utf-8')
            result = subprocess.run(
                [sys.executable, '-I', os.path.join(HERE, self.guard), '--source', work],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        return result.returncode, result.stdout

    def assert_accepted(self, crate):
        """Require the guard to pass `crate`, and return the count it states."""
        status, output = self.run_guard(crate)
        self.assertEqual(status, 0, output)
        match = re.search(r': all (\d+) ', output)
        self.assertIsNotNone(match, output)
        return int(match.group(1))

    def assert_rejected(self, crate):
        """Require the guard to report `crate`, and return what it said."""
        self.assertNotEqual(crate, self.source, 'the mutation changed nothing')
        status, output = self.run_guard(crate)
        self.assertEqual(status, 1, output)
        self.assertNotIn('Traceback', output)
        return output

    def replace_first(self, old, new):
        for name, text in self.source.items():
            if old in text:
                return {**self.source, name: text.replace(old, new, 1)}
        raise self.failureException('the literal has drifted from the source')

    def replace_everywhere(self, old, new):
        self.assertTrue(any(old in text for text in self.source.values()),
                        'the literal has drifted from the source')
        return {name: text.replace(old, new) for name, text in self.source.items()}

    def replace_match(self, pattern, new):
        for name, text in self.source.items():
            match = pattern.search(text)
            if match:
                return {**self.source, name: text.replace(match.group(0), new)}
        raise self.failureException('the pattern has drifted from the source')

    def matched_text(self, pattern):
        for text in self.source.values():
            match = pattern.search(text)
            if match:
                return match.group(0)
        raise self.failureException('the pattern has drifted from the source')

    def with_file(self, name, text, crate=None):
        """Return the crate, or the mutated `crate`, with one more file in it."""
        crate = self.source if crate is None else crate
        self.assertNotIn(name, crate)
        return {**crate, name: text}
