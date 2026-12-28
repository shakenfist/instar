"""Test case for the guards that read src/vmm/src/main.rs.

Shared by test_check_run_guest.py and test_check_vcpu_cpuid.py, which
mutate a copy of the source and run the guard over it.
"""

import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.join(os.path.dirname(os.path.dirname(HERE)), 'src', 'vmm', 'src', 'main.rs')


class GuardTestCase(unittest.TestCase):
    guard = None

    @classmethod
    def setUpClass(cls):
        with open(SOURCE, encoding='utf-8') as f:
            cls.source = f.read()

    def run_guard(self, text):
        with tempfile.TemporaryDirectory() as work:
            path = os.path.join(work, 'main.rs')
            with open(path, 'w', encoding='utf-8') as f:
                f.write(text)
            result = subprocess.run(
                [sys.executable, '-I', os.path.join(HERE, self.guard), '--source', path],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        return result.returncode, result.stdout

    def assert_accepted(self, text):
        status, output = self.run_guard(text)
        self.assertEqual(status, 0, output)

    def assert_rejected(self, text):
        """Require the guard to report `text`, and return what it said."""
        self.assertNotEqual(text, self.source, 'the mutation changed nothing')
        status, output = self.run_guard(text)
        self.assertEqual(status, 1, output)
        return output

    def replace_first(self, old, new):
        self.assertIn(old, self.source, 'the literal has drifted from the source')
        return self.source.replace(old, new, 1)

    def replace_match(self, pattern, new):
        match = pattern.search(self.source)
        self.assertIsNotNone(match, 'the pattern has drifted from the source')
        return self.source.replace(match.group(0), new)
