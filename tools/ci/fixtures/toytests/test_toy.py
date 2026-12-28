"""Two tests of different lengths, for test-generate-stestr-timing.sh to run."""

import time
import unittest


class TestToy(unittest.TestCase):
    def test_long(self):
        time.sleep(1.5)

    def test_short(self):
        time.sleep(0.1)
