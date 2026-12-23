"""Integration tests for the pre-open gate on arguments a subcommand reads.

`instar info <fifo>` used to hang with no output (#1173): the first open of a
FIFO waits for a writer. The gate runs in `run()` before the subcommand is
dispatched, so these tests drive the binary end to end; a unit test of the
predicate cannot show where the gate sits.
"""

import os
import socket
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase


class TestInputGate(InstarTestBase):
    """A FIFO or socket named as an input is refused, not waited on."""

    def run_info(self, path):
        cmd = [str(self.get_instar_binary()), 'info', str(path)]
        # A hang is the regression, so the timeout turns it into a failure.
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        return r.stderr, r.returncode

    def test_info_refuses_a_fifo(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'in.img'
            os.mkfifo(path)
            stderr, rc = self.run_info(path)
        self.assertNotEqual(rc, 0, stderr)
        self.assertIn('named pipe', stderr)

    def test_info_refuses_a_socket(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'in.sock'
            with socket.socket(socket.AF_UNIX) as sock:
                sock.bind(str(path))
                stderr, rc = self.run_info(path)
        self.assertNotEqual(rc, 0, stderr)
        self.assertIn('socket', stderr)
