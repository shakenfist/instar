"""Integration tests for what a path instar is about to read may name.

An argument is gated before it is opened: `instar info <fifo>` used to hang
with no output (#1173), because the first open of a FIFO waits for a writer.
A reference read out of an image is not gated but proved -- opened
non-blocking and type-tested through that descriptor.

Both need the binary driven end to end. A unit test of the argument
predicate cannot show where the gate sits, and a unit test of the proved
open cannot show that the chain walk reaches it.
"""

import os
import shutil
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


class TestWalkedReferenceType(InstarTestBase):
    """A backing reference naming a FIFO is refused, not waited on.

    `discover_backing_chain` carries a `PathOrigin` from the image it was
    given down the walk, and sets it to `Walked` at each hop. That is what
    sends the probe of a backing file through the proved open, which sets
    `O_NONBLOCK` and type-tests the descriptor. Were the hop still tagged
    `Argument` -- the literal the parameter replaced, or a dropped
    assignment -- the probe would open the reference by name and block for
    a writer that never comes, so the timeout below is the assertion as
    much as the message is.
    """

    def setUp(self):
        super().setUp()
        if shutil.which('qemu-img') is None:
            self.skipTest('qemu-img not available')
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.dir = Path(td.name)
        self.base = self.dir / 'base.qcow2'
        self.top = self.dir / 'top.qcow2'
        for cmd in (
            ['qemu-img', 'create', '-q', '-f', 'qcow2', str(self.base), '4M'],
            ['qemu-img', 'create', '-q', '-f', 'qcow2', '-b', 'base.qcow2',
             '-F', 'qcow2', str(self.top)],
        ):
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            self.assertEqual(0, r.returncode, r.stderr)

    def test_fifo_backing_reference_is_refused_from_the_descriptor(self):
        # Replaced after the overlay records it, so the reference is a name
        # the walk admits and the type is the open's to find.
        self.base.unlink()
        os.mkfifo(self.base)
        cmd = [str(self.get_instar_binary()), 'convert',
               str(self.top), str(self.dir / 'out.raw'), '-O', 'raw']
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        self.assertNotEqual(0, r.returncode, r.stdout)
        self.assertIn('is a named pipe', r.stderr)
        self.assertFalse((self.dir / 'out.raw').exists(),
                         'a refused chain writes no output')
