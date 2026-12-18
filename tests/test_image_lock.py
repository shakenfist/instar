"""Tests for the advisory write lock mutating subcommands take (#1006).

`qemu-img` takes an OFD lock on every image it opens and refuses to
write to one another process holds. A running QEMU holds exclusive
locks on single bytes of its disk (its permission bytes at offsets 100+
and 200+) and takes read locks on them when it checks, and `instar`
must refuse to write underneath it. These tests play QEMU's part with
the weaker, read-lock shape (a write lock conflicts a fortiori): the
test process takes OFD locks of that shape on an image and then runs a mutating subcommand against it, which must
exit non-zero with qemu-img's wording and leave the image's bytes
untouched.

Locks are taken in the test process, not by a VM, so what is proved is
the refusal when a conflicting lock is held, not interoperation with a
real QEMU. Read-only subcommands are deliberately not covered: they do
not lock, and `test_a_reader_is_not_refused` pins that.

Every subcommand docs/security.md lists as locking has a case here, one
per host open site (the split VMDK output among them), so dropping the
lock from any one of them fails a test rather than only contradicting
the documentation.

The non-raw cases need `/dev/kvm`; the raw ones do not.
"""

import fcntl
import os
import struct
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase

# main() prints an error with {:?} so that image-derived text cannot drive
# the terminal, which is why the quotes in qemu-img's own wording arrive
# backslash-escaped and the sentence arrives quoted. docs/security.md
# quotes the same line.
LOCK_REFUSED = 'Failed to get \\"write\\" lock'


def _expected_refusal(path):
    """The whole line a refusal prints, path included.

    Asserted in full rather than by its prefix, because the two ways
    this message goes wrong both leave the prefix intact: an
    `io::Error` reaching `main` prints as a `Custom { kind: WouldBlock,
    .. }` dump around it, and a call site that wraps it in its own
    "open ... failed" names the path twice.
    """
    return ('Error: "{} on \'{}\': is another process using the '
            'image?"').format(LOCK_REFUSED, path)


# struct flock on x86_64 Linux: short l_type, short l_whence, off_t l_start,
# off_t l_len, pid_t l_pid, in native alignment.
_FLOCK = 'hhqqi'

# QEMU's byte layout: the permission bytes start at 100 and the
# shared-permission bytes at 200, the write permission being bit 1.
QEMU_PERM_WRITE_BYTE = 101
QEMU_SHARED_PERM_WRITE_BYTE = 201


def _ofd_lock(fd, lock_type, start, length):
    request = struct.pack(_FLOCK, lock_type, 0, start, length, 0)
    fcntl.fcntl(fd, fcntl.F_OFD_SETLK, request)


class _HeldLocks(object):
    """Hold OFD locks on a path for the duration of a with block."""

    def __init__(self, path, locks):
        self.path = path
        self.locks = locks
        self.fd = None

    def __enter__(self):
        self.fd = open(self.path, 'r+b')
        for lock_type, start, length in self.locks:
            _ofd_lock(self.fd.fileno(), lock_type, start, length)
        return self

    def __exit__(self, *exc):
        self.fd.close()


QEMU_LIKE = [
    (fcntl.F_RDLCK, QEMU_PERM_WRITE_BYTE, 1),
    (fcntl.F_RDLCK, QEMU_SHARED_PERM_WRITE_BYTE, 1),
]
WHOLE_FILE = [(fcntl.F_WRLCK, 0, 0)]


class TestImageLock(InstarTestBase):
    """A mutating subcommand refuses an image another process holds."""

    def _run(self, *argv, timeout=120):
        cmd = [str(self.get_instar_binary()), *[str(a) for a in argv]]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=timeout)
            return r.stdout, r.stderr, r.returncode
        except subprocess.TimeoutExpired:
            return '', 'Timeout after {}s'.format(timeout), -1

    def _make(self, td, name, fmt, size='4M'):
        path = Path(td) / name
        _, stderr, rc = self._run('create', '-f', fmt, path, size)
        self.assertEqual(rc, 0, stderr)
        return path

    def _assert_refused(self, rc, stderr, path, before):
        self.assertNotEqual(rc, 0, 'expected the lock to refuse the write')
        self.assertIn(_expected_refusal(path), stderr,
                      'the refusal is not the documented line; got {!r}'
                      .format(stderr))
        self.assertNotIn(
            'Custom {', stderr,
            'the refusal reached the user as a Rust Debug dump')
        self.assertNotIn(
            'for write failed', stderr,
            'the refusal was wrapped in a prefix that names the path twice')
        self.assertEqual(path.read_bytes(), before,
                         'the image changed although the lock was held')

    def _refused_with(self, locks, fmt, build_argv, name=None):
        with tempfile.TemporaryDirectory() as td:
            path = self._make(td, name or 'image.' + fmt, fmt)
            before = path.read_bytes()
            with _HeldLocks(path, locks):
                _, stderr, rc = self._run(*build_argv(path, Path(td)))
            self._assert_refused(rc, stderr, path, before)

    # ----------------- raw, no guest needed -----------------

    def test_resize_raw_refused_under_qemu_like_locks(self):
        self._refused_with(QEMU_LIKE, 'raw', lambda p, d: (
            'resize', '-f', 'raw', p, '8M'))

    def test_resize_raw_refused_under_whole_file_lock(self):
        self._refused_with(WHOLE_FILE, 'raw', lambda p, d: (
            'resize', '-f', 'raw', p, '8M'))

    def test_create_raw_over_a_locked_image_does_not_truncate_it(self):
        self._refused_with(QEMU_LIKE, 'raw', lambda p, d: (
            'create', '-f', 'raw', p, '4M'))

    def test_dd_output_over_a_locked_image_does_not_truncate_it(self):
        def argv(path, td):
            source = td / 'source.raw'
            source.write_bytes(b'\x01' * 4096)
            return ('dd', '-O', 'raw', 'if=' + str(source), 'of=' + str(path))
        self._refused_with(QEMU_LIKE, 'raw', argv)

    def test_convert_output_over_a_locked_image_does_not_truncate_it(self):
        def argv(path, td):
            source = td / 'source.raw'
            source.write_bytes(b'\x01' * 4096)
            return ('convert', '-O', 'raw', source, path)
        self._refused_with(QEMU_LIKE, 'raw', argv)

    def test_copy_output_over_a_locked_image_does_not_truncate_it(self):
        def argv(path, td):
            source = td / 'source.raw'
            source.write_bytes(b'\x01' * 4096)
            return ('copy', source, path)
        self._refused_with(QEMU_LIKE, 'raw', argv)

    def test_a_fifo_output_still_fails_at_its_own_refusal(self):
        """The lock must not change how a FIFO output is refused.

        `lock_for_write` runs before any file-type test, so it is
        attempted on a FIFO too. `create -f raw` into one must still fail
        where it always did -- at `ftruncate` -- rather than at the lock:
        a kernel answering the FIFO lock with an errno outside the
        tolerated set would turn a known refusal into a different one.
        """
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / 'output.raw'
            os.mkfifo(path)
            _, stderr, rc = self._run('create', '-f', 'raw', path, '4M')
            self.assertNotEqual(rc, 0, 'a FIFO output must be refused')
            self.assertIn('ftruncate failed', stderr)
            self.assertNotIn(LOCK_REFUSED, stderr)

    # ----------------- lock released, no false refusal -----------------

    def test_resize_raw_succeeds_once_the_lock_is_released(self):
        with tempfile.TemporaryDirectory() as td:
            path = self._make(td, 'image.raw', 'raw')
            with _HeldLocks(path, QEMU_LIKE):
                _, stderr, rc = self._run('resize', '-f', 'raw', path, '8M')
                self.assertNotEqual(rc, 0)
            _, stderr, rc = self._run('resize', '-f', 'raw', path, '8M')
            self.assertEqual(rc, 0, stderr)
            self.assertEqual(path.stat().st_size, 8 * 1024 * 1024)

    def test_a_reader_is_not_refused(self):
        with tempfile.TemporaryDirectory() as td:
            path = self._make(td, 'image.raw', 'raw')
            with _HeldLocks(path, QEMU_LIKE):
                _, stderr, rc = self._run('info', path)
            self.assertEqual(rc, 0, stderr)

    # ----------------- qcow2, needs the guest -----------------

    def test_resize_qcow2_refused_under_qemu_like_locks(self):
        self._refused_with(QEMU_LIKE, 'qcow2', lambda p, d: (
            'resize', '-f', 'qcow2', p, '8M'))

    def test_snapshot_create_refused_under_qemu_like_locks(self):
        self._refused_with(QEMU_LIKE, 'qcow2', lambda p, d: (
            'snapshot', '-c', 'tag', p))

    def test_create_qcow2_over_a_locked_image_does_not_truncate_it(self):
        self._refused_with(QEMU_LIKE, 'qcow2', lambda p, d: (
            'create', '-f', 'qcow2', p, '4M'))

    def test_amend_refused_under_qemu_like_locks(self):
        self._refused_with(QEMU_LIKE, 'qcow2', lambda p, d: (
            'amend', '-f', 'qcow2', '-o', 'lazy_refcounts=on', p))

    def test_bitmap_add_refused_under_qemu_like_locks(self):
        self._refused_with(QEMU_LIKE, 'qcow2', lambda p, d: (
            'bitmap', '--add', p, 'held'))

    def test_check_repair_refused_under_qemu_like_locks(self):
        self._refused_with(QEMU_LIKE, 'qcow2', lambda p, d: (
            'check', '--repair=all', p))

    def test_bench_write_refused_under_qemu_like_locks(self):
        """`bench -w` attaches the top image read-write, so it locks too.

        A read test takes no lock, which is why the flag is here: it is
        the one `bench` invocation that writes.
        """
        self._refused_with(QEMU_LIKE, 'qcow2', lambda p, d: (
            'bench', '-w', '-c', '1', p))

    # ----------------- a split output, so several files -----------------

    def test_convert_to_a_split_vmdk_refused_when_one_extent_is_locked(self):
        """The refusal is the documented line, and no other extent is emptied.

        `open_concatenated_rw` locks every extent before it empties any,
        so a lock on the middle one must leave the first and last
        byte-for-byte as they were. Only an end-to-end case shows that,
        and the refusal must arrive unwrapped like every other site's.
        """
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / 'source.raw'
            with open(source, 'wb') as f:
                f.truncate(5 * 1024 ** 3)
            out = Path(td) / 'out.vmdk'
            argv = ('convert', '-O', 'vmdk', '--subformat',
                    'twoGbMaxExtentSparse', source, out)
            _, stderr, rc = self._run(*argv)
            self.assertEqual(rc, 0, stderr)

            extents = [Path(td) / 'out-s00{}.vmdk'.format(i)
                       for i in (1, 2, 3)]
            before = [e.read_bytes() for e in extents]
            with _HeldLocks(extents[1], QEMU_LIKE):
                _, stderr, rc = self._run(*argv)
            self._assert_refused(rc, stderr, extents[1], before[1])
            self.assertEqual(
                [extents[0].read_bytes(), extents[2].read_bytes()],
                [before[0], before[2]],
                'an extent was emptied although another was refused')

    # ----------------- a chain, so two images -----------------

    def _overlay_over(self, td, base_name='base.qcow2'):
        """A 1M qcow2 base and an overlay recording it, both in `td`."""
        base = self._make(td, base_name, 'qcow2', size='1M')
        overlay = Path(td) / 'overlay.qcow2'
        _, stderr, rc = self._run(
            'create', '-f', 'qcow2', '-b', base_name, '-F', 'qcow2',
            overlay, '1M')
        self.assertEqual(rc, 0, stderr)
        return base, overlay

    def test_rebase_refused_when_the_overlay_is_locked(self):
        with tempfile.TemporaryDirectory() as td:
            _base, overlay = self._overlay_over(td)
            self._make(td, 'next.qcow2', 'qcow2', size='1M')
            before = overlay.read_bytes()
            with _HeldLocks(overlay, QEMU_LIKE):
                _, stderr, rc = self._run(
                    'rebase', '-u', '-F', 'qcow2', '-b', 'next.qcow2',
                    overlay)
            self._assert_refused(rc, stderr, overlay, before)

    def test_commit_refused_when_the_base_is_locked(self):
        """commit writes into the base, so the base is what it locks."""
        with tempfile.TemporaryDirectory() as td:
            base, overlay = self._overlay_over(td)
            before = base.read_bytes()
            with _HeldLocks(base, QEMU_LIKE):
                _, stderr, rc = self._run('commit', overlay)
            self._assert_refused(rc, stderr, base, before)
