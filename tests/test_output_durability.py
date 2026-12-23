"""A finished image with metadata in it is on disk, not in page cache.

`instar convert -O qcow2` and `instar create -f qcow2` exited 0 with
their output only in page cache: `execute_convert` contained no
`sync_all`, `sync_data` or `flush` at all, and `create`'s one `sync_all`
sat inside a block gated on `preallocation=falloc|full`, so the default
`off` never reached it (#946).

The oracle is `qemu-img`, measured on 10.0.13 with
`strace -f -e trace=fsync,fdatasync,sync_file_range` over a 1 MiB
source. The gap was not qcow2-only:

| target | qemu-img convert | instar before | qemu-img create | instar before |
|---|---|---|---|---|
| raw   | 0 | 0 | 0 | 1 |
| qcow2 | 4 | 0 | 4 | 0 |
| vmdk  | 1 | 0 | 1 | 0 |
| vpc   | 1 | 0 | 1 | 0 |
| vhdx  | 3 | 0 | 3 | 0 |

The raw column is parity rather than an oversight, which is why these
tests assert a raw conversion still issues none: neither tool makes a
raw conversion durable, so one that exits 0 has always been
page-cache-only in both, and changing that is a separate decision from
closing a gap against qemu.

These tests count syscalls rather than pulling the power out, so what
they prove is that the flush is issued, not that the filesystem honoured
it. That is the half that regressed, and the half a one-line change can
take away again.
"""

import errno
import os
import re
import subprocess
import tempfile
from pathlib import Path

from base import InstarTestBase
from helpers.scratch import ScratchFile
from strace_injection import StraceInjectionMixin

#: Formats whose images carry metadata, with the subcommand spelling of
#: each. Every one of them must be made durable.
STRUCTURED_FORMATS = ('qcow2', 'vmdk', 'vpc', 'vhdx')

#: A source big enough to allocate something in every target format and
#: small enough that tracing a guest over ptrace stays quick.
SOURCE_BYTES = 1024 * 1024


class _FlushCounting(StraceInjectionMixin, InstarTestBase):
    """Count the flush syscalls a run issues, or skip saying why.

    Only tracing is needed here, not the syscall injection the mixin is
    named for, but its `_missing_strace` gate is exactly the one wanted:
    a host without strace skips, and an environment that set
    `INSTAR_REQUIRE_STRACE` to declare tracing available fails instead.
    A flush test that quietly stops running reads as a pass, which is
    the shape of the defect it guards.
    """

    FLUSH_SYSCALLS = 'fsync,fdatasync,sync_file_range'
    FLUSH_RE = re.compile(r'\b(?:fsync|fdatasync|sync_file_range)\(')
    #: The same calls, with the path `strace -y` annotates the file
    #: descriptor with: `fsync(7</tmp/x/out-flat.vmdk>)`. Counting calls
    #: cannot tell two flushes of one file from one flush of each, which
    #: is exactly the mistake a two-file output can make.
    FLUSH_PATH_RE = re.compile(
        r'\b(?:fsync|fdatasync|sync_file_range)\(\d+<([^>]*)>')

    def require_tracing(self):
        """Skip (or fail) unless strace can trace a process here."""
        try:
            probe = subprocess.run(
                ['strace', '-o', '/dev/null', 'true'],
                capture_output=True, text=True, timeout=60)
        except FileNotFoundError:
            self._missing_strace('strace is not installed')
            return
        except subprocess.TimeoutExpired:
            self._missing_strace('strace did not finish tracing /bin/true')
            return
        if probe.returncode != 0:
            self._missing_strace(
                f'strace cannot trace here (rc={probe.returncode}): '
                f'{probe.stderr.strip()}')

    def flush_trace(self, *argv, timeout=300):
        """Run instar under strace and return its flush syscall lines.

        `-y` annotates each file descriptor with the path it was opened
        on, so a caller can ask which files were flushed rather than
        only how many calls were issued.

        ptrace over a KVM guest is slow, hence the generous timeout.
        """
        self.require_tracing()
        with ScratchFile(mode='r', suffix='.strace', delete=False) as tf:
            trace_path = tf.name
        try:
            cmd = ['strace', '-f', '-qq', '-y', '-e', f'trace={self.FLUSH_SYSCALLS}',
                   '-o', trace_path, str(self.get_instar_binary()),
                   *[str(a) for a in argv]]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            self.assertEqual(r.returncode, 0,
                             f'instar under strace failed: {r.stdout}{r.stderr}')
            with open(trace_path) as f:
                return f.read()
        finally:
            os.unlink(trace_path)

    def count_flushes(self, *argv, timeout=300):
        """How many flush syscalls a run issued."""
        return len(self.FLUSH_RE.findall(self.flush_trace(*argv, timeout=timeout)))

    def flushed_paths(self, *argv, timeout=300):
        """The distinct paths a run flushed, as `strace -y` names them.

        A path strace could not resolve comes back as the empty string
        rather than being dropped, so a trace without `-y` support fails
        the assertion that names the files instead of passing quietly.
        """
        trace = self.flush_trace(*argv, timeout=timeout)
        self.assertEqual(
            len(self.FLUSH_RE.findall(trace)),
            len(self.FLUSH_PATH_RE.findall(trace)),
            'this strace did not annotate the flushed descriptors with their paths, '
            'so which file was flushed cannot be told')
        return {Path(p).name for p in self.FLUSH_PATH_RE.findall(trace)}

    def make_source(self, directory):
        source = Path(directory) / 'src.raw'
        source.write_bytes(bytes(range(256)) * (SOURCE_BYTES // 256))
        return source


class TestConvertFlushesStructuredOutput(_FlushCounting):
    """`convert` makes an output with metadata durable before exiting 0."""

    def test_structured_targets_are_flushed(self):
        """Every structured target is flushed; none was before."""
        flushes = {}
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            for fmt in STRUCTURED_FORMATS:
                target = Path(td) / f'out.{fmt}'
                flushes[fmt] = self.count_flushes(
                    'convert', '-O', fmt, source, target)
        for fmt, count in flushes.items():
            self.assertGreaterEqual(
                count, 1,
                f'convert -O {fmt} exited 0 with its output unflushed: {flushes}')

    def test_a_raw_target_is_not_flushed(self):
        """A raw conversion issues none, which is parity with qemu-img.

        Pinned so that "flush the structured formats" cannot quietly
        become "flush everything": that would be a deliberate divergence
        from qemu-img rather than a fix, and it belongs to whoever
        decides it, not to this change.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            count = self.count_flushes(
                'convert', '-O', 'raw', source, Path(td) / 'out.raw')
        self.assertEqual(count, 0, 'a raw conversion started flushing')

    def test_a_monolithic_flat_output_flushes_both_of_its_files(self):
        """The descriptor and the extent are both made durable.

        A flat VMDK is two files, and qemu-img issues two flushes for
        it. `create`'s own flat writer already flushed both; convert's
        flushed neither.

        Which files were flushed, not how many calls were issued: the
        first version of this test counted calls, and two flushes of the
        extent and none of the descriptor count the same as one of each.
        That is what convert did -- it derived the descriptor's path from
        the output device's path, which for a flat output *is* the
        extent -- and the count-based assertion passed anyway. The set is
        compared exactly rather than for containment, so a flush of some
        third file would fail here too.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            flushed = self.flushed_paths(
                'convert', '-O', 'vmdk', '--subformat', 'monolithicFlat',
                source, Path(td) / 'out.vmdk')
        self.assertEqual(
            {'out.vmdk', 'out-flat.vmdk'}, flushed,
            'a flat output must flush its extent and its descriptor')


class TestCreateFlushesStructuredOutput(_FlushCounting):
    """`create` makes the image it wrote durable before exiting 0."""

    def test_structured_formats_are_flushed(self):
        """Every guest-written format is flushed at the default preallocation.

        The default is `preallocation=off`, which is exactly the case
        that reached no flush before: the one `sync_all` this path had
        sat inside the `falloc|full` block, so a created qcow2 was
        durable only when it was preallocated.
        """
        flushes = {}
        with tempfile.TemporaryDirectory() as td:
            for fmt in STRUCTURED_FORMATS:
                target = Path(td) / f'made.{fmt}'
                flushes[fmt] = self.count_flushes(
                    'create', '-f', fmt, target, str(SOURCE_BYTES))
        for fmt, count in flushes.items():
            self.assertGreaterEqual(
                count, 1,
                f'create -f {fmt} exited 0 with its output unflushed: {flushes}')

    def test_a_raw_create_flushes_exactly_once(self):
        """`create -f raw` issues one flush where qemu-img issues none.

        The twin of `test_a_raw_target_is_not_flushed`, and the
        divergence this module's own table records in its raw row:
        instar is the stricter of the two tools here, it predates #946
        and it is left alone deliberately.

        Exactly one, so that both directions are pinned. Dropping to
        zero would align instar with qemu-img, which is a decision
        nobody has made and which this suite would otherwise welcome
        silently -- the structured assertions are all `>= 1`, so a raw
        create is the one output whose flush could vanish without any
        of them noticing. Rising above one would be a new divergence in
        the other direction, where the documented posture is a single
        `fsync` per output file after the last write.
        """
        with tempfile.TemporaryDirectory() as td:
            count = self.count_flushes(
                'create', '-f', 'raw', Path(td) / 'made.raw', str(SOURCE_BYTES))
        self.assertEqual(
            count, 1,
            'create -f raw issued %d flushes, where docs/quirks/output.md '
            'records exactly one' % count)


class TestAFailedFlushIsReported(StraceInjectionMixin, InstarTestBase):
    """A flush that fails is reported, and each subcommand's rule decides the file.

    The other classes here count the flush a run issues. This one fails
    it. `flush_one_output` returning `Err` for a regular file is new
    behaviour -- it changes the exit status, and for `create` it deletes
    the output -- and docs/quirks/output.md's "A flush that fails" states a
    deliberately *opposite* outcome per subcommand:

    | Subcommand | After a failed flush |
    |---|---|
    | `convert` and `dd` | the finished image is kept |
    | `create` | the image is removed, if this run created the file |

    Neither is an oversight; each follows the rule its own subcommand
    states for a failed run, and a finished-but-unflushed image is
    "holding bytes" to one rule and "a file this run made" to the other.
    Documented is not measured, though, and by this change's own standard
    -- a guard whose mutant was never run is a guard nobody has shown can
    fail -- the strictness of the regular-file arm was unproven until
    these ran.

    The failure is injected with `strace -e inject=fsync:error=EIO`, the
    same rig `TestCopyReadFailure` and `TestFailedOutputFile` use for a
    failing read. Injecting into every `fsync` is unambiguous here
    because the flush is the only one in the run: that is what
    `TestConvertFlushesStructuredOutput` measures, against a tree where
    the count was zero.

    What proves the injection landed is the errno in the message. `EIO`
    cannot arise from a conversion into a `TemporaryDirectory`, so a run
    that reports it reports the injected failure and not one of its own.
    """

    #: Small: each of these runs a guest under ptrace, and the image's
    #: size is irrelevant to whether its flush was reported.
    SIZE_BYTES = 1024 * 1024

    def make_source(self, directory):
        source = Path(directory) / 'src.raw'
        source.write_bytes(bytes(range(256)) * (self.SIZE_BYTES // 256))
        return source

    def run_with_a_failing_flush(self, *argv, timeout=300):
        """Run instar with every `fsync` failing EIO; return the process.

        `-e trace=fsync` keeps the trace to the calls being injected
        into, which is what injection needs: strace can only inject into
        a syscall it traces.

        The capability probe gets a directory of its own rather than the
        caller's: it writes a trace file, and two of these tests assert
        on exactly which files are left in the output's directory.
        """
        with tempfile.TemporaryDirectory() as probe_dir:
            self._require_strace_injection(probe_dir)
        cmd = ['strace', '-f', '-qq', '-e', 'trace=fsync',
               '-e', 'inject=fsync:error=EIO', '-o', '/dev/null',
               str(self.get_instar_binary()), *[str(a) for a in argv]]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

    def assert_reported_the_failed_flush(self, result, name):
        """The run failed, and said that flushing *name* is what failed."""
        self.assertNotEqual(
            result.returncode, 0,
            f'a run whose flush failed exited 0: {result.stdout}{result.stderr}')
        self.assertIn('flushing the output image', result.stderr)
        self.assertIn(name, result.stderr)
        # The injected errno, which is also the proof the injection
        # landed: nothing else in these runs can produce EIO.
        self.assertIn(os.strerror(errno.EIO), result.stderr)

    def test_convert_keeps_the_image_whose_flush_failed(self):
        """`convert`'s rule keeps an output holding bytes, unflushed or not.

        Those bytes are the only record of how far the run got, which is
        what "What a failed conversion leaves behind" in convert.md
        promises -- and here the run got all the way to the end.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            target = Path(td) / 'out.qcow2'
            r = self.run_with_a_failing_flush(
                'convert', '-O', 'qcow2', source, target)
            self.assert_reported_the_failed_flush(r, 'out.qcow2')
            self.assertTrue(
                target.exists(),
                'convert removed a finished image because only its flush failed')
            self.assertGreater(
                target.stat().st_size, 0,
                'the image convert kept is empty, so it is not the finished one')

    def test_create_removes_an_image_it_made_whose_flush_failed(self):
        """`create`'s rule removes a file this run brought into existence.

        Whatever that file holds, which here is a complete image. The
        opposite answer to convert's, from the same failure, on purpose:
        create.md's promise is about which *file* existed before the
        run, not about how much of it was written.
        """
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / 'made.qcow2'
            r = self.run_with_a_failing_flush(
                'create', '-f', 'qcow2', target, str(self.SIZE_BYTES))
            self.assert_reported_the_failed_flush(r, 'made.qcow2')
            self.assertFalse(
                target.exists(),
                'create kept an image it made after the run failed')
            self.assertEqual(
                sorted(p.name for p in Path(td).iterdir()), [],
                'create left something behind in the output directory')

    def test_create_keeps_an_image_it_found_whose_flush_failed(self):
        """A file the user already had is theirs, however the run ends.

        The half of #985 that a failed flush can reach: the flush is the
        last thing `create` does, so before this change it was the one
        failure that could not happen there, and it is now the one that
        most plausibly does.
        """
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / 'mine.qcow2'
            target.write_bytes(b'bytes the user had')
            r = self.run_with_a_failing_flush(
                'create', '-f', 'qcow2', target, str(self.SIZE_BYTES))
            self.assert_reported_the_failed_flush(r, 'mine.qcow2')
            self.assertTrue(
                target.exists(),
                'create deleted a file it did not make because a flush failed')
