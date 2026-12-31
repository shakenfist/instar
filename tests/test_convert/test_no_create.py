"""`convert -n`, and targets that are device nodes."""

import errno
import json
import os
import resource
import signal
import subprocess
import tempfile
from pathlib import Path

from base import QEMU_TOOL_TIMEOUT, InstarTestBase
from helpers import vhdx_structure


class TestConvertNoCreate(InstarTestBase):
    """`convert --no-create` writes into the target it was given.

    `-n` had never worked for any format: `execute_convert` opened the
    target through `BackingStore::open`, which is hard-wired to
    `create(true).truncate(true)`, so the target was emptied and its
    capacity then read from its now-zero length. Every run died at the
    first write "exceeds capacity 0" with the user's image already gone
    (#951). `docs/convert.md` promised the opposite: a target given with
    `--no-create` is "kept, whatever it holds".

    The oracle is `qemu-img convert -n`, measured on 10.0.13: it writes
    into the target, leaves the target's own length alone, and refuses a
    target smaller than the source rather than growing it.
    """

    #: Source size, and the target sizes either side of it.
    SOURCE_BYTES = 1024 * 1024
    LARGER_TARGET = 2 * 1024 * 1024
    SMALLER_TARGET = 512 * 1024

    def run_convert_n(self, source, target, *extra, cwd=None, preexec_fn=None, timeout=120):
        cmd = [str(self.get_instar_binary()), 'convert', '-n', '-O', 'raw',
               *[str(a) for a in extra], str(source), str(target)]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           cwd=cwd, preexec_fn=preexec_fn)
        return r.stdout, r.stderr, r.returncode

    def make_source(self, directory):
        """A source whose bytes are recognisable and not all zero."""
        source = Path(directory) / 'src.raw'
        source.write_bytes(bytes(range(256)) * (self.SOURCE_BYTES // 256))
        return source

    def test_no_create_writes_into_the_target(self):
        """A `-n` conversion succeeds and matches `qemu-img convert -n` byte for byte.

        Both tools are given an identically pre-filled target larger than
        the source, so the comparison covers what each leaves in the tail
        past the source's end as well as the converted bytes.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            filler = b'\xcd' * self.LARGER_TARGET
            targets = {}
            for tool in ('instar', 'qemu'):
                target = Path(td) / f'{tool}.raw'
                target.write_bytes(filler)
                if tool == 'instar':
                    _, stderr, rc = self.run_convert_n(source, target)
                else:
                    r = subprocess.run(
                        ['qemu-img', 'convert', '-n', '-O', 'raw', str(source), str(target)],
                        capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
                    stderr, rc = r.stderr, r.returncode
                self.assertEqual(rc, 0, f'{tool} convert -n failed: {stderr}')
                targets[tool] = target.read_bytes()
            self.assertEqual(len(targets['qemu']), self.LARGER_TARGET,
                             'the oracle changed: qemu-img resized the target')
            self.assertEqual(len(targets['instar']), len(targets['qemu']),
                             'instar changed the length of a target it was given')
            self.assert_bytes_identical(targets['instar'], targets['qemu'],
                                        'instar convert -n differs from qemu-img convert -n')

    def test_no_create_keeps_the_target_when_a_write_fails(self):
        """A `-n` run that fails part-way leaves the target holding bytes.

        The test #945's review asked for, which could not be written until
        this worked: before the fix the run died at capacity 0 having
        already emptied the target, so there was nothing to inject into.
        A file-size limit below the target's size fails the writes past
        it, so the run fails with the target still there.
        """
        def limit_file_size():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            half = TestConvertNoCreate.SOURCE_BYTES // 2
            resource.setrlimit(resource.RLIMIT_FSIZE, (half, half))

        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            target = Path(td) / 'tgt.raw'
            target.write_bytes(b'\xcd' * self.LARGER_TARGET)
            _, stderr, rc = self.run_convert_n(source, target, preexec_fn=limit_file_size)
            self.assertNotEqual(rc, 0, 'the injected write failure did not fail the run')
            # The injected failure is named, so this cannot pass on an
            # earlier unrelated one. A file-size limit applies to every
            # file the process writes, and a run that failed before
            # reaching the target leaves it present and the right length
            # for the wrong reason -- untouched rather than written into
            # and kept.
            self.assertIn(f'writing the output image, {target}, failed at offset', stderr)
            self.assertIn(os.strerror(errno.EFBIG), stderr)
            self.assertTrue(target.exists(), f'the target was removed: {stderr}')
            self.assertEqual(target.stat().st_size, self.LARGER_TARGET,
                             f'the target was resized: {stderr}')

    def test_no_create_grows_a_structured_target(self):
        """A qcow2 `-n` target grows past its own file length.

        The capacity a `-n` run exposes cannot come from the target's
        current length: a freshly created qcow2 is a couple of hundred
        kilobytes and the conversion has to write megabytes into it.
        qemu-img does the same -- measured on 10.0.13, a 196,616-byte
        target comes back 1,376,256 bytes -- so the capacity is the one a
        created target would get, floored at the file's own length.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            target = Path(td) / 'tgt.qcow2'
            create = subprocess.run(
                ['qemu-img', 'create', '-q', '-f', 'qcow2', str(target),
                 str(self.SOURCE_BYTES)],
                capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(create.returncode, 0, create.stderr)
            before = target.stat().st_size

            cmd = [str(self.get_instar_binary()), 'convert', '-n', '-O', 'qcow2',
                   str(source), str(target)]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 0, f'convert -n -O qcow2 failed: {r.stderr}')
            self.assertGreater(target.stat().st_size, before,
                               'the target did not grow, so the capacity was its old length')

            check = subprocess.run(['qemu-img', 'check', str(target)],
                                   capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)

            # The bytes, read back through qemu rather than through the
            # writer that just produced them.
            flat = Path(td) / 'readback.raw'
            back = subprocess.run(
                ['qemu-img', 'convert', '-O', 'raw', str(target), str(flat)],
                capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(back.returncode, 0, back.stderr)
            self.assert_bytes_identical(flat.read_bytes(), source.read_bytes(),
                                        'the qcow2 target does not read back as the source')

    #: A source whose virtual size is not a whole number of output
    #: sectors, so the guest writes a zero-padded final sector past the
    #: end of the image. Every `-n` case above it uses a 1 MiB source,
    #: which is a whole number of 64 KiB sectors and so never produced
    #: that padded write at all. It *is* a whole number of 512-byte
    #: units, so the image's virtual size is its file length; the one
    #: case below that needs those two to differ says so.
    NON_ALIGNED_BYTES = 1024 * 1024 + 512

    def make_non_aligned_source(self, directory, size=None):
        """A source whose virtual size is not a multiple of the output sector size."""
        size = self.NON_ALIGNED_BYTES if size is None else size
        source = Path(directory) / 'unaligned.raw'
        pattern = bytes(range(256)) * ((size // 256) + 1)
        source.write_bytes(pattern[:size])
        return source

    def assert_matches_qemu_no_create(self, source, target_bytes, *extra, filler=b'\xcd'):
        """Run both tools into identically pre-filled targets and require identical results.

        The oracle does the work here. `qemu-img convert -n` writes the
        image and nothing else, so every byte of the target past the
        source's virtual size is still the filler afterwards -- which
        makes "did instar touch bytes it had no business touching" a
        byte-for-byte comparison rather than a list of offsets this test
        has to derive for itself.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            written = {}
            for tool in ('instar', 'qemu'):
                target = Path(td) / f'{tool}.raw'
                target.write_bytes(filler * target_bytes)
                if tool == 'instar':
                    _, stderr, rc = self.run_convert_n(source, target, *extra, timeout=300)
                else:
                    r = subprocess.run(
                        ['qemu-img', 'convert', '-n', '-O', 'raw', str(source), str(target)],
                        capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
                    stderr, rc = r.stderr, r.returncode
                self.assertEqual(rc, 0, f'{tool} convert -n failed: {stderr}')
                written[tool] = target.read_bytes()
            self.assertEqual(len(written['qemu']), target_bytes,
                             'the oracle changed: qemu-img resized the target')
            self.assertEqual(len(written['instar']), len(written['qemu']),
                             'instar changed the length of a target it was given')
            self.assert_bytes_identical(
                written['instar'], written['qemu'],
                'instar convert -n differs from qemu-img convert -n')
            return written['instar']

    def test_no_create_keeps_the_bytes_under_the_padded_final_sector(self):
        """A target past the rounded capacity keeps every byte `qemu-img` leaves alone.

        The guest addresses the output in whole `--sector-size` sectors,
        so a source whose virtual size is not a multiple of one makes it
        write a final sector zero-padded out to the next boundary. For an
        output instar created that padding is discarded by the
        truncate-back. Under `-n` it lands on the user's own bytes, and
        holding the file to its original length does not put them back:
        a target longer than the rounded capacity never grew, so there
        was nothing to shorten.

        Measured on the shipping code with a 1 MiB + 512 source and a
        2 MiB target: 65,024 bytes of the target, zeroed and kept, where
        `qemu-img convert -n` leaves them untouched. The same class of
        damage as #951 and #985, arrived at by rounding instead.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_non_aligned_source(td)
            got = self.assert_matches_qemu_no_create(source, self.LARGER_TARGET)
        # The window is named rather than left to the comparison, so a
        # future oracle that also zeroed it could not make this pass.
        # The source is a whole number of 512-byte units, so it starts at
        # the end of the image.
        rounded = 1024 * 1024 + 65536
        self.assertTrue(
            all(b == 0xcd for b in got[self.NON_ALIGNED_BYTES:rounded]),
            'the guest padding was kept over the user\'s bytes past the image')

    def test_no_create_keeps_a_target_that_ends_inside_the_padded_sector(self):
        """A target between the image and the rounded capacity keeps its own bytes too.

        The instance the truncate-back pass hid: here the file does grow
        to the rounded capacity and is shortened again, so the length is
        right and the bytes below its own end are still zeroed. Four
        kilobytes of them, measured on the shipping code.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_non_aligned_source(td)
            got = self.assert_matches_qemu_no_create(source, self.NON_ALIGNED_BYTES + 4096)
        self.assertTrue(
            all(b == 0xcd for b in got[self.NON_ALIGNED_BYTES:]),
            'the guest padding was kept over the tail of a target inside the padded sector')

    def test_no_create_measures_the_window_from_the_virtual_size(self):
        """The window starts at the image's virtual size, not at the source file's length.

        The two differ, and only for a source whose length is not a
        multiple of 512: both tools round a declared virtual size up to
        512, measured on qemu-img 10.0.13, so a 1,048,676-byte raw file
        is an image of 1,049,088 bytes and the 412 bytes between are part
        of it, read as zeros. Writing them is what both tools do.

        So a window measured from the file's length instead would
        preserve the target's old bytes over 412 bytes of the image, and
        every other case here would still pass -- they all use sources
        whose length is already a whole number of 512-byte units.
        """
        unaligned = 1024 * 1024 + 100
        virtual_size = 1024 * 1024 + 512
        with tempfile.TemporaryDirectory() as td:
            source = self.make_non_aligned_source(td, unaligned)
            got = self.assert_matches_qemu_no_create(source, self.LARGER_TARGET)
        self.assertTrue(
            all(b == 0 for b in got[unaligned:virtual_size]),
            'the target\'s old bytes were preserved over part of the image itself')
        self.assertTrue(
            all(b == 0xcd for b in got[virtual_size:1024 * 1024 + 65536]),
            'the guest padding was kept over the user\'s bytes past the image')

    def test_no_create_keeps_the_window_at_a_smaller_sector_size(self):
        """The preserved window is a property of `--sector-size`, not a 64 KiB constant.

        `--sector-size 4096` with a 1 MiB + 512 source gives a
        3,584-byte window -- `[1 MiB + 512, 1 MiB + 4096)` -- rather than
        the 65,024 the default sector size gives. A fix that hard-coded
        the default would pass every other case here and leave these
        3,584 bytes zeroed.

        `--sector-size 512` is the other end of the same rule: the image
        is already a whole number of sectors, so there is no padded write
        and nothing to put back. Both are compared against the same
        oracle, which takes no sector size at all.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_non_aligned_source(td)
            got = self.assert_matches_qemu_no_create(
                source, self.LARGER_TARGET, '--sector-size', '4096')
            self.assertTrue(
                all(b == 0xcd for b in got[self.NON_ALIGNED_BYTES:1024 * 1024 + 4096]),
                'the window was measured against the default sector size '
                'rather than --sector-size')
            self.assert_matches_qemu_no_create(
                source, self.LARGER_TARGET, '--sector-size', '512')

    def test_no_create_into_an_aligned_target_is_unchanged(self):
        """A sector-aligned source has no window, and the earlier cases still hold.

        The guard on the other direction: a 1 MiB source is a whole
        number of 64 KiB sectors, so there is no padded write and nothing
        to put back. A preservation pass that wrote something anyway --
        a window computed with the wrong bound, or a read of the wrong
        offset -- would show up here as a difference from the oracle.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            self.assert_matches_qemu_no_create(source, self.LARGER_TARGET)

    def test_no_create_into_a_structured_target_holding_a_larger_image(self):
        """A `-n` qcow2 target far larger than the new image still reads back as the source.

        The case docs/convert.md's second divergence note describes, and
        the one `test_no_create_grows_a_structured_target` cannot reach:
        its target is a couple of hundred kilobytes that the new image
        immediately outgrows, so nothing of the old file survives to show
        through.

        The risk is specific. `BackingStore::open_rw_existing` neither
        creates nor truncates, so the target's existing bytes are exposed
        to the guest on *read* as well as write -- and a qcow2 writer
        reads back refcount and L1/L2 areas it has not written on the
        assumption that they read as zero. Against a file this run
        created that holds; against one the user supplied and this run
        has only partly overwritten, every such read returns the previous
        image's metadata. A fully allocated 32 MiB target is what makes
        those reads land on real data rather than on a hole.

        So the assertions are the ones the note promises: the file is
        still longer than the image (the documented stale tail), the
        image passes `qemu-img check`, and it reads back through qemu as
        the source byte for byte.

        One case per structured writer, below. All four take
        `open_rw_existing` and all four read back areas they have not
        written, so the risk is the same for each;
        `test_no_create_into_an_existing_vhdx_target` uses a freshly
        created, payload-free target, which reads as zero almost
        everywhere, so a writer assuming an unwritten region reads as
        zero would pass it. A fully allocated target is what makes the
        assumption fail. Separate methods rather than `subTest`, which
        stestr reports as a test that returned no status at all.
        """
        self.assert_no_create_into_an_allocated_target('qcow2')

    def test_no_create_into_a_structured_vmdk_target_holding_a_larger_image(self):
        """The monolithicSparse VMDK writer, against a fully allocated `-n` target."""
        self.assert_no_create_into_an_allocated_target('vmdk')

    def test_no_create_into_a_structured_vpc_target_holding_a_larger_image(self):
        """The VHD writer, against a fully allocated `-n` target."""
        self.assert_no_create_into_an_allocated_target('vpc')

    def test_no_create_into_a_structured_vhdx_target_holding_a_larger_image(self):
        """The dynamic VHDX writer, against a fully allocated `-n` target.

        The writer whose own metadata region is the subject of #883, and
        the one whose existing coverage uses a payload-free target.
        """
        self.assert_no_create_into_an_allocated_target('vhdx')

    def assert_no_create_into_an_allocated_target(self, fmt):
        """`-n` into a fully allocated `fmt` target of 32 MiB reads back as the source."""
        self._require_qemu_img()
        old_bytes = 32 * 1024 * 1024
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)

            # A target that is a real image of something else, allocated
            # across its whole length: a pre-filled raw file converted to
            # the same format, so every block is present and holds bytes
            # that are neither zero nor the source's.
            old_flat = Path(td) / 'old.raw'
            old_flat.write_bytes(b'\xcd' * old_bytes)
            target = Path(td) / f'tgt.{fmt}'
            made = subprocess.run(
                ['qemu-img', 'convert', '-O', fmt, str(old_flat), str(target)],
                capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(made.returncode, 0, made.stderr)
            before = target.stat().st_size
            self.assertGreater(before, old_bytes // 2,
                               'the pre-existing target is not allocated, so nothing can show through')

            cmd = [str(self.get_instar_binary()), 'convert', '-n', '-O', fmt,
                   str(source), str(target)]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            self.assertEqual(r.returncode, 0, f'convert -n -O {fmt} failed: {r.stderr}')

            # The documented divergence: the file keeps the old image's
            # tail, because instar writes from offset zero and never
            # truncates a structured target.
            self.assertEqual(target.stat().st_size, before,
                             'the target was resized, which --no-create promises not to do')

            check = subprocess.run(['qemu-img', 'check', str(target)],
                                   capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            # vpc has no check implementation in qemu (exit 63, "this
            # image format does not support checks"), which is the
            # oracle declining to answer rather than a finding. Named
            # rather than skipped by format, so a qemu that grows one
            # starts being believed here without an edit, and a vpc
            # image that fails a real check is still reported.
            if check.returncode != 0:
                self.assertIn('does not support checks', check.stdout + check.stderr,
                              check.stdout + check.stderr)

            info = subprocess.run(['qemu-img', 'info', '--output=json', str(target)],
                                  capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(info.returncode, 0, info.stderr)
            # vpc and vhdx round a virtual size up to their own geometry,
            # so the figure is the source's size or the next size that
            # format can express -- never the old image's 32 MiB, which
            # is what a header the new image failed to replace would
            # leave behind.
            virtual_size = json.loads(info.stdout)['virtual-size']
            self.assertGreaterEqual(virtual_size, self.SOURCE_BYTES,
                                    'the image declares less than the source it holds')
            self.assertLess(virtual_size, old_bytes,
                            'the new header did not replace the old image\'s virtual size')

            flat = Path(td) / 'readback.raw'
            back = subprocess.run(
                ['qemu-img', 'convert', '-O', 'raw', str(target), str(flat)],
                capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(back.returncode, 0, back.stderr)
            read_back = flat.read_bytes()
            self.assert_bytes_identical(read_back[:self.SOURCE_BYTES], source.read_bytes(),
                                        f'a -n {fmt} target holding an older image does not read '
                                        'back as the source')
            # Past the source, the geometry rounding reads as zero. The
            # old image's 0xcd showing through here is the defect this
            # case exists for, and it would not be caught above.
            self.assertTrue(
                all(b == 0 for b in read_back[self.SOURCE_BYTES:]),
                f'a -n {fmt} target reads back the previous image past the source\'s end')

    def test_no_create_refuses_a_monolithic_flat_target(self):
        """`-n` into a flat VMDK is refused up front, both files untouched.

        A flat VMDK is two files and only one of them is the path the user
        named. instar *derives* the extent's path from the descriptor's
        name rather than reading it out of the descriptor the target
        already has, so there is no way to write into the pair without
        rewriting the descriptor -- creating it where it was absent, and
        repointing it where it named a different extent.

        It used to do exactly that and exit 0: with a 2 MiB extent in
        place and no descriptor, `convert -n -O vmdk --subformat
        monolithicFlat` created the descriptor and shrank the extent to
        the source's virtual size. Both post-passes that finish an output
        skip the `-n` rules for a flat target -- the descriptor write is
        unconditional and the extent's `set_len` is not gated -- so the
        one output whose device file is not the path the user named was
        the one output `-n` did not protect.

        qemu-img 10.0.13 does support the case, because it opens the
        descriptor as an image and writes through the extent that
        descriptor itself names. The divergence is recorded in
        docs/convert.md.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            extent = Path(td) / 'tgt-flat.vmdk'
            extent.write_bytes(b'\xcd' * self.LARGER_TARGET)
            descriptor = Path(td) / 'tgt.vmdk'

            cmd = [str(self.get_instar_binary()), 'convert', '-n', '-O', 'vmdk',
                   '--subformat', 'monolithicFlat', str(source), str(descriptor)]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            self.assertNotEqual(r.returncode, 0, 'a flat VMDK -n target was accepted')
            self.assertIn('--no-create cannot write into the monolithicFlat VMDK target',
                          r.stderr)

            self.assertFalse(descriptor.exists(),
                             '--no-create created the descriptor it was not given')
            self.assertEqual(extent.stat().st_size, self.LARGER_TARGET,
                             '--no-create resized the extent it was given')
            self.assert_bytes_identical(extent.read_bytes(), b'\xcd' * self.LARGER_TARGET,
                                        'a refused run wrote into the extent')

    def test_no_create_refuses_a_flat_target_before_measuring_anything(self):
        """The refusal comes before the target is opened, so a missing extent is not the error.

        The refusal is about what `-n` into a flat VMDK means, not about
        what happens to be on disk: with neither file present it must
        still be the message the user gets, rather than an ENOENT from
        the extent or a short-target complaint quoting the extent's size
        under the descriptor's name.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            cmd = [str(self.get_instar_binary()), 'convert', '-n', '-O', 'vmdk',
                   '--subformat', 'monolithicFlat', str(source), str(Path(td) / 'absent.vmdk')]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn('--no-create cannot write into the monolithicFlat VMDK target',
                          r.stderr)
            self.assertNotIn('--no-create will not grow it', r.stderr)
            self.assertEqual(sorted(p.name for p in Path(td).iterdir()), ['src.raw'])

    def test_no_create_refuses_a_target_smaller_than_the_source(self):
        """A target too small is refused by name, not grown.

        qemu-img refuses the same case with "output file is smaller than
        input file" and leaves the target untouched.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            target = Path(td) / 'small.raw'
            target.write_bytes(b'\xcd' * self.SMALLER_TARGET)
            _, stderr, rc = self.run_convert_n(source, target)
            self.assertNotEqual(rc, 0, 'a short target was accepted')
            self.assertIn('--no-create will not grow it', stderr)
            self.assertIn(str(self.SMALLER_TARGET), stderr)
            self.assertEqual(target.stat().st_size, self.SMALLER_TARGET)
            self.assert_bytes_identical(target.read_bytes(), b'\xcd' * self.SMALLER_TARGET,
                                        'a refused run wrote to the target')

    def test_no_create_into_a_fixed_vpc_target_is_written(self):
        """A fixed VHD target whose length is not a multiple of the output sector size converts.

        Its only footer is in the file's last 512 bytes; probed at the
        output device's 64 KiB sector the footer is padded away and the
        target reads as `unknown`.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            target = Path(td) / 'tgt.vhd'
            subprocess.run(
                ['qemu-img', 'create', '-q', '-f', 'vpc', '-o', 'subformat=fixed',
                 str(target), str(self.SOURCE_BYTES)],
                capture_output=True, check=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertNotEqual(target.stat().st_size % 65536, 0)
            oracle = Path(td) / 'oracle.vhd'
            oracle.write_bytes(target.read_bytes())
            q = subprocess.run(
                ['qemu-img', 'convert', '-n', '-O', 'vpc', str(source), str(oracle)],
                capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(q.returncode, 0, q.stderr)

            cmd = [str(self.get_instar_binary()), 'convert', '-n', '-O', 'vpc',
                   str(source), str(target)]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 0, f'convert -n -O vpc failed: {r.stderr}')

            flat = Path(td) / 'readback.raw'
            back = subprocess.run(
                ['qemu-img', 'convert', '-O', 'raw', str(target), str(flat)],
                capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(back.returncode, 0, back.stderr)
            self.assert_bytes_identical(flat.read_bytes()[:self.SOURCE_BYTES], source.read_bytes(),
                                        'the fixed vpc target does not read back as the source')

    def assert_structured_target_refused(self, create_format, size, out_format, message):
        """A `-n` target qemu-img refuses is refused too, and left untouched (#995).

        instar writes a fresh image over a structured target, so it used
        to read nothing of it and convert into any file at all.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            target = Path(td) / 'tgt.img'
            subprocess.run(
                ['qemu-img', 'create', '-q', '-f', create_format, str(target), str(size)],
                capture_output=True, check=True, timeout=QEMU_TOOL_TIMEOUT)
            before = target.read_bytes()
            oracle = Path(td) / 'oracle.img'
            oracle.write_bytes(before)
            q = subprocess.run(
                ['qemu-img', 'convert', '-n', '-O', out_format, str(source), str(oracle)],
                capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertNotEqual(q.returncode, 0, 'the oracle accepts this target')

            cmd = [str(self.get_instar_binary()), 'convert', '-n', '-O', out_format,
                   str(source), str(target)]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            self.assertNotEqual(r.returncode, 0, f'converted into the target: {r.stdout!r}')
            self.assertIn(message, r.stderr)
            self.assert_bytes_identical(target.read_bytes(), before,
                                        'a refused run wrote to the target')

    def test_no_create_refuses_a_qcow2_target_declaring_less_than_the_source(self):
        self.assert_structured_target_refused(
            'qcow2', self.SMALLER_TARGET, 'qcow2', 'declares a virtual size of')

    def test_no_create_refuses_a_vpc_target_declaring_less_than_the_source(self):
        self.assert_structured_target_refused(
            'vpc', self.SMALLER_TARGET, 'vpc', 'declares a virtual size of')

    def test_no_create_refuses_a_target_not_in_the_output_format(self):
        self.assert_structured_target_refused(
            'raw', self.LARGER_TARGET, 'qcow2', 'is not a qcow2 image')

    def test_no_create_matches_qemu_on_a_source_with_interior_zeros(self):
        """A source with zero ranges leaves the target as qemu-img leaves it.

        The zero-skipping write path and a target that already holds
        bytes are the two halves of the question this test asks: a zero
        range the conversion declines to write leaves the target's old
        bytes showing through, where qemu-img may zero them. Every other
        `-n` case here uses a fully non-zero source, so the two paths
        never met.

        Both tools get an identically pre-filled target, so the
        comparison covers the interior zero range, the data either side
        of it, and the tail past the source's end.
        """
        self._require_qemu_img()
        source_bytes = (bytes(range(256)) * (256 * 1024 // 256)
                        + bytes(512 * 1024)
                        + bytes(range(255, -1, -1)) * (256 * 1024 // 256))
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / 'holes.raw'
            source.write_bytes(source_bytes)
            filler = b'\xcd' * (len(source_bytes) + 64 * 1024)
            results = {}
            for tool in ('instar', 'qemu'):
                target = Path(td) / f'{tool}.raw'
                target.write_bytes(filler)
                if tool == 'instar':
                    _, stderr, rc = self.run_convert_n(source, target)
                else:
                    r = subprocess.run(
                        ['qemu-img', 'convert', '-n', '-O', 'raw', str(source), str(target)],
                        capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
                    stderr, rc = r.stderr, r.returncode
                self.assertEqual(rc, 0, f'{tool} convert -n failed: {stderr}')
                results[tool] = target.read_bytes()
            self.assertEqual(len(results['instar']), len(results['qemu']),
                             'instar changed the length of a target it was given')
            self.assert_bytes_identical(results['instar'], results['qemu'],
                                        'a source with interior zeros left a different target')

    def test_no_create_accepts_a_target_of_exactly_the_source_size(self):
        """A target exactly the source's size is written into, not refused.

        `docs/convert.md` promises it, and the refusal measured the
        target against the sector-rounded capacity virtio exposes rather
        than against the source's virtual size. `--sector-size` defaults
        to 65536, so any source whose virtual size is not a multiple of
        64 KiB had its exactly-sized target refused.

        The length is checked as well: the guest writes whole sectors
        and the capacity is rounded up, so the same rounding could leave
        the target longer than the user set it.
        """
        self._require_qemu_img()
        exact = 1024 * 1024 + 512
        self.assertNotEqual(exact % 65536, 0,
                            'the default sector size has to round this size up')
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / 'src.raw'
            source.write_bytes((bytes(range(256)) * (exact // 256 + 1))[:exact])
            results = {}
            for tool in ('instar', 'qemu'):
                target = Path(td) / f'{tool}.raw'
                target.write_bytes(b'\xcd' * exact)
                if tool == 'instar':
                    _, stderr, rc = self.run_convert_n(source, target)
                else:
                    r = subprocess.run(
                        ['qemu-img', 'convert', '-n', '-O', 'raw', str(source), str(target)],
                        capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
                    stderr, rc = r.stderr, r.returncode
                self.assertEqual(rc, 0, f'{tool} convert -n refused an exactly-sized target: {stderr}')
                self.assertEqual(target.stat().st_size, exact,
                                 f'{tool} changed the length of an exactly-sized target')
                results[tool] = target.read_bytes()
            self.assert_bytes_identical(results['instar'], results['qemu'],
                                        'an exactly-sized target came back different')

    def test_no_create_follows_a_symlinked_target(self):
        """A symlink to a large enough target is written through, not refused.

        The refusal stat'ed the path without following the link, so it
        measured the length of the path the link holds -- a few bytes --
        and refused every symlinked target as short. qemu-img follows
        the link, and so does the open that writes the image.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            real = Path(td) / 'real.raw'
            real.write_bytes(b'\xcd' * self.LARGER_TARGET)
            link = Path(td) / 'link.raw'
            link.symlink_to(real)
            _, stderr, rc = self.run_convert_n(source, link)
            self.assertEqual(rc, 0, f'a symlinked target was refused: {stderr}')
            self.assertTrue(link.is_symlink(), 'the link was replaced with a file')
            self.assertEqual(real.stat().st_size, self.LARGER_TARGET,
                             'the length of the file behind the link changed')
            self.assert_bytes_identical(real.read_bytes()[:self.SOURCE_BYTES],
                                        source.read_bytes(),
                                        'the image was not written through the link')

    def test_no_create_refuses_a_symlink_to_a_short_target(self):
        """Following the link cuts both ways: a link to a short file is refused.

        This is the assertion that tells following the link from not
        measuring it at all. With `symlink_metadata` a symlinked target
        is not a regular file, so the refusal never looks at it and a
        link to a file far too small is accepted -- and then written
        past its end, growing the user's file. Measuring the file the
        link points at refuses it with the same message a direct target
        gets.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            real = Path(td) / 'real.raw'
            real.write_bytes(b'\xcd' * self.SMALLER_TARGET)
            link = Path(td) / 'link.raw'
            link.symlink_to(real)
            _, stderr, rc = self.run_convert_n(source, link)
            self.assertNotEqual(rc, 0, 'a link to a short target was accepted')
            self.assertIn('--no-create will not grow it', stderr)
            self.assertIn(str(self.SMALLER_TARGET), stderr)
            self.assertEqual(real.stat().st_size, self.SMALLER_TARGET,
                             'a refused run resized the file behind the link')

    def test_no_create_accepts_a_character_device_target(self):
        """A device node is not measured as a file, so `-n` into one works.

        A device's `st_size` is 0 and its capacity is not its `st_size`,
        so measuring it as a file refused `convert -n -O raw src
        /dev/sdX` -- the canonical use of `-n` -- as "0 bytes". A device
        is measured from the descriptor instead, with a seek to the end,
        and `/dev/null` answers 0 there as well: a zero from the seek is
        the absence of a capacity rather than a capacity of zero, so it
        is accepted. That fallback is what this pins, and it is what
        keeps the device measurement from reinstating the "0 bytes"
        refusal by the other route.

        `/dev/null` is the device every host has and no test can damage.
        A device with a real capacity takes the other half of the same
        branch -- refused when it is too small -- which needs a loop
        device and privileges this suite does not have; see
        `BackingStore::device_capacity`'s unit tests and the
        "Partly measured" note in docs/convert.md.
        """
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            _, stderr, rc = self.run_convert_n(source, Path('/dev/null'))
            self.assertEqual(rc, 0, f'a device-node target was refused: {stderr}')
            self.assertNotIn('--no-create will not grow it', stderr)

    def test_no_create_into_an_existing_vhdx_target(self):
        """A dynamic VHDX `-n` target comes back covering its own regions.

        The #883 extension runs on a `-n` target too, where the file
        being extended is the user's. Growing a structured target is
        documented and is what qemu-img does; ending inside a region the
        image declares is the defect, so both are pinned here.
        """
        self._require_qemu_img()
        self.skip_unless_qemu_supports('vhdx')
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / 'zero.raw'
            with open(source, 'wb') as f:
                f.truncate(64 * 1024 * 1024)
            target = Path(td) / 'tgt.vhdx'
            create = subprocess.run(
                ['qemu-img', 'create', '-q', '-f', 'vhdx', '-o', 'subformat=dynamic',
                 str(target), str(64 * 1024 * 1024)],
                capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(create.returncode, 0, create.stderr)

            cmd = [str(self.get_instar_binary()), 'convert', '-n', '-O', 'vhdx',
                   str(source), str(target)]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            self.assertEqual(r.returncode, 0, f'convert -n -O vhdx failed: {r.stderr}')

            structure = vhdx_structure.parse_vhdx(target)
            declared_end = max(region.offset + region.length
                               for region in structure.region_table_1)
            self.assertGreaterEqual(
                target.stat().st_size, declared_end,
                'the target ends inside a region its own region table declares')
            info = subprocess.run(['qemu-img', 'info', '--output=json', str(target)],
                                  capture_output=True, text=True, timeout=QEMU_TOOL_TIMEOUT)
            self.assertEqual(info.returncode, 0, info.stderr)

    def test_no_create_refuses_a_missing_target(self):
        """`-n` never creates: a target that is not there is refused."""
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            target = Path(td) / 'absent.raw'
            _, stderr, rc = self.run_convert_n(source, target)
            self.assertNotEqual(rc, 0, 'a missing target was created')
            self.assertIn('No such file or directory', stderr)
            self.assertFalse(target.exists(), '--no-create created the target')


class TestStructuredOutputToADeviceNode(InstarTestBase):
    """A structured conversion into a device node finishes instead of failing at the end.

    The two post-passes that finish an output -- extending a dynamic
    VHDX to the end of its declared metadata region (#883) and flushing
    a structured image before reporting success (#946) -- are both
    defined in terms of a file this run sized and dirtied. A device node
    is neither. `ftruncate` on a character device fails with `EINVAL`,
    and so does `fsync` on `/dev/null`, whose `null_fops` defines no
    `fsync` at all, so running either unconditionally failed the
    conversion at the very end, after the whole image had been written.

    That contradicted two tables this change added: `docs/convert.md`
    says a device target is "written into, not measured as a file", and
    the failed-conversion table treats a node as the user's to leave
    alone. `test_no_create_accepts_a_character_device_target` covers the
    same ground for `-O raw`, which takes neither post-pass, so these
    are the cases that reach them.

    `/dev/null` is the device every host has and no test can damage. A
    block device takes the flush branch for real -- it can be flushed,
    and is -- but needs a loop device and privileges this suite does not
    have.
    """

    DEVICE = Path('/dev/null')
    SOURCE_BYTES = 1024 * 1024

    def make_source(self, directory):
        """A source with recognisable, non-zero bytes."""
        source = Path(directory) / 'src.raw'
        source.write_bytes(bytes(range(256)) * (self.SOURCE_BYTES // 256))
        return source

    def convert_to_device(self, *args, timeout=120):
        cmd = [str(self.get_instar_binary()), 'convert', *[str(a) for a in args]]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout, r.stderr, r.returncode

    def assert_device_conversion_succeeds(self, *args):
        """Convert into /dev/null and require a clean exit."""
        with tempfile.TemporaryDirectory() as td:
            source = self.make_source(td)
            _, stderr, rc = self.convert_to_device(*args, source, self.DEVICE)
            self.assertEqual(rc, 0, f'a device-node target was refused: {stderr}')
            # The two failures this guards against are named, so a
            # future refusal for one of these reasons is reported as
            # itself rather than as a bare exit status.
            self.assertNotIn('to flush it failed', stderr)
            self.assertNotIn('end of its metadata region', stderr)

    def test_qcow2_to_a_character_device(self):
        """`convert -O qcow2` into /dev/null reaches the flush and survives it."""
        self.assert_device_conversion_succeeds('-O', 'qcow2')

    def test_vhdx_to_a_character_device(self):
        """`convert -O vhdx` takes the #883 extension branch as well as the flush."""
        self.assert_device_conversion_succeeds('-O', 'vhdx')

    def test_no_create_qcow2_to_a_character_device(self):
        """The `-n` path documents a device target as written into, so it must finish."""
        self.assert_device_conversion_succeeds('-n', '-O', 'qcow2')

    def test_no_create_vhdx_to_a_character_device(self):
        """`-n -O vhdx` is the case both post-passes and the `-n` docs meet."""
        self.assert_device_conversion_succeeds('-n', '-O', 'vhdx')
