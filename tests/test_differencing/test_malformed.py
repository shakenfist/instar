"""Hostile parent locators and malformed VHD and VHDX images, and how instar refuses or reports them.

* `TestVhdxBlockOffsetsNamingTheImagesOwnStructure` -- the
  op-consistency half: one VHDX whose BAT names a block inside the
  image's own structure, and the one answer `convert`, `map`,
  `measure` and `check` must give about it.
* `TestDifferencingAdversarialLocators` -- the six hostile
  parent-locator fixtures: declined during chain discovery, reported
  but never followed by `info`.
* `TestDifferencingInfoValidatesTheDynamicHeader` -- `info` will not
  decode a parent name out of a `data_offset` that does not point at a
  `cxsparse` header.
"""

import json
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

from helpers.differencing import DifferencingTestBase


# Structurally valid differencing VHDs whose parent name and locator
# entries were built to be hostile: absolute POSIX paths, relative
# traversal, UNC, a URL, an unterminated 512-byte name, and eight
# mutually-contradictory locator entries. They live in
# `custom/audit/` rather than `custom/format-coverage/` because their
# point is what a reader must *not* do with a locator, not what a
# differencing image looks like.
#
# They matter to this suite for two reasons. The composing operations
# must refuse them like any other differencing image -- a hostile
# locator must not become a route to a read instar would otherwise
# decline. And `info`, which reports rather than refuses, now prints
# these strings: the refusal has moved the attacker-shaped path from
# "never seen" to "rendered in a user-facing field", so what is
# rendered needs pinning.
ADVERSARIAL_LOCATOR_FIXTURES = (
    ('vhd-diff-locator-etc-passwd', '/etc/passwd'),
    ('vhd-diff-locator-dotdot', '../../../etc/passwd'),
    ('vhd-diff-locator-unc', '\\\\attacker\\share\\probe'),
    ('vhd-diff-locator-url', 'http://attacker.example/probe'),
    ('vhd-diff-locator-overlong', '/overlong-'),
    ('vhd-diff-locator-conflicting', 'conflict-parent-name.vhd'),
)

# The stderr reason the reporting walk gives for each fixture above,
# from `UnresolvedParent::describe` (`src/vmm/src/main.rs`). A one-image
# chain alone cannot tell "the allowlist correctly rejected this" apart
# from "resolution silently failed", and these six fixtures do not all
# fail for the same reason -- measured directly against the built binary,
# not assumed:
#
# * `/etc/passwd`, the overlong `/overlong-...` name and the `../../../`
#   traversal are all outside the backing allowlist (the child's own
#   directory), so each is refused as such. Whether the path they name
#   exists on the host plays no part: an absolute reference outside the
#   allowlist is never probed, and a `..` escape is judged from its
#   spelling before anything is looked at. An image must not be able to
#   learn whether a host path exists from the reason it is given.
# * the UNC path (a Windows absolute path) and the URL (a scheme, never
#   fetched from inside an image) are classified before the allowlist.
# * the conflicting-name fixture names something that plain path
#   resolution never finds beside the child, so it ends at "was not
#   found" -- inside the allowlist, where that is a fact about the
#   image's own directory.
#
# So there is exactly one answer per fixture, whatever the host and
# wherever the testdata tree sits.
ADVERSARIAL_LOCATOR_REASONS = {
    'vhd-diff-locator-etc-passwd': "parent '/etc/passwd' is outside the backing file allowlist",
    'vhd-diff-locator-dotdot': "parent '../../../etc/passwd' is outside the backing file allowlist",
    'vhd-diff-locator-unc': (
        "parent '\\\\attacker\\share\\probe' is written in Windows convention and cannot be "
        "resolved on this host"
    ),
    'vhd-diff-locator-url': "parent 'http://attacker.example/probe' carries a URL scheme",
    'vhd-diff-locator-overlong': 'is outside the backing file allowlist',
    'vhd-diff-locator-conflicting': "parent 'conflict-parent-name.vhd' was not found",
}

# The error the *composing* walk gives for the same six fixtures.
# `convert` resolves a differencing parent now, so a hostile locator is
# declined by `validate_backing_path` during chain discovery rather than
# by the guest -- one step earlier, before any device is attached. These
# strings are the scope policy's, the allowlist's and the filesystem's,
# measured against the built binary rather than assumed.
#
# As in the reporting walk there is one answer per fixture, independent
# of the host. The three that are absolute or `..`-escaping references
# (`/etc/passwd`, the traversal and the overlong name) are outside the
# allowlist and are refused before the filesystem is consulted. The
# conflicting-name fixture is "not found" inside the allowlist.
#
# The UNC fixture is classified, like the reporting walk's answer and
# for the same reason (#899): a reference in Windows convention names no
# file on this host, so joining it onto the child's directory and
# reporting what was or was not there made the refusal depend on a file
# instar was never going to open. It is now refused before the
# filesystem is consulted, which is also the oracle property this
# directory's fixtures exist to protect. The URL fixture is classified
# the same way, as a reference carrying a URL scheme: a reference inside
# an image is never fetched, only the operator's own input is.
COMPOSING_LOCATOR_REASONS = {
    'vhd-diff-locator-etc-passwd': "Backing file '/etc/passwd' is outside allowed paths",
    'vhd-diff-locator-dotdot': 'is outside allowed paths',
    'vhd-diff-locator-unc': 'records a reference in Windows convention',
    'vhd-diff-locator-url': 'records a reference carrying a URL scheme (http://attacker.example/probe)',
    'vhd-diff-locator-overlong': 'is outside allowed paths',
    'vhd-diff-locator-conflicting': 'Backing file not found',
}


class TestVhdxBlockOffsetsNamingTheImagesOwnStructure(DifferencingTestBase):
    """One malformed VHDX, four operations, one answer.

    This is the op-consistency half of this suite rather than the
    differencing half, and it is here because it is the same question:
    does every operation that reads a VHDX agree about what a valid
    payload block is? The chain-walking readers behind `convert`, `dd`,
    `compare`, `bench` and `rebase` refuse a payload block on two
    independent grounds -- its file offset is zero, where the file
    identifier and the headers live, or its byte range overlaps a
    region the image's own region table declares. `map` and `measure`
    walk the whole BAT instead of looking a block up, and they applied
    neither test until recently (issue #634). `check` has its own,
    entirely separate VHDX validation and applied neither either.

    Measured at the CLI before `check` gained them: on an image whose
    first payload BAT entry was repointed at the metadata region, at
    the BAT region, or at offset zero, `convert` exited 1, `map` and
    `measure` refused by name with exit 1, and `check` printed "No
    errors were found on the image." and exited 0 for all three. A
    clean verdict on an image no reader will open is the one answer
    `check` must never give, so the two tests are now counted
    corruptions there -- exit 2, which is `check`'s code for "this
    image is damaged", not the readers' exit 1 for "I cannot read
    this".

    The fixtures are built here rather than shipped. `qemu-img convert
    -O vhdx -o block_size=1M` lays the BAT region at 0x200000 and the
    metadata region at 0x300000 with the payload starting at 0x800000,
    and each malformed image is that image with one 8-byte BAT entry
    rewritten. The test asserts that geometry from the image's own
    region table rather than assuming it, because every one of these
    offsets is only malformed relative to what the image declares.

    Two controls, and the second is the one that matters:

    * The untouched image, so the tests are not passing because a
      guard refuses everything.
    * An extra, unrecognised region declared at EOF, past every
      payload block. SPEC(VHDX) does not require a region to precede
      the blocks it coexists with, so an implementation that replaced
      the overlap test with a high-water mark would still pass all
      three malformed cases -- a block inside a region is also below
      the highest region's end -- and would refuse this well-formed
      image. Only this control tells the two apart.

    A region-table edit needs its CRC-32C recomputed and a BAT entry
    edit does not, which is why only the trailing-region control
    carries a checksum fixup: the readers' `VhdxState::init`
    deliberately skips the region table CRC, but `check` validates it,
    and a fixture that broke it would be measuring "check rejects a bad
    checksum" instead of anything about block offsets.
    """

    REGION_TABLE_OFFSETS = (0x30000, 0x40000)
    REGION_TABLE_LENGTH = 0x10000
    REGION_TABLE_CHECKSUM_OFFSET = 4
    REGION_TABLE_ENTRY_COUNT_OFFSET = 8
    REGION_TABLE_HEADER_SIZE = 16
    REGION_TABLE_ENTRY_SIZE = 32
    BAT_REGION_GUID = bytes.fromhex('6677c22d23f600429d64115e9bfd4a08')
    METADATA_REGION_GUID = bytes.fromhex('06a27c8b90479a4bb8fe575f050f886e')

    BAT_ENTRY_STATE_MASK = 0x7
    BAT_ENTRY_OFFSET_MASK = 0xfffffffffff00000
    PAYLOAD_BLOCK_FULLY_PRESENT = 6

    # The geometry `-o block_size=1M` produces, asserted rather than
    # trusted: if a future qemu-img lays these out differently, the
    # fixtures stop being malformed and the tests must say so loudly
    # instead of passing on a clean image.
    BLOCK_SIZE = 0x100000
    EXPECTED_BAT_REGION_OFFSET = 0x200000
    EXPECTED_METADATA_REGION_OFFSET = 0x300000
    SOURCE_SIZE = 4 * 0x100000

    def _require_qemu_img(self):
        if shutil.which('qemu-img') is None:
            self.skipTest('qemu-img is required to build a VHDX fixture')

    @staticmethod
    def _crc32c(data: bytes, checksum_offset: int) -> int:
        """CRC-32C (Castagnoli) over `data`, treating the checksum as zero.

        Written out rather than imported: `zlib.crc32` is CRC-32 with a
        different polynomial, and no CRC-32C lives in the standard
        library. The polynomial is the bit-reversed 0x1edc6f41 the VHDX
        specification names.
        """
        crc = 0xffffffff
        for i, byte in enumerate(data):
            if checksum_offset <= i < checksum_offset + 4:
                byte = 0
            crc ^= byte
            for _ in range(8):
                crc = (crc >> 1) ^ 0x82f63b78 if crc & 1 else crc >> 1
        return crc ^ 0xffffffff

    def _declared_regions(self, data: bytes, table_offset: int):
        """Every `(guid, file_offset, length)` one region table declares."""
        signature = data[table_offset:table_offset + 4]
        self.assertEqual(
            b'regi', signature,
            f'no region table signature at {table_offset:#x}: {signature!r}'
        )
        stored = int.from_bytes(
            data[table_offset + self.REGION_TABLE_CHECKSUM_OFFSET:
                 table_offset + self.REGION_TABLE_CHECKSUM_OFFSET + 4],
            'little'
        )
        computed = self._crc32c(
            data[table_offset:table_offset + self.REGION_TABLE_LENGTH],
            self.REGION_TABLE_CHECKSUM_OFFSET
        )
        self.assertEqual(
            computed, stored,
            f'region table at {table_offset:#x} has a stale CRC-32C '
            f'({stored:#010x} stored, {computed:#010x} computed): `check` '
            f'validates it, so this fixture would measure the checksum '
            f'rather than the block offset under test'
        )
        count = int.from_bytes(
            data[table_offset + self.REGION_TABLE_ENTRY_COUNT_OFFSET:
                 table_offset + self.REGION_TABLE_ENTRY_COUNT_OFFSET + 4],
            'little'
        )
        regions = []
        for i in range(count):
            at = (table_offset + self.REGION_TABLE_HEADER_SIZE
                  + i * self.REGION_TABLE_ENTRY_SIZE)
            regions.append((
                bytes(data[at:at + 16]),
                int.from_bytes(data[at + 16:at + 24], 'little'),
                int.from_bytes(data[at + 24:at + 28], 'little'),
            ))
        return regions

    def _base_image(self, tmp: Path) -> Path:
        """A plain 4 MiB VHDX with 1 MiB blocks, geometry asserted."""
        source = tmp / 'source.raw'
        source.write_bytes(bytes(range(256)) * (self.SOURCE_SIZE // 256))
        image = tmp / 'clean.vhdx'
        run = subprocess.run(
            ['qemu-img', 'convert', '-f', 'raw', '-O', 'vhdx',
             '-o', 'block_size=1M', str(source), str(image)],
            capture_output=True, text=True, timeout=120
        )
        self.assertEqual(
            0, run.returncode,
            f'qemu-img could not build the VHDX fixture: '
            f'stdout={run.stdout!r} stderr={run.stderr!r}'
        )
        data = image.read_bytes()
        for table_offset in self.REGION_TABLE_OFFSETS:
            regions = dict(
                (guid, (offset, length))
                for guid, offset, length in self._declared_regions(
                    data, table_offset
                )
            )
            self.assertEqual(
                self.EXPECTED_BAT_REGION_OFFSET,
                regions.get(self.BAT_REGION_GUID, (None, None))[0],
                f'the BAT region is not where this test places its '
                f'fixtures (table at {table_offset:#x})'
            )
            self.assertEqual(
                self.EXPECTED_METADATA_REGION_OFFSET,
                regions.get(self.METADATA_REGION_GUID, (None, None))[0],
                f'the metadata region is not where this test places its '
                f'fixtures (table at {table_offset:#x})'
            )
        self.assertEqual(
            self.PAYLOAD_BLOCK_FULLY_PRESENT,
            self._first_bat_entry(data) & self.BAT_ENTRY_STATE_MASK,
            'the first payload BAT entry is not fully present, so '
            'repointing it would not exercise an allocated block'
        )
        return image

    def _first_bat_entry(self, data: bytes) -> int:
        """The image's first payload BAT entry, as a u64."""
        at = self.EXPECTED_BAT_REGION_OFFSET
        return int.from_bytes(data[at:at + 8], 'little')

    def _repointed(self, base: Path, name: str, offset: int) -> Path:
        """`base` with its first payload BAT entry moved to `offset`.

        Only the BAT entry changes, so neither region table is touched
        and neither CRC-32C needs recomputing -- which `_declared_regions`
        re-asserts for every fixture this class builds.
        """
        data = bytearray(base.read_bytes())
        at = self.EXPECTED_BAT_REGION_OFFSET
        state = self._first_bat_entry(data) & self.BAT_ENTRY_STATE_MASK
        entry = (offset & self.BAT_ENTRY_OFFSET_MASK) | state
        data[at:at + 8] = entry.to_bytes(8, 'little')
        target = base.parent / name
        target.write_bytes(bytes(data))
        return target

    def _with_trailing_region(self, base: Path, name: str) -> Path:
        """`base` with an extra unrecognised region declared at EOF.

        Both region tables gain the entry and both CRC-32Cs are
        recomputed, because `check` reads all 64 KiB of each and
        cross-validates them. Nothing reads an unrecognised region's
        bytes, so the declaration needs no backing data.
        """
        data = bytearray(base.read_bytes())
        eof = len(data)
        for table_offset in self.REGION_TABLE_OFFSETS:
            count_at = table_offset + self.REGION_TABLE_ENTRY_COUNT_OFFSET
            count = int.from_bytes(data[count_at:count_at + 4], 'little')
            at = (table_offset + self.REGION_TABLE_HEADER_SIZE
                  + count * self.REGION_TABLE_ENTRY_SIZE)
            data[at:at + 16] = bytes([0xad] * 16)
            data[at + 16:at + 24] = eof.to_bytes(8, 'little')
            data[at + 24:at + 28] = (0x1000).to_bytes(4, 'little')
            data[at + 28:at + 32] = (0).to_bytes(4, 'little')
            data[count_at:count_at + 4] = (count + 1).to_bytes(4, 'little')
            checksum_at = table_offset + self.REGION_TABLE_CHECKSUM_OFFSET
            data[checksum_at:checksum_at + 4] = b'\x00\x00\x00\x00'
            checksum = self._crc32c(
                bytes(data[table_offset:table_offset
                           + self.REGION_TABLE_LENGTH]),
                self.REGION_TABLE_CHECKSUM_OFFSET
            )
            data[checksum_at:checksum_at + 4] = checksum.to_bytes(4, 'little')
        target = base.parent / name
        target.write_bytes(bytes(data))
        return target

    def _block_overlaps_a_declared_region(self, image: Path, offset: int) -> bool:
        """Whether a block at `offset` overlaps a region `image` declares.

        Recomputed from the image's own bytes rather than inferred from
        what instar said, so the offset-zero test can assert its own
        premise -- that the overlap test cannot be what refused it.
        """
        data = image.read_bytes()
        end = offset + self.BLOCK_SIZE
        return any(
            length != 0 and offset < region_offset + length
            and region_offset < end
            for _guid, region_offset, length in self._declared_regions(
                data, self.REGION_TABLE_OFFSETS[0]
            )
        )

    def _all_five(self, image: Path, tmp: Path):
        """Run the five commands that read a VHDX BAT over one image.

        `check` twice, with and without `--chain`: it walks a chain only
        when asked, so a gate that behaved differently under the flag
        would otherwise be invisible.
        """
        output = tmp / f'{image.stem}-out.raw'
        results = {
            'convert': self.run_instar_convert(
                image, output, output_format='raw'
            ),
            'map': self.run_instar_map(image),
            'measure': self.run_instar_measure(image, '-O', 'raw'),
            'check': self.run_instar_check(image),
            'check --chain': self.run_instar_check(image, chain=True),
        }
        if output.exists():
            output.unlink()
        return results

    MALFORMED_CASES = (
        ('inside the metadata region', 'in-metadata.vhdx', 0x300000),
        ('inside the BAT region', 'in-bat.vhdx', 0x200000),
        ('at file offset zero', 'at-zero.vhdx', 0x000000),
    )

    def test_check_counts_a_block_naming_the_images_own_structure(self):
        """`check` reports each malformed image as corrupt, exit 2.

        Exit 2 exactly, not merely non-zero: 1 is a failed operation and
        63 is an unsupported format, and either would mean `check` had
        stopped rather than reported. The count is asserted too, because
        "errors were found" with a zero count is what a flag set without
        a counted corruption looks like.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as tmp:
            base = self._base_image(Path(tmp))
            for description, name, offset in self.MALFORMED_CASES:
                with self.subTest(block=description):
                    image = self._repointed(base, name, offset)
                    stdout, stderr, rc = self.run_instar_check(image)
                    self.assertEqual(
                        2, rc,
                        f'a payload block {description} must be reported '
                        f'as a corruption (exit 2), not refused and not '
                        f'waved through; stdout={stdout!r} '
                        f'stderr={stderr!r}'
                    )
                    self.assertRegex(
                        stdout, r'\b1 errors were found',
                        f'a payload block {description} must be counted; '
                        f'stdout={stdout!r}'
                    )

    def test_check_agrees_with_the_chain_flag(self):
        """`--chain` does not change what `check` decides about a block.

        The whole `(stdout, stderr, rc)` tuple is compared, not just
        the verdict line, deliberately: these are single-image
        sources, so there is no chain for the flag to report on and
        the two runs have nothing legitimate to differ about. A
        narrower assertion would pass while `--chain` reported a
        different error count or named a different ground for the same
        exit code, which is the divergence worth catching. If `--chain`
        ever grows an unconditional summary line this test will need
        the verdict line picked out instead -- that is a one-line
        change made knowingly, rather than coverage given up in
        advance.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as tmp:
            base = self._base_image(Path(tmp))
            for description, name, offset in self.MALFORMED_CASES:
                with self.subTest(block=description):
                    image = self._repointed(base, name, offset)
                    plain = self.run_instar_check(image, chain=False)
                    chained = self.run_instar_check(image, chain=True)
                    self.assertEqual(
                        plain, chained,
                        f'check --chain disagreed with check about a block '
                        f'{description}; plain={plain!r} '
                        f'chained={chained!r}'
                    )

    def test_offset_zero_is_caught_by_its_own_guard(self):
        """The overlap test provably cannot be what refuses offset zero.

        A 1 MiB block at offset zero ends exactly where the first
        declared region begins, so the two touch without overlapping.
        Without this premise asserted from the image's own region table,
        the offset-zero case would be the overlap case under a different
        name, and deleting the zero guard would leave every test here
        passing.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as tmp:
            base = self._base_image(Path(tmp))
            image = self._repointed(base, 'at-zero.vhdx', 0)
            self.assertFalse(
                self._block_overlaps_a_declared_region(image, 0),
                'a block at offset zero overlaps a declared region in '
                'this fixture, so this class no longer has independent '
                'coverage of the two guards'
            )
            for offset in (self.EXPECTED_BAT_REGION_OFFSET,
                           self.EXPECTED_METADATA_REGION_OFFSET):
                self.assertTrue(
                    self._block_overlaps_a_declared_region(image, offset),
                    f'a block at {offset:#x} must overlap a declared '
                    f'region, or the other two cases are not the overlap '
                    f'test either'
                )

    def test_every_operation_refuses_each_malformed_image(self):
        """The four-way answer, asserted as one answer.

        `convert`, `map` and `measure` fail the read with exit 1 and
        `check` reports a corruption with exit 2. The codes differ on
        purpose and both are asserted: a reader has nothing to hand
        back, while reporting a malformed image is what `check` is for.
        What must never differ is whether the image is accepted.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as tmp:
            base = self._base_image(Path(tmp))
            expected = {
                'convert': 1, 'map': 1, 'measure': 1,
                'check': 2, 'check --chain': 2,
            }
            for description, name, offset in self.MALFORMED_CASES:
                image = self._repointed(base, name, offset)
                results = self._all_five(image, Path(tmp))
                for op, (stdout, stderr, rc) in results.items():
                    with self.subTest(block=description, op=op):
                        self.assertEqual(
                            expected[op], rc,
                            f'{op} on a block {description}: expected exit '
                            f'{expected[op]}, got {rc}; stdout={stdout!r} '
                            f'stderr={stderr!r}'
                        )

    def test_map_and_measure_name_the_malformed_block_table(self):
        """Their message must not send a user hunting a format problem.

        The format was recognised and the image parsed far enough to
        walk its BAT, so "unrecognised" or "unsupported format" would be
        false. These two have their own error codes for exactly that
        reason, and this pins what the codes render as.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as tmp:
            base = self._base_image(Path(tmp))
            for description, name, offset in self.MALFORMED_CASES:
                image = self._repointed(base, name, offset)
                for op, runner, args in (
                    ('map', self.run_instar_map, ()),
                    ('measure', self.run_instar_measure, ('-O', 'raw')),
                ):
                    with self.subTest(block=description, op=op):
                        stdout, stderr, _rc = runner(image, *args)
                        combined = stdout + stderr
                        self.assertIn(
                            'the format is recognised, the image is '
                            'malformed', combined,
                            f'{op} on a block {description} must say the '
                            f'block table is malformed; '
                            f'stdout={stdout!r} stderr={stderr!r}'
                        )
                        for wrong in ('unrecognised', 'unsupported format'):
                            self.assertNotIn(
                                wrong, combined,
                                f'{op} on a block {description} must not '
                                f'claim {wrong!r}; stdout={stdout!r} '
                                f'stderr={stderr!r}'
                            )

    def test_every_operation_accepts_the_untouched_image(self):
        """The negative control: nothing here refuses a well-formed image."""
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as tmp:
            base = self._base_image(Path(tmp))
            for op, (stdout, stderr, rc) in self._all_five(
                base, Path(tmp)
            ).items():
                with self.subTest(op=op):
                    self.assertEqual(
                        0, rc,
                        f'{op} refused a plain VHDX qemu-img just wrote; '
                        f'stdout={stdout!r} stderr={stderr!r}'
                    )

    def test_every_operation_accepts_a_region_declared_after_the_blocks(self):
        """The control that separates an overlap test from a high-water mark.

        An unrecognised region declared at EOF, past every payload
        block, is legal: SPEC(VHDX) does not require a region to precede
        the blocks it coexists with. An implementation that refused
        everything below the highest region's end would pass all three
        malformed cases above and fail here, and `check` in particular
        has no other test that could tell the difference.
        """
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as tmp:
            base = self._base_image(Path(tmp))
            image = self._with_trailing_region(base, 'trailing-region.vhdx')
            data = image.read_bytes()
            trailing = self._declared_regions(
                data, self.REGION_TABLE_OFFSETS[0]
            )[-1]
            self.assertGreater(
                trailing[1],
                self._first_bat_entry(data) & self.BAT_ENTRY_OFFSET_MASK,
                'the trailing region must be declared past the payload '
                'block under test, or it is not this control'
            )
            for op, (stdout, stderr, rc) in self._all_five(
                image, Path(tmp)
            ).items():
                with self.subTest(op=op):
                    self.assertEqual(
                        0, rc,
                        f'{op} refused an image whose only oddity is a '
                        f'region declared after every block, which is a '
                        f'high-water mark rather than an overlap test; '
                        f'stdout={stdout!r} stderr={stderr!r}'
                    )


class TestDifferencingAdversarialLocators(DifferencingTestBase):
    """The six hostile parent-locator fixtures.

    These exist because the refusal changed what a hostile locator can
    reach. Before it, a differencing VHD's parent name was never
    decoded at all, so the content of these fields did not matter. Now
    `info` decodes and prints them, and the host resolves them into an
    "actual path" -- so the fixtures that were written to be nasty are
    the ones that need assertions.

    Two properties are pinned:

    * every operation declines them, so a hostile locator is not a
      route to a read instar would otherwise decline -- `check`
      declines the source by name without the locator being resolved
      at all, and `convert`, which does resolve a differencing parent,
      has the locator declined by the allowlist or the filesystem
      during chain discovery, one step before any device is attached;
      and
    * `info` *reports* the string without acting on it -- in particular
      `--chain` stops at the one image rather than following the
      locator to whatever it names.
    """

    def test_convert_refuses_every_locator_fixture(self):
        """A hostile locator is declined by the walk, never followed.

        `convert` resolves a differencing parent now, so these six are
        refused one step earlier than they used to be: by
        `validate_backing_path` during chain discovery, before a device
        is attached and before the guest runs. What the fixtures exist
        to prove is unchanged -- none of them becomes a route to a read
        instar would otherwise decline -- but the message is the walk's
        rather than the guest's, so the reason is pinned per fixture
        the way the reporting walk's already is. A one-line "it failed"
        assertion would not distinguish the allowlist rejecting
        `/etc/passwd` from resolution quietly going wrong, which is the
        same shape of bug either way.
        """
        for image_id, _expected in ADVERSARIAL_LOCATOR_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                with tempfile.TemporaryDirectory() as tmp:
                    out = Path(tmp) / 'out.raw'
                    stdout, stderr, rc = self.run_instar_convert(
                        source, out, output_format='raw'
                    )
                    self.assertEqual(
                        1, rc,
                        f'{image_id}: expected exit 1; '
                        f'stdout={stdout[:400]!r} stderr={stderr[:400]!r}'
                    )
                    expected_reason = COMPOSING_LOCATOR_REASONS[image_id]
                    self.assertIn(
                        expected_reason, stderr,
                        f'{image_id}: expected the reason '
                        f'{expected_reason!r} on stderr -- a bare failure '
                        f'cannot show the allowlist (or plain path '
                        f'resolution) did the declining rather than '
                        f'something going wrong later; stderr={stderr!r}'
                    )
                    self.assertFalse(
                        out.exists(),
                        f'{image_id}: convert must leave no output file'
                    )

    def test_check_refuses_every_locator_fixture(self):
        """`check` refuses too, with exit 1 rather than 2."""
        for image_id, _expected in ADVERSARIAL_LOCATOR_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                stdout, stderr, rc = self.run_instar_check(source)
                self.assert_refused(
                    'check', 'VHD', stdout, stderr, rc, image_id,
                    composing=False
                )

    def test_info_reports_the_locator_without_following_it(self):
        """`info` prints the hostile string and opens nothing.

        `info --chain` is the assertion that matters. Every one of
        these fixtures names a parent that instar must not walk to;
        `vhd-diff-locator-etc-passwd` in particular names a path that
        really does exist on the machine running the test, so a reader
        that resolved-and-opened its locator would have something to
        find. The chain must still be one image long -- that is the
        security property and the walk must not weaken it -- but a
        one-image chain by itself does not distinguish "the allowlist
        correctly rejected this" from "resolution silently failed", which
        is exactly the same shape of bug either way. So this test also
        pins the stderr reason the reporting walk gives for each fixture
        against `ADVERSARIAL_LOCATOR_REASONS`, whose comment explains
        why each fixture ends where it does: the chain stays one image
        long *for the right reason*, not by accident.
        """
        for image_id, expected in ADVERSARIAL_LOCATOR_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                stdout, stderr, rc = self.run_instar_info(source, chain=True)
                self.assertEqual(
                    0, rc,
                    f'{image_id}: info must not refuse; stderr={stderr!r}'
                )
                self.assertIn(
                    'Chain: 1 image(s)', stdout,
                    f'{image_id}: the chain must stop at the child -- '
                    f'these locators point outside the allowlist and must '
                    f'never be followed; stdout={stdout!r}'
                )
                self.assertIn(
                    expected, stdout,
                    f'{image_id}: expected the locator to be reported '
                    f'verbatim; stdout={stdout!r}'
                )
                expected_reason = ADVERSARIAL_LOCATOR_REASONS[image_id]
                self.assertIn(
                    expected_reason, stderr,
                    f'{image_id}: expected the reason '
                    f'{expected_reason!r} on stderr -- a one-image chain '
                    f'alone cannot show the allowlist (or the classifier) '
                    f'did the rejecting rather than resolution silently '
                    f'failing; stderr={stderr!r}'
                )

    def test_info_joins_no_actual_path_onto_a_windows_absolute_locator(self):
        r"""A UNC parent is reported as recorded, never resolved into a path.

        `info` shows where a relative reference resolves, as qemu-img
        does. A Windows drive-letter or UNC reference is not
        POSIX-absolute, so it used to be joined onto the image's
        directory, and `info` printed an "actual path" of the image
        directory followed by `\\attacker\share\probe` -- a file that
        cannot exist (issue #658). In both renderings the reference is
        now treated as the absolute path it is in its own convention.
        """
        source = self.differencing_image('vhd-diff-locator-unc')
        unc = '\\\\attacker\\share\\probe'

        stdout, stderr, rc = self.run_instar_info(source)
        self.assertEqual(0, rc, f'info must not refuse; stderr={stderr!r}')
        self.assertIn(
            f'backing file: {unc}\n', stdout,
            f'the UNC reference must be reported alone; stdout={stdout!r}')
        self.assertNotIn(
            '(actual path:', stdout,
            f'a Windows absolute reference resolves to no host path; '
            f'stdout={stdout!r}')

        stdout, stderr, rc = self.run_instar_info(source, output_format='json')
        self.assertEqual(0, rc, f'info must not refuse; stderr={stderr!r}')
        data = json.loads(stdout)
        self.assertEqual(unc, data.get('backing-filename'), f'{data!r}')
        self.assertEqual(
            unc, data.get('full-backing-filename'),
            f'full-backing-filename must not join the UNC reference onto '
            f'the image directory; {data!r}')

    def test_info_json_names_the_parent_as_a_vhd(self):
        """`backing-filename-format` says vpc, not qcow2.

        `backing-filename-format` defaults to "qcow2" when no format is
        recorded, which is right for a qcow2 v2 image with no
        backing-format header extension. A differencing VHD has no such
        extension either, but its parent is a VHD by definition --
        SPEC(VHD) requires the parent to be the same format as the
        child -- so the default would put a false claim in a field
        callers parse.
        """
        for image_id, expected in ADVERSARIAL_LOCATOR_FIXTURES:
            with self.subTest(image=image_id):
                source = self.differencing_image(image_id)
                stdout, _stderr, rc = self.run_instar_info(
                    source, output_format='json'
                )
                self.assertEqual(0, rc, f'{image_id}: info must succeed')
                data = json.loads(stdout)
                self.assertEqual(
                    'vpc', data.get('backing-filename-format'),
                    f'{image_id}: a differencing VHD\'s parent is a VHD; '
                    f'got {data.get("backing-filename-format")!r}'
                )
                self.assertIn(
                    expected, data.get('backing-filename', ''),
                    f'{image_id}: expected the locator reported verbatim '
                    f'in JSON; got {data.get("backing-filename")!r}'
                )


class TestDifferencingInfoValidatesTheDynamicHeader(DifferencingTestBase):
    """`info` will not decode a parent name out of arbitrary bytes.

    A VHD footer's `disk_type` and `data_offset` are both image-
    controlled. Without a cookie check, an image can claim
    `disk_type = 4` and point `data_offset` at any offset in the file,
    and `info` would decode 512 bytes from there as UTF-16BE and print
    them as `backing file:` -- untrusted content promoted into a
    structured, user-facing field. `crates/vhd` guards its own reads of
    this structure with the `cxsparse` cookie, and `info` now calls
    that same parser rather than trusting the offset.

    The image is built here rather than shipped as a fixture: it is one
    field and two checksums away from `vhd-diff-child-aligned`, and
    building it in the test keeps the patch visible next to the
    assertion.
    """

    FOOTER_SIZE = 512
    FOOTER_DATA_OFFSET = 16
    FOOTER_CHECKSUM_OFFSET = 64

    def _repair_footer_checksum(self, data: bytearray, offset: int) -> None:
        """Recompute one VHD footer's ones-complement checksum in place."""
        data[offset + self.FOOTER_CHECKSUM_OFFSET:
             offset + self.FOOTER_CHECKSUM_OFFSET + 4] = b'\x00\x00\x00\x00'
        total = sum(data[offset:offset + self.FOOTER_SIZE]) & 0xffffffff
        checksum = (~total) & 0xffffffff
        data[offset + self.FOOTER_CHECKSUM_OFFSET:
             offset + self.FOOTER_CHECKSUM_OFFSET + 4] = \
            checksum.to_bytes(4, 'big')

    def _build_image_with_bogus_data_offset(
        self, destination: Path, data_offset: int, plant: bytes = b''
    ) -> None:
        """Copy the aligned child, repointing `data_offset` at `data_offset`.

        Both footers (the copy at offset 0 and the real one at the end
        of the file) are patched and re-checksummed, so the image stays
        structurally valid apart from the one field under test.
        """
        source = self.differencing_image('vhd-diff-child-aligned')
        data = bytearray(source.read_bytes())
        if plant:
            # `data_offset + 64` is where the parent unicode name lives.
            at = data_offset + 64
            data[at:at + len(plant)] = plant
        for offset in (0, len(data) - self.FOOTER_SIZE):
            data[offset + self.FOOTER_DATA_OFFSET:
                 offset + self.FOOTER_DATA_OFFSET + 8] = \
                data_offset.to_bytes(8, 'big')
            self._repair_footer_checksum(data, offset)
        destination.write_bytes(data)

    def test_info_ignores_a_parent_name_outside_a_dynamic_header(self):
        """Text reachable via a bogus `data_offset` is not a backing file."""
        planted = 'PWNED-SECRET.vhd'.encode('utf-16-be') + b'\x00\x00'
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / 'bogus-data-offset.vhd'
            # 0x1fffc0 + 64 == 0x200000, comfortably inside the image's
            # data region and nowhere near a `cxsparse` cookie.
            self._build_image_with_bogus_data_offset(
                image, 0x1fffc0, plant=planted
            )
            stdout, stderr, rc = self.run_instar_info(image)
            self.assertEqual(
                0, rc, f'info must still succeed; stderr={stderr!r}'
            )
            self.assertNotIn(
                'PWNED-SECRET', stdout,
                'info decoded image content as a parent name: the '
                'dynamic-header cookie check is not doing its job; '
                f'stdout={stdout!r}'
            )
            self.assertNotIn(
                'backing file', stdout,
                'no parent should be reported when `data_offset` does '
                f'not point at a dynamic header; stdout={stdout!r}'
            )

    def test_the_composing_ops_do_not_read_it(self):
        """The same image is not converted either -- it fails, and writes
        nothing.

        The message here is the *generic* "convert operation failed",
        not the differencing refusal, and that is correct rather than a
        gap: the differencing refusal in `init_chain_states` reads
        `VhdState`, and `VhdState::init` cannot build one without a
        valid `cxsparse` dynamic header. An image with a bogus
        `data_offset` is malformed, so it fails as malformed before its
        disk type is ever consulted.

        What matters is the property #547 was filed over, and it holds:
        no output file is produced and the exit code is non-zero. This
        test exists so that a future change that starts *reading* such
        an image -- composing it as though it had no parent, which is
        the original defect -- fails here.
        """
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / 'bogus-data-offset.vhd'
            self._build_image_with_bogus_data_offset(image, 0x1fffc0)
            out = Path(tmp) / 'out.raw'
            _stdout, stderr, rc = self.run_instar_convert(
                image, out, output_format='raw'
            )
            self.assertNotEqual(
                0, rc,
                f'a malformed differencing VHD must not convert; '
                f'stderr={stderr!r}'
            )
            # The typed refusal unlinks its output; a generic failure
            # leaves the stub `BackingStore::open` created. Either way
            # no sector was composed, which is the property that
            # matters -- so assert on the content, not the inode.
            self.assertEqual(
                0, out.stat().st_size if out.exists() else 0,
                'no image content may be written for an image instar '
                'could not read'
            )


class TestVhdxMalformedMetadata(DifferencingTestBase):
    """A VHDX whose metadata does not describe itself is refused.

    Both cases here are structures instar parsed and then ignored
    the verdict on: a metadata table declaring two items that overlap,
    which SPEC(VHDX) 2.6.1.2 forbids, and a parent locator carrying a
    `LocatorType` that is not the one SPEC(VHDX) 2.6.2.6 defines. Each
    was read as a sound image.

    The fixtures are built by patching a copy of `vhdx-diff-child.vhdx`
    rather than shipped, because both are one-field edits of a sound
    image and shipping them would add two near-duplicates of an 11 MiB
    fixture to instar-testdata.
    """

    # SPEC(VHDX) 2.6.2.6, bytes_le, as `VHDX_PARENT_LOCATOR_TYPE_GUID`
    # in the vhdx crate has it.
    LOCATOR_TYPE_GUID = bytes([
        0xB7, 0xEF, 0x4A, 0xB0, 0x9E, 0xD1, 0x81, 0x4A,
        0xB7, 0x89, 0x25, 0xB8, 0xE9, 0x44, 0x59, 0x13,
    ])

    # SPEC(VHDX) 2.6.2.4 and 2.6.2.5, bytes_le, as the vhdx crate has
    # them. The table entries are found by these rather than by offset,
    # so a fixture regenerated with its table in another order fails the
    # precondition below instead of patching unrelated bytes.
    LOGICAL_SECTOR_SIZE_GUID = bytes([
        0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47,
        0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F,
    ])
    PHYSICAL_SECTOR_SIZE_GUID = bytes([
        0xC7, 0x48, 0xA3, 0xCD, 0x5D, 0x44, 0x71, 0x44,
        0x9C, 0xC9, 0xE9, 0x88, 0x52, 0x51, 0xC5, 0x56,
    ])

    def _table_entry(self, data, guid):
        """The offset of the one metadata table entry naming `guid`."""
        self.assertEqual(
            data.count(guid), 1,
            'the fixture should name this metadata item exactly once')
        return data.find(guid)

    def _child(self, workdir):
        """A copy of the differencing child, beside its parent."""
        return self.chain_copy('vhdx-diff-child', workdir)

    def _info(self, image):
        stdout, stderr, rc = self.run_instar_info(
            image, output_format='json')
        self.assertEqual(rc, 0, f'info failed: {stderr}')
        return json.loads(stdout)

    def test_a_sound_child_still_reports_its_parent(self):
        """The control: without a patch, the parent is reported.

        If this ever fails, the two refusal tests below prove nothing.
        """
        with tempfile.TemporaryDirectory() as td:
            child = self._child(td)
            self.assertIn('backing-filename', self._info(child))

    def test_a_foreign_locator_type_is_not_a_parent_locator(self):
        """A locator declaring another type does not name the parent.

        Measured before the fix: patching the GUID to `deadbeef` x4
        left `instar info` reporting the parent path, and reporting it
        as the file `convert` would open. libvhdi refuses the whole
        image for it ("unsupported type indicator"). Reporting no
        parent is the refusal: the image claims one through HasParent,
        so every composing operation then refuses it by name.
        """
        with tempfile.TemporaryDirectory() as td:
            child = self._child(td)
            data = bytearray(child.read_bytes())
            at = data.find(self.LOCATOR_TYPE_GUID)
            self.assertNotEqual(
                at, -1, 'the fixture carries no parent locator type GUID')
            data[at:at + 16] = b'\xde\xad\xbe\xef' * 4
            child.write_bytes(bytes(data))

            self.assertNotIn(
                'backing-filename', self._info(child),
                'a locator whose type is not the spec\'s still named the '
                'parent instar would open')

            out = Path(td) / 'out.raw'
            stdout, stderr, rc = self.run_instar_convert(
                child, out, output_format='raw')
            self.assert_refused('convert', 'VHDX', stdout, stderr, rc,
                                'foreign locator type')

    def test_overlapping_metadata_items_are_refused(self):
        """Two metadata items claiming the same bytes are refused.

        SPEC(VHDX) 2.6.1.2: an item must not overlap any other region.
        The Physical Sector Size entry is pointed at the Logical Sector
        Size item: both are four-byte sector sizes reading 512, so each
        item is individually valid and the image read back as sound.
        Measured: libvhdi reports this file as a sound differencing
        disk, so the specification is the authority, not an oracle.
        """
        with tempfile.TemporaryDirectory() as td:
            child = self._child(td)
            data = bytearray(child.read_bytes())
            logical_entry = self._table_entry(
                data, self.LOGICAL_SECTOR_SIZE_GUID)
            physical_entry = self._table_entry(
                data, self.PHYSICAL_SECTOR_SIZE_GUID)
            # Item offset at entry +16 (SPEC(VHDX) 2.6.1.2).
            logical = struct.unpack_from('<I', data, logical_entry + 16)[0]
            physical = struct.unpack_from('<I', data, physical_entry + 16)[0]
            self.assertNotEqual(
                logical, physical,
                'the fixture already overlaps these two items')
            struct.pack_into('<I', data, physical_entry + 16, logical)
            child.write_bytes(bytes(data))

            # The metadata no longer parses, so no parent is reported
            # and the composing read is refused.
            self.assertNotIn('backing-filename', self._info(child))

            out = Path(td) / 'out.raw'
            _, stderr, rc = self.run_instar_convert(
                child, out, output_format='raw')
            self.assertNotEqual(
                rc, 0,
                f'an image with overlapping metadata items converted: '
                f'{stderr!r}')


class TestVhdFooterCopyChecksum(DifferencingTestBase):
    """A VHD whose footer copy at offset 0 fails its checksum is refused.

    Every field a reader acts on -- size, disk type, the dynamic header's
    location, a differencing child's parent -- is read from those 512
    bytes, and the checksum is the only thing that constrains them
    (#583). qemu-img refuses such an image ("Incorrect header
    checksum"), and so does instar, in the same words.

    The refusal is the reader's, not detection's. Detection that called
    the file raw instead had `convert` exit 0 and write the VHD's own
    footer, dynamic header and BAT out as disk content, while `info`
    reported `unknown` -- which is why both commands are asserted here,
    not just one.

    For a differencing child neither oracle backs the refusal: qemu-img
    cannot read a differencing VHD at all, and libvhdi 20240509 reports
    a child whose copy at 0 fails its checksum as a sound differencing
    disk. instar refuses it for the same reason it refuses a dynamic
    image, recorded in docs/create.md.
    """

    WORDING = 'Incorrect header checksum'

    def _break_checksum(self, path, at):
        """Flip one bit of the footer checksum at byte offset `at`."""
        data = bytearray(path.read_bytes())
        self.assertEqual(
            bytes(data[at:at + 8]), b'conectix', 'no footer at that offset')
        checksum = struct.unpack_from('>I', data, at + 64)[0]
        struct.pack_into('>I', data, at + 64, checksum ^ 1)
        path.write_bytes(bytes(data))

    def _assert_info_and_convert_refuse(self, image, workdir):
        stdout, stderr, rc = self.run_instar_info(image)
        self.assertEqual(
            rc, 1, f'info read a VHD whose footer copy fails its checksum; '
                   f'stdout={stdout[:400]!r} stderr={stderr[:400]!r}')
        self.assertIn(self.WORDING, stderr)

        out = Path(workdir) / 'out.raw'
        stdout, stderr, rc = self.run_instar_convert(
            image, out, output_format='raw')
        self.assertNotEqual(
            rc, 0, f'convert read a VHD whose footer copy fails its '
                   f'checksum; stderr={stderr[:400]!r}')
        self.assertIn(self.WORDING, stderr)

    def test_a_dynamic_vhd_is_refused_as_qemu_refuses_it(self):
        self._require_qemu_img()
        with tempfile.TemporaryDirectory() as td:
            image = Path(td) / 'dynamic.vhd'
            r = subprocess.run(
                ['qemu-img', 'create', '-q', '-f', 'vpc', str(image), '4M'],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            self._break_checksum(image, 0)

            r = subprocess.run(
                ['qemu-img', 'info', str(image)],
                capture_output=True, text=True, timeout=60)
            self.assertNotEqual(r.returncode, 0, 'qemu-img opened it')
            self.assertIn(self.WORDING, r.stderr)

            self._assert_info_and_convert_refuse(image, td)

    def test_a_differencing_child_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            child = self.chain_copy('vhd-diff-child-aligned', td)
            self._break_checksum(child, 0)
            self._assert_info_and_convert_refuse(child, td)

    def test_a_bad_trailing_footer_does_not_refuse_the_image(self):
        """The copy at offset 0 is what a reader acts on, and qemu agrees.

        A dynamic or differencing VHD whose *trailing* footer fails its
        checksum, with a sound copy at 0, opens: the readers take every
        field from the copy, and qemu-img opens the dynamic case too.
        """
        with tempfile.TemporaryDirectory() as td:
            child = self.chain_copy('vhd-diff-child-aligned', td)
            self._break_checksum(child, child.stat().st_size - 512)
            stdout, stderr, rc = self.run_instar_info(child)
            self.assertEqual(rc, 0, stderr)
            out = Path(td) / 'out.raw'
            stdout, stderr, rc = self.run_instar_convert(
                child, out, output_format='raw')
            self.assertEqual(rc, 0, stderr)
