#!/usr/bin/env python3
"""Extract seed corpus for coverage-guided fuzzing from instar-testdata.

Copies test images from the instar-testdata repository into per-target
corpus directories under src/fuzz/corpus/. Images are filtered by
format and optionally truncated for header-only targets.

It also restores the per-target corpus accumulated by prior nightly
runs (pushed to instar-testdata/custom/fuzz-corpus/<target>/), keyed by
target name, so coverage compounds across runs — see
restore_pushed_corpus().

Usage:
    python3 scripts/extract-fuzz-corpus.py --testdata /path/to/instar-testdata

The script reads tests/manifest.json to find images and their formats.
"""

import argparse
import hashlib
import json
import os
import sys


# Map manifest format names to fuzz target groups
FORMAT_TO_TARGETS = {
    'qcow2': [
        'fuzz_qcow2_header',
        'fuzz_qcow2_l1l2',
        'fuzz_qcow2_refcount',
        'fuzz_qcow2_decompress',
        'fuzz_snapshot_parse',
    ],
    'vmdk': ['fuzz_vmdk_header', 'fuzz_vmdk_grain'],
    # fuzz_vhd_parent and fuzz_vhdx_parent are deliberately absent: they
    # read a relocated dynamic header and a single metadata item, not a
    # whole image, so a whole-image seed is refused at their first cookie
    # or GUID check. They are seeded by extract_vhd_parent_seed and by
    # the build_minimal_*_parent_seed builders instead.
    'vpc': ['fuzz_vhd_footer', 'fuzz_vhd_bat'],
    'vhd': ['fuzz_vhd_footer', 'fuzz_vhd_bat'],
    'vhdx': ['fuzz_vhdx_header', 'fuzz_vhdx_metadata'],
    'raw': ['fuzz_raw_partition'],
    'luks': ['fuzz_luks_header'],
}

# Targets that only need the first few sectors (header-only)
HEADER_ONLY_TARGETS = {
    'fuzz_qcow2_header': 8192,     # 16 sectors
    'fuzz_vmdk_header': 8192,
    'fuzz_vhd_footer': None,        # needs full file (footer at end)
    'fuzz_vhdx_header': 65536 * 2,  # headers + region tables
    'fuzz_raw_partition': 512,       # first sector only
    'fuzz_luks_header': 8192,
    'fuzz_format_detect': 8192,
}

# Max seed file size (4MB) - skip larger files for full-image targets
MAX_SEED_SIZE = 4 * 1024 * 1024

# VHD/VPC footer and dynamic header sizes (src/crates/vhd/src/lib.rs
# FOOTER_SIZE, DYNAMIC_HEADER_SIZE), used by the fuzz_vhd_parent seed
# builders below.
FOOTER_SIZE = 512
DYNAMIC_HEADER_SIZE = 1024


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()[:16]


def copy_seed(src_path, dest_dir, truncate_bytes=None, oversize=None):
    """Copy a file into the corpus directory, optionally truncated.

    `oversize`, when given, is a dict the refusals above
    `MAX_SEED_SIZE` are recorded in, as `{path: size}`. A refusal and
    an absent file both returned a bare False, and the caller counted
    only the absent ones, so a fixture curated to be hostile input
    could be present, thrown away for being a few kilobytes too large,
    and absent from every target while the manifest, the documentation
    and the nightly run all looked healthy. That is issue #593, and the
    six adversarial VHD parent-locator fixtures were exactly that
    until `extract_vhd_parent_seed` started reshaping them into
    compact seeds.
    """
    if not os.path.exists(src_path):
        return False

    file_size = os.path.getsize(src_path)
    if truncate_bytes is None and file_size > MAX_SEED_SIZE:
        if oversize is not None:
            oversize[src_path] = file_size
        return False

    os.makedirs(dest_dir, exist_ok=True)

    with open(src_path, 'rb') as f:
        if truncate_bytes is not None:
            data = f.read(truncate_bytes)
        else:
            data = f.read()

    # Name by content hash to avoid duplicates
    name = sha256_hex(data)
    dest_path = os.path.join(dest_dir, name)
    if not os.path.exists(dest_path):
        with open(dest_path, 'wb') as f:
            f.write(data)
    return True


def restore_pushed_corpus(testdata, corpus_base):
    """Restore the per-target corpus accumulated by prior nightly runs.

    Nightly runs push coverage-increasing inputs to
    ``custom/fuzz-corpus/<target>/`` in instar-testdata. Restore each
    target's entries straight back into ``corpus/<target>/`` by target
    name, so that targets whose inputs are not recognizable image
    formats (the window-math, geometry and planner fuzzers) accumulate
    coverage across runs instead of re-seeding cold every night. Image-
    format targets also benefit: their entries land in the exact target
    that produced them rather than being re-routed by format detection.

    Entries are content-addressed (same scheme as ``copy_seed``) so a
    restore is idempotent and never duplicates an input already present.
    Returns the number of files restored.
    """
    pushed_root = os.path.join(testdata, 'custom', 'fuzz-corpus')
    if not os.path.isdir(pushed_root):
        return 0

    restored = 0
    for target in sorted(os.listdir(pushed_root)):
        target_dir = os.path.join(pushed_root, target)
        if not os.path.isdir(target_dir):
            continue
        dest_dir = os.path.join(corpus_base, target)
        for name in sorted(os.listdir(target_dir)):
            src_path = os.path.join(target_dir, name)
            if not os.path.isfile(src_path) or os.path.getsize(src_path) == 0:
                continue
            with open(src_path, 'rb') as f:
                data = f.read()
            os.makedirs(dest_dir, exist_ok=True)
            dest_path = os.path.join(dest_dir, sha256_hex(data))
            if not os.path.exists(dest_path):
                with open(dest_path, 'wb') as f:
                    f.write(data)
            restored += 1
    return restored


def walk_qcow2_snapshot_table(blob, nb_snapshots, max_entries=4096):
    """Walk a raw qcow2 snapshot table and return its byte length.

    Mirrors the entry walk in the snapshot crate's
    snapshot_table_byte_len: entries start 8-aligned; each is
    40 bytes of header + extra_data_size + id_str_size + name_size.
    Returns None if the walk escapes the blob.
    """
    pos = 0
    for _ in range(min(nb_snapshots, max_entries)):
        pos = (pos + 7) & ~7
        if pos + 40 > len(blob):
            return None
        extra = int.from_bytes(blob[pos + 36:pos + 40], 'big')
        id_len = int.from_bytes(blob[pos + 12:pos + 14], 'big')
        name_len = int.from_bytes(blob[pos + 14:pos + 16], 'big')
        end = pos + 40 + extra + id_len + name_len
        if end > len(blob):
            return None
        pos = end
    return pos


def build_snapshot_parse_seed(header_sector, nb_snapshots, table):
    """Build a fuzz_snapshot_parse seed from a header + snapshot table.

    The target's input layout is: device sector 0 (qcow2 header),
    a control block at 512..544, and the rest of the input is the
    mock device. The seed relocates the snapshot table to byte
    1024 and patches the header (nb_snapshots at offset 60,
    snapshots_offset at 64, both big-endian) so the header-led
    parse, the header-independent parse (control bytes 512..524)
    and the pure-table-reader window (control bytes 524..530) all
    land on the table.
    """
    seed = bytearray(1024 + len(table))
    seed[0:512] = header_sector[:512]
    seed[60:64] = nb_snapshots.to_bytes(4, 'big')
    seed[64:72] = (1024).to_bytes(8, 'big')
    # Control block (little-endian, per the target's doc comment).
    seed[512:520] = (1024).to_bytes(8, 'little')   # variant-2 snapshots_offset
    seed[520:524] = nb_snapshots.to_bytes(4, 'little')  # variant-2 nb
    seed[524:528] = (1024).to_bytes(4, 'little')   # pure-reader window start
    seed[528:530] = min(nb_snapshots, 0xffff).to_bytes(2, 'little')  # pure nb
    seed[530] = 0                                   # early stop: never
    # Needle: point at the first entry's id bytes if decodable.
    if len(table) >= 40:
        id_len = int.from_bytes(table[12:14], 'big')
        extra = int.from_bytes(table[36:40], 'big')
        seed[531] = min(id_len, 64)
        seed[532:540] = (1024 + 40 + extra).to_bytes(8, 'little')
    seed[1024:1024 + len(table)] = table
    return bytes(seed)


def extract_snapshot_parse_seed(src_path, dest_dir):
    """Snapshot-aware seed extraction for fuzz_snapshot_parse.

    Header-only truncation would chop the snapshot table (it
    usually lives megabytes into the image), and whole-image
    copies are skipped above MAX_SEED_SIZE, so snapshot-bearing
    fixtures get a compact relocated seed: header sector +
    control block + the snapshot table itself.
    """
    try:
        with open(src_path, 'rb') as f:
            header = f.read(512)
            if len(header) < 512:
                return False
            nb_snapshots = int.from_bytes(header[60:64], 'big')
            snapshots_offset = int.from_bytes(header[64:72], 'big')
            if nb_snapshots == 0 or snapshots_offset == 0:
                return False
            if snapshots_offset > os.path.getsize(src_path):
                return False
            f.seek(snapshots_offset)
            blob = f.read(1024 * 1024)
    except (OSError, IOError):
        return False

    table_len = walk_qcow2_snapshot_table(blob, nb_snapshots)
    if table_len is None or table_len == 0:
        return False

    seed = build_snapshot_parse_seed(header, nb_snapshots, blob[:table_len])
    os.makedirs(dest_dir, exist_ok=True)
    name = 'snaptable_' + sha256_hex(seed)
    dest_path = os.path.join(dest_dir, name)
    if not os.path.exists(dest_path):
        with open(dest_path, 'wb') as f:
            f.write(seed)
    return True


# fuzz_vhd_parent's input shape (src/fuzz/fuzz_targets/fuzz_vhd_parent.rs):
# data[..1024] is fed to VhdParentInfo::parse verbatim as the dynamic
# header, and data[1024..] ("tail") both selects the VhdImageBounds /
# VhdImageWindow the target synthesises and stands in for the window's
# bytes. Byte 0 of the tail is a selector; the low two bits pick
# header_offset, the next two pick image_len, and bits 4-5 pick the
# window's file_offset. All zero selects the "realistic" arms: a
# 512-byte header_offset, a >=1MB image_len, and a window file_offset of
# header_offset + DYNAMIC_HEADER_SIZE (1536) -- so tail[0] is reserved
# for the seed, not for platform data, and reserving the first
# VHD_PARENT_TAIL_RESERVED bytes keeps clear of it and of the two
# conditional u64 reads at tail[1..9] and tail[9..17].
#
# A whole-image copy puts the cxsparse cookie at data_offset (512 in
# every fixture), not at 0, so it is not a valid input to this target at
# all. That is why neither parent target appears in FORMAT_TO_TARGETS:
# whole-image seeds would be refused at the cookie check on every run,
# while still setting libFuzzer's unit size from their multi-megabyte
# length. Both functions below emit the header-plus-tail shape instead.
VHD_PARENT_TAIL_RESERVED = 32

# VHD dynamic header field offsets used below (src/crates/vhd/src/lib.rs).
VHD_DYN_PARENT_UNIQUE_ID_OFFSET = 40
VHD_DYN_PARENT_NAME_OFFSET = 64
VHD_DYN_PARENT_LOCATORS_OFFSET = 576
VHD_PARENT_LOCATOR_ENTRY_SIZE = 24
VHD_PARENT_LOCATOR_COUNT = 8
# LOC_DATA_SPACE_OFFSET / LOC_DATA_LENGTH_OFFSET / LOC_DATA_OFFSET_OFFSET,
# relative to one 24-byte locator entry.
VHD_LOC_DATA_SPACE_OFFSET = 4
VHD_LOC_DATA_LENGTH_OFFSET = 8
VHD_LOC_DATA_OFFSET_OFFSET = 16


def extract_vhd_parent_seed(src_path, dest_dir):
    """Differencing-parent-aware seed extraction for fuzz_vhd_parent.

    Reads the footer (last sector) for data_offset, then the 1024-byte
    dynamic header at data_offset, and relocates each populated locator
    entry's platform data into a compact tail: window file_offset 1536,
    a VHD_PARENT_TAIL_RESERVED-byte control prefix, then the platform
    data itself, copied as one contiguous, clamped region so entries
    that originally overlapped or were byte-identical (as
    vhd-diff-locator-conflicting.vhd deliberately is) still do after the
    move -- only the header's platform_data_offset fields are patched,
    never platform_data_length or platform_data_space.
    """
    try:
        size = os.path.getsize(src_path)
        if size < FOOTER_SIZE:
            return False
        with open(src_path, 'rb') as f:
            f.seek(size - FOOTER_SIZE)
            footer = f.read(FOOTER_SIZE)
            if len(footer) < FOOTER_SIZE or footer[0:8] != b'conectix':
                return False
            data_offset = int.from_bytes(footer[16:24], 'big')
            disk_type = int.from_bytes(footer[60:64], 'big')
            if disk_type != 4:  # DISK_TYPE_DIFFERENCING
                return False
            if data_offset == 0 or data_offset + DYNAMIC_HEADER_SIZE > size:
                return False
            f.seek(data_offset)
            header = bytearray(f.read(DYNAMIC_HEADER_SIZE))
            if len(header) < DYNAMIC_HEADER_SIZE or header[0:8] != b'cxsparse':
                return False

            # An entry is only relocatable if the data it points at is
            # really in the file. The adversarial fixtures this runs over
            # carry offsets that deliberately are not -- past the end of
            # the image, or overlapping the footer -- and treating those
            # like the rest goes wrong twice. Seeking to an offset at or
            # above 2**63 raises ValueError ('cannot fit int into an
            # offset-sized integer'), which is not an OSError, so it
            # escapes the handler below and aborts the whole seeding run
            # rather than skipping one fixture. And relocating one
            # rewrites it to a valid in-window offset, quietly repairing
            # the defect the fixture exists to carry. In-range entries
            # move together; out-of-range entries keep their original
            # offset verbatim.
            entries = []
            region_start = None
            region_end = None
            for slot in range(VHD_PARENT_LOCATOR_COUNT):
                off = VHD_DYN_PARENT_LOCATORS_OFFSET + slot * VHD_PARENT_LOCATOR_ENTRY_SIZE
                if header[off:off + 4] == b'\x00\x00\x00\x00':
                    continue
                data_length = int.from_bytes(
                    header[off + VHD_LOC_DATA_LENGTH_OFFSET:off + VHD_LOC_DATA_LENGTH_OFFSET + 4], 'big')
                if data_length == 0:
                    continue
                data_off = int.from_bytes(
                    header[off + VHD_LOC_DATA_OFFSET_OFFSET:off + VHD_LOC_DATA_OFFSET_OFFSET + 8], 'big')
                in_file = data_off + data_length <= size
                entries.append((off, data_off, data_length, in_file))
                if not in_file:
                    continue
                region_start = data_off if region_start is None else min(region_start, data_off)
                end = data_off + data_length
                region_end = end if region_end is None else max(region_end, end)

            if not entries:
                return False

            # Every entry may be out of range, leaving no platform data
            # to carry: the seed is then the header plus a bare control
            # prefix, which is still worth emitting because it is
            # precisely the shape the locator_defect path reads.
            if region_start is None:
                region = b''
            else:
                region_len = min(region_end - region_start, 65536)
                f.seek(region_start)
                region = f.read(region_len)
    except (OSError, ValueError, OverflowError):
        return False

    reserved = VHD_PARENT_TAIL_RESERVED
    tail = bytearray(reserved + len(region))
    tail[0] = 0x00  # selects the realistic header_offset/image_len/window arms
    tail[reserved:reserved + len(region)] = region

    # Window file_offset under the selector above is
    # FOOTER_SIZE + DYNAMIC_HEADER_SIZE = 1536; the relocated data lives
    # at 1536 + reserved, keeping each entry's offset from region_start.
    # The 65536-byte clamp above and a short read can each leave a
    # nominally in-file entry outside the bytes actually carried, so the
    # relocation is gated on the region as read rather than as computed.
    window_file_offset = FOOTER_SIZE + DYNAMIC_HEADER_SIZE
    for off, data_off, data_length, in_file in entries:
        if not in_file:
            continue
        if data_off + data_length > region_start + len(region):
            continue
        new_offset = window_file_offset + reserved + (data_off - region_start)
        header[off + VHD_LOC_DATA_OFFSET_OFFSET:off + VHD_LOC_DATA_OFFSET_OFFSET + 8] = \
            new_offset.to_bytes(8, 'big')

    seed = bytes(header) + bytes(tail)
    os.makedirs(dest_dir, exist_ok=True)
    name = 'vhdparent_' + sha256_hex(seed)
    dest_path = os.path.join(dest_dir, name)
    if not os.path.exists(dest_path):
        with open(dest_path, 'wb') as f:
            f.write(seed)
    return True


def build_minimal_vhd_parent_seed():
    """A hand-built differencing seed for fuzz_vhd_parent's own input
    shape: a 1024-byte cxsparse dynamic header followed by its
    control/window tail, not a real VHD file's byte layout (see
    extract_vhd_parent_seed's docstring for why a footer-prefixed copy
    would not be a valid input to this target at all). The image-level
    facts this models -- disk_type=4 (DISK_TYPE_DIFFERENCING) and
    data_offset=512 -- live in a VHD footer, which this target never
    reads, so they are not encoded in the returned bytes.

    Offsets are the crate's own constants
    (src/crates/vhd/src/lib.rs): DYN_PARENT_UNIQUE_ID_OFFSET (+40),
    DYN_PARENT_NAME_OFFSET (+64), DYN_PARENT_LOCATORS_OFFSET (+576),
    PARENT_LOCATOR_ENTRY_SIZE (24).
    """
    header = bytearray(DYNAMIC_HEADER_SIZE)
    header[0:8] = b'cxsparse'  # DYN_COOKIE_OFFSET
    header[8:16] = (0xffffffffffffffff).to_bytes(8, 'big')  # DYN_DATA_OFFSET_OFFSET, unused
    header[VHD_DYN_PARENT_UNIQUE_ID_OFFSET:VHD_DYN_PARENT_UNIQUE_ID_OFFSET + 16] = bytes(range(1, 17))
    name = 'parent.vhd'.encode('utf-16-be')
    header[VHD_DYN_PARENT_NAME_OFFSET:VHD_DYN_PARENT_NAME_OFFSET + len(name)] = name

    # One populated W2ru (relative-path) locator naming a plausible
    # sibling file, placed in the tail's relocated platform-data region.
    path = '..\\parent.vhd'.encode('utf-16-le')
    reserved = VHD_PARENT_TAIL_RESERVED
    window_file_offset = FOOTER_SIZE + DYNAMIC_HEADER_SIZE
    entry_off = VHD_DYN_PARENT_LOCATORS_OFFSET
    header[entry_off:entry_off + 4] = b'W2ru'
    header[entry_off + VHD_LOC_DATA_SPACE_OFFSET:entry_off + VHD_LOC_DATA_SPACE_OFFSET + 4] = \
        len(path).to_bytes(4, 'big')
    header[entry_off + VHD_LOC_DATA_LENGTH_OFFSET:entry_off + VHD_LOC_DATA_LENGTH_OFFSET + 4] = \
        len(path).to_bytes(4, 'big')
    header[entry_off + VHD_LOC_DATA_OFFSET_OFFSET:entry_off + VHD_LOC_DATA_OFFSET_OFFSET + 8] = \
        (window_file_offset + reserved).to_bytes(8, 'big')

    tail = bytearray(reserved + len(path))
    tail[0] = 0x00  # selects the realistic bounds/window arms, per extract_vhd_parent_seed
    tail[reserved:reserved + len(path)] = path
    return bytes(header) + bytes(tail)


def build_minimal_vhdx_parent_seed():
    """A hand-built parent-locator metadata item for fuzz_vhdx_parent.

    fuzz_vhdx_parent's input is the item's own bytes, unwrapped -- no
    region table or metadata table, per the target's own docstring
    (`fuzz_vhdx_metadata` measured 0% coverage of `parse_parent_locator`
    after synthesising those). Layout mirrors `build_locator_item` in
    the vhdx crate's own tests (src/crates/vhdx/src/lib.rs:3465): a
    20-byte header (type GUID, reserved, key/value count), then one
    12-byte entry per pair, then the UTF-16LE key and value strings.
    """
    guid = bytes([
        0xB7, 0xEF, 0x4A, 0xB0, 0x9E, 0xD1, 0x81, 0x4A,
        0xB7, 0x89, 0x25, 0xB8, 0xE9, 0x44, 0x59, 0x13,
    ])  # VHDX_PARENT_LOCATOR_TYPE_GUID
    header_size = 20  # PARENT_LOCATOR_HEADER_SIZE
    entry_size = 12  # PARENT_LOCATOR_ENTRY_SIZE
    key = 'relative_path'.encode('utf-16-le')
    value = r'.\parent.vhdx'.encode('utf-16-le')

    buf = bytearray(header_size + entry_size + len(key) + len(value))
    buf[0:16] = guid
    buf[16:18] = (0).to_bytes(2, 'little')  # reserved
    buf[18:20] = (1).to_bytes(2, 'little')  # key_value_count

    key_offset = header_size + entry_size
    value_offset = key_offset + len(key)
    buf[header_size:header_size + 4] = key_offset.to_bytes(4, 'little')
    buf[header_size + 4:header_size + 8] = value_offset.to_bytes(4, 'little')
    buf[header_size + 8:header_size + 10] = len(key).to_bytes(2, 'little')
    buf[header_size + 10:header_size + 12] = len(value).to_bytes(2, 'little')
    buf[key_offset:key_offset + len(key)] = key
    buf[value_offset:value_offset + len(value)] = value
    return bytes(buf)


def build_snapshot_refcount_seed(op):
    """Build one fuzz_snapshot_refcount seed for the given op selector.

    Mirrors the target's 32-byte structured header and sequential
    pool layout (refblocks, L1-A, L1-B, L2 pool, id, name,
    old-table window). The staged state is a small consistent
    image fragment: cluster_bits 9 (512-byte clusters), one
    refblock, one L1 entry -> L2 table at host 0x800 (flat index
    4, refcount 1) with one data cluster at host 0x1000 (flat
    index 8, refcount 1), so the refcount ops, the flag walker
    and the allocator all take their success paths.
    """
    header = bytearray(32)
    header[0] = op
    header[1] = 0          # standard L2, helper clears
    header[2] = 4          # refcount_bits = 16
    header[3] = 0          # cluster_bits = 9
    header[4] = 0          # refblock_count = 1
    header[5] = 1          # one L1 entry
    header[6] = 1          # L2 slot = 16 bytes (two entries)
    header[7] = 1          # id_len = 1
    header[8] = 4          # name_len = 4
    header[9] = 2          # allocator count = 2
    header[10:12] = (0).to_bytes(2, 'little')   # helper entry index
    header[12:20] = (0xffffffffffffffff).to_bytes(8, 'little')  # presence
    header[20:28] = (0).to_bytes(8, 'little')   # host_refblocks_start
    header[28] = 1         # old table has one entry
    header[29] = 0         # cursor refblock seed
    header[30:32] = (0).to_bytes(2, 'little')   # cursor entry seed

    refblocks = bytearray(512)
    refblocks[8:10] = (1).to_bytes(2, 'big')    # flat 4 (L2 table) rc = 1
    refblocks[16:18] = (1).to_bytes(2, 'big')   # flat 8 (data) rc = 1
    l1a = (0x800).to_bytes(8, 'big')
    l1b = (0x800).to_bytes(8, 'big')
    l2 = (0x1000).to_bytes(8, 'big') + (0).to_bytes(8, 'big')
    id_bytes = b'1'
    name_bytes = b'snap'
    old_table = bytearray(1024)
    old_table[0:8] = (0x800).to_bytes(8, 'big')      # l1_table_offset
    old_table[8:12] = (1).to_bytes(4, 'big')         # l1_size
    old_table[12:14] = (1).to_bytes(2, 'big')        # id_str_size
    old_table[14:16] = (4).to_bytes(2, 'big')        # name_size
    old_table[36:40] = (24).to_bytes(4, 'big')       # extra_data_size
    old_table[64:65] = b'9'                          # id
    old_table[65:69] = b'old '                       # name

    return bytes(header) + bytes(refblocks) + l1a + l1b + l2 + \
        id_bytes + name_bytes + bytes(old_table)


def build_check_repair_seed(op):
    """Build one fuzz_check_repair seed for the given op selector.

    Mirrors the target's 32-byte structured header
    (fuzz_check_repair.rs) and per-op pool layout. Each seed stages
    a small consistent fragment that reaches the op's success path:

    * op 0 reclaim   — an 8-byte (4-entry, 16-bit) refcount block
      [1, 2, 1, 0] with entries 0 and 2 referenced, so entry 1
      (rc 2, unreferenced) is reclaimed.
    * op 1 account   — the same block shape; an in-range target.
    * op 2 correct   — the same block shape; all entries covered.
    * op 3 reconcile — cluster_bits 9, one refblock, one L1 entry ->
      an L2 table at host 0x200 with one data cluster at 0x400, all
      L2 slots present, so the COPIED walker runs without erroring.

    16-bit refcounts are big-endian (entry i at bytes [2i, 2i+1]);
    L1/L2 entries are big-endian u64. Keep this in sync with the
    header/pool layout in fuzz_check_repair.rs.
    """
    header = bytearray(32)
    header[0] = op
    header[2] = 4          # refcount_bits selector -> 16-bit

    if op in (0, 1, 2):
        header[4] = 7      # block byte length = 1 + 7 = 8 (4 entries)
        header[5] = 4      # entries_in_block = 4
        if op == 0:
            header[8] = 0b0101  # ref_mask: entries 0 and 2 referenced
        if op == 1:
            # driver low byte = target seed; target = driver % (cap+4),
            # cap = 8*8/16 = 4, so target = 1 (in range).
            header[16] = 1
        # op 2: driver/none_mask left 0 -> all entries covered.
        block = bytearray(8)
        if op == 0:
            for i, rc in enumerate((1, 2, 1, 0)):
                block[2 * i:2 * i + 2] = rc.to_bytes(2, 'big')
        elif op == 1:
            block[2:4] = (3).to_bytes(2, 'big')   # entry 1 = 3 (non-saturated)
        else:
            for i, rc in enumerate((0, 1, 2, 1)):
                block[2 * i:2 * i + 2] = rc.to_bytes(2, 'big')
        return bytes(header) + bytes(block)

    # op 3 reconcile: structured image fragment.
    header[1] = 0          # standard L2
    header[3] = 0          # cluster_bits = 9 (512-byte clusters)
    header[4] = 0          # refblock_count = 1
    header[6] = 1          # one L1 entry
    header[7] = 1          # L2 slot length = 16 bytes (two entries)
    header[8:16] = (0xffffffffffffffff).to_bytes(8, 'little')  # presence

    refblocks = bytearray(512)
    refblocks[2:4] = (1).to_bytes(2, 'big')   # flat 1 (L2 table @ 0x200) rc=1
    refblocks[4:6] = (1).to_bytes(2, 'big')   # flat 2 (data @ 0x400) rc=1
    l1 = (0x200).to_bytes(8, 'big')
    l2 = (0x400).to_bytes(8, 'big') + (0).to_bytes(8, 'big')
    return bytes(header) + bytes(refblocks) + l1 + l2


def report_oversize(manifest_drops, scan_drops, reshaped=(), stream=None):
    """Name the manifest fixtures no target was seeded with.

    Two groups, because they are not the same finding. A fixture a
    compact-seed builder reshaped is in a target in the shape that
    target consumes, so the whole-image refusal cost it nothing; the
    six adversarial VHD parent-locator fixtures are in that group. A
    fixture with neither a whole-image copy nor a compact seed is in
    no target at all, which is the gap worth acting on.

    Within each group, sorted by how far over the cap it is, nearest
    first. A fixture a few kilobytes over is a small curated one --
    those locator fixtures missed by about 4.5 KB -- while one
    hundreds of megabytes over is a downloaded disk that has no
    business being a whole-image seed. A flat list buries the first
    kind among the second.

    Only the manifest's own fixtures are named. The unmanifested scan
    walks the whole checkout, vendored source trees and downloaded
    disks included, so its refusals are ordinary and are reported as a
    count alone.

    Raising the cap is not the fix this points at. Most of what it
    names is hundreds of megabytes, and a corpus of those would slow
    every fuzz job that reads it (#837). The fix for a fixture that
    matters is a compact seed, as `extract_snapshot_parse_seed` and
    `extract_vhd_parent_seed` build.
    """
    stream = stream or sys.stdout
    reshaped = set(reshaped)
    uncovered = {p: s for p, s in manifest_drops.items() if p not in reshaped}
    covered = {p: s for p, s in manifest_drops.items() if p in reshaped}

    def listing(title, drops):
        if not drops:
            return
        print(title, file=stream)
        for path, size in sorted(drops.items(), key=lambda kv: kv[1]):
            print(f'  +{size - MAX_SEED_SIZE} over, {size} bytes: {path}',
                  file=stream)

    listing(
        'Manifest fixtures over the %d-byte seed cap and in NO target '
        '(nearest the cap first):' % MAX_SEED_SIZE,
        uncovered,
    )
    listing(
        'Manifest fixtures over the cap but reshaped into a compact seed:',
        covered,
    )


def create_minimal_seeds(corpus_base):
    """Create hand-crafted minimal seed inputs for each target."""

    # fuzz_snapshot_parse: a synthetic snapshot-bearing qcow2
    # (v3 header + two-entry table), independent of testdata.
    sp_header = bytearray(512)
    sp_header[0:4] = b'\x51\x46\x49\xfb'              # magic
    sp_header[4:8] = (3).to_bytes(4, 'big')           # version 3
    sp_header[20:24] = (16).to_bytes(4, 'big')        # cluster_bits
    sp_header[24:32] = (1 << 30).to_bytes(8, 'big')   # virtual_size
    sp_header[96:100] = (4).to_bytes(4, 'big')        # refcount_order
    sp_header[100:104] = (112).to_bytes(4, 'big')     # header_length
    sp_table = bytearray()
    for i, (sid, sname) in enumerate([(b'1', b'snap1'), (b'2', b'snap2')]):
        if len(sp_table) % 8 != 0:
            sp_table += bytes(8 - len(sp_table) % 8)
        entry = bytearray(40)
        entry[0:8] = (0x10000 * (i + 1)).to_bytes(8, 'big')  # l1_table_offset
        entry[8:12] = (1).to_bytes(4, 'big')                 # l1_size
        entry[12:14] = len(sid).to_bytes(2, 'big')
        entry[14:16] = len(sname).to_bytes(2, 'big')
        entry[36:40] = (24).to_bytes(4, 'big')               # extra_data_size
        sp_table += bytes(entry) + bytes(24) + sid + sname
    sp_seed = build_snapshot_parse_seed(bytes(sp_header), 2, bytes(sp_table))
    dest = os.path.join(corpus_base, 'fuzz_snapshot_parse')
    os.makedirs(dest, exist_ok=True)
    with open(os.path.join(dest, 'minimal_snapshot_table'), 'wb') as f:
        f.write(sp_seed)

    # fuzz_snapshot_refcount: one structured-header seed per op
    # selector (the target is synthetic; no natural seeds exist).
    # Ops 0..=6; op 7 (SnapshotPlan::push) was removed with the
    # never-adopted SnapshotPlan API.
    dest = os.path.join(corpus_base, 'fuzz_snapshot_refcount')
    os.makedirs(dest, exist_ok=True)
    for op in range(7):
        with open(os.path.join(dest, f'minimal_op{op}'), 'wb') as f:
            f.write(build_snapshot_refcount_seed(op))

    # fuzz_check_repair: one structured-header seed per op selector
    # (the target is synthetic; no natural seeds exist). Ops 0..=3:
    # reclaim, account, correct, reconcile.
    dest = os.path.join(corpus_base, 'fuzz_check_repair')
    os.makedirs(dest, exist_ok=True)
    for op in range(4):
        with open(os.path.join(dest, f'minimal_op{op}'), 'wb') as f:
            f.write(build_check_repair_seed(op))

    # QCOW2 minimal v2 header (105 bytes minimum)
    qcow2_header = bytearray(512)
    qcow2_header[0:4] = b'\x51\x46\x49\xfb'  # magic (big-endian)
    qcow2_header[4:8] = (2).to_bytes(4, 'big')  # version 2
    qcow2_header[20:24] = (16).to_bytes(4, 'big')  # cluster_bits=16 (64KB)
    qcow2_header[24:32] = (1 << 30).to_bytes(8, 'big')  # virtual_size=1GB
    for target in FORMAT_TO_TARGETS['qcow2']:
        dest = os.path.join(corpus_base, target)
        os.makedirs(dest, exist_ok=True)
        with open(os.path.join(dest, 'minimal_qcow2_v2'), 'wb') as f:
            f.write(bytes(qcow2_header))

    # QCOW2 minimal v3 header
    qcow2v3 = bytearray(qcow2_header)
    qcow2v3[4:8] = (3).to_bytes(4, 'big')  # version 3
    qcow2v3[96:100] = (4).to_bytes(4, 'big')  # refcount_order=4 (16-bit)
    qcow2v3[100:104] = (112).to_bytes(4, 'big')  # header_length=112
    for target in FORMAT_TO_TARGETS['qcow2']:
        dest = os.path.join(corpus_base, target)
        with open(os.path.join(dest, 'minimal_qcow2_v3'), 'wb') as f:
            f.write(bytes(qcow2v3))

    # VMDK minimal header (79 bytes)
    vmdk_header = bytearray(512)
    vmdk_header[0:4] = (0x564d444b).to_bytes(4, 'little')  # VMDK magic
    vmdk_header[4:8] = (1).to_bytes(4, 'little')  # version
    for target in FORMAT_TO_TARGETS['vmdk']:
        dest = os.path.join(corpus_base, target)
        os.makedirs(dest, exist_ok=True)
        with open(os.path.join(dest, 'minimal_vmdk4'), 'wb') as f:
            f.write(bytes(vmdk_header))

    # VHD minimal footer (512 bytes)
    vhd_footer = bytearray(512)
    vhd_footer[0:8] = b'conectix'  # cookie
    vhd_footer[60:64] = (2).to_bytes(4, 'big')  # disk_type=2 (fixed)
    for target in FORMAT_TO_TARGETS['vpc']:
        dest = os.path.join(corpus_base, target)
        os.makedirs(dest, exist_ok=True)
        with open(os.path.join(dest, 'minimal_vhd_footer'), 'wb') as f:
            f.write(bytes(vhd_footer))

    # fuzz_vhd_parent: the vhd_footer above is too short to be this
    # target's own input shape (it treats data[..1024] as the dynamic
    # header, not a footer), so a run with no testdata would otherwise
    # start cold on exactly the differencing structure this phase fuzzes.
    dest = os.path.join(corpus_base, 'fuzz_vhd_parent')
    os.makedirs(dest, exist_ok=True)
    with open(os.path.join(dest, 'minimal_differencing'), 'wb') as f:
        f.write(build_minimal_vhd_parent_seed())

    # VHDX minimal file identifier
    vhdx_header = bytearray(65536)
    vhdx_header[0:8] = b'vhdxfile'  # signature
    for target in FORMAT_TO_TARGETS['vhdx']:
        dest = os.path.join(corpus_base, target)
        os.makedirs(dest, exist_ok=True)
        with open(os.path.join(dest, 'minimal_vhdx'), 'wb') as f:
            f.write(bytes(vhdx_header))

    # fuzz_vhdx_parent: same reasoning as fuzz_vhd_parent above -- the
    # minimal_vhdx file identifier is not a parent locator item.
    dest = os.path.join(corpus_base, 'fuzz_vhdx_parent')
    os.makedirs(dest, exist_ok=True)
    with open(os.path.join(dest, 'minimal_differencing'), 'wb') as f:
        f.write(build_minimal_vhdx_parent_seed())

    # RAW with MBR signature
    mbr = bytearray(512)
    mbr[510] = 0x55
    mbr[511] = 0xAA
    mbr[0x1BE] = 0x80       # active partition
    mbr[0x1BE + 4] = 0x83   # Linux type
    dest = os.path.join(corpus_base, 'fuzz_raw_partition')
    os.makedirs(dest, exist_ok=True)
    with open(os.path.join(dest, 'minimal_mbr'), 'wb') as f:
        f.write(bytes(mbr))

    # RAW with GPT protective MBR
    gpt = bytearray(mbr)
    gpt[0x1BE] = 0x00       # inactive
    gpt[0x1BE + 4] = 0xEE   # GPT protective
    with open(os.path.join(dest, 'minimal_gpt'), 'wb') as f:
        f.write(bytes(gpt))

    # LUKS v1 header (6-byte magic + version)
    luks = bytearray(592)
    luks[0:6] = bytes([0x4c, 0x55, 0x4b, 0x53, 0xba, 0xbe])  # LUKS magic
    luks[6:8] = (1).to_bytes(2, 'big')  # version 1
    dest = os.path.join(corpus_base, 'fuzz_luks_header')
    os.makedirs(dest, exist_ok=True)
    with open(os.path.join(dest, 'minimal_luks_v1'), 'wb') as f:
        f.write(bytes(luks))

    # Format detection seeds (one per format magic)
    fd_dest = os.path.join(corpus_base, 'fuzz_format_detect')
    os.makedirs(fd_dest, exist_ok=True)
    with open(os.path.join(fd_dest, 'seed_qcow2'), 'wb') as f:
        f.write(bytes(qcow2_header[:512]))
    with open(os.path.join(fd_dest, 'seed_vmdk'), 'wb') as f:
        f.write(bytes(vmdk_header[:512]))
    with open(os.path.join(fd_dest, 'seed_vhd'), 'wb') as f:
        f.write(bytes(vhd_footer[:512]))
    with open(os.path.join(fd_dest, 'seed_vhdx'), 'wb') as f:
        f.write(bytes(vhdx_header[:512]))
    with open(os.path.join(fd_dest, 'seed_luks'), 'wb') as f:
        f.write(bytes(luks[:512]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--testdata',
        required=True,
        help='Path to instar-testdata repository',
    )
    parser.add_argument(
        '--corpus-dir',
        default=None,
        help='Output corpus directory (default: src/fuzz/corpus/)',
    )
    parser.add_argument(
        '--manifest',
        default=None,
        help='Path to manifest.json (default: tests/manifest.json)',
    )
    args = parser.parse_args()

    # Resolve paths
    script_dir = os.path.dirname(os.path.abspath(__file__))
    repo_root = os.path.dirname(script_dir)

    corpus_base = args.corpus_dir or os.path.join(repo_root, 'src', 'fuzz', 'corpus')
    manifest_path = args.manifest or os.path.join(repo_root, 'tests', 'manifest.json')

    if not os.path.exists(manifest_path):
        print(f'Error: manifest not found at {manifest_path}', file=sys.stderr)
        sys.exit(1)

    if not os.path.isdir(args.testdata):
        print(f'Error: testdata directory not found at {args.testdata}', file=sys.stderr)
        sys.exit(1)

    with open(manifest_path) as f:
        manifest = json.load(f)

    # Process each image from the manifest
    copied = 0
    skipped = 0
    # Manifest fixtures refused for being over MAX_SEED_SIZE, and the
    # same for the unmanifested scan. Kept apart because a manifest
    # fixture is curated and its absence is a finding, while the scan
    # walks whatever is in the checkout -- vendored source trees,
    # downloaded multi-gigabyte disks -- where being too large to seed
    # whole is ordinary.
    oversize_manifest = {}
    oversize_scan = {}
    # Manifest fixtures a compact-seed builder reshaped. One of these
    # is in a target even where the whole-image copy was refused, so
    # it is not a coverage gap; a drop with no compact seed is.
    reshaped = set()
    for image in manifest.get('images', []):
        fmt = image.get('format', 'unknown')
        path = image.get('path', '')
        src_path = os.path.join(args.testdata, path)

        if not os.path.exists(src_path):
            skipped += 1
            continue

        # Get target list for this format
        targets = FORMAT_TO_TARGETS.get(fmt, [])

        # All images also go to format detection
        all_targets = set(targets) | {'fuzz_format_detect'}

        for target in all_targets:
            truncate = HEADER_ONLY_TARGETS.get(target)
            dest = os.path.join(corpus_base, target)
            if copy_seed(src_path, dest, truncate, oversize_manifest):
                copied += 1

        # Snapshot-bearing qcow2 fixtures additionally get a
        # compact relocated header+table seed (whole-image copies
        # are skipped above MAX_SEED_SIZE and would bury the
        # table megabytes into the input).
        if fmt == 'qcow2':
            dest = os.path.join(corpus_base, 'fuzz_snapshot_parse')
            if extract_snapshot_parse_seed(src_path, dest):
                copied += 1
                reshaped.add(src_path)

        # Differencing VHD/VPC fixtures additionally get a relocated
        # header+locator seed for fuzz_vhd_parent (same reasoning as the
        # snapshot case above): a whole-image copy puts the cxsparse
        # cookie at data_offset, not at 0, so it is not a valid input to
        # this target at all.
        if fmt in ('vpc', 'vhd'):
            dest = os.path.join(corpus_base, 'fuzz_vhd_parent')
            if extract_vhd_parent_seed(src_path, dest):
                copied += 1
                reshaped.add(src_path)

    # Also scan for images not in the manifest (custom/audit/ etc.)
    for root, dirs, files in os.walk(args.testdata):
        # The per-target corpus pushed by prior nightly runs is restored
        # faithfully below by restore_pushed_corpus(); skip it here so its
        # entries are not lossily re-routed by format detection (most are
        # not recognizable image formats and would be dropped).
        if os.path.basename(root) == 'custom' and 'fuzz-corpus' in dirs:
            dirs.remove('fuzz-corpus')
        # Never scan the git directory. The LFS object store holds every
        # historical version of every fixture, so walking it seeds the
        # corpus with superseded fixtures -- a fixture deliberately
        # changed in testdata comes back as an extra seed, and the count
        # grows with history rather than with the fixture set.
        if '.git' in dirs:
            dirs.remove('.git')
        for name in files:
            src_path = os.path.join(root, name)
            # os.walk lists a dangling symlink as a file, and getsize
            # follows it: the vendored qemu-sources trees carry a handful
            # of licence symlinks whose targets are not checked out, and
            # an unguarded getsize aborts the whole scan on the first one.
            # Skip it the same way an unreadable file is skipped below.
            try:
                if os.path.getsize(src_path) == 0:
                    continue
            except OSError:
                continue

            # Read first 8 bytes to detect format
            try:
                with open(src_path, 'rb') as f:
                    header = f.read(512)
            except (OSError, IOError):
                continue

            if len(header) < 8:
                continue

            # Detect format from magic
            fmt = detect_format(header)
            targets = FORMAT_TO_TARGETS.get(fmt, [])
            all_targets = set(targets) | {'fuzz_format_detect'}

            for target in all_targets:
                truncate = HEADER_ONLY_TARGETS.get(target)
                dest = os.path.join(corpus_base, target)
                if copy_seed(src_path, dest, truncate, oversize_scan):
                    copied += 1

            if fmt == 'qcow2':
                dest = os.path.join(corpus_base, 'fuzz_snapshot_parse')
                if extract_snapshot_parse_seed(src_path, dest):
                    copied += 1

            if fmt in ('vpc', 'vhd'):
                dest = os.path.join(corpus_base, 'fuzz_vhd_parent')
                if extract_vhd_parent_seed(src_path, dest):
                    copied += 1

    # Restore the per-target corpus accumulated by prior nightly runs so
    # coverage compounds across runs (especially for the non-image-format
    # targets, which would otherwise start cold every night).
    restored = restore_pushed_corpus(args.testdata, corpus_base)

    # Create minimal hand-crafted seeds
    create_minimal_seeds(corpus_base)

    print(f'Corpus seeding complete: {copied} files copied, {skipped} missing, '
          f'{len(oversize_manifest)} manifest fixture(s) over the seed cap, '
          f'{len(oversize_scan)} unmanifested file(s) over it, '
          f'{restored} restored from accumulated corpus')
    report_oversize(oversize_manifest, oversize_scan, reshaped)
    print(f'Corpus directory: {corpus_base}')

    # Print per-target counts
    for target_dir in sorted(os.listdir(corpus_base)):
        target_path = os.path.join(corpus_base, target_dir)
        if os.path.isdir(target_path):
            count = len(os.listdir(target_path))
            print(f'  {target_dir}: {count} seeds')


def detect_format(header):
    """Detect image format from header bytes (simplified)."""
    if len(header) < 8:
        return 'raw'

    # QCOW2 (big-endian magic)
    magic_be = int.from_bytes(header[0:4], 'big')
    if magic_be == 0x514649fb:
        return 'qcow2'

    # VMDK (little-endian)
    magic_le = int.from_bytes(header[0:4], 'little')
    if magic_le == 0x564d444b:
        return 'vmdk'

    # VHDX (little-endian signature)
    sig_le = int.from_bytes(header[0:8], 'little')
    if sig_le == 0x656c696678646876:
        return 'vhdx'

    # VHD (big-endian cookie)
    cookie_be = int.from_bytes(header[0:8], 'big')
    if cookie_be == 0x636f6e6563746978:
        return 'vpc'

    # LUKS magic
    if header[0:6] == bytes([0x4c, 0x55, 0x4b, 0x53, 0xba, 0xbe]):
        return 'luks'

    return 'raw'


if __name__ == '__main__':
    main()
