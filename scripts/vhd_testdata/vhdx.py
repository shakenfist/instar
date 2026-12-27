"""Write, compose and verify the VHDX differencing chains.

content.py records the structure facts these functions encode.
"""

import os
import struct
import subprocess
import tempfile
import uuid

from content import (
    IMAGE_SECTORS, IMAGE_SIZE, SECTOR, VHDX_BLOCK_SIZE, VHDX_CHILD_ABSOLUTE, VHDX_CHILD_BLOCKS_FULL,
    VHDX_CHILD_BLOCKS_PARTIAL, VHDX_CHILD_RELATIVE, VHDX_CHILD_SECTORS, VHDX_GRANDCHILD_BLOCKS_FULL,
    VHDX_GRANDCHILD_BLOCKS_PARTIAL, VHDX_GRANDCHILD_SECTORS, VHDX_PARENT_SECTORS,
    VHDX_SECTORS_PER_BLOCK, build_raw, marker,
)


REGION_BAT = uuid.UUID('2DC27766-F623-4200-9D64-115E9BFD4A08')
REGION_METADATA = uuid.UUID('8B7CA206-4790-4B9A-B8FE-575F050F886E')
META_FILE_PARAMETERS = uuid.UUID('CAA16737-FA36-4D43-B3B6-33F0AA44E76B')
META_PARENT_LOCATOR = uuid.UUID('A8D35F2D-B30B-454D-ABF7-D3D84834AB0C')
PARENT_LOCATOR_TYPE = uuid.UUID('B04AEFB7-D19E-4A81-B789-25B8E9445913')

VHDX_BAT_NOT_PRESENT = 0
VHDX_BAT_FULLY_PRESENT = 6
VHDX_BAT_PARTIALLY_PRESENT = 7
VHDX_SB_PRESENT = 6

# Metadata item table entry flags.  SPEC(VHDX) gives the parent locator item
# IsUser=false, IsVirtualDisk=true, IsRequired=true, i.e. 0x6 -- the same
# shape as the four virtual-disk items qemu-img writes (VirtualDiskSize,
# Page83Data, LogicalSectorSize, PhysicalSectorSize).  File parameters is a
# file-scoped item and correctly carries 0x4 alone.
METADATA_FLAG_IS_VIRTUAL_DISK = 0x2
METADATA_FLAG_IS_REQUIRED = 0x4
METADATA_FLAGS_PARENT_LOCATOR = (METADATA_FLAG_IS_VIRTUAL_DISK
                                 | METADATA_FLAG_IS_REQUIRED)


def qemu_img(*args):
    # Captured rather than inherited so a successful run stays quiet, but
    # re-raised with the output attached: CalledProcessError stringifies to
    # the return code and argv alone, and the message that actually matters
    # here ("Parameter \'block_size\' expects ...", a permissions error) is in
    # the output.  This is the one subprocess in the script and the one place
    # a regeneration on a different qemu build is likely to fail.
    proc = subprocess.run(['qemu-img'] + list(args),
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if proc.returncode != 0:
        raise SystemExit('qemu-img %s failed with status %d:\n%s'
                         % (' '.join(args), proc.returncode,
                            proc.stdout.decode('utf-8', 'replace').rstrip()))
    return proc.stdout


def vhdx_regions(data):
    out = {}
    off = 0x30000
    sig, _csum, count, _res = struct.unpack_from('<4sIII', data, off)
    assert sig == b'regi', sig
    for i in range(count):
        eo = off + 16 + i * 32
        guid = uuid.UUID(bytes_le=bytes(data[eo:eo + 16]))
        fo, ln, _req = struct.unpack_from('<QII', data, eo + 16)
        out[guid] = (fo, ln)
    return out


def vhdx_metadata_items(data, region_offset):
    sig, _res, count, _res2 = struct.unpack_from('<8sHHI', data, region_offset)
    assert sig == b'metadata', sig
    items = []
    for i in range(count):
        eo = region_offset + 32 + i * 32
        guid = uuid.UUID(bytes_le=bytes(data[eo:eo + 16]))
        ioff, ilen, flags, _res3 = struct.unpack_from('<IIII', data, eo + 16)
        items.append((guid, ioff, ilen, flags, eo))
    return count, items


def crc32c(data):
    """CRC-32C (Castagnoli), the checksum VHDX uses for its structures.

    Bitwise rather than table driven: this runs over two 4 KiB headers per
    image, so the table would cost more to read than it saves to run.
    Verified against the checksums qemu-img writes into both header copies.
    """
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def vhdx_data_write_guid(data):
    """The DataWriteGuid of the header with the higher sequence number."""
    best = None
    for off in (0x10000, 0x20000):
        sig, csum, seq = struct.unpack_from('<4sIQ', data, off)
        if sig != b'head':
            continue
        # A torn header keeps its old sequence number but not its checksum, so
        # check the CRC before letting a higher sequence win.
        header = bytearray(data[off:off + 4096])
        struct.pack_into('<I', header, 4, 0)
        if crc32c(header) != csum:
            continue
        if best is None or seq > best[0]:
            best = (seq, uuid.UUID(bytes_le=data[off + 32:off + 48]))
    if best is None:
        raise ValueError('no valid VHDX header found in this image')
    return best[1]


def vhdx_parent_locator_item(parent_data_write_guid, relative_path,
                             absolute_path):
    """Serialise a VHDX parent locator metadata item.

    Header: 16 byte locator type GUID, 2 reserved, 2 key/value count.
    Then one 12 byte entry per pair: key offset, value offset, key length,
    value length, all offsets relative to the start of the item.
    Keys and values are UTF-16LE and are not NUL terminated.
    """
    # parent_linkage is rendered lowercase, which is what qemu and Python's
    # uuid produce; Hyper-V writes braced GUIDs uppercase.  SPEC(VHDX) fixes
    # no case, so this fixture deliberately exercises the lowercase form and
    # a reader must compare case-insensitively -- a case-sensitive comparison
    # calibrated against this file would pass here and fail on Hyper-V.
    pairs = [
        ('parent_linkage', '{%s}' % parent_data_write_guid),
        ('relative_path', relative_path),
        ('absolute_win32_path', absolute_path),
    ]
    header = struct.pack('<16sHH', PARENT_LOCATOR_TYPE.bytes_le, 0, len(pairs))
    entries = bytearray()
    blob = bytearray()
    base = len(header) + 12 * len(pairs)
    for key, value in pairs:
        kb = key.encode('utf-16-le')
        vb = value.encode('utf-16-le')
        koff = base + len(blob)
        blob += kb
        voff = base + len(blob)
        blob += vb
        entries += struct.pack('<IIHH', koff, voff, len(kb), len(vb))
    return bytes(header) + bytes(entries) + bytes(blob)


def vhdx_parent_locator_values(path):
    """The key/value pairs of a VHDX's parent locator metadata item.

    The reader for what vhdx_parent_locator_item writes, and the only
    way to check a committed child against the parent it is shipped
    with: parent_linkage carries the parent's DataWriteGuid, which
    qemu-img stamps afresh on every create, so a child and a parent
    generated in different runs do not resolve even though both files
    are individually well formed.

    Returns None where the file carries no parent locator item at all,
    which is what the parentless marker fixture looks like.
    """
    with open(path, 'rb') as fh:
        data = fh.read()
    regions = vhdx_regions(data)
    meta_off, _meta_len = regions[REGION_METADATA]
    _count, items = vhdx_metadata_items(data, meta_off)
    found = [it for it in items if it[0] == META_PARENT_LOCATOR]
    if not found:
        return None
    _guid, ioff, _ilen, _flags, _eo = found[0]
    base = meta_off + ioff
    locator_type = uuid.UUID(bytes_le=bytes(data[base:base + 16]))
    assert locator_type == PARENT_LOCATOR_TYPE, (
        '%s: unknown parent locator type %s' % (path, locator_type))
    (pairs,) = struct.unpack_from('<H', data, base + 18)
    values = {}
    for i in range(pairs):
        koff, voff, klen, vlen = struct.unpack_from(
            '<IIHH', data, base + 20 + i * 12)
        key = bytes(data[base + koff:base + koff + klen])
        value = bytes(data[base + voff:base + voff + vlen])
        values[key.decode('utf-16-le')] = value.decode('utf-16-le')
    return values


def vhdx_sector_bitmap_block(sector_numbers):
    """A 1 MiB VHDX sector bitmap block; least significant bit first."""
    bitmap = bytearray(1024 * 1024)
    for n in sector_numbers:
        bitmap[n // 8] |= 1 << (n % 8)
    return bytes(bitmap)


def vhdx_set_has_parent(data, meta_off, items):
    """Set the HasParent bit in a VHDX's file parameters item, in place.

    Shared by the real differencing child below, which also gets a
    parent locator item appended, and by the parentless marker fixture
    further down, which does not: both need exactly this bit flipped in
    exactly this structure and nothing else. Returns the block size the
    file parameters item already declared.
    """
    fp = [it for it in items if it[0] == META_FILE_PARAMETERS]
    assert len(fp) == 1, 'expected exactly one file parameters item'
    _guid, ioff, _ilen, _flags, _eo = fp[0]
    block_size, fp_flags = struct.unpack_from('<II', data, meta_off + ioff)
    struct.pack_into('<II', data, meta_off + ioff, block_size, fp_flags | 0x2)
    return block_size


def patch_vhdx_child(path, parent_absolute, parent_relative,
                     parent_data_write_guid, partial_blocks, full_blocks,
                     child_sectors):
    with open(path, 'rb') as fh:
        data = bytearray(fh.read())
    regions = vhdx_regions(data)
    meta_off, meta_len = regions[REGION_METADATA]
    bat_off, bat_len = regions[REGION_BAT]
    count, items = vhdx_metadata_items(data, meta_off)

    # 1. Set the HasParent bit in the file parameters item.
    block_size = vhdx_set_has_parent(data, meta_off, items)

    # 2. Append a parent locator item after the last item data.
    end = max(ioff + ilen for _g, ioff, ilen, _f, _e in items)
    item_off = (end + 15) & ~15
    item = vhdx_parent_locator_item(parent_data_write_guid, parent_relative,
                                    parent_absolute)
    assert item_off + len(item) <= meta_len, 'metadata region too small'
    data[meta_off + item_off:meta_off + item_off + len(item)] = item
    entry_off = meta_off + 32 + count * 32
    data[entry_off:entry_off + 16] = META_PARENT_LOCATOR.bytes_le
    struct.pack_into('<IIII', data, entry_off + 16,
                     item_off, len(item), METADATA_FLAGS_PARENT_LOCATOR, 0)
    struct.pack_into('<H', data, meta_off + 10, count + 1)

    # 3. Rewrite the BAT: only the blocks the child owns stay present.
    nblocks = (IMAGE_SIZE + block_size - 1) // block_size
    chunk_ratio = (0x800000 * SECTOR) // block_size
    # The VHDX BAT interleaves one sector-bitmap entry after every chunk_ratio
    # payload entries.  The flat b * 8 indexing below is only correct while
    # every block falls inside chunk 0; assert that rather than leaving a
    # silent wrong answer for whoever grows VHDX_BLOCK_SIZE or IMAGE_SIZE.
    assert nblocks <= chunk_ratio, (
        'flat BAT indexing needs every block in chunk 0: %d blocks, '
        'chunk ratio %d' % (nblocks, chunk_ratio))
    for b in range(nblocks):
        eo = bat_off + b * 8
        (entry,) = struct.unpack_from('<Q', data, eo)
        file_offset_mb = (entry >> 20) & 0xFFFFFFFFFFF
        if b in partial_blocks:
            state = VHDX_BAT_PARTIALLY_PRESENT
        elif b in full_blocks:
            state = VHDX_BAT_FULLY_PRESENT
        else:
            state = VHDX_BAT_NOT_PRESENT
            file_offset_mb = 0
        struct.pack_into('<Q', data, eo, (file_offset_mb << 20) | state)

    # 4. If any block is partially present, append a sector bitmap block and
    #    point the chunk sector bitmap BAT entry at it.
    if partial_blocks:
        claimed = []
        for n in child_sectors:
            if n // (block_size // SECTOR) in partial_blocks:
                claimed.append(n)
        sb_offset = (len(data) + 0xFFFFF) & ~0xFFFFF
        data.extend(b'\x00' * (sb_offset - len(data)))
        data.extend(vhdx_sector_bitmap_block(claimed))
        sb_index = chunk_ratio
        assert (sb_index + 1) * 8 <= bat_len, 'BAT region too small'
        struct.pack_into('<Q', data, bat_off + sb_index * 8,
                         ((sb_offset // (1024 * 1024)) << 20)
                         | VHDX_SB_PRESENT)

    with open(path, 'wb') as fh:
        fh.write(bytes(data))
    return block_size, chunk_ratio


def write_vhdx_differencing(path):
    """Create the parentless differencing VHDX marker fixture.

    The VHDX analogue of what mark_differencing.py patches:
    qemu-img cannot create a differencing VHDX either, so an ordinary
    dynamic VHDX is created and then has its HasParent bit patched on
    alone. Unlike vhdx-diff-child.vhdx, no parent locator metadata item
    is added -- the metadata table lists nothing for the parser to
    stage, so this image claims a parent with no reference to one. That
    is the one VHDX shape nothing else here produces, and it is the
    point of the fixture: a chain with nothing behind it for a walk to
    resolve, as distinct from an orphaned copy of the real child, whose
    parent locator still names a file that is merely missing.
    """
    opts = 'block_size=%d,log_size=1M' % VHDX_BLOCK_SIZE
    qemu_img('create', '-f', 'vhdx', '-o', opts, path,
             '%dM' % (IMAGE_SIZE // (1024 * 1024)))
    with open(path, 'rb') as fh:
        data = bytearray(fh.read())
    regions = vhdx_regions(data)
    meta_off, _meta_len = regions[REGION_METADATA]
    _count, items = vhdx_metadata_items(data, meta_off)
    vhdx_set_has_parent(data, meta_off, items)
    with open(path, 'wb') as fh:
        fh.write(bytes(data))


def vhdx_chain_composition(levels, block_size):
    """The raw image a correct reader must produce for a whole VHDX chain.

    levels runs from the top of the chain downwards; the last entry is
    the base disk and carries None for both block sets.  Each entry is
    (tag, sectors, partially present blocks, fully present blocks).

    Unlike VHD, where a sector bitmap alone decides ownership, a VHDX
    payload block state can end the descent for a whole block:

      * fully present serves the block from this file even where the
        file never wrote it, so an ancestor's data there is shadowed to
        zero rather than composed through;
      * partially present defers to the sector bitmap, sector by sector;
      * not present defers the whole block to the next level down.
    """
    spb = block_size // SECTOR
    assert spb == VHDX_SECTORS_PER_BLOCK, 'qemu-img ignored the block size'
    data = bytearray(IMAGE_SIZE)
    for n in range(IMAGE_SECTORS):
        b = n // spb
        for tag, sectors, partial, full in levels:
            base_disk = partial is None and full is None
            if base_disk or b in full or (b in partial and n in sectors):
                if n in sectors:
                    data[n * SECTOR:(n + 1) * SECTOR] = marker(tag, n)
                break
    return bytes(data)


def write_vhdx_grandchild(path, child_path):
    """Create the VHDX grandchild over the differencing child on disk.

    The parent_linkage value is read out of child_path as it sits in the
    output directory, never derived from a value a regeneration would
    have produced.  This file is guarded independently of the pair, so
    the ordinary case is a tree whose pair is already committed and
    whose grandchild is missing: binding to the committed child's
    DataWriteGuid is what makes that case resolve, and a grandchild
    bound to anything else is a well formed image that opens nothing.

    Not idempotent, and not byte-reproducible, for both of the reasons
    the pair is not: qemu-img stamps fresh GUIDs on every create, and
    patch_vhdx_child appends a metadata item.  The caller's guard
    covers the create and the patch as one unit.
    """
    if os.path.exists(path):
        os.unlink(path)
    with tempfile.TemporaryDirectory() as tmp:
        grandchild_src = os.path.join(tmp, 'grandchild.raw')
        with open(grandchild_src, 'wb') as fh:
            fh.write(build_raw(VHDX_GRANDCHILD_SECTORS, 'GRAND'))
        opts = 'block_size=%d,log_size=1M' % VHDX_BLOCK_SIZE
        qemu_img('convert', '-f', 'raw', '-O', 'vhdx', '-o', opts,
                 grandchild_src, path)

    with open(child_path, 'rb') as fh:
        child_dwg = vhdx_data_write_guid(fh.read())
    patch_vhdx_child(path,
                     parent_absolute=VHDX_CHILD_ABSOLUTE,
                     parent_relative=VHDX_CHILD_RELATIVE,
                     parent_data_write_guid=child_dwg,
                     partial_blocks=set(VHDX_GRANDCHILD_BLOCKS_PARTIAL),
                     full_blocks=set(VHDX_GRANDCHILD_BLOCKS_FULL),
                     child_sectors=VHDX_GRANDCHILD_SECTORS)


def vhdx_check_parent_link(upper, lower, upper_path, lower_path):
    """Check one differencing link: upper's parent_linkage names lower.

    The linkage is read out of the file that records it and compared
    with the identity of the file it names, so a chain whose two halves
    have drifted apart fails here rather than surfacing later as an
    unresolvable parent in tests/test_differencing.py.  SPEC(VHDX)
    fixes no case for a braced GUID string, so the comparison is case
    insensitive -- see vhdx_parent_locator_item.
    """
    values = vhdx_parent_locator_values(upper_path)
    if values is None:
        raise SystemExit(
            '%s: the %s carries no parent locator item, so it names no '
            '%s to compose with' % (upper_path, upper, lower))
    with open(lower_path, 'rb') as fh:
        expected = '{%s}' % vhdx_data_write_guid(fh.read())
    linkage = values.get('parent_linkage', '')
    if linkage.lower() != expected.lower():
        raise SystemExit(
            "The committed VHDX chain is broken: the %s's parent_linkage "
            'is %r but the %s beside it has DataWriteGuid %r. Regenerate '
            'with REGEN_VHDX=1 and commit all three files.'
            % (upper, linkage, lower, expected))


def vhdx_verify_shipped_grandchild(grandchild_path, child_path, parent_path):
    """Check the committed VHDX chain really is three levels, and linked.

    Runs on every run, including the ones that skip regenerating
    anything, for vhdx_verify_shipped_pair's reason and one more of its
    own: the grandchild's parent_linkage binds to a GUID that a
    regeneration of the pair changes.  A grandchild left behind by a
    REGEN_VHDX run that rebuilt the pair and did not rebuild it would
    be a well formed differencing VHDX naming a parent whose identity
    no longer matches, and nothing else in this script would notice.

    Both links are checked, not only the grandchild's: a three level
    chain resolves only if the grandchild binds to the child and the
    child binds to the parent, and the composed .raw written beside
    them assumes both.  Returns the measured block size.
    """
    grandchild = vhdx_read_shape(grandchild_path)

    def check(what, measured, expected):
        if measured != expected:
            raise SystemExit(
                'The committed VHDX chain no longer matches the constants in '
                'this script: %s is %r on disk, %r here.\n'
                'Regenerate with REGEN_VHDX=1 and commit all three files, '
                'or restore the constant.' % (what, measured, expected))

    check("the grandchild's block size", grandchild['block_size'],
          VHDX_BLOCK_SIZE)
    check("the grandchild's HasParent bit", grandchild['has_parent'], True)

    partial = sorted(b for b, st in grandchild['states'].items()
                     if st == VHDX_BAT_PARTIALLY_PRESENT)
    full = sorted(b for b, st in grandchild['states'].items()
                  if st == VHDX_BAT_FULLY_PRESENT)
    check("the grandchild's partially present block set", partial,
          sorted(VHDX_GRANDCHILD_BLOCKS_PARTIAL))
    check("the grandchild's fully present block set", full,
          sorted(VHDX_GRANDCHILD_BLOCKS_FULL))
    check("the grandchild's written sectors",
          sorted(grandchild['written']), sorted(VHDX_GRANDCHILD_SECTORS))

    spb = grandchild['block_size'] // SECTOR
    expect_claimed = sorted(n for n in VHDX_GRANDCHILD_SECTORS
                            if n // spb in set(VHDX_GRANDCHILD_BLOCKS_PARTIAL))
    check("the sectors the grandchild's chunk sector bitmap claims",
          sorted(grandchild['claimed'] or []), expect_claimed)

    # Both identity links, each read out of the file that records it and
    # compared with the file it names.
    vhdx_check_parent_link('grandchild', 'child', grandchild_path, child_path)
    vhdx_check_parent_link('child', 'parent', child_path, parent_path)

    check("the grandchild's relative_path",
          vhdx_parent_locator_values(grandchild_path).get('relative_path'),
          VHDX_CHILD_RELATIVE)

    return grandchild['block_size']


def vhdx_composition(block_size):
    """The raw image a correct reader must produce for parent + child."""
    return vhdx_chain_composition(
        [('CHILD', VHDX_CHILD_SECTORS, VHDX_CHILD_BLOCKS_PARTIAL,
          VHDX_CHILD_BLOCKS_FULL),
         ('PARENT', VHDX_PARENT_SECTORS, None, None)],
        block_size)


def vhdx_grandchild_composition(block_size):
    """The raw image a correct reader must produce for all three levels."""
    return vhdx_chain_composition(
        [('GRAND', VHDX_GRANDCHILD_SECTORS, VHDX_GRANDCHILD_BLOCKS_PARTIAL,
          VHDX_GRANDCHILD_BLOCKS_FULL),
         ('CHILD', VHDX_CHILD_SECTORS, VHDX_CHILD_BLOCKS_PARTIAL,
          VHDX_CHILD_BLOCKS_FULL),
         ('PARENT', VHDX_PARENT_SECTORS, None, None)],
        block_size)


def vhdx_read_shape(path):
    """Read a VHDX back and describe the chain it actually implements.

    Returns the block size and HasParent bit from the file parameters item,
    the payload block states from the BAT, the sector numbers whose payload
    bytes are non-zero, and -- when any block is partially present -- the
    sector numbers the chunk sector bitmap claims for this file.
    """
    with open(path, 'rb') as fh:
        data = fh.read()
    regions = vhdx_regions(data)
    meta_off, _meta_len = regions[REGION_METADATA]
    bat_off, _bat_len = regions[REGION_BAT]
    _count, items = vhdx_metadata_items(data, meta_off)
    fp = [it for it in items if it[0] == META_FILE_PARAMETERS]
    assert len(fp) == 1, '%s: expected one file parameters item' % path
    _guid, ioff, _ilen, _flags, _eo = fp[0]
    block_size, fp_flags = struct.unpack_from('<II', data, meta_off + ioff)

    spb = block_size // SECTOR
    nblocks = (IMAGE_SIZE + block_size - 1) // block_size
    chunk_ratio = (0x800000 * SECTOR) // block_size
    assert nblocks <= chunk_ratio, (
        '%s: flat BAT indexing needs every block in chunk 0' % path)

    # Only states 6 and 7 carry a file offset.  qemu-img marks an all-zero
    # payload block PAYLOAD_BLOCK_ZERO (2), NOT PAYLOAD_BLOCK_NOT_PRESENT (0)
    # -- reading a payload for anything else lands on offset 0, which is the
    # file identifier and the two headers, and reports them as written data.
    states = {}
    written = []
    for b in range(nblocks):
        (entry,) = struct.unpack_from('<Q', data, bat_off + b * 8)
        states[b] = entry & 0x7
        if states[b] not in (VHDX_BAT_FULLY_PRESENT,
                             VHDX_BAT_PARTIALLY_PRESENT):
            continue
        base = ((entry >> 20) & 0xFFFFFFFFFFF) * 1024 * 1024
        for i in range(spb):
            off = base + i * SECTOR
            if any(data[off:off + SECTOR]):
                written.append(b * spb + i)

    claimed = None
    if VHDX_BAT_PARTIALLY_PRESENT in states.values():
        (entry,) = struct.unpack_from('<Q', data, bat_off + chunk_ratio * 8)
        assert entry & 0x7 == VHDX_SB_PRESENT, (
            '%s: a block is partially present but the chunk sector bitmap '
            'is not' % path)
        sb_off = ((entry >> 20) & 0xFFFFFFFFFFF) * 1024 * 1024
        bitmap = data[sb_off:sb_off + 1024 * 1024]
        claimed = [n for n in range(IMAGE_SECTORS)
                   if bitmap[n // 8] >> (n % 8) & 1]

    return {
        'block_size': block_size,
        'has_parent': bool(fp_flags & 0x2),
        'states': states,
        'written': written,
        'claimed': claimed,
    }


def vhdx_verify_shipped_pair(parent_path, child_path):
    """Check the committed VHDX pair implements the chain the constants say.

    The composed .raw is written on every run, including the runs that skip
    regenerating the pair.  Without this, the skip path derives it entirely
    from the constants above, nothing reads the two files it claims to
    describe, and vhdx_composition's "qemu-img ignored the block size" assert
    degenerates into comparing VHDX_BLOCK_SIZE with itself.  Edit one constant
    and a default run then emits a composition of a chain the committed pair
    does not implement -- visible in git status only to someone who reads the
    diff rather than the exit status.

    Measuring instead means the skip path asserts what the regenerating path
    asserts, and the block size the composition uses comes off the disk.
    Returns that measured block size.
    """
    child = vhdx_read_shape(child_path)
    parent = vhdx_read_shape(parent_path)

    def check(what, measured, expected):
        if measured != expected:
            raise SystemExit(
                'The committed VHDX pair no longer matches the constants in '
                'this script: %s is %r on disk, %r here.\n'
                'Regenerate the pair with REGEN_VHDX=1 and commit both files '
                'along with vhdx-diff-grandchild.vhdx, '
                'or restore the constant.' % (what, measured, expected))

    check('the child block size', child['block_size'], VHDX_BLOCK_SIZE)
    check('the parent block size', parent['block_size'], VHDX_BLOCK_SIZE)
    check('the child HasParent bit', child['has_parent'], True)
    check('the parent HasParent bit', parent['has_parent'], False)

    partial = sorted(b for b, st in child['states'].items()
                     if st == VHDX_BAT_PARTIALLY_PRESENT)
    full = sorted(b for b, st in child['states'].items()
                  if st == VHDX_BAT_FULLY_PRESENT)
    check('the partially present block set', partial,
          sorted(VHDX_CHILD_BLOCKS_PARTIAL))
    check('the fully present block set', full, sorted(VHDX_CHILD_BLOCKS_FULL))

    check("the child's written sectors", sorted(child['written']),
          sorted(VHDX_CHILD_SECTORS))
    check("the parent's written sectors", sorted(parent['written']),
          sorted(VHDX_PARENT_SECTORS))

    # The sector bitmap only governs partially present blocks; sectors in a
    # fully present block come from the child whatever the bitmap says.
    spb = child['block_size'] // SECTOR
    expect_claimed = sorted(n for n in VHDX_CHILD_SECTORS
                            if n // spb in set(VHDX_CHILD_BLOCKS_PARTIAL))
    check('the sectors the chunk sector bitmap claims',
          sorted(child['claimed'] or []), expect_claimed)

    # The pair's own identity link, which went unchecked here until a
    # parent locator reader existed to check it with.  Every shape above
    # can be right while the child names an identity the parent no
    # longer carries, and the composed .raw written beside them assumes
    # the link resolves.
    vhdx_check_parent_link('child', 'parent', child_path, parent_path)

    return child['block_size']


def verify_vhdx_differencing(path):
    """Check the parentless VHDX marker still has the shape its name promises.

    Read back with vhdx_read_shape rather than trusted from the write
    step in write_vhdx_differencing, for the same reason
    vhdx_verify_shipped_pair re-reads the real pair: a change to
    vhdx_set_has_parent, or a qemu-img version that writes an unwritten
    dynamic VHDX differently, is caught here instead of surfacing first
    as a test failure in tests/test_differencing.py.
    """
    shape = vhdx_read_shape(path)
    if not shape['has_parent']:
        raise SystemExit(
            '%s: HasParent bit is clear; the patch step did not take'
            % path)
    if shape['written']:
        raise SystemExit(
            '%s: expected no allocated payload block, found data at '
            'sector(s) %r' % (path, shape['written']))
