"""Write, compose and verify the VHD differencing chains.

content.py records the structure facts these functions encode.
"""

import struct

from content import (
    IMAGE_SIZE, SECTOR, VHD_BLOCK_SIZE, VHD_CHILD_ALIGNED_BASENAME, VHD_CHILD_ALIGNED_UID,
    VHD_CHILD_SECTORS_ALIGNED, VHD_DISK_TYPE_DIFFERENCING, VHD_DISK_TYPE_DYNAMIC,
    VHD_GRANDCHILD_SECTORS, VHD_PARENT_BASENAME, VHD_PARENT_SECTORS, VHD_PARENT_UID,
    VHD_SECTORS_PER_BLOCK, marker,
)


def vhd_checksum(buf, offset):
    tmp = bytearray(buf)
    tmp[offset:offset + 4] = b'\x00\x00\x00\x00'
    return (~sum(tmp)) & 0xFFFFFFFF


def vhd_geometry(total_sectors):
    """A CHS triple whose product is exactly total_sectors, for 16 MiB."""
    for heads in (16, 8, 4, 2, 1):
        for spt in (63, 32, 17, 16, 8):
            if total_sectors % (heads * spt) == 0:
                cyls = total_sectors // (heads * spt)
                if 0 < cyls <= 0xFFFF:
                    return cyls, heads, spt
    raise ValueError('no exact geometry for %d sectors' % total_sectors)


def vhd_footer(disk_type, size, unique_id, timestamp, data_offset=512):
    cyls, heads, spt = vhd_geometry(size // SECTOR)
    buf = bytearray(512)
    struct.pack_into('>8sIIQI4sI4sQQHBBI', buf, 0,
                     b'conectix',        # cookie
                     0x00000002,         # features: reserved bit
                     0x00010000,         # file format version 1.0
                     data_offset,        # data offset -> dynamic header
                     timestamp,
                     # qem2 is load bearing: without it every qemu before 10.0
                     # derives the size from the CHS geometry and can silently
                     # truncate the tail.  These chains are read by qemu-img in
                     # verification, so they carry it.  fixed.py
                     # deliberately does not, for the opposite reason.
                     b'qem2',            # creator application
                     0x00010000,         # creator version
                     b'Wi2k',            # creator host OS
                     size,               # original size
                     size,               # current size
                     cyls, heads, spt,   # disk geometry
                     disk_type)
    buf[68:84] = unique_id
    buf[84] = 0                          # saved state
    struct.pack_into('>I', buf, 64, vhd_checksum(buf, 64))
    return bytes(buf)


def vhd_locator_platform_data(platform_code, text):
    """Encode one parent locator's platform data the way its code demands.

    SPEC(VHD) does not give every platform code the same encoding, and a
    fixture that pretends otherwise teaches a parser the wrong rule for
    exactly the codes it has no other example of:

      * W2ru / W2ku (and the deprecated Wi2r / Wi2k) carry a Windows path as
        UTF-16.  Hyper-V writes it little endian, which is the opposite of
        the parent unicode name at offset 576.
      * MacX carries a UTF-8 file:// URL.
      * 'Mac ' carries a Mac OS alias record, which is an opaque binary blob
        and not text in any encoding.

    The 'Mac ' blob below is a deliberate stand-in rather than a synthesised
    alias record: it decodes as none of UTF-8, UTF-16LE or UTF-16BE, so a
    parser treating this field as a path is caught here whichever of the
    three it reaches for.  It carries the fixture's name in ASCII afterwards
    only so a human reading a hex dump can tell which entry it is.

    Two independent things make it undecodable, because getting only UTF-8 to
    fail would leave the likeliest wrong implementation -- a reader that
    UTF-16 decodes every locator uniformly, since the rest of the VHD locator
    family is UTF-16 -- sailing straight past the fixture with mojibake:

      * The leading 00 d8 d8 00 is an unpaired surrogate read either way
        round.  Little endian it is U+D800 followed by U+00D8, big endian it
        is U+00D8 followed by U+D800 followed by U+0096; neither high
        surrogate is followed by a low one, so a strict decode raises.
      * The blob has an odd byte length, so even a decoder that tolerated the
        surrogate runs out of bytes mid code unit at the end.

    The bytes between are the same 00 96 00 02 as before, and 0xd8 is not a
    valid UTF-8 continuation byte after 0x00 either, so UTF-8 still refuses
    it at the second byte.
    """
    if platform_code == b'MacX':
        return text.encode('utf-8')
    if platform_code == b'Mac ':
        return (b'\x00\xd8\xd8\x00\x00\x96\x00\x02'
                + text.encode('ascii') + b'\x00')
    return text.encode('utf-16-le')


def vhd_locator_entry(platform_code, data_space, data_length, data_offset):
    return struct.pack('>4sIIIQ', platform_code, data_space, data_length, 0,
                       data_offset)


def vhd_dynamic_header(table_offset, max_entries, block_size,
                       parent_uid=b'\x00' * 16, parent_timestamp=0,
                       parent_name='', locators=()):
    buf = bytearray(1024)
    struct.pack_into('>8sQQIII', buf, 0,
                     b'cxsparse',
                     0xFFFFFFFFFFFFFFFF,   # next offset
                     table_offset,
                     0x00010000,           # header version 1.0
                     max_entries,
                     block_size)
    buf[40:56] = parent_uid
    struct.pack_into('>I', buf, 56, parent_timestamp)
    struct.pack_into('>I', buf, 60, 0)     # reserved
    name = parent_name.encode('utf-16-be')
    if len(name) > 512:
        raise ValueError('parent name too long')
    buf[64:64 + len(name)] = name
    for i, entry in enumerate(locators):
        buf[576 + i * 24:576 + (i + 1) * 24] = entry
    struct.pack_into('>I', buf, 36, vhd_checksum(buf, 36))
    return bytes(buf)


def vhd_sector_bitmap(sector_numbers, block_index):
    """MSB first per block bitmap, one 512 byte sector for 2 MiB blocks."""
    nbytes = VHD_SECTORS_PER_BLOCK // 8
    nbytes = ((nbytes + SECTOR - 1) // SECTOR) * SECTOR
    bitmap = bytearray(nbytes)
    first = block_index * VHD_SECTORS_PER_BLOCK
    for n in sector_numbers:
        if first <= n < first + VHD_SECTORS_PER_BLOCK:
            i = n - first
            bitmap[i // 8] |= 0x80 >> (i % 8)
    return bytes(bitmap)


def write_dynamic_vhd(path, content, unique_id, timestamp):
    """A plain dynamic VHD; every non-zero block of content is allocated."""
    nblocks = (len(content) + VHD_BLOCK_SIZE - 1) // VHD_BLOCK_SIZE
    bat_offset = 1536
    bat_bytes = ((nblocks * 4 + SECTOR - 1) // SECTOR) * SECTOR
    data_start = bat_offset + bat_bytes
    bitmap_bytes = len(vhd_sector_bitmap([], 0))

    bat = [0xFFFFFFFF] * nblocks
    blocks = []
    cursor = data_start
    for b in range(nblocks):
        chunk = content[b * VHD_BLOCK_SIZE:(b + 1) * VHD_BLOCK_SIZE]
        if not any(chunk):
            continue
        bat[b] = cursor // SECTOR
        blocks.append((cursor, b'\xff' * bitmap_bytes + chunk))
        cursor += bitmap_bytes + VHD_BLOCK_SIZE

    footer = vhd_footer(VHD_DISK_TYPE_DYNAMIC, len(content), unique_id,
                        timestamp)
    header = vhd_dynamic_header(bat_offset, nblocks, VHD_BLOCK_SIZE)

    with open(path, 'wb') as fh:
        fh.write(footer)
        fh.write(header)
        fh.write(struct.pack('>%dI' % nblocks, *bat))
        fh.write(b'\x00' * (bat_bytes - nblocks * 4))
        for offset, payload in blocks:
            fh.seek(offset)
            fh.write(payload)
        fh.seek(cursor)
        fh.write(footer)


def write_differencing_vhd(path, child_sectors, size, unique_id, timestamp,
                           parent_uid, parent_name, locators, tag='CHILD'):
    """A differencing VHD whose sector bitmaps claim only child_sectors.

    tag names this level in the sectors it writes, so a composition says
    which file each of its sectors came from.  It is a parameter rather
    than a constant because one chain here is three differencing levels
    deep, and a grandchild stamped CHILD like its own parent would make
    the composition unattributable at exactly the sectors the third level
    exists to own.

    locators is a sequence of at most eight (platform_code, path) pairs.  Each
    gets one 512 byte sector of platform data, encoded according to its
    platform code by vhd_locator_platform_data, laid out in order from offset
    1536, and one entry in the eight entry table at absolute offset 1088.  The
    path strings are written verbatim and are never opened, stated or resolved
    by this generator.
    """
    nblocks = (size + VHD_BLOCK_SIZE - 1) // VHD_BLOCK_SIZE
    bitmap_bytes = len(vhd_sector_bitmap([], 0))
    if not 1 <= len(locators) <= 8:
        raise ValueError('a VHD dynamic header holds one to eight locators')

    # Layout: footer copy | dynamic header | locator data | BAT | blocks |
    # footer.
    loc_base = 1536
    bat_offset = loc_base + len(locators) * SECTOR
    bat_bytes = ((nblocks * 4 + SECTOR - 1) // SECTOR) * SECTOR
    data_start = bat_offset + bat_bytes

    blobs = []
    entries = []
    for i, (platform_code, text) in enumerate(locators):
        blob = vhd_locator_platform_data(platform_code, text)
        if len(blob) > SECTOR:
            raise ValueError('locator data does not fit in one sector')
        offset = loc_base + i * SECTOR
        blobs.append((offset, blob))
        # data_space is a byte count: that is what Hyper-V writes, despite the
        # Microsoft spec describing it as a sector count.
        entries.append(vhd_locator_entry(platform_code, SECTOR, len(blob),
                                         offset))

    touched = {}
    for n in child_sectors:
        touched.setdefault(n // VHD_SECTORS_PER_BLOCK, []).append(n)

    bat = [0xFFFFFFFF] * nblocks
    blocks = []
    cursor = data_start
    for b in sorted(touched):
        payload = bytearray(VHD_BLOCK_SIZE)
        first = b * VHD_SECTORS_PER_BLOCK
        for n in touched[b]:
            i = n - first
            payload[i * SECTOR:(i + 1) * SECTOR] = marker(tag, n)
        bat[b] = cursor // SECTOR
        blocks.append((cursor,
                       vhd_sector_bitmap(touched[b], b) + bytes(payload)))
        cursor += bitmap_bytes + VHD_BLOCK_SIZE

    footer = vhd_footer(VHD_DISK_TYPE_DIFFERENCING, size, unique_id, timestamp)
    header = vhd_dynamic_header(bat_offset, nblocks, VHD_BLOCK_SIZE,
                                parent_uid=parent_uid,
                                # Hyper-V writes zero here in both of its
                                # differencing VHDs; nothing reads the field.
                                parent_timestamp=0,
                                parent_name=parent_name,
                                locators=entries)

    with open(path, 'wb') as fh:
        fh.write(footer)
        fh.write(header)
        for offset, blob in blobs:
            fh.seek(offset)
            fh.write(blob)
        fh.seek(bat_offset)
        fh.write(struct.pack('>%dI' % nblocks, *bat))
        fh.write(b'\x00' * (bat_bytes - nblocks * 4))
        for offset, payload in blocks:
            fh.seek(offset)
            fh.write(payload)
        fh.seek(cursor)
        fh.write(footer)


def vhd_chain_composition(levels, size=IMAGE_SIZE):
    """The raw image a correct reader must produce for a whole VHD chain.

    levels runs from the base disk upwards, each a (tag, sectors) pair.
    A VHD differencing child serves exactly the sectors its own bitmaps
    claim and leaves every other sector to its parent whatever its block
    allocation table says, so overlaying each level's sectors in turn is
    the entire composition rule: VHD has no fully-present block state to
    shadow an ancestor's data with zeros the way VHDX does.
    """
    data = bytearray(size)
    for tag, sectors in levels:
        for n in sectors:
            data[n * SECTOR:(n + 1) * SECTOR] = marker(tag, n)
    return bytes(data)


def vhd_composition(parent_sectors, child_sectors, size=IMAGE_SIZE):
    """The raw image a correct reader must produce for parent + child."""
    return vhd_chain_composition(
        [('PARENT', parent_sectors), ('CHILD', child_sectors)], size)


def vhd_read_shape(path):
    """Read a VHD back and describe the chain level it implements.

    The VHD counterpart of vhdx_read_shape further down: the disk type,
    the block size, the parent identity and name a differencing child
    records, the sectors its per-block bitmaps claim for itself, and the
    sectors whose payload bytes are non-zero.  A dynamic VHD has every
    bitmap byte set to 0xff, so for one of those "claimed" is every
    sector of every allocated block and "written" is the set worth
    looking at; for a differencing VHD the two agree.
    """
    with open(path, 'rb') as fh:
        data = fh.read()
    footer = len(data) - SECTOR
    assert data[footer:footer + 8] == b'conectix', '%s: no VHD footer' % path
    (disk_type,) = struct.unpack_from('>I', data, footer + 60)
    (header_offset,) = struct.unpack_from('>Q', data, footer + 16)
    assert data[header_offset:header_offset + 8] == b'cxsparse', (
        '%s: footer data offset does not name a dynamic header' % path)
    table_offset, _version, max_entries, block_size = struct.unpack_from(
        '>QIII', data, header_offset + 16)
    parent_uid = bytes(data[header_offset + 40:header_offset + 56])
    parent_name = data[
        header_offset + 64:header_offset + 576].decode('utf-16-be').rstrip(
            '\x00')

    spb = block_size // SECTOR
    bitmap_bytes = ((spb // 8 + SECTOR - 1) // SECTOR) * SECTOR
    bat = struct.unpack_from('>%dI' % max_entries, data, table_offset)

    allocated = []
    claimed = []
    written = []
    for b, entry in enumerate(bat):
        if entry == 0xFFFFFFFF:
            continue
        allocated.append(b)
        base = entry * SECTOR
        bitmap = data[base:base + bitmap_bytes]
        payload = base + bitmap_bytes
        for i in range(spb):
            n = b * spb + i
            if bitmap[i // 8] >> (7 - i % 8) & 1:
                claimed.append(n)
            off = payload + i * SECTOR
            if any(data[off:off + SECTOR]):
                written.append(n)

    return {
        'disk_type': disk_type,
        'block_size': block_size,
        'parent_uid': parent_uid,
        'parent_name': parent_name,
        'allocated': allocated,
        'claimed': claimed,
        'written': written,
    }


def vhd_bitmap_byte_conflicts(claimed, ancestors_own,
                              block_size=VHD_BLOCK_SIZE):
    """Sectors at which a defective bitmap decoder could hide a divergence.

    libvhdi decodes a VHD per-block sector bitmap with an unmasked shift
    (defect A), so once a bit is set in a bitmap byte the sectors that
    byte covers after it read as present in this file too.  Where this
    file is the only owner anywhere in the byte that is invisible: the
    sectors it wrongly claims are zero here and unowned below, which is
    what the composition says anyway.  Where an ancestor owns one of
    them, the defect serves zeros in place of the ancestor's data, and a
    fixture built that way measures libvhdi's decoder rather than the
    reader under test.

    Returns every ancestor-owned sector sharing a bitmap byte with a
    sector this level claims and not claimed by this level itself.  The
    position within the byte is deliberately not considered: a fixture
    wants the property to hold outright, not to hold as long as the
    defect keeps its current direction.
    """
    spb = block_size // SECTOR
    # A bitmap belongs to one block, so sector // 8 only names a bitmap
    # byte while no byte straddles a block boundary.
    assert spb % 8 == 0, 'a %d sector block splits a bitmap byte' % spb
    claimed = set(claimed)
    busy = {n // 8 for n in claimed}
    return sorted(n for n in set(ancestors_own) - claimed if n // 8 in busy)


def verify_vhd_grandchild(grandchild_path, child_path, parent_path):
    """Check the committed VHD chain really is three differencing levels.

    Read back out of the three files rather than trusted from the write
    steps, for the reason vhdx_verify_shipped_pair in vhdx.py gives: the
    composed .raw beside them is derived from the constants in
    content.py and the images are not, so something has to compare the two.

    Four things are checked that a composed .raw cannot be:

      * the identity chain.  The grandchild records the child's unique
        id and the child records the parent's.  A reader validates each
        link separately, so the composition is only defined if both
        hold, and this is the only place the two are checked together.
      * the parent names, which are what a resolver follows.  A
        grandchild naming the base disk would collapse the chain to two
        levels and still compose to something.
      * the ownership spread.  Each level must own a sector that
        survives into the composition, or a reader that stopped
        descending early would produce the right bytes anyway and the
        fixture would prove nothing.
      * the bitmap byte separation, at both differencing levels.
    """
    grandchild = vhd_read_shape(grandchild_path)
    child = vhd_read_shape(child_path)
    parent = vhd_read_shape(parent_path)

    def check(what, measured, expected):
        if measured != expected:
            raise SystemExit(
                'The committed VHD chain no longer matches the constants in '
                'this script: %s is %r on disk, %r here.' % (
                    what, measured, expected))

    check("the grandchild's disk type", grandchild['disk_type'],
          VHD_DISK_TYPE_DIFFERENCING)
    check("the child's disk type", child['disk_type'],
          VHD_DISK_TYPE_DIFFERENCING)
    check("the parent's disk type", parent['disk_type'],
          VHD_DISK_TYPE_DYNAMIC)

    check("the grandchild's parent identity", grandchild['parent_uid'],
          VHD_CHILD_ALIGNED_UID)
    check("the child's parent identity", child['parent_uid'], VHD_PARENT_UID)
    check("the grandchild's parent name", grandchild['parent_name'],
          VHD_CHILD_ALIGNED_BASENAME)
    check("the child's parent name", child['parent_name'],
          VHD_PARENT_BASENAME)

    check('the sectors the grandchild claims', grandchild['claimed'],
          sorted(VHD_GRANDCHILD_SECTORS))
    check('the sectors the child claims', child['claimed'],
          sorted(VHD_CHILD_SECTORS_ALIGNED))
    check('the sectors the parent wrote', parent['written'],
          sorted(VHD_PARENT_SECTORS))

    levels = (('PARENT', VHD_PARENT_SECTORS),
              ('CHILD', VHD_CHILD_SECTORS_ALIGNED),
              ('GRAND', VHD_GRANDCHILD_SECTORS))
    composed = vhd_chain_composition(levels)
    for tag, sectors in levels:
        if not any(composed[n * SECTOR:(n + 1) * SECTOR] == marker(tag, n)
                   for n in sectors):
            raise SystemExit(
                '%s owns no sector that survives into the composition of '
                'the three level VHD chain, so a reader that stopped '
                'descending early would produce the right bytes anyway'
                % tag)

    for upper, upper_claimed, lower_owned in (
            ('grandchild', grandchild['claimed'],
             set(child['claimed']) | set(parent['written'])),
            ('child', child['claimed'], set(parent['written']))):
        conflicts = vhd_bitmap_byte_conflicts(upper_claimed, lower_owned)
        if conflicts:
            raise SystemExit(
                'The %s shares a sector bitmap byte with sector(s) %r that '
                "an ancestor owns, so libvhdi's unmasked shift would serve "
                'zeros there and the oracle would disagree with this chain '
                "for its own reasons rather than the reader's."
                % (upper, conflicts))
