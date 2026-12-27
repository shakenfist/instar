#!/usr/bin/env python3
"""Patch and inspect qcow2 metadata for the tools/snapshot-*.sh harnesses.

qemu-img will not make an image that is encrypted-by-header-only or dirty,
and does not report the table entries these harnesses assert on, so both
are done on the bytes. The offsets are the qcow2 specification's.

Usage: snapshot-qcow2-helper.py COMMAND IMAGE

  set-crypt-method    set crypt_method to 1 (AES)
  set-dirty           set incompatible feature bit 0 (dirty)
  no-snapshots        succeed if nb_snapshots and snapshots_offset are both 0
  copied-probe        succeed if the delete matrix's COPIED probe image has
                      the refcounts and COPIED flags it should after
                      `snapshot -d s2`
  snapshot-l2-copied  succeed if some snapshot's L2 table has a COPIED entry
"""

import struct
import sys

OFFSET_MASK = 0x00fffffffffffe00
OFLAG_COPIED = 1 << 63
INCOMPAT_DIRTY = 0x1


def read(path):
    with open(path, 'rb') as f:
        return bytearray(f.read())


def write(path, data):
    with open(path, 'wb') as f:
        f.write(data)


def set_crypt_method(path):
    data = read(path)
    struct.pack_into('>I', data, 32, 1)
    write(path, data)
    return True


def set_dirty(path):
    data = read(path)
    incompat = struct.unpack_from('>Q', data, 72)[0]
    struct.pack_into('>Q', data, 72, incompat | INCOMPAT_DIRTY)
    write(path, data)
    return True


def no_snapshots(path):
    return struct.unpack_from('>IQ', read(path), 60) == (0, 0)


def copied_probe(path):
    data = read(path)
    cluster_size = 1 << struct.unpack_from('>I', data, 20)[0]
    _l1_size, l1_offset = struct.unpack_from('>IQ', data, 36)
    refcount_table = struct.unpack_from('>Q', data, 48)[0]
    refcount_block = struct.unpack_from('>Q', data, refcount_table)[0] & OFFSET_MASK
    l2_offset = struct.unpack_from('>Q', data, l1_offset)[0] & OFFSET_MASK

    matches = True
    # Guest offset 0 is L2 index 0, and 1M is index 16 (64k clusters).
    for index, want_refcount, want_copied, label in [
        (0, 2, False, 'offset-0 (active+s1)'),
        (16, 1, True, 'offset-1M (active only)'),
    ]:
        entry = struct.unpack_from('>Q', data, l2_offset + 8 * index)[0]
        cluster = (entry & OFFSET_MASK) // cluster_size
        refcount = struct.unpack_from('>H', data, refcount_block + 2 * cluster)[0]
        copied = bool(entry & OFLAG_COPIED)
        if refcount != want_refcount or copied != want_copied:
            print(f'      {label}: rc={refcount} (want {want_refcount}) copied={copied} (want {want_copied})')
            matches = False
    return matches


def snapshot_l2_copied(path):
    data = read(path)
    cluster_size = 1 << struct.unpack_from('>I', data, 20)[0]
    snapshots, position = struct.unpack_from('>IQ', data, 60)
    for _ in range(snapshots):
        position = (position + 7) & ~7
        l1_offset, l1_size = struct.unpack_from('>QI', data, position)
        id_length, name_length = struct.unpack_from('>HH', data, position + 12)
        extra_length = struct.unpack_from('>I', data, position + 36)[0]
        for i in range(l1_size):
            l2_offset = struct.unpack_from('>Q', data, l1_offset + 8 * i)[0] & OFFSET_MASK
            if not l2_offset:
                continue
            for j in range(cluster_size // 8):
                entry = struct.unpack_from('>Q', data, l2_offset + 8 * j)[0]
                if entry & OFLAG_COPIED and entry & OFFSET_MASK:
                    return True
        position += 40 + extra_length + id_length + name_length
    return False


COMMANDS = {
    'set-crypt-method': set_crypt_method,
    'set-dirty': set_dirty,
    'no-snapshots': no_snapshots,
    'copied-probe': copied_probe,
    'snapshot-l2-copied': snapshot_l2_copied,
}


def main(argv):
    if len(argv) != 3 or argv[1] not in COMMANDS:
        print(__doc__, file=sys.stderr)
        return 2
    return 0 if COMMANDS[argv[1]](argv[2]) else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv))
