#!/usr/bin/env python3
"""Turn a dynamic VHD into the parentless differencing type marker.

Usage: mark_differencing.py VHD_FILE

qemu-img cannot create a differencing VHD, so scripts/create-vhd-testdata.sh
creates a dynamic one and this patches disk_type from 3 to 4 in both footers.
It exercises DISK_TYPE_DIFFERENCING acceptance in VhdState::init().
"""

import os
import struct
import sys

# The timestamp and unique id qemu-img wrote into the image that is already
# in instar-testdata. Pinning them is what makes this generator idempotent:
# qemu-img create stamps the current time at footer+24 and a fresh random
# uid at footer+68, so without this the fixture changes on every run. Do not
# update these values to "refresh" the fixture; two tests read the image
# these bytes describe.
PINNED_TIMESTAMP = 0x313FD2DB
PINNED_UID = bytes.fromhex('dc88a571f60a4517a1b9be9f24d573cf')


def patch_footer_at(data, offset):
    """Patch disk_type to 4, pin timestamp and uid, recompute the checksum."""
    # disk_type is at footer+60 (big-endian u32)
    struct.pack_into('>I', data, offset + 60, 4)
    # timestamp at footer+24 (big-endian u32), unique id at footer+68
    struct.pack_into('>I', data, offset + 24, PINNED_TIMESTAMP)
    data[offset + 68:offset + 84] = PINNED_UID
    # Zero out checksum field before recomputing
    struct.pack_into('>I', data, offset + 64, 0)
    # Compute ones-complement checksum over 512-byte footer
    total = 0
    for i in range(512):
        total = (total + data[offset + i]) & 0xFFFFFFFF
    checksum = (~total) & 0xFFFFFFFF
    struct.pack_into('>I', data, offset + 64, checksum)


def main():
    path = sys.argv[1]
    with open(path, 'r+b') as f:
        data = bytearray(f.read())

        # Patch copy footer at sector 0
        patch_footer_at(data, 0)

        # Patch real footer at last 512 bytes
        patch_footer_at(data, len(data) - 512)

        f.seek(0)
        f.write(data)

    print(f"  Patched {path} to disk_type=4 ({os.path.getsize(path)} bytes)")


if __name__ == '__main__':
    main()
