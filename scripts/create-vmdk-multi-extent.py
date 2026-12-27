#!/usr/bin/env python3
"""Write a binary VMDK4 whose descriptor lists two extents.

Usage: create-vmdk-multi-extent.py OUTPUT_FILE

A VMDK4 header in sector 0, then a text descriptor with two RW SPARSE
lines. It exercises count_extent_lines() and the FLAG_NOT_SUPPORTED error
path in the check operation.
"""

import os
import struct
import sys

VMDK4_MAGIC = 0x564D444B
SECTOR_SIZE = 512

DESCRIPTOR = """\
# Disk DescriptorFile
version=1
CID=fffffffe
parentCID=ffffffff
createType="twoGbMaxExtentSparse"

# Extent description
RW 2097152 SPARSE "extent-s001.vmdk"
RW 2097152 SPARSE "extent-s002.vmdk"

# The Disk Data Base
#DDB

ddb.virtualHWVersion = "4"
ddb.geometry.cylinders = "130"
ddb.geometry.heads = "16"
ddb.geometry.sectors = "63"
ddb.adapterType = "ide"
"""


def main():
    path = sys.argv[1]
    descriptor = DESCRIPTOR.encode('ascii')
    descriptor_sectors = (len(descriptor) + SECTOR_SIZE - 1) // SECTOR_SIZE

    # Little-endian, one sector.
    header = bytearray(SECTOR_SIZE)
    struct.pack_into('<I', header, 0, VMDK4_MAGIC)          # magic
    struct.pack_into('<I', header, 4, 1)                    # version
    struct.pack_into('<I', header, 8, 0)                    # flags
    struct.pack_into('<Q', header, 12, 4194304)             # capacity (sectors)
    struct.pack_into('<Q', header, 20, 128)                 # grain_size
    struct.pack_into('<Q', header, 28, 1)                   # desc_offset (sector 1)
    struct.pack_into('<Q', header, 36, descriptor_sectors)  # desc_size
    struct.pack_into('<I', header, 44, 512)                 # num_gtes_per_gt

    with open(path, 'wb') as f:
        f.write(header)
        f.write(descriptor.ljust(descriptor_sectors * SECTOR_SIZE, b'\x00'))

    print(f'  Created {path} ({os.path.getsize(path)} bytes)')


if __name__ == '__main__':
    main()
