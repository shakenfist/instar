"""Fixed VHDX sizes and images that more than one test module uses."""

from helpers.vhdx_structure import KiB, MiB

# Images built at test time by `qemu-img create -f vhdx`: name to `-o`
# options and size. 131041 one-MiB payload blocks and their 31 sector
# bitmap slots fill a 1 MiB BAT region exactly (SPEC(VHDX) 2.5), the
# geometry #626 miscounted. At 4608.5M with 1 MiB blocks the last payload
# block, number 4608, holds 512 KiB and lies past the first 4096-block
# chunk, so its BAT index (4609) is not its payload index; with
# block_state_zero off it is FULLY_PRESENT, and qemu allocates it only as
# far as the end of the virtual disk. The files are sparse.
PARTIAL_PAST_FIRST_CHUNK = 'vhdx-fixed-4608.5M-block-1M-bsz-off'
RUNTIME_CREATE_IMAGES = {
    'vhdx-fixed-131041M-block-1M': ('subformat=fixed,block_size=1M', '131041M'),
    'vhdx-fixed-131041M-block-1M-bsz-off': ('subformat=fixed,block_size=1M,block_state_zero=off', '131041M'),
    PARTIAL_PAST_FIRST_CHUNK: ('subformat=fixed,block_size=1M,block_state_zero=off', '4608.5M'),
}

# Images qemu-img writes but cannot open again, and the virtual size each
# was created with, which stands in for `qemu-img info` as the oracle. qemu
# checks every FULLY_PRESENT block against the end of the file on open, and
# sizes a partial last block by its BAT index rather than its payload index,
# so past the first chunk it demands a whole block the file does not hold.
# See "VHDX partial last block past the first chunk" in docs/quirks/image-structure.md.
QEMU_CANNOT_OPEN = {
    PARTIAL_PAST_FIRST_CHUNK: 4608 * MiB + 512 * KiB,
}

TiB = 1 << 40

# A fixed VHDX that ext4, whose largest file is 16 TiB less 4 KiB, cannot hold. At 16 TiB qemu's default block size is
# 32 MiB (vhdx_co_create, qemu 7.0.0 block/vhdx.c), so the BAT holds 524288 payload and 4096 sector bitmap entries, a
# 5 MiB region at 2 MiB. vhdx_create_bat puts the data start 5 MiB past the end of the BAT region, at 12 MiB, and
# truncates a fixed image to the data start plus the virtual size. A dynamic 16 TiB image from the host qemu-img
# 10.0.13, truncated to the data start alone, is 12582912 bytes long (measured).
VHDX_FIXED_TOO_LARGE_FOR_EXT4 = 16 * TiB
VHDX_FIXED_TOO_LARGE_FOR_EXT4_FILE_LENGTH = VHDX_FIXED_TOO_LARGE_FOR_EXT4 + 12 * 1024 * 1024
